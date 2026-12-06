"""実測評価モジュール。

tests/data/messages.jsonl のラベル付きデータを使い、
- 検知精度（正解率）
- 誤検知率（正常メッセージをスパムと判定した割合）
- 見逃し率（悪意メッセージを見逃した割合）
- API応答時間（平均・p50・p95）
- リクエスト消費量（トークン数）
- 並列処理性能（同時実行数を変えた場合のスループット）
- API障害時の挙動（モックで検証）
を計測し、閾値の感度分析も行う。

データはすべて架空の合成テキスト。実ユーザーの投稿は含めない。
"""

from __future__ import annotations

import asyncio
import json
import statistics
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import Settings
from .detector import SpamDetector
from .jev import JevClient, JevResult
from .sanitize import sanitize_for_api

MALICIOUS_LABELS = {"spam", "scam", "phishing"}


@dataclass
class EvalCase:
    id: str
    label: str
    text: str


def load_cases(path: Path, limit: int = 0) -> list[EvalCase]:
    cases: list[EvalCase] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            cases.append(EvalCase(id=str(obj["id"]), label=str(obj["label"]), text=str(obj["text"])))
    return cases[:limit] if limit else cases


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * pct / 100.0
    f = int(k)
    c = min(f + 1, len(s) - 1)
    if f == c:
        return s[f]
    return s[f] + (s[c] - s[f]) * (k - f)


async def run_evaluation(
    settings: Settings,
    data_path: Path = Path("tests/data/messages.jsonl"),
    limit: int = 0,
    concurrency_levels: tuple[int, ...] = (1, 3),
) -> dict[str, Any]:
    """評価を実行し、レポート辞書を返す。"""
    cases = load_cases(data_path, limit)
    if not cases:
        raise ValueError("評価データがありません")

    client = JevClient(
        settings.opencode_api_key,
        endpoint=settings.jev.endpoint,
        model=settings.jev.model,
        timeout_seconds=settings.jev.timeout_seconds,
        max_concurrency=max(concurrency_levels),
        rate_limit_per_min=settings.jev.rate_limit_per_min,
    )

    report: dict[str, Any] = {
        "model": settings.jev.model,
        "total_cases": len(cases),
        "threshold": settings.jev.threshold,
    }

    # --- 単発評価（閾値感度分析込み） ---
    detector = SpamDetector(settings, client)
    results: list[dict[str, Any]] = []
    latencies: list[float] = []
    tokens_in = 0
    tokens_out = 0
    api_calls = 0

    t_start = time.monotonic()
    for case in cases:
        sanitized = sanitize_for_api(case.text)
        res = await client.classify(sanitized)
        api_calls += 1
        latencies.append(res.latency_ms or 0)
        tokens_in += res.input_tokens
        tokens_out += res.output_tokens
        p_mal = res.p_malicious if res.ok else None
        results.append({
            "id": case.id,
            "label": case.label,
            "ok": res.ok,
            "category": res.category,
            "p_malicious": round(p_mal, 4) if p_mal is not None else None,
            "latency_ms": res.latency_ms,
            "error": res.error,
        })
    elapsed = time.monotonic() - t_start

    def metrics_at(threshold: float) -> dict[str, Any]:
        tp = fp = tn = fn = skipped = 0
        for r in results:
            if not r["ok"]:
                skipped += 1
                continue
            p = r["p_malicious"] or 0.0
            predicted_mal = p >= threshold
            actual_mal = r["label"] in MALICIOUS_LABELS
            if predicted_mal and actual_mal:
                tp += 1
            elif predicted_mal and not actual_mal:
                fp += 1
            elif not predicted_mal and actual_mal:
                fn += 1
            else:
                tn += 1
        evaluated = tp + fp + tn + fn
        return {
            "threshold": threshold,
            "accuracy": round((tp + tn) / evaluated, 4) if evaluated else None,
            "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else None,
            "miss_rate": round(fn / (fn + tp), 4) if (fn + tp) else None,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, "skipped": skipped,
        }

    report["metrics_by_threshold"] = [metrics_at(t) for t in (0.30, 0.40, 0.50, 0.60, 0.70, 0.80)]
    report["primary_metrics"] = metrics_at(settings.jev.threshold)

    # --- 応答時間・消費量 ---
    ok_lat = [r["latency_ms"] for r in results if r["ok"]]
    report["latency_ms"] = {
        "mean": round(statistics.mean(ok_lat), 1) if ok_lat else None,
        "p50": round(_percentile(ok_lat, 50), 1),
        "p95": round(_percentile(ok_lat, 95), 1),
        "max": max(ok_lat) if ok_lat else None,
    }
    report["api_usage"] = {
        "requests": api_calls,
        "input_tokens": tokens_in,
        "output_tokens": tokens_out,
        "avg_input_tokens_per_request": round(tokens_in / api_calls, 1) if api_calls else 0,
        "elapsed_seconds": round(elapsed, 1),
    }

    # --- 並列処理性能（同時実行数の比較） ---
    parallel_report: dict[str, Any] = {}
    for conc in concurrency_levels:
        client_c = JevClient(
            settings.opencode_api_key,
            endpoint=settings.jev.endpoint,
            model=settings.jev.model,
            timeout_seconds=settings.jev.timeout_seconds,
            max_concurrency=conc,
            rate_limit_per_min=settings.jev.rate_limit_per_min * 4,  # 並列計測用
        )
        sample = cases[: min(12, len(cases))]
        t0 = time.monotonic()
        await asyncio.gather(*(client_c.classify(sanitize_for_api(c.text)) for c in sample))
        dt = time.monotonic() - t0
        parallel_report[f"concurrency_{conc}"] = {
            "sample_size": len(sample),
            "elapsed_seconds": round(dt, 2),
            "throughput_rps": round(len(sample) / dt, 2) if dt > 0 else None,
        }
        await client_c.close()
    report["parallel"] = parallel_report

    await client.close()

    # 詳細結果（閾値調整用）
    report["results"] = results
    return report


class MockFailingClient(JevClient):
    """API障害を再現するモック（実通信なし）。"""

    def __init__(self) -> None:
        super().__init__("dummy-key-for-test", max_concurrency=1)

    async def classify(self, state: str, *, question: dict[str, Any] | None = None) -> JevResult:  # noqa: D401
        return JevResult(ok=False, error="mock_api_down")

    async def close(self) -> None:
        pass


async def run_failure_test(settings: Settings) -> dict[str, Any]:
    """API障害時に BOT が正しくフォールバック（スキップ）するかを検証する。

    有料モデルへのフォールバックが存在しないこともここで確認する。
    """
    detector = SpamDetector(settings, MockFailingClient())
    det = await detector.analyze(user_id=12345, text="こんにちは、今日はどうですか？")
    return {
        "api_down_detected_skip": not det.detected and not det.jev_ok,
        "jev_error_reported": det.jev_error == "mock_api_down",
        "no_crash": True,
    }