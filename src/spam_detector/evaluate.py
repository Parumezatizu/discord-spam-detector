"""実測評価モジュール。

tests/data/messages.jsonl のラベル付きデータを使い、
- 検知精度（正解率・Precision・Recall・F1）
- 誤検知率（正常メッセージをスパムと判定した割合）
- 見逃し率（悪意メッセージを見逃した割合）
- API応答時間（平均・p50・p95）
- リクエスト消費量（トークン数）
- 並列処理性能（明示指定時のみ）
- API障害時の挙動（モックで検証）
を計測する。ローカルバックエンドの評価も同じデータで行える。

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
from .jev import JevClient, JevResult
from .sanitize import sanitize_for_api

MALICIOUS_LABELS = {"spam", "scam", "phishing"}


@dataclass
class EvalCase:
    id: str
    label: str
    text: str
    split: str = "test"


def load_cases(path: Path, limit: int = 0, split: str | None = None) -> list[EvalCase]:
    cases: list[EvalCase] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            case = EvalCase(
                id=str(obj["id"]),
                label=str(obj["label"]),
                text=str(obj["text"]),
                split=str(obj.get("split", "test")),
            )
            if split is not None and case.split != split:
                continue
            cases.append(case)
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


def compute_metrics(results: list[dict[str, Any]], threshold: float) -> dict[str, Any]:
    """混同行列と Precision / Recall / F1 を計算する。"""
    tp = fp = tn = fn = skipped = 0
    for r in results:
        p = r.get("p_malicious")
        if not r.get("ok") or p is None:
            skipped += 1
            continue
        predicted_mal = float(p) >= threshold
        actual_mal = r.get("label") in MALICIOUS_LABELS
        if predicted_mal and actual_mal:
            tp += 1
        elif predicted_mal and not actual_mal:
            fp += 1
        elif not predicted_mal and actual_mal:
            fn += 1
        else:
            tn += 1
    evaluated = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision and recall) else None
    return {
        "threshold": threshold,
        "accuracy": round((tp + tn) / evaluated, 4) if evaluated else None,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
        "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else None,
        "miss_rate": round(fn / (fn + tp), 4) if (fn + tp) else None,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "skipped": skipped,
    }


async def run_evaluation(
    settings: Settings,
    data_path: Path = Path("tests/data/messages.jsonl"),
    limit: int = 0,
    concurrency_levels: tuple[int, ...] = (),
    *,
    include_conversation: bool = False,
    split: str | None = None,
) -> dict[str, Any]:
    """Jev の評価を実行し、レポート辞書を返す。"""
    cases = load_cases(data_path, limit, split)
    if not include_conversation:
        cases = [c for c in cases if not c.id.startswith("cv")]
    if not cases:
        raise ValueError("評価データがありません")

    client = JevClient(
        settings.opencode_api_key,
        endpoint=settings.jev.endpoint,
        model=settings.jev.model,
        timeout_seconds=settings.jev.timeout_seconds,
        max_concurrency=max(concurrency_levels or (settings.jev.max_concurrency,)),
        rate_limit_per_min=settings.jev.rate_limit_per_min,
        user_agent=settings.jev.user_agent,
        categories=settings.detection.categories,
    )

    report: dict[str, Any] = {
        "model": settings.jev.model,
        "backend": "jev",
        "split": split or "all",
        "total_cases": len(cases),
        "threshold": settings.jev.threshold,
    }

    results: list[dict[str, Any]] = []
    tokens_in = 0
    tokens_out = 0
    api_calls = 0

    t_start = time.monotonic()
    for case in cases:
        sanitized = sanitize_for_api(case.text)
        res = await client.classify(sanitized)
        api_calls += 1
        tokens_in += res.input_tokens
        tokens_out += res.output_tokens
        p_mal = res.p_malicious if res.ok else None
        results.append({
            "id": case.id,
            "label": case.label,
            "split": case.split,
            "ok": res.ok,
            "category": res.category,
            "p_malicious": round(p_mal, 4) if p_mal is not None else None,
            "latency_ms": res.latency_ms,
            "error": res.error,
        })
    elapsed = time.monotonic() - t_start

    report["metrics_by_threshold"] = [compute_metrics(results, t) for t in (0.30, 0.40, 0.50, 0.60, 0.70, 0.80)]
    report["primary_metrics"] = compute_metrics(results, settings.jev.threshold)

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

    # 並列処理性能は明示指定時のみ（無料枠の追加消費を避ける）
    parallel_report: dict[str, Any] = {}
    for conc in concurrency_levels:
        client_c = JevClient(
            settings.opencode_api_key,
            endpoint=settings.jev.endpoint,
            model=settings.jev.model,
            timeout_seconds=settings.jev.timeout_seconds,
            max_concurrency=conc,
            rate_limit_per_min=settings.jev.rate_limit_per_min,
            user_agent=settings.jev.user_agent,
            categories=settings.detection.categories,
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
    report["results"] = results
    return report


async def run_local_evaluation(
    settings: Settings,
    data_path: Path = Path("tests/data/messages.jsonl"),
    limit: int = 0,
    threshold: float | None = None,
    *,
    include_conversation: bool = False,
    split: str | None = None,
) -> dict[str, Any]:
    """Laya ローカルバックエンドの評価（外部APIを消費しない）。"""
    from .backends import LocalBackend

    if not LocalBackend.available():
        raise RuntimeError("laya がインストールされていません")
    cases = load_cases(data_path, limit, split)
    if not include_conversation:
        cases = [c for c in cases if not c.id.startswith("cv")]
    if not cases:
        raise ValueError("評価データがありません")

    primary = settings.local.threshold if threshold is None else float(threshold)
    backend = LocalBackend(threshold=primary, max_threads=settings.local.max_threads)
    results: list[dict[str, Any]] = []
    latencies: list[float] = []
    t_start = time.monotonic()
    try:
        for case in cases:
            d = await backend.classify(sanitize_for_api(case.text))
            latencies.append(d.latency_ms or 0)
            results.append({
                "id": case.id,
                "label": case.label,
                "split": case.split,
                "ok": d.ok,
                "category": d.category,
                "p_malicious": round(d.p_malicious, 4) if d.p_malicious is not None else None,
                "latency_ms": d.latency_ms,
                "error": d.error,
            })
    finally:
        await backend.close()
    elapsed = time.monotonic() - t_start
    ok_lat = [r["latency_ms"] for r in results if r["ok"]]
    return {
        "model": settings.local.model_id,
        "backend": "local",
        "split": split or "all",
        "total_cases": len(cases),
        "threshold": primary,
        "metrics_by_threshold": [compute_metrics(results, t) for t in (0.30, 0.40, 0.50, 0.60, 0.70, 0.80)],
        "primary_metrics": compute_metrics(results, primary),
        "latency_ms": {
            "mean": round(statistics.mean(ok_lat), 1) if ok_lat else None,
            "p50": round(_percentile(ok_lat, 50), 1),
            "p95": round(_percentile(ok_lat, 95), 1),
            "max": max(ok_lat) if ok_lat else None,
        },
        "throughput_msg_per_second": round(len(results) / elapsed, 2) if elapsed > 0 else None,
        "elapsed_seconds": round(elapsed, 1),
        "results": results,
    }


class MockFailingClient(JevClient):
    """API障害を再現するモック（実通信なし）。"""

    def __init__(self) -> None:
        super().__init__("dummy-key-for-test", max_concurrency=1)

    async def classify(self, state: str, *, question: dict[str, Any] | None = None) -> JevResult:  # noqa: D401
        return JevResult(ok=False, error="mock_api_down")

    async def close(self) -> None:
        pass


async def run_failure_test(settings: Settings) -> dict[str, Any]:
    """API障害時に BOT が正しくフォールバック（スキップ）するかを検証する。"""
    from .detector import SpamDetector

    detector = SpamDetector(settings, MockFailingClient())
    det = await detector.analyze(user_id=12345, text="こんにちは、今日はどうですか？")
    return {
        "api_down_detected_skip": not det.detected and not det.jev_ok,
        "jev_error_reported": det.jev_error == "mock_api_down",
        "no_crash": True,
    }
