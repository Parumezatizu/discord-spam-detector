"""実API（jev-1.13-free）による会話レベル判定の実測テスト。

実行には OPENCODE_API_KEY が必要（.env から読み込み）。
未設定時はスキップされる。

実行: .venv/bin/python -m pytest tests/test_conversation_real.py -q -s
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from spam_detector.config import load_settings


def _api_key_available() -> bool:
    if os.environ.get("OPENCODE_API_KEY"):
        return True
    try:
        return bool(load_settings().opencode_api_key)
    except Exception:
        return False


def _real_tests_enabled() -> bool:
    """実APIテストは無料枠を消費するため、明示指定時のみ実行する。"""
    return os.environ.get("RUN_REAL_API_TESTS", "").strip().lower() in ("1", "true", "yes", "on")
from spam_detector.conversation_judge import CONVERSATION_QUESTION
from spam_detector.jev import JevClient

DATA = Path(__file__).parent / "data" / "messages.jsonl"


def _load_conv_cases() -> list[dict]:
    cases = []
    with open(DATA, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj["id"].startswith("cv"):
                cases.append(obj)
    return cases


@pytest.mark.skipif(not (_real_tests_enabled() and _api_key_available()), reason="実APIテストは RUN_REAL_API_TESTS=1 と OPENCODE_API_KEY が必要")
def test_conversation_judgment_real_api() -> None:
    """cv01〜cv05 が正しく判定されることを実APIで確認する。"""
    settings = load_settings()
    cases = _load_conv_cases()
    if not cases:
        pytest.skip("会話テストデータがありません")

    async def _run():
        client = JevClient(
            settings.opencode_api_key,
            endpoint=settings.jev.endpoint,
            model=settings.jev.model,
            timeout_seconds=settings.jev.timeout_seconds,
        )
        results = []
        try:
            for case in cases:
                res = await client.classify(case["text"], question=CONVERSATION_QUESTION)
                results.append({"id": case["id"], "label": case["label"], "ok": res.ok,
                                "category": res.category, "p_normal": res.p_normal,
                                "error": res.error})
        finally:
            await client.close()
        return results

    results = asyncio.run(_run())
    print(json.dumps(results, ensure_ascii=False, indent=1))

    correct = 0
    for r in results:
        if not r["ok"] or r["label"] not in {"normal", "spam", "scam", "phishing"}:
            continue
        # 会話判定は category ベースが主（harassment_flood 等の荒らしカテゴリも悪意扱い）
        predicted_mal = r["category"] != "normal"
        actual_mal = r["label"] in {"spam", "scam", "phishing"}
        if predicted_mal == actual_mal:
            correct += 1
    evaluated = [r for r in results if r["ok"] and r["label"] in {"normal", "spam", "scam", "phishing"}]
    if not evaluated:
        pytest.fail("会話判定が全件失敗しました")
    accuracy = correct / len(evaluated)
    print(f"会話判定正解率: {accuracy:.0%} ({correct}/{len(evaluated)})")
    assert accuracy >= 0.8, f"会話判定の精度が基準未満: {accuracy}"

@pytest.mark.skipif(not (_real_tests_enabled() and _api_key_available()), reason="実APIテストは RUN_REAL_API_TESTS=1 と OPENCODE_API_KEY が必要")
def test_unhealthy_conversation_sample() -> None:
    """追加した不健全サンプル（cv06）が不健全として判定されること。"""
    settings = load_settings()
    cases = [c for c in _load_conv_cases() if c["id"] == "cv06"]
    if not cases:
        pytest.skip("cv06 がありません")

    async def _run():
        client = JevClient(
            settings.opencode_api_key,
            endpoint=settings.jev.endpoint,
            model=settings.jev.model,
            timeout_seconds=settings.jev.timeout_seconds,
            categories=settings.detection.categories,
        )
        try:
            return await client.classify(cases[0]["text"], question=CONVERSATION_QUESTION)
        finally:
            await client.close()

    res = asyncio.run(_run())
    assert res.ok
    assert (res.p_unhealthy or 0.0) >= 0.2 or res.category != "normal"
