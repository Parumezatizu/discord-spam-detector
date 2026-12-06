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


@pytest.mark.skipif(not os.environ.get("OPENCODE_API_KEY"), reason="OPENCODE_API_KEY 未設定")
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
        if not r["ok"]:
            continue
        # 会話判定は category ベースが主（harassment_flood 等の荒らしカテゴリも悪意扱い）
        predicted_mal = r["category"] != "normal"
        actual_mal = r["label"] in {"spam", "scam", "phishing"}
        if predicted_mal == actual_mal:
            correct += 1
    accuracy = correct / len(results)
    print(f"会話判定正解率: {accuracy:.0%} ({correct}/{len(results)})")
    assert accuracy >= 0.8, f"会話判定の精度が基準未満: {accuracy}"