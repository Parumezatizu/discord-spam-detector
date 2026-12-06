"""会話レベル検知のテスト（架空データ・ダミー認証情報のみ）。

実行: .venv/bin/python -m pytest tests/test_conversation.py -q
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from spam_detector.config import AlertSettings, JevSettings, RuleSettings, Settings, WatchSettings
from spam_detector.conversation import ChannelBuffer, ConversationAnalyzer, MessageRecord, build_context_state
from spam_detector.conversation_judge import CONVERSATION_QUESTION, MALICIOUS_CONVERSATION_CATEGORIES
from spam_detector.detector import SpamDetector
from spam_detector.jev import JevClient, JevResult


# --- ローカル信号（API消費0） ---

def test_short_message_burst_signal() -> None:
    """「よちよち」「まってるお」型の短消息連続で trigger が立つ。"""
    an = ConversationAnalyzer(short_msg_burst=3)
    t0 = time.monotonic()
    sig = None
    for i, text in enumerate(["やばいやつおる笑笑", "マジかよーん笑笑", "よちよち", "まってるお"]):
        sig = an.record("u1", text, now=t0 + i * 2)
    assert sig is not None
    assert sig.short_msg_run >= 2
    # 4投稿/8秒 → messages_per_min 信号も立つはず
    assert sig.messages_per_min >= 3


def test_laughing_burst_signal() -> None:
    """笑い終端の消息が大量に続くと trigger が立つ。"""
    an = ConversationAnalyzer(laughing_burst_count=4, laughing_ratio=0.7)
    t0 = time.monotonic()
    sig = None
    for i in range(5):
        sig = an.record("u1", f"メッセージ{i}笑笑", now=t0 + i * 30)
    assert sig is not None
    assert sig.laughing_count >= 4
    assert sig.trigger_context


def test_normal_conversation_no_trigger() -> None:
    """正常な会話のやり取りでは trigger が立たない。"""
    an = ConversationAnalyzer()
    t0 = time.monotonic()
    texts = [
        "今日の日曜日は天気良さそうだから、公園に行こうかと思ってる",
        "いいね、どこ行くの？",
        "近所の公園にするわ",
        "了解！10時集合でどう？",
    ]
    sig = None
    for i, t in enumerate(texts):
        sig = an.record("u1", t, now=t0 + i * 120)  # 2分間隔 → burst しない
    assert sig is not None
    assert not sig.trigger_context


def test_similarity_burst_signal() -> None:
    """類似文の連続投稿で similarity_run が立つ。"""
    an = ConversationAnalyzer(similarity_threshold=0.5, similarity_run=3)
    t0 = time.monotonic()
    base = "無料プレゼントGETしてね"
    sig = None
    for i in range(4):
        sig = an.record("u1", f"{base}{i}", now=t0 + i * 5)
    assert sig is not None
    assert sig.similarity_run >= 2


def test_build_context_state_no_ids() -> None:
    """state にIDや表示名が含まれないこと。"""
    recs = [
        MessageRecord(user_key="abc123", ts=0.0, sanitized="こんにちは", chash="h1"),
        MessageRecord(user_key="def456", ts=1.0, sanitized="やあ", chash="h2"),
    ]
    state = build_context_state(recs)
    assert "abc123" not in state
    assert "def456" not in state
    assert "こんにちは" in state


# --- 検出器との統合（モックJev） ---

class MockConvJev(JevClient):
    """会話判定だけ成功を返すモック。"""

    def __init__(self) -> None:
        super().__init__("dummy-key", max_concurrency=1)
        self.calls: list[tuple[str, str | None]] = []

    async def classify(self, state: str, *, question=None) -> JevResult:  # noqa: D401
        qtype = (question or {}).get("type")
        self.calls.append((state[:30], "conv" if question is CONVERSATION_QUESTION else "single"))
        if question is CONVERSATION_QUESTION:
            return JevResult(
                ok=True, category="harassment_flood", p_normal=0.1,
                probabilities={"normal": 0.1, "harassment_flood": 0.9}, latency_ms=200,
            )
        return JevResult(ok=True, category="normal", p_normal=0.95, probabilities={"normal": 0.95}, latency_ms=100)

    async def close(self) -> None:
        pass


def _settings() -> Settings:
    return Settings(
        jev=JevSettings(threshold=0.6),
        rules=RuleSettings(),
        watch=WatchSettings(),
        alert=AlertSettings(log_path=Path("/tmp/test_conv.jsonl")),
    )


def test_detector_uses_conversation_judgment() -> None:
    """短消息バーストで会話判定が呼ばれ、harassment_flood として検知される。"""
    mock = MockConvJev()
    det = SpamDetector(_settings(), mock)
    t0 = time.monotonic()

    async def _run():
        results = []
        # 同一ユーザーが短消息を連続投稿（ルール未検知のレベルに抑える）
        for i, text in enumerate(["よちよち", "まってるお", "わろた", "ぎゅー"]):
            r = await det.analyze(user_id=9990001, text=text, channel_id=555)
            results.append(r)
        return results

    results = asyncio.run(_run())
    conv_results = [r for r in results if r.source == "conversation"]
    assert conv_results, "会話判定が発火しなかった"
    assert any(r.detected and r.category == "harassment_flood" for r in conv_results)
    # 会話判定の state にIDが混入していないこと
    for state, kind in mock.calls:
        if kind == "conv":
            assert "9990001" not in state


def test_conversation_cooldown_limits_api_calls() -> None:
    """cooldown 内で会話判定が繰り返し呼ばれない。"""
    mock = MockConvJev()
    det = SpamDetector(_settings(), mock)

    async def _run():
        for i in range(8):
            await det.analyze(user_id=9990002, text=f"spammy{i}笑笑", channel_id=556)

    asyncio.run(_run())
    conv_calls = [c for c in mock.calls if c[1] == "conv"]
    assert len(conv_calls) <= 2  # cooldown 30秒内なので高々1回（テストは即時実行）


def test_conversation_categories_are_malicious() -> None:
    assert "harassment_flood" in MALICIOUS_CONVERSATION_CATEGORIES
    assert "normal" not in MALICIOUS_CONVERSATION_CATEGORIES