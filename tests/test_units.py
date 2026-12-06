"""ユニットテスト（ダミー認証情報・架空データのみ使用）。

実行: .venv/bin/python -m pytest tests/ -q
"""

from __future__ import annotations

import asyncio
import time

import pytest

from spam_detector.config import RuleSettings, Settings, JevSettings, WatchSettings, AlertSettings
from spam_detector.context import ContextStore
from spam_detector.detector import SpamDetector, user_key
from spam_detector.jev import JevClient, JevResult, RateLimiter
from spam_detector.rules import RulesEngine, content_hash, normalize
from spam_detector.sanitize import excerpt_for_log, sanitize_for_api


# --- サニタイズ ---

def test_sanitize_masks_email_phone_mention() -> None:
    text = "田中太郎 taro@example.com 090-1234-5678 <@123456789012345678> @everyone 詳細は https://example.com/verylong"
    out = sanitize_for_api(text)
    assert "taro@example.com" not in out
    assert "[email]" in out
    assert "090-1234-5678" not in out
    assert "<@" not in out
    assert "@everyone" not in out
    assert "https://example.com" in out


def test_sanitize_truncates_long_text() -> None:
    out = sanitize_for_api("あ" * 5000, max_chars=100)
    assert len(out) <= 101  # 切り詰め + 省略記号


def test_excerpt_is_masked() -> None:
    out = excerpt_for_log("contact me at secret@example.com please", chars=60)
    assert "secret@example.com" not in out


# --- ルールベース ---

def test_repeat_detection() -> None:
    eng = RulesEngine(RuleSettings(repeat_count=3, repeat_window_seconds=60))
    t0 = time.monotonic()
    assert eng.check(user_key="u1", text="同じ内容", now=t0) == []
    assert eng.check(user_key="u1", text="同じ内容", now=t0 + 1) == []
    hits = eng.check(user_key="u1", text="同じ内容", now=t0 + 2)
    assert any(h.rule == "repeat" for h in hits)


def test_duplicate_detection_across_users() -> None:
    eng = RulesEngine(RuleSettings(duplicate_count=3, duplicate_window_seconds=300))
    t0 = time.monotonic()
    eng.check(user_key="u1", text="コピペ内容", now=t0)
    eng.check(user_key="u2", text="コピペ内容", now=t0 + 1)
    hits = eng.check(user_key="u3", text="コピペ内容", now=t0 + 2)
    assert any(h.rule == "duplicate" for h in hits)


def test_mention_flood() -> None:
    eng = RulesEngine(RuleSettings(mention_limit=5))
    text = "@everyone " * 6 + "見て見て"
    hits = eng.check(user_key="u1", text=text)
    assert any(h.rule == "mention_flood" for h in hits)


def test_normal_message_no_rule_hit() -> None:
    eng = RulesEngine(RuleSettings())
    assert eng.check(user_key="u1", text="今日のランチ、何食べる？") == []


# --- 文脈ストア ---

def test_context_recent_same_content() -> None:
    store = ContextStore()
    t0 = time.monotonic()
    h = content_hash("同じ文章")
    # u1 が投稿。u1 視点では「他人の同一投稿」はまだ0件（自分のは数えない）
    store.add("u1", h, now=t0)
    assert store.recent_same_content_from_others("u1", h, now=t0 + 1) == 0
    # u2 も同一内容を投稿 → u3 視点では他人（u1, u2）の同一投稿が2件
    store.add("u2", h, now=t0 + 1)
    assert store.recent_same_content_from_others("u3", h, now=t0 + 2) == 2


# --- user_key の匿名性 ---

def test_user_key_is_hash_not_raw_id() -> None:
    k = user_key(123456789012345678)
    assert "123456789012345678" not in k
    assert len(k) == 16


# --- レートリミッタ ---

def test_rate_limiter_blocks_over_limit() -> None:
    async def _run() -> bool:
        rl = RateLimiter(max_per_min=2)
        assert await rl.acquire(timeout=0.1)
        assert await rl.acquire(timeout=0.1)
        # 3件目は窓内に収まらない → タイムアウトで False
        return not await rl.acquire(timeout=0.6)

    assert asyncio.run(_run())


# --- 検出器（JevClient をモック） ---

class MockJev(JevClient):
    def __init__(self, p_normal: float = 0.9) -> None:
        super().__init__("dummy-key", max_concurrency=1)
        self.p_normal = p_normal
        self.calls = 0

    async def classify(self, state: str, *, question=None) -> JevResult:  # noqa: D401
        self.calls += 1
        return JevResult(
            ok=True,
            category="normal" if self.p_normal > 0.5 else "scam",
            p_normal=self.p_normal,
            probabilities={"normal": self.p_normal},
            latency_ms=100,
        )

    async def close(self) -> None:
        pass


def _settings(**kw) -> Settings:
    base = dict(
        jev=JevSettings(threshold=0.6),
        rules=RuleSettings(),
        watch=WatchSettings(),
        alert=AlertSettings(log_path=__import__("pathlib").Path("/tmp/test_detections.jsonl")),
    )
    base.update(kw)
    return Settings(**base)


def test_detector_flags_high_p_malicious() -> None:
    det = SpamDetector(_settings(), MockJev(p_normal=0.1))  # p_malicious=0.9 >= 0.6
    d = asyncio.run(det.analyze(user_id=1, text="今すぐ送金してください"))
    assert d.detected and d.source == "jev"


def test_detector_passes_low_p_malicious() -> None:
    det = SpamDetector(_settings(), MockJev(p_normal=0.95))
    d = asyncio.run(det.analyze(user_id=1, text="こんにちは"))
    assert not d.detected


def test_detector_rule_hit_skips_jev() -> None:
    mock = MockJev()
    det = SpamDetector(_settings(), mock)
    text = "@everyone " * 6 + "見て"
    d = asyncio.run(det.analyze(user_id=1, text=text))
    assert d.detected and d.source == "rule"
    assert mock.calls == 0  # ルールで検知済みなら Jev を呼ばない


def test_detector_dedup_same_content() -> None:
    mock = MockJev(p_normal=0.1)
    det = SpamDetector(_settings(), mock)
    d1 = asyncio.run(det.analyze(user_id=1, text="同じスパム文"))
    d2 = asyncio.run(det.analyze(user_id=1, text="同じスパム文"))
    assert d1.detected
    assert not d2.detected  # 重複抑制で再判定されない
    assert mock.calls == 1


def test_detector_api_failure_skips_without_crash() -> None:
    class FailingJev(JevClient):
        def __init__(self) -> None:
            super().__init__("dummy", max_concurrency=1)

        async def classify(self, state, *, question=None) -> JevResult:  # noqa: D401
            return JevResult(ok=False, error="mock_down")

        async def close(self) -> None:
            pass

    det = SpamDetector(_settings(), FailingJev())
    d = asyncio.run(det.analyze(user_id=1, text="こんにちは"))
    assert not d.detected and not d.jev_ok and d.jev_error == "mock_down"


# --- 設定読み込み（環境変数のみ・ダミー値） ---

def test_load_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    from spam_detector.config import load_settings

    monkeypatch.setenv("DISCORD_TOKEN", "dummy-token")
    monkeypatch.setenv("OPENCODE_API_KEY", "dummy-key")
    monkeypatch.setenv("DETECTION_THRESHOLD", "0.75")
    s = load_settings()
    assert s.discord_token == "dummy-token"
    assert s.jev.threshold == 0.75