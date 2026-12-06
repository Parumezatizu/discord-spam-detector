"""監査で見つかった不具合の回帰テスト。

すべてダミー認証情報・架空データ・モックを使い、外部APIを呼ばない。
"""

from __future__ import annotations

import asyncio
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from spam_detector.backends import (
    BackendDecision,
    BackendKind,
    BackendRouter,
    CircuitBreaker,
    GoBudgetGuard,
    JevBackend,
    LocalBackend,
)
from spam_detector.config import (
    AlertSettings,
    BanSettings,
    RuleSettings,
    Settings,
    WatchSettings,
    load_settings,
)
from spam_detector.conversation import MessageRecord
from spam_detector.detector import Detection
from spam_detector.evaluate import compute_metrics, load_cases
from spam_detector.jev import JevClient, JevResult
from spam_detector.newmember import MonitorResult, NewMemberMonitor
from spam_detector.policy import Action, NewMemberPolicy, PolicyDecision
from spam_detector.rules import RulesEngine
from spam_detector.sanitize import sanitize_for_api
from spam_detector.store import StateStore, hash_id


# --- ポリシー: BAN 権限の安全側設計 ---

def _decision(p: float, backend: str = "jev_free", ok: bool = True) -> BackendDecision:
    return BackendDecision(ok=ok, p_malicious=p, backend=backend)


def test_policy_local_never_bans_even_with_context(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(store, dry_run=False, require_context_confirmation=False)
        d = pol.decide(
            user_hash="u", guild_hash="g", decision=_decision(0.999, "local"),
            member_state=None, context_confirmed=True,
        )
        assert d.action == Action.PENDING
        assert d.requires_review
        assert "ローカル" in d.reason
    finally:
        store.close()


def test_policy_trusted_backend_requires_context(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(store, dry_run=False, require_context_confirmation=True, enforcement="ban", warning_mode="immediate")
        d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.95), member_state=None)
        assert d.action == Action.PENDING
        d2 = pol.decide(
            user_hash="u", guild_hash="g", decision=_decision(0.95), member_state=None,
            context_confirmed=True,
        )
        assert d2.action == Action.BAN
    finally:
        store.close()


def test_policy_dry_run_never_bans(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(store, dry_run=True)
        d = pol.decide(
            user_hash="u", guild_hash="g", decision=_decision(0.99), member_state=None,
            context_confirmed=True,
        )
        assert d.action == Action.NOTIFY
        assert "Dry Run" in d.reason
    finally:
        store.close()


def test_policy_uses_configured_thresholds(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=False,
            thresholds={"jev_free": 0.8}, ban_p_threshold=0.95, enforcement="ban",
            warning_mode="immediate",
        )
        # 0.85 は検知閾値以上だが BAN 閾値未満 → 保留
        d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.85), member_state=None)
        assert d.action == Action.PENDING
        d2 = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.96), member_state=None)
        assert d2.action == Action.BAN
    finally:
        store.close()


# --- 設定の配線 ---

def test_config_env_wiring(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in (
        "WATCH_CHANNEL_IDS", "EXCLUDE_ROLE_IDS", "WATCH_GUILD_IDS", "LOCAL_ENABLED",
        "BAN_DRY_RUN", "REVIEW_P_THRESHOLD", "JEV_USER_AGENT", "ROUTER_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("WATCH_CHANNEL_IDS", "11,22")
    monkeypatch.setenv("EXCLUDE_ROLE_IDS", "33")
    monkeypatch.setenv("WATCH_GUILD_IDS", "44")
    monkeypatch.setenv("LOCAL_ENABLED", "false")
    monkeypatch.setenv("BAN_DRY_RUN", "false")
    monkeypatch.setenv("REVIEW_P_THRESHOLD", "0.7")
    monkeypatch.setenv("JEV_USER_AGENT", "audit-agent/1.0")
    monkeypatch.setenv("ROUTER_TIMEOUT_SECONDS", "12.5")
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.watch.channel_ids == (11, 22)
    assert s.watch.exclude_role_ids == (33,)
    assert s.watch.guild_ids == (44,)
    assert s.local.enabled is False
    assert s.ban.dry_run is False
    assert s.ban.review_p_threshold == pytest.approx(0.7)
    assert s.jev.user_agent == "audit-agent/1.0"
    assert s.runtime.router_timeout_seconds == pytest.approx(12.5)


def test_config_quoted_false_is_false(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LOCAL_ENABLED", raising=False)
    yaml_path = tmp_path / "c.yaml"
    yaml_path.write_text("local:\n  enabled: \"false\"\n", encoding="utf-8")
    s = load_settings(env_file=tmp_path / "missing.env", yaml_path=yaml_path)
    assert s.local.enabled is False


# --- ストア: 同時更新と解除 ---

def test_store_concurrent_record_message_no_lost_updates(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    uh, gh = hash_id(1), hash_id(2)
    store.record_join(uh, gh)

    def work() -> None:
        for _ in range(50):
            store.record_message(uh, gh, flagged=False)

    try:
        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(lambda _: work(), range(8)))
        st = store.get_member(uh, gh)
        assert st is not None
        assert st.messages_seen == 400
        assert st.normal_count == 400
    finally:
        store.close()


def test_store_unban_resets_and_resolves(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    uh, gh = hash_id(3), hash_id(4)
    try:
        store.record_join(uh, gh)
        store.record_message(uh, gh, flagged=True)
        store.mark_banned(uh, gh)
        store.log_pending(uh, gh, "test", 0.9, "jev_free")
        assert store.pending_count() == 1
        assert store.unban(uh, gh) is True
        st = store.get_member(uh, gh)
        assert st is not None and not st.banned
        assert st.messages_seen == 0 and st.flagged_count == 0
        assert store.pending_count() == 0
    finally:
        store.close()


def test_store_creates_private_salt(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        salt_file = tmp_path / ".hash_salt"
        assert salt_file.exists()
        assert oct(salt_file.stat().st_mode & 0o777) == "0o600"
        assert hash_id(123) != hash_id(123, "discord-spam-detector")
    finally:
        store.close()


# --- Circuit Breaker / Router ---

def test_circuit_breaker_half_open_allows_only_one_probe() -> None:
    cb = CircuitBreaker(failure_threshold=1, recovery_seconds=0.05)
    cb.record_failure()
    assert not cb.allow_request()
    time.sleep(0.06)
    assert cb.allow_request() is True       # 半開きの1回目
    assert cb.allow_request() is False      # 試行中の2回目は拒否
    cb.record_success()
    assert cb.allow_request() is True


class _SlowBackend:
    name = "jev_free"
    kind = BackendKind.JEV_FREE

    def __init__(self) -> None:
        self.breaker = CircuitBreaker()

    async def classify(self, state, question=None):
        await asyncio.sleep(1.0)
        return BackendDecision(ok=True, p_malicious=0.9, backend=self.name)

    async def close(self):
        pass


class _FastLocal:
    name = "local"
    kind = BackendKind.LOCAL

    def __init__(self) -> None:
        self.breaker = CircuitBreaker()

    async def classify(self, state, question=None):
        return BackendDecision(ok=True, p_malicious=0.8, backend=self.name)

    async def close(self):
        pass


def test_router_overall_timeout_falls_back() -> None:
    router = BackendRouter([_SlowBackend(), _FastLocal()], timeout_seconds=0.1)
    d = asyncio.run(router.classify("test"))
    assert d.ok and d.backend == "local"


class _FakeGoGuard:
    async def allow(self):
        return False, "go_budget_disabled"


def test_router_go_guard_blocks_before_request() -> None:
    go = _SlowBackend()
    go.name = "jev_go"
    go.kind = BackendKind.JEV_GO
    go.calls = 0

    local = _FastLocal()
    router = BackendRouter([go, local], go_guard=_FakeGoGuard())
    d = asyncio.run(router.classify("test"))
    assert d.ok and d.backend == "local"
    assert go.calls == 0


# --- Jev のレスポンス検証 ---

def _client() -> JevClient:
    return JevClient("dummy-key", max_concurrency=1)


def test_parse_missing_normal_is_failure_not_malicious() -> None:
    client = _client()
    body = json.dumps({
        "answers": {"category": {"choice": "spam", "probabilities": {"spam": 1.0}}},
        "usage": {},
    })
    r = client._parse(body, 10)
    assert not r.ok
    assert "missing_normal_probability" in (r.error or "")
    assert r.p_malicious is None


def test_parse_valid_normal_probability() -> None:
    client = _client()
    body = json.dumps({
        "answers": {"category": {"choice": "normal", "probabilities": {"normal": 0.1, "spam": 0.9}}},
        "usage": {"cost": 0, "opencode": {"tokens": {"input": 10, "output": 0}}},
    })
    r = client._parse(body, 10)
    assert r.ok
    assert r.p_malicious == pytest.approx(0.9)
    assert r.input_tokens == 10


def test_jev_backend_missing_normal_does_not_ban(monkeypatch: pytest.MonkeyPatch) -> None:
    b = JevBackend("jev_free", BackendKind.JEV_FREE, "dummy", endpoint="http://invalid", model="x")

    async def fake_classify(state, *, question=None):
        return JevResult(ok=True, category="spam", p_normal=None)

    monkeypatch.setattr(b._client, "classify", fake_classify)
    d = asyncio.run(b.classify("test"))
    assert not d.ok
    assert d.p_malicious is None


# --- ローカル推論の確率解釈 ---

class _FakeAgent:
    def __init__(self, probs):
        self.probs = probs

    def predict(self, state, questions):
        return {"answers": {"verdict": {"probabilities": self.probs}}, "usage": {}}


@pytest.mark.skipif(not LocalBackend.available(), reason="laya 未インストール")
def test_local_missing_a_derives_from_b(monkeypatch: pytest.MonkeyPatch) -> None:
    b = LocalBackend()
    monkeypatch.setattr(b, "_load", lambda: _FakeAgent({"B": 0.7}))
    d = asyncio.run(b.classify("test"))
    assert d.ok
    assert d.p_malicious == pytest.approx(0.3)


@pytest.mark.skipif(not LocalBackend.available(), reason="laya 未インストール")
def test_local_missing_both_is_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    b = LocalBackend()
    monkeypatch.setattr(b, "_load", lambda: _FakeAgent({}))
    d = asyncio.run(b.classify("test"))
    assert not d.ok
    assert d.error == "missing_probabilities"


# --- ルール ---

def test_rules_duplicate_requires_distinct_users() -> None:
    eng = RulesEngine(RuleSettings(duplicate_count=3, repeat_count=10))
    t0 = time.monotonic()
    for i in range(3):
        hits = eng.check(user_key="u1", text="同じ内容", now=t0 + i)
    assert not any(h.rule == "duplicate" for h in hits)


def test_rules_scope_is_separated() -> None:
    eng = RulesEngine(RuleSettings(duplicate_count=3))
    t0 = time.monotonic()
    eng.check(user_key="u1", text="同じ内容", now=t0, scope="g1")
    eng.check(user_key="u2", text="同じ内容", now=t0 + 1, scope="g2")
    hits = eng.check(user_key="u3", text="同じ内容", now=t0 + 2, scope="g1")
    assert not any(h.rule == "duplicate" for h in hits)


def test_rules_at_everyone_with_japanese_suffix() -> None:
    eng = RulesEngine(RuleSettings(mention_limit=10, mention_ratio_limit=0.5))
    text = "@everyoneさん " * 3 + "見て"
    hits = eng.check(user_key="u1", text=text)
    assert any(h.rule == "mention_flood" for h in hits)


# --- サニタイズ ---

def test_sanitize_does_not_mask_short_numbers() -> None:
    out = sanitize_for_api("2026年12月6日の予定です")
    assert "2026" in out


def test_sanitize_masks_long_phone_and_everyone_suffix() -> None:
    out = sanitize_for_api("090-1234-5678 @everyoneさん")
    assert "090-1234-5678" not in out
    assert "[phone]" in out
    assert "@everyone" not in out


def test_sanitize_removes_zero_width_characters() -> None:
    out = sanitize_for_api("a\u200bb\u202ec")
    assert "\u200b" not in out and "\u202e" not in out


# --- 評価指標 ---

def test_compute_metrics_precision_recall_f1() -> None:
    results = [
        {"ok": True, "p_malicious": 0.9, "label": "spam"},
        {"ok": True, "p_malicious": 0.1, "label": "normal"},
        {"ok": True, "p_malicious": 0.8, "label": "normal"},
        {"ok": True, "p_malicious": 0.2, "label": "scam"},
    ]
    m = compute_metrics(results, 0.6)
    assert (m["tp"], m["fp"], m["tn"], m["fn"]) == (1, 1, 1, 1)
    assert m["precision"] == pytest.approx(0.5)
    assert m["recall"] == pytest.approx(0.5)
    assert m["f1"] == pytest.approx(0.5)
    assert m["accuracy"] == pytest.approx(0.5)


def test_load_cases_split_filter(tmp_path: Path) -> None:
    p = tmp_path / "d.jsonl"
    p.write_text(
        json.dumps({"id": "a", "label": "normal", "text": "a", "split": "tune"}) + "\n"
        + json.dumps({"id": "b", "label": "spam", "text": "b", "split": "test"}) + "\n",
        encoding="utf-8",
    )
    assert [c.id for c in load_cases(p, split="test")] == ["b"]
    assert len(load_cases(p)) == 2


# --- BOT: コマンド・BAN・フィルタ ---

def _bot_settings(tmp_path: Path, **kw) -> Settings:
    base = dict(
        alert=AlertSettings(log_path=tmp_path / "d.jsonl"),
        ban=BanSettings(unban_command="!unban", dry_run=True),
        watch=WatchSettings(watch_messages=5, graduation_normal_count=3),
    )
    base.update(kw)
    return Settings(**base)


class _Perms:
    def __init__(
        self,
        ban_members: bool = True,
        administrator: bool = False,
        moderate_members: bool = False,
    ) -> None:
        self.ban_members = ban_members
        self.administrator = administrator
        self.moderate_members = moderate_members


class _Channel:
    def __init__(self, cid: int = 1) -> None:
        self.id = cid
        self.name = "general"
        self.parent_id = None
        self.sent: list[str] = []

    async def send(self, message: str) -> None:
        self.sent.append(message)


class _Guild:
    def __init__(self, gid: int = 99) -> None:
        self.id = gid
        self.ban = AsyncMock()
        self.unban = AsyncMock()
        self.fetch_member = AsyncMock(return_value=SimpleNamespace(id=42))

    async def fetch_member(self, uid):  # pragma: no cover - AsyncMock 優先
        return SimpleNamespace(id=uid)


def _message(content: str, *, guild: _Guild | None = None, channel: _Channel | None = None,
             author_id: int = 42) -> SimpleNamespace:
    return SimpleNamespace(
        content=content,
        guild=guild or _Guild(),
        channel=channel or _Channel(),
        author=SimpleNamespace(id=author_id, bot=False, guild_permissions=_Perms()),
    )


def test_bot_unban_command_resumes_monitoring(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    bot = SpamBot(_bot_settings(tmp_path))
    uh, gh = hash_id(42), hash_id(99)
    bot.store.record_join(uh, gh)
    bot.store.mark_banned(uh, gh)
    guild = _Guild(99)
    channel = _Channel(1)
    msg = _message("!unban 42", guild=guild, channel=channel)
    try:
        asyncio.run(bot._handle_unban(msg))
        guild.unban.assert_awaited_once()
        assert bot.store.get_member(uh, gh).banned is False
        assert channel.sent and "解除" in channel.sent[-1]
    finally:
        asyncio.run(bot.close())


def test_bot_unban_requires_permission(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    bot = SpamBot(_bot_settings(tmp_path))
    msg = _message("!unban 42")
    msg.author.guild_permissions = _Perms(ban_members=False, administrator=False)
    try:
        asyncio.run(bot._handle_unban(msg))
        assert msg.channel.sent == []
        msg.guild.unban.assert_not_awaited()
    finally:
        asyncio.run(bot.close())


def test_bot_ban_executes_and_marks_state(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    bot = SpamBot(_bot_settings(tmp_path, ban=BanSettings(dry_run=False)))
    uh, gh = hash_id(42), hash_id(99)
    bot.store.record_join(uh, gh)

    async def fake_analyze(**kwargs):
        return MonitorResult(
            action=Action.BAN,
            policy=PolicyDecision(action=Action.BAN, reason="test", p_malicious=0.99, backend="jev_free"),
        )

    bot.monitor.analyze_message = fake_analyze
    bot.alerts.send = AsyncMock(return_value=True)
    guild = _Guild(99)
    msg = _message("spam", guild=guild)
    try:
        asyncio.run(bot._handle(msg, "spam"))
        guild.ban.assert_awaited_once()
        assert bot.store.get_member(uh, gh).banned is True
    finally:
        asyncio.run(bot.close())


def test_bot_dry_run_notify_does_not_call_ban(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    bot = SpamBot(_bot_settings(tmp_path, ban=BanSettings(dry_run=True)))
    bot.monitor.analyze_message = AsyncMock(return_value=MonitorResult(
        action=Action.NOTIFY,
        policy=PolicyDecision(action=Action.NOTIFY, reason="Dry Run: 自動BAN候補", p_malicious=0.99, backend="jev_free"),
    ))
    bot._enforce_member = AsyncMock()
    bot.alerts.send = AsyncMock(return_value=True)
    try:
        asyncio.run(bot._handle(_message("spam"), "spam"))
        bot._enforce_member.assert_not_awaited()
    finally:
        asyncio.run(bot.close())


def test_bot_channel_filter_skips_before_monitor(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    bot = SpamBot(_bot_settings(tmp_path, watch=WatchSettings(channel_ids=(111,))))
    called = []
    bot.monitor.is_watched = lambda *a: called.append(1) or True
    try:
        asyncio.run(bot.on_message(_message("hello", channel=_Channel(222))))
        assert called == []
        assert bot._inflight == 0
    finally:
        asyncio.run(bot.close())


# --- 再起動後の監視維持（dead code だった _known_members の回帰） ---

class _NormalBackend:
    name = "local"
    kind = BackendKind.LOCAL

    def __init__(self) -> None:
        self.breaker = CircuitBreaker()

    async def classify(self, state, question=None):
        return BackendDecision(ok=True, p_malicious=0.0, category="normal", backend=self.name)

    async def close(self):
        pass


def test_restart_keeps_watching_same_member(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    settings = Settings(
        watch=WatchSettings(watch_messages=5, graduation_normal_count=3),
        ban=BanSettings(dry_run=True),
        alert=AlertSettings(log_path=tmp_path / "d.jsonl"),
    )
    router = BackendRouter([_NormalBackend()])
    try:
        m1 = NewMemberMonitor(settings, store, router)
        asyncio.run(m1.on_member_join(42, 99))
        asyncio.run(m1.analyze_message(user_id=42, guild_id=99, text="こんにちは", channel_id=1))
        # 再起動を模して、同じ store から新しい monitor を作る
        m2 = NewMemberMonitor(settings, store, router)
        assert m2.is_watched(42, 99) is True
    finally:
        store.close()


# --- Go 予算 ---

def test_go_budget_persists_across_restart() -> None:
    class FakeStore:
        def __init__(self) -> None:
            self.data = {}

        def get_meta(self, key, default=None):
            return self.data.get(key, default)

        def set_meta(self, key, value):
            self.data[key] = value

    fs = FakeStore()
    g1 = GoBudgetGuard("key", 1.0, store=fs)
    g1.record_cost(0.4)
    g2 = GoBudgetGuard("key", 1.0, store=fs)
    assert g2.spent_usd == pytest.approx(0.4)


def test_go_budget_fail_closed_when_usage_unavailable() -> None:
    g = GoBudgetGuard("key", 1.0)

    async def none(*args, **kwargs):
        return None

    g.check_usage = none
    ok, reason = asyncio.run(g.allow())
    assert not ok
    assert "unavailable" in reason


# --- 通知 ---

def test_alert_footer_reflects_ban_execution() -> None:
    from spam_detector.alerts import build_embed

    det = Detection(detected=True, source="jev_free", category="spam", p_malicious=0.99)
    normal = build_embed(det, "general", 0.6)
    banned = build_embed(det, "general", 0.6, enforced_action="ban")
    timed_out = build_embed(det, "general", 0.6, enforced_action="timeout")
    assert "BAN" in banned.footer.text
    assert "タイムアウト" in timed_out.footer.text
    assert "タイムアウトは行っていません" in normal.footer.text


def test_parse_go_allowance_and_backend_cost() -> None:
    client = _client()
    body = json.dumps({
        "answers": {"category": {"choice": "normal", "probabilities": {"normal": 0.9, "spam": 0.1}}},
        "usage": {"cost": 0, "opencode": {"allowance": 0.000123, "tokens": {"input": 100}}},
    })
    r = client._parse(body, 10)
    assert r.ok
    assert r.allowance == pytest.approx(0.000123)

    b = JevBackend("jev_go", BackendKind.JEV_GO, "dummy", endpoint="http://invalid", model="x")

    async def fake_classify(state, *, question=None):
        return JevResult(ok=True, category="normal", p_normal=0.9, allowance=0.000123, cost=0)

    async def run():
        b._client.classify = fake_classify
        return await b.classify("test")

    d = asyncio.run(run())
    assert d.ok and d.cost_usd == pytest.approx(0.000123)


def test_context_confirmation_uses_only_jev_backends(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    settings = Settings(
        watch=WatchSettings(watch_messages=5, graduation_normal_count=3),
        ban=BanSettings(require_context_confirmation=True),
        alert=AlertSettings(log_path=tmp_path / "d.jsonl"),
    )

    class FakeRouter:
        def __init__(self) -> None:
            self.calls = []

        async def classify(self, state, question=None, *, allowed_kinds=None, timeout_seconds=None):
            self.calls.append((question, allowed_kinds))
            return BackendDecision(ok=True, category="harassment_flood", p_malicious=0.9, backend="jev_free")

    router = FakeRouter()
    monitor = NewMemberMonitor(settings, store, router)
    now = time.time()
    buf = monitor._buffer(1)
    for i in range(3):
        buf.add(MessageRecord(user_key="u", ts=now + i, sanitized=f"spam {i}", chash=f"h{i}"))
    try:
        confirmed = asyncio.run(
            monitor._confirm_context(channel_id=1, context_records=buf.recent(now=now + 3))
        )
        assert confirmed is True
        assert router.calls
        _, allowed = router.calls[0]
        assert BackendKind.JEV_FREE in allowed and BackendKind.JEV_GO in allowed
        assert BackendKind.LOCAL not in allowed
    finally:
        store.close()


def test_jev_rate_limiter_timeout_does_not_open_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    b = JevBackend("jev_free", BackendKind.JEV_FREE, "dummy", endpoint="http://invalid", model="x")

    async def fake_classify(state, *, question=None):
        return JevResult(ok=False, error="rate_limiter_timeout")

    monkeypatch.setattr(b._client, "classify", fake_classify)
    d = asyncio.run(b.classify("test"))
    assert not d.ok
    assert b.breaker.failures == 0
    assert not b.breaker.is_open


def test_bot_inflight_limit_drops_without_task(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    settings = _bot_settings(
        tmp_path, runtime=__import__("spam_detector.config", fromlist=["RuntimeSettings"]).RuntimeSettings(max_inflight=1)
    )
    bot = SpamBot(settings)
    bot.monitor.is_watched = lambda *a: True
    bot._inflight = 1
    try:
        asyncio.run(bot.on_message(_message("hello")))
        assert bot._dropped == 1
        assert bot._tasks == set()
    finally:
        asyncio.run(bot.close())


def test_repeat_rule_still_fires_when_backend_result_is_cached(tmp_path: Path) -> None:
    """同一内容の dedup キャッシュが連投ルールを潰さないこと。"""
    store = StateStore(tmp_path / "s.db")
    settings = Settings(
        watch=WatchSettings(watch_messages=10, graduation_normal_count=10),
        rules=RuleSettings(repeat_count=4, repeat_window_seconds=120),
        ban=BanSettings(dry_run=True),
        alert=AlertSettings(log_path=tmp_path / "d.jsonl"),
    )

    class NormalRouter:
        def __init__(self) -> None:
            self.calls = 0

        async def classify(self, state, question=None, **kwargs):
            self.calls += 1
            return BackendDecision(ok=True, p_malicious=0.0, category="normal", backend="jev_free")

    router = NormalRouter()
    monitor = NewMemberMonitor(settings, store, router)
    try:
        asyncio.run(monitor.on_member_join(42, 99))
        actions = []
        for _ in range(4):
            r = asyncio.run(
                monitor.analyze_message(user_id=42, guild_id=99, text="同じ内容", channel_id=1)
            )
            actions.append(r.action)
        assert actions[-1] == Action.NOTIFY
        assert router.calls == 1  # バックエンド判定は1回だけ
    finally:
        store.close()


def test_circuit_breaker_open_state_persists_across_restart(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")

    class Failing:
        name = "jev_free"
        kind = BackendKind.JEV_FREE

        def __init__(self) -> None:
            self.breaker = CircuitBreaker(failure_threshold=1, recovery_seconds=120.0)

        async def classify(self, state, question=None):
            self.breaker.record_failure()
            return BackendDecision(ok=False, backend=self.name, error="fail")

        async def close(self):
            pass

    try:
        router = BackendRouter([Failing()], state_store=store)
        asyncio.run(router.classify("x"))
        until = store.backend_open_until("jev_free")
        assert until is not None and until > time.time()

        fresh = Failing()
        BackendRouter([fresh], state_store=store)
        assert fresh.breaker.is_open
    finally:
        store.close()


def test_bot_ban_failure_falls_back_to_pending(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    bot = SpamBot(_bot_settings(tmp_path, ban=BanSettings(dry_run=False)))
    uh, gh = hash_id(42), hash_id(99)
    bot.store.record_join(uh, gh)
    bot.monitor.analyze_message = AsyncMock(return_value=MonitorResult(
        action=Action.BAN,
        policy=PolicyDecision(action=Action.BAN, reason="test", p_malicious=0.99, backend="jev_free"),
    ))
    bot._enforce_member = AsyncMock(return_value=(False, None))
    bot.alerts.send = AsyncMock(return_value=True)
    try:
        asyncio.run(bot._handle(_message("spam"), "spam"))
        bot._enforce_member.assert_awaited_once()
        assert bot.store.get_member(uh, gh).banned is False
        assert bot.store.pending_count() == 1
    finally:
        asyncio.run(bot.close())


def test_config_empty_env_values_fall_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("DETECTION_THRESHOLD", "LOCAL_THRESHOLD", "BAN_P_THRESHOLD", "WATCH_MESSAGES", "JEV_MAX_CONCURRENCY"):
        monkeypatch.setenv(key, "")
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.jev.threshold == pytest.approx(0.6)
    assert s.local.threshold == pytest.approx(0.5)
    assert s.ban.ban_p_threshold == pytest.approx(0.9)
    assert s.watch.watch_messages == 100
    assert s.jev.max_concurrency == 3


# --- タイムアウト処分 ---

def test_policy_default_enforcement_is_timeout(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=False, warning_mode="immediate"
        )
        d = pol.decide(
            user_hash="u", guild_hash="g", decision=_decision(0.99),
            member_state=None, context_confirmed=True,
        )
        assert d.action == Action.TIMEOUT
        assert "タイムアウト" in d.reason
    finally:
        store.close()


def test_policy_enforcement_none_only_notifies(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=False, enforcement="none"
        )
        d = pol.decide(
            user_hash="u", guild_hash="g", decision=_decision(0.99),
            member_state=None, context_confirmed=True,
        )
        assert d.action == Action.NOTIFY
    finally:
        store.close()


def test_store_timeout_blocks_watch_until_expiry(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    uh, gh = hash_id(42), hash_id(99)
    try:
        store.record_join(uh, gh)
        pol = NewMemberPolicy(store, watch_messages=5)
        assert pol.should_watch(store.get_member(uh, gh))
        until = time.time() + 60
        store.mark_timed_out(uh, gh, until)
        assert not pol.should_watch(store.get_member(uh, gh))
        assert pol.should_watch(store.get_member(uh, gh), now=until + 1)
        assert store.release_timeout(uh, gh) is True
        assert pol.should_watch(store.get_member(uh, gh))
    finally:
        store.close()


def test_alert_channel_map_resolution() -> None:
    from spam_detector.alerts import AlertSender

    sender = AlertSender(999, {11: 111, 22: 222})
    assert sender.enabled
    assert sender.resolve_target(11) == 111
    assert sender.resolve_target(99, parent_channel_id=22) == 222
    assert sender.resolve_target(99) == 999
    assert AlertSender(None, {11: 111}).enabled
    assert AlertSender(None, {}).enabled is False


def test_config_enforcement_and_alert_map(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in ("ENFORCEMENT", "TIMEOUT_MINUTES", "ALERT_CHANNEL_MAP"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ENFORCEMENT", "ban")
    monkeypatch.setenv("TIMEOUT_MINUTES", "30")
    monkeypatch.setenv("ALERT_CHANNEL_MAP", "11:111,22:222")
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.ban.enforcement == "ban"
    assert s.ban.timeout_minutes == 30
    assert s.alert.channel_map == {11: 111, 22: 222}


class _TimeoutMember:
    def __init__(self, uid: int = 42) -> None:
        self.id = uid
        self.timeout = AsyncMock()

    async def timeout(self, until, reason=None):  # pragma: no cover - AsyncMock 優先
        return None


def test_bot_timeout_executes_and_records_state(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    settings = _bot_settings(
        tmp_path,
        ban=BanSettings(dry_run=False, enforcement="timeout", timeout_minutes=30),
    )
    bot = SpamBot(settings)
    uh, gh = hash_id(42), hash_id(99)
    bot.store.record_join(uh, gh)
    bot.monitor.analyze_message = AsyncMock(return_value=MonitorResult(
        action=Action.TIMEOUT,
        policy=PolicyDecision(
            action=Action.TIMEOUT, reason="タイムアウト30分",
            p_malicious=0.99, backend="jev_free",
        ),
    ))
    bot.alerts.send = AsyncMock(return_value=True)
    guild = _Guild(99)
    member = _TimeoutMember(42)
    guild.fetch_member = AsyncMock(return_value=member)
    msg = _message("spam", guild=guild)
    try:
        asyncio.run(bot._handle(msg, "spam"))
        member.timeout.assert_awaited_once()
        st = bot.store.get_member(uh, gh)
        assert st is not None and st.timed_out_until is not None
        assert st.timed_out_until > time.time()
    finally:
        asyncio.run(bot.close())


def test_bot_untimeout_command_clears_state(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    settings = _bot_settings(tmp_path)
    bot = SpamBot(settings)
    uh, gh = hash_id(42), hash_id(99)
    bot.store.record_join(uh, gh)
    bot.store.mark_timed_out(uh, gh, time.time() + 600)
    guild = _Guild(99)
    member = _TimeoutMember(42)
    guild.fetch_member = AsyncMock(return_value=member)
    channel = _Channel(1)
    msg = _message("!untimeout 42", guild=guild, channel=channel)
    msg.author.guild_permissions = _Perms(ban_members=False, administrator=False, moderate_members=True)
    try:
        asyncio.run(bot._handle_untimeout(msg))
        member.timeout.assert_awaited_once()
        assert bot.store.get_member(uh, gh).timed_out_until is None
        assert channel.sent and "解除" in channel.sent[-1]
    finally:
        asyncio.run(bot.close())


# --- セットアップ簡略化 ---

def test_setup_interactive_writes_env_without_printing_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from spam_detector.cli import cmd_setup

    env_path = tmp_path / ".env"
    secrets = iter(["dummy-discord-token", "dummy-opencode-key"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(secrets))
    inputs = iter(["123456789", "111:222", "333", "spam,sensitive,abuse", "100", "100"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))
    rc = cmd_setup(SimpleNamespace(env_file=str(env_path), advanced=False, non_interactive=False))
    captured = capsys.readouterr()
    assert rc == 0
    assert env_path.exists()
    assert oct(env_path.stat().st_mode & 0o777) == "0o600"
    text = env_path.read_text(encoding="utf-8")
    assert "DISCORD_TOKEN=dummy-discord-token" in text
    assert "OPENCODE_API_KEY=dummy-opencode-key" in text
    assert "ALERT_CHANNEL_ID=123456789" in text
    assert "ALERT_CHANNEL_MAP=111:222" in text
    assert "WATCH_CHANNEL_IDS=333" in text
    assert "DETECTION_CATEGORIES=spam,sensitive,abuse" in text
    assert "WATCH_MESSAGES=100" in text
    assert "GRADUATION_NORMAL_COUNT=100" in text
    assert "ENFORCEMENT=timeout" in text
    assert "dummy-discord-token" not in captured.out + captured.err
    assert "dummy-opencode-key" not in captured.out + captured.err


def test_setup_non_interactive_uses_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from spam_detector.cli import cmd_setup

    env_path = tmp_path / ".env"
    monkeypatch.setenv("DISCORD_TOKEN", "dummy-token")
    monkeypatch.setenv("OPENCODE_API_KEY", "dummy-key")
    monkeypatch.setenv("ALERT_CHANNEL_ID", "111")
    monkeypatch.setenv("ALERT_CHANNEL_MAP", "222:333")
    monkeypatch.setenv("WATCH_CHANNEL_IDS", "444")
    monkeypatch.setenv("ENFORCEMENT", "timeout")
    monkeypatch.setenv("TIMEOUT_MINUTES", "15")
    monkeypatch.setenv("BAN_DRY_RUN", "true")
    rc = cmd_setup(SimpleNamespace(env_file=str(env_path), advanced=False, non_interactive=True))
    assert rc == 0
    text = env_path.read_text(encoding="utf-8")
    assert "DISCORD_TOKEN=dummy-token" in text
    assert "ALERT_CHANNEL_MAP=222:333" in text
    assert "TIMEOUT_MINUTES=15" in text
    assert "BAN_DRY_RUN=true" in text
    assert "DETECTION_CATEGORIES=spam,sensitive,abuse" in text


# --- 不健全判定（第2質問） ---

def test_parse_unhealthy_question() -> None:
    client = _client()
    body = json.dumps({
        "answers": {
            "category": {"choice": "normal", "probabilities": {"normal": 0.9, "spam": 0.1}},
            "unhealthy": {"choice": "unhealthy", "probabilities": {"safe": 0.07, "unhealthy": 0.93}},
        },
        "usage": {"cost": 0},
    })
    r = client._parse(body, 10)
    assert r.ok
    assert r.p_unhealthy == pytest.approx(0.93)
    assert r.unhealthy_choice == "unhealthy"


def test_jev_backend_sets_unhealthy_probability(monkeypatch: pytest.MonkeyPatch) -> None:
    b = JevBackend("jev_free", BackendKind.JEV_FREE, "dummy", endpoint="http://invalid", model="x")

    async def fake_classify(state, *, question=None):
        return JevResult(ok=True, category="normal", p_normal=0.9, p_unhealthy=0.93)

    monkeypatch.setattr(b._client, "classify", fake_classify)
    d = asyncio.run(b.classify("test"))
    assert d.ok and d.p_unhealthy == pytest.approx(0.93)


def test_policy_unhealthy_high_probability_auto_timeout(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=True,
            enforcement="timeout", unhealthy_threshold=0.30, warning_mode="immediate",
        )
        d = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(ok=True, p_malicious=0.0, p_unhealthy=0.93, backend="jev_free"),
            member_state=None, context_confirmed=False,
        )
        assert d.action == Action.TIMEOUT
        assert "不健全" in d.reason
    finally:
        store.close()


def test_policy_unhealthy_mid_probability_goes_pending(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, unhealthy_threshold=0.30, unhealthy_auto_threshold=0.90
        )
        d = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(ok=True, p_malicious=0.0, p_unhealthy=0.32, backend="jev_free"),
            member_state=None,
        )
        assert d.action == Action.PENDING and d.requires_review
    finally:
        store.close()


def test_policy_unhealthy_local_goes_pending(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(store, dry_run=False, require_context_confirmation=False)
        d = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(ok=True, p_malicious=0.0, p_unhealthy=0.99, backend="local"),
            member_state=None,
        )
        assert d.action == Action.PENDING
    finally:
        store.close()


def test_policy_unhealthy_dry_run_notifies(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(store, dry_run=True)
        d = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(ok=True, p_malicious=0.0, p_unhealthy=0.93, backend="jev_free"),
            member_state=None,
        )
        assert d.action == Action.NOTIFY and "Dry Run" in d.reason
    finally:
        store.close()


def test_config_unhealthy_threshold(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("UNHEALTHY_THRESHOLD", "0.5")
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.ban.unhealthy_threshold == pytest.approx(0.5)


def test_unhealthy_question_covers_sensitive_and_abuse() -> None:
    from spam_detector.jev import ABUSE_QUESTION, SENSITIVE_QUESTION

    sensitive = json.dumps(SENSITIVE_QUESTION, ensure_ascii=False)
    abuse = json.dumps(ABUSE_QUESTION, ensure_ascii=False)
    for keyword in ("性的", "暴力", "ヘイト", "位置情報"):
        assert keyword in sensitive
    for keyword in ("暴言", "侮辱", "脅迫", "排泄物", "冷笑", "見下し", "うお"):
        assert keyword in abuse


def test_default_unhealthy_thresholds_are_strict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("UNHEALTHY_THRESHOLD", "UNHEALTHY_AUTO_THRESHOLD"):
        monkeypatch.delenv(key, raising=False)
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.ban.unhealthy_threshold == pytest.approx(0.25)
    assert s.ban.unhealthy_auto_threshold == pytest.approx(0.25)


# --- カテゴリ選択（spam / sensitive / abuse） ---

def test_jev_client_sends_only_selected_categories() -> None:
    client = JevClient("dummy", max_concurrency=1, categories=("sensitive", "abuse"))
    seen = {}

    async def fake(payload):
        seen.update(json.loads(payload))
        return JevResult(ok=True, p_sensitive=0.9, p_abuse=0.2)

    client._post_with_retries = fake
    r = asyncio.run(client.classify("test"))
    assert r.ok
    assert set(seen["questions"].keys()) == {"sensitive", "abuse"}


def test_parse_sensitive_and_abuse_answers() -> None:
    client = _client()
    body = json.dumps({
        "answers": {
            "category": {"choice": "normal", "probabilities": {"normal": 0.9, "spam": 0.1}},
            "sensitive": {"choice": "sensitive", "probabilities": {"safe": 0.1, "sensitive": 0.9}},
            "abuse": {"choice": "safe", "probabilities": {"safe": 0.8, "abusive": 0.2}},
        },
        "usage": {"cost": 0},
    })
    r = client._parse(body, 10)
    assert r.ok
    assert r.p_sensitive == pytest.approx(0.9)
    assert r.p_abuse == pytest.approx(0.2)
    assert r.p_unhealthy == pytest.approx(0.9)


def test_policy_abuse_only_ignores_spam_probability(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=False,
            categories=("abuse",), unhealthy_threshold=0.2, unhealthy_auto_threshold=0.2,
            warning_mode="immediate",
        )
        d = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(
                ok=True, p_malicious=1.0, p_abuse=0.9, backend="jev_free"
            ),
            member_state=None,
        )
        assert d.action == Action.TIMEOUT
        assert "暴言" in d.reason
    finally:
        store.close()


def test_policy_sensitive_only_ignores_spam_probability(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=False,
            categories=("sensitive",), unhealthy_threshold=0.2, unhealthy_auto_threshold=0.2,
            warning_mode="immediate",
        )
        d = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(
                ok=True, p_malicious=1.0, p_sensitive=0.9, backend="jev_free"
            ),
            member_state=None,
        )
        assert d.action == Action.TIMEOUT
        assert "センシティブ" in d.reason
    finally:
        store.close()


def test_policy_spam_only_ignores_unhealthy_probability(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=False,
            categories=("spam",), unhealthy_threshold=0.2, unhealthy_auto_threshold=0.2,
        )
        d = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(
                ok=True, p_malicious=0.1, p_sensitive=0.99, p_abuse=0.99, backend="jev_free"
            ),
            member_state=None,
        )
        assert d.action == Action.NONE
    finally:
        store.close()


def test_config_detection_categories(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("DETECTION_CATEGORIES", "sensitive,abuse")
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.detection.categories == ("sensitive", "abuse")
    monkeypatch.setenv("DETECTION_CATEGORIES", "none")
    s2 = load_settings(env_file=tmp_path / "missing.env")
    assert s2.detection.categories == ()


# --- 設定変更コマンド ---

def test_config_show_hides_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from spam_detector.cli import cmd_config

    env_path = tmp_path / ".env"
    env_path.write_text(
        "DISCORD_TOKEN=dummy-secret-token\n"
        "OPENCODE_API_KEY=dummy-secret-key\n"
        "DETECTION_CATEGORIES=sensitive,abuse\n"
        "TIMEOUT_MINUTES=720\n",
        encoding="utf-8",
    )
    env_path.chmod(0o600)
    monkeypatch.setenv("DETECTION_CATEGORIES", "sensitive,abuse")
    monkeypatch.setenv("TIMEOUT_MINUTES", "720")
    monkeypatch.setenv("DISCORD_TOKEN", "dummy-secret-token")
    monkeypatch.setenv("OPENCODE_API_KEY", "dummy-secret-key")
    rc = cmd_config(SimpleNamespace(action="show", key=None, value=None, env_file=str(env_path)))
    out = capsys.readouterr().out
    assert rc == 0
    assert "sensitive" in out and "abuse" in out
    assert "720" in out
    assert "dummy-secret-token" not in out
    assert "dummy-secret-key" not in out


def test_config_set_and_get(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from spam_detector.cli import cmd_config

    env_path = tmp_path / ".env"
    env_path.write_text("TIMEOUT_MINUTES=60\n", encoding="utf-8")
    env_path.chmod(0o600)
    monkeypatch.delenv("TIMEOUT_MINUTES", raising=False)
    rc = cmd_config(SimpleNamespace(
        action="set", key="TIMEOUT_MINUTES", value="720", env_file=str(env_path)
    ))
    assert rc == 0
    assert "TIMEOUT_MINUTES=720" in env_path.read_text(encoding="utf-8")
    capsys.readouterr()
    rc2 = cmd_config(SimpleNamespace(
        action="get", key="TIMEOUT_MINUTES", value=None, env_file=str(env_path)
    ))
    out = capsys.readouterr().out
    assert rc2 == 0 and "720" in out


def test_config_refuses_secret_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from spam_detector.cli import cmd_config

    rc = cmd_config(SimpleNamespace(
        action="set", key="DISCORD_TOKEN", value="dummy", env_file=str(tmp_path / ".env")
    ))
    assert rc == 1
    assert "setup" in capsys.readouterr().err


def test_unhealthy_conversation_sample_is_anonymized() -> None:
    rows = [json.loads(l) for l in open("tests/data/messages.jsonl", encoding="utf-8") if l.strip()]
    cv06 = next(r for r in rows if r["id"] == "cv06")
    assert cv06["label"] == "unhealthy"
    assert "AとB" in cv06["text"]
    assert cv06["text"].count(":") >= 7


# --- 警告 → 待機 → 再検知でタイムアウト ---

def test_policy_warn_then_timeout(tmp_path: Path) -> None:
    from spam_detector.store import MemberState

    store = StateStore(tmp_path / "s.db")
    try:
        pol = NewMemberPolicy(
            store, dry_run=False, require_context_confirmation=False,
            enforcement="timeout", warning_mode="warn", warning_delay_seconds=180,
        )
        first = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(ok=True, p_abuse=0.9, backend="jev_free"),
            member_state=None,
        )
        assert first.action == Action.WARN
        now = time.time()
        active = MemberState(
            user_hash="u", guild_hash="g", joined_ts=now,
            warned_at=now, warning_until=now + 180,
        )
        assert not pol.should_watch(active)
        during = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(ok=True, p_abuse=0.9, backend="jev_free"),
            member_state=active,
        )
        assert during.action == Action.NONE
        expired = MemberState(
            user_hash="u", guild_hash="g", joined_ts=now,
            warned_at=now - 200, warning_until=now - 20,
        )
        second = pol.decide(
            user_hash="u", guild_hash="g",
            decision=BackendDecision(ok=True, p_abuse=0.9, backend="jev_free"),
            member_state=expired,
        )
        assert second.action == Action.TIMEOUT
    finally:
        store.close()


def test_bot_warning_sends_and_marks_state(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    settings = _bot_settings(tmp_path, ban=BanSettings(dry_run=False))
    bot = SpamBot(settings)
    uh, gh = hash_id(42), hash_id(99)
    bot.store.record_join(uh, gh)
    bot.monitor.analyze_message = AsyncMock(return_value=MonitorResult(
        action=Action.WARN,
        policy=PolicyDecision(
            action=Action.WARN, reason="不健全（暴言・侮辱）を検知（p=0.90）",
            p_malicious=0.9, backend="jev_free",
        ),
    ))
    bot._send_warning = AsyncMock(return_value=time.time() + 180)
    bot._enforce_member = AsyncMock()
    bot.alerts.send = AsyncMock(return_value=True)
    try:
        asyncio.run(bot._handle(_message("spam"), "spam"))
        bot._enforce_member.assert_not_awaited()
        st = bot.store.get_member(uh, gh)
        assert st is not None and st.warning_until is not None
        assert st.warning_until > time.time()
    finally:
        asyncio.run(bot.close())


def test_warning_message_contains_reason(tmp_path: Path) -> None:
    from spam_detector.bot import SpamBot

    bot = SpamBot(_bot_settings(tmp_path, ban=BanSettings(dry_run=False)))
    msg = _message("spam")
    msg.author.mention = "<@42>"
    msg.author.send = AsyncMock()
    msg.channel.send = AsyncMock()
    result = MonitorResult(
        action=Action.WARN,
        policy=PolicyDecision(action=Action.WARN, reason="不健全（暴言・侮辱）を検知（p=0.90）"),
    )
    try:
        until = asyncio.run(bot._send_warning(msg, result))
        assert until is not None
        sent = msg.author.send.await_args.args[0]
        assert "不健全" in sent and "<@42>" in sent
        assert "180" in sent
    finally:
        asyncio.run(bot.close())


def test_config_warning_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in ("WARNING_MODE", "WARNING_DELAY_SECONDS", "WARNING_DELIVERY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("WARNING_MODE", "warn")
    monkeypatch.setenv("WARNING_DELAY_SECONDS", "180")
    monkeypatch.setenv("WARNING_DELIVERY", "dm")
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.warning.mode == "warn"
    assert s.warning.delay_seconds == 180
    assert s.warning.delivery == "dm"


def test_config_watch_messages_and_warning_stage(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for key in (
        "WATCH_MESSAGES", "GRADUATION_NORMAL_COUNT", "WARNING_MODE",
        "WARNING_DELAY_SECONDS", "WARNING_DELIVERY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("WATCH_MESSAGES", "25")
    monkeypatch.setenv("GRADUATION_NORMAL_COUNT", "20")
    monkeypatch.setenv("WARNING_MODE", "warn")
    monkeypatch.setenv("WARNING_DELAY_SECONDS", "90")
    monkeypatch.setenv("WARNING_DELIVERY", "channel")
    s = load_settings(env_file=tmp_path / "missing.env")
    assert s.watch.watch_messages == 25
    assert s.watch.graduation_normal_count == 20
    assert s.warning.mode == "warn"
    assert s.warning.delay_seconds == 90
    assert s.warning.delivery == "channel"
