"""新規参加者監視・ポリシー・ストアのテスト（ダミー認証情報・架空データのみ）。

実行: .venv/bin/python -m pytest tests/test_newmember.py -q
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from spam_detector.backends import BackendDecision, BackendKind, BackendRouter, CircuitBreaker
from spam_detector.config import BanSettings, LocalSettings, Settings, WatchSettings
from spam_detector.newmember import NewMemberMonitor
from spam_detector.policy import Action, NewMemberPolicy
from spam_detector.store import StateStore, hash_id


@pytest.fixture
def store(tmp_path: Path) -> StateStore:
    s = StateStore(tmp_path / "state.db")
    yield s
    s.close()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        watch=WatchSettings(watch_messages=5, graduation_normal_count=3),
        ban=BanSettings(dry_run=True),
        local=LocalSettings(enabled=False),  # テストではローカル推論を使わない
        alert=__import__("spam_detector.config", fromlist=["AlertSettings"]).AlertSettings(log_path=tmp_path / "d.jsonl"),
    )


# --- Circuit Breaker ---

def test_circuit_breaker_opens_after_failures() -> None:
    cb = CircuitBreaker(failure_threshold=2, recovery_seconds=0.1)
    assert cb.allow_request()
    cb.record_failure()
    assert cb.allow_request()  # 1失敗では open しない
    cb.record_failure()
    assert not cb.allow_request()  # 2失敗で open
    time.sleep(0.15)
    assert cb.allow_request()  # recovery 経過後は半開きで試行可能


def test_circuit_breaker_success_resets() -> None:
    cb = CircuitBreaker(failure_threshold=2)
    cb.record_failure()
    cb.record_success()
    cb.record_failure()
    assert cb.allow_request()  # 成功でリセットされる


# --- StateStore ---

def test_store_persistence(store: StateStore) -> None:
    uh, gh = hash_id(111), hash_id(222)
    store.record_join(uh, gh)
    state = store.get_member(uh, gh)
    assert state is not None and state.messages_seen == 0

    # 再起動風: 新しいコネクションで同じデータが見える
    store2 = StateStore(store.path)
    state2 = store2.get_member(uh, gh)
    assert state2 is not None
    store2.close()


def test_store_rejoin_increments_count(store: StateStore) -> None:
    uh, gh = hash_id(333), hash_id(222)
    store.record_join(uh, gh)
    store.record_message(uh, gh, flagged=False)
    state = store.record_join(uh, gh)  # 再参加
    assert state.rejoin_count == 1
    assert state.messages_seen == 0  # カウントリセット（回避対策）


def test_store_unban(store: StateStore) -> None:
    uh, gh = hash_id(444), hash_id(222)
    store.record_join(uh, gh)
    store.mark_banned(uh, gh)
    assert store.get_member(uh, gh).banned
    ok = store.unban(uh, gh)
    assert ok
    state = store.get_member(uh, gh)
    assert not state.banned and state.rejoin_count == 1


def test_store_hash_no_raw_id(store: StateStore) -> None:
    uh = hash_id(987654321098765432)
    assert "987654321098765432" not in uh


# --- ポリシー ---

def _decision(p: float, backend: str = "jev_free", ok: bool = True) -> BackendDecision:
    return BackendDecision(ok=ok, p_malicious=p, category="malicious" if p >= 0.5 else "normal", backend=backend)


def test_policy_normal_message(store: StateStore) -> None:
    pol = NewMemberPolicy(store, dry_run=True)
    d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.1), member_state=None)
    assert d.action == Action.NONE


def test_policy_ambiguous_goes_pending(store: StateStore) -> None:
    pol = NewMemberPolicy(store, dry_run=True)
    d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.65), member_state=None)
    assert d.action == Action.PENDING and d.requires_review


def test_policy_high_prob_dry_run_notifies(store: StateStore) -> None:
    pol = NewMemberPolicy(store, dry_run=True)
    d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.95), member_state=None, context_confirmed=True)
    assert d.action == Action.NOTIFY  # Dry Run のため BAN しない


def test_policy_high_prob_bans_when_enabled(store: StateStore) -> None:
    pol = NewMemberPolicy(store, dry_run=False, enforcement="ban", warning_mode="immediate")
    d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.95), member_state=None, context_confirmed=True)
    assert d.action == Action.BAN


def test_policy_high_prob_without_context_goes_pending(store: StateStore) -> None:
    pol = NewMemberPolicy(store, dry_run=False, require_context_confirmation=True)
    d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.95), member_state=None, context_confirmed=False)
    assert d.action == Action.PENDING  # 文脈未確認なら BAN しない


def test_policy_all_backends_down_goes_pending(store: StateStore) -> None:
    pol = NewMemberPolicy(store, dry_run=True)
    d = pol.decide(user_hash="u", guild_hash="g", decision=_decision(0.0, ok=False), member_state=None)
    assert d.action == Action.PENDING and d.requires_review  # 無条件で正常扱いしない


def test_policy_rule_hit_notifies(store: StateStore) -> None:
    pol = NewMemberPolicy(store, dry_run=True)
    d = pol.decide(
        user_hash="u", guild_hash="g", decision=_decision(0.1), member_state=None,
        rule_hits=[{"rule": "repeat", "detail": "連投"}],
    )
    assert d.action == Action.NOTIFY


# --- BackendRouter ---

class MockBackend:
    def __init__(self, name: str, kind: BackendKind, fail: bool = False, p_malicious: float = 0.9) -> None:
        self.name = name
        self.kind = kind
        self.breaker = CircuitBreaker(failure_threshold=100)
        self.fail = fail
        self.p_malicious = p_malicious
        self.calls = 0

    async def classify(self, state: str, question=None) -> BackendDecision:
        self.calls += 1
        if self.fail:
            return BackendDecision(ok=False, backend=self.name, error="mock_fail")
        cat = "malicious" if self.p_malicious >= 0.5 else "normal"
        return BackendDecision(ok=True, p_malicious=self.p_malicious, category=cat, backend=self.name)

    async def close(self) -> None:
        pass


def test_router_falls_back_in_order() -> None:
    b1 = MockBackend("jev_free", BackendKind.JEV_FREE, fail=True)
    b2 = MockBackend("local", BackendKind.LOCAL)
    router = BackendRouter([b1, b2])

    async def _run():
        return await router.classify("テストメッセージ")

    d = asyncio.run(_run())
    assert d.ok and d.backend == "local"  # free 失敗 → local へ
    assert b1.calls == 1 and b2.calls == 1


def test_router_stops_at_first_success() -> None:
    b1 = MockBackend("jev_free", BackendKind.JEV_FREE)
    b2 = MockBackend("local", BackendKind.LOCAL)
    router = BackendRouter([b1, b2])

    async def _run():
        return await router.classify("テスト")

    d = asyncio.run(_run())
    assert d.backend == "jev_free" and b2.calls == 0


def test_router_all_fail_returns_not_ok() -> None:
    b1 = MockBackend("jev_free", BackendKind.JEV_FREE, fail=True)
    router = BackendRouter([b1])

    async def _run():
        return await router.classify("テスト")

    d = asyncio.run(_run())
    assert not d.ok


# --- NewMemberMonitor 統合 ---

def test_monitor_graduation(settings: Settings, store: StateStore) -> None:
    """正常判定が graduation_normal_count に達すると監視除外される。"""
    router = BackendRouter([MockBackend("local", BackendKind.LOCAL, p_malicious=0.1)])
    monitor = NewMemberMonitor(settings, store, router)
    uh, gh = hash_id(555), hash_id(666)

    async def _run():
        await monitor.on_member_join(555, 666)
        results = []
        for i in range(4):
            r = await monitor.analyze_message(user_id=555, guild_id=666, text=f"正常なメッセージ{i}")
            results.append(r)
        return results

    results = asyncio.run(_run())
    # graduation_normal_count=3 なので4件目で graduation
    assert any(r.graduated for r in results)
    state = store.get_member(uh, gh)
    assert state is not None and state.graduated


def test_monitor_ignores_unwatched_members(settings: Settings, store: StateStore) -> None:
    """監視対象外（graduation済み）のユーザーは判定しない。"""
    router = BackendRouter([MockBackend("local", BackendKind.LOCAL, p_malicious=0.1)])
    monitor = NewMemberMonitor(settings, store, router)

    async def _run():
        await monitor.on_member_join(777, 666)
        # graduation まで正常判定
        for i in range(3):
            await monitor.analyze_message(user_id=777, guild_id=666, text=f"正常{i}")
        # graduation 後の悪意メッセージは監視しない
        r = await monitor.analyze_message(user_id=777, guild_id=666, text="スパム内容")
        return r

    r = asyncio.run(_run())
    assert r.action == Action.NONE


def test_monitor_rejoin_resets_counter(settings: Settings, store: StateStore) -> None:
    """退出・再参加で監視カウントがリセットされる（回避対策）。"""
    router = BackendRouter([MockBackend("local", BackendKind.LOCAL)])
    monitor = NewMemberMonitor(settings, store, router)

    async def _run():
        await monitor.on_member_join(888, 666)
        await monitor.analyze_message(user_id=888, guild_id=666, text="正常1")
        # 再参加
        state = await monitor.on_member_join(888, 666)
        return state

    state = asyncio.run(_run())
    assert state.rejoin_count == 1 and state.messages_seen == 0