"""新規参加者監視の統合ロジック（detector の新仕様版）。

全メッセージ監視型から、新規参加者に特化した監視へ変更:
- 新規参加者の最初の N メッセージのみ判定（既定100、設定可能）
- N 件の正常判定で graduation（監視除外）
- 退出・再参加は rejoin_count 加算 + カウントリセット（回避対策）
- 導入前の既存メンバーは監視しない（on_member_join のみで登録）

判定バックエンドは BackendRouter（Jev Free → Go → Local）を使い、
ポリシー（policy.py）がアクション（NONE/NOTIFY/PENDING/BAN）を決定する。
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from .backends import BackendDecision, BackendRouter
from .config import Settings
from .policy import Action, NewMemberPolicy, PolicyDecision
from .rules import RulesEngine, content_hash
from .sanitize import excerpt_for_log, sanitize_for_api
from .store import MemberState, StateStore, hash_id


@dataclass
class MonitorResult:
    """1メッセージの監視結果。"""
    action: Action
    policy: PolicyDecision
    member_state: MemberState | None = None
    graduated: bool = False
    excerpt: str = ""


class NewMemberMonitor:
    def __init__(self, settings: Settings, store: StateStore, router: BackendRouter) -> None:
        self.s = settings
        self.store = store
        self.router = router
        self.rules = RulesEngine(settings.rules)
        self.policy = NewMemberPolicy(
            store,
            watch_messages=settings.watch.watch_messages,
            graduation_normal_count=settings.watch.graduation_normal_count,
            dry_run=settings.ban.dry_run,
            require_context_confirmation=settings.ban.require_context_confirmation,
        )
        # 重複リクエスト抑制: (user_hash, content_hash) -> 最終判定時刻
        self._recent: dict[tuple[str, str], float] = {}
        self._dedup_window = 60.0
        self._lock = asyncio.Lock()

    def _hashes(self, user_id: int, guild_id: int) -> tuple[str, str]:
        return hash_id(user_id), hash_id(guild_id)

    async def on_member_join(self, user_id: int, guild_id: int) -> MemberState:
        """新規参加（または再参加）を記録する。"""
        uh, gh = self._hashes(user_id, guild_id)
        return self.store.record_join(uh, gh)

    async def analyze_message(
        self,
        *,
        user_id: int,
        guild_id: int,
        text: str,
    ) -> MonitorResult:
        """新規参加者のメッセージを判定する。"""
        uh, gh = self._hashes(user_id, guild_id)
        now = time.time()
        member = self.store.get_member(uh, gh)

        # 監視対象外（既存メンバー・graduation済み・BAN済み・カウント上限）なら何もしない
        if not self.policy.should_watch(member):
            return MonitorResult(action=Action.NONE, policy=PolicyDecision(action=Action.NONE), member_state=member)

        # 重複リクエスト抑制
        chash = content_hash(text)
        async with self._lock:
            last = self._recent.get((uh, chash))
            if last is not None and now - last < self._dedup_window:
                return MonitorResult(action=Action.NONE, policy=PolicyDecision(action=Action.NONE), member_state=member)
            self._recent[(uh, chash)] = now
            if len(self._recent) > 5000:
                cutoff = now - self._dedup_window * 10
                self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}

        sanitized = sanitize_for_api(text)
        excerpt = excerpt_for_log(text, self.s.alert.excerpt_chars) if self.s.alert.include_excerpt else ""

        # 1) ルールベース（API消費0）
        rule_hits = [
            {"rule": h.rule, "detail": h.detail}
            for h in self.rules.check(user_key=uh, text=text, now=now)
        ]

        # 2) バックエンド判定（ルール未ヒットのみ。ルール検知済みなら Jev を呼ばない）
        decision = BackendDecision(ok=True, category="rule_hit", backend="rules")
        if not rule_hits and sanitized:
            decision = await self.router.classify(sanitized)

        # 3) ポリシー決定
        policy_decision = self.policy.decide(
            user_hash=uh,
            guild_hash=gh,
            decision=decision,
            member_state=member,
            rule_hits=rule_hits,
            context_confirmed=False,  # TODO: 文脈確認は別フローで実施
        )

        # 4) 状態更新
        flagged = policy_decision.action in (Action.NOTIFY, Action.PENDING, Action.BAN)
        new_state = self.store.record_message(uh, gh, flagged=flagged, now=now)

        graduated = False
        if new_state and not flagged and self.policy.graduate_check(new_state):
            self.store.mark_graduated(uh, gh)
            graduated = True

        # 5) BAN 実行（Dry Run でない場合のみ）
        if policy_decision.action == Action.BAN and not self.s.ban.dry_run:
            self.store.log_ban(uh, gh, policy_decision.reason, "; ".join(policy_decision.evidence), dry_run=False, now=now)
            self.store.mark_banned(uh, gh, now=now)
        elif policy_decision.action == Action.PENDING and policy_decision.requires_review:
            self.store.log_pending(uh, gh, policy_decision.reason, policy_decision.p_malicious, decision.backend, now=now)

        return MonitorResult(
            action=policy_decision.action,
            policy=policy_decision,
            member_state=new_state,
            graduated=graduated,
            excerpt=excerpt,
        )

    def stats(self) -> dict[str, Any]:
        return {"pending_review": self.store.pending_count()}