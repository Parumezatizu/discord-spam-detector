"""新規参加者監視の統合ロジック（detector の新仕様版）。

全メッセージ監視型から、新規参加者に特化した監視へ変更:
- 新規参加者の最初の N メッセージのみ判定（既定100、設定可能）
- N 件の正常判定で graduation（監視除外）
- 退出・再参加は rejoin_count 加算 + カウントリセット（回避対策）
- 導入前の既存メンバーは監視しない（on_member_join のみで登録）

判定バックエンドは BackendRouter（Jev Free → Go → Local）を使い、
ポリシー（policy.py）がアクション（NONE/NOTIFY/PENDING/BAN）を決定する。
自動 BAN は信頼できるバックエンド（Jev）の高確率判定と文脈確認が揃った場合のみ。
ローカルモデル単独では BAN しない。
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

from .backends import BackendDecision, BackendKind, BackendRouter
from .config import Settings
from .conversation import ChannelBuffer, MessageRecord, build_context_state
from .conversation_judge import CONVERSATION_QUESTION, MALICIOUS_CONVERSATION_CATEGORIES
from .policy import BAN_CAPABLE_BACKENDS, Action, NewMemberPolicy, PolicyDecision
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
    context_confirmed: bool = False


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
            thresholds={
                "jev_free": settings.jev.threshold,
                "jev_go": settings.jev.threshold,
                "local": settings.local.threshold,
            },
            dry_run=settings.ban.dry_run,
            require_context_confirmation=settings.ban.require_context_confirmation,
            ban_p_threshold=settings.ban.ban_p_threshold,
            review_p_threshold=settings.ban.review_p_threshold,
            enforcement=settings.ban.enforcement,
            timeout_minutes=settings.ban.timeout_minutes,
            unhealthy_threshold=settings.ban.unhealthy_threshold,
            unhealthy_auto_threshold=settings.ban.unhealthy_auto_threshold,
            categories=settings.detection.categories,
            warning_mode=settings.warning.mode,
            warning_delay_seconds=settings.warning.delay_seconds,
            warning_ttl_seconds=settings.warning.ttl_seconds,
        )
        self.track_rejoins = settings.watch.track_rejoins
        self.pending_cooldown = settings.runtime.pending_cooldown_seconds
        self.conversation_threshold = settings.jev.conversation_threshold
        self.unhealthy_threshold = settings.ban.unhealthy_threshold
        self.categories = settings.detection.categories
        # 同一内容の再判定を避けるキャッシュ: (user_hash, content_hash) -> (時刻, 判定)
        # ルール判定とメッセージ数の記録は毎回行う（連投ルールを dedup で潰さない）。
        self._recent: dict[tuple[str, str], tuple[float, BackendDecision]] = {}
        self._dedup_window = 60.0
        self._lock = asyncio.Lock()
        # チャンネル文脈（メモリ内のみ。ID・表示名は保持しない）
        self._buffers: dict[int, ChannelBuffer] = {}

    def _hashes(self, user_id: int, guild_id: int) -> tuple[str, str]:
        return hash_id(user_id), hash_id(guild_id)

    def is_watched(self, user_id: int, guild_id: int) -> bool:
        """BOT 側の事前フィルタ用。監視対象でなければ判定しない。"""
        uh, gh = self._hashes(user_id, guild_id)
        return self.policy.should_watch(self.store.get_member(uh, gh))

    def _buffer(self, channel_id: int | None) -> ChannelBuffer:
        key = channel_id if channel_id is not None else -1
        if key not in self._buffers:
            self._buffers[key] = ChannelBuffer(max_messages=60, ttl_seconds=900.0)
        return self._buffers[key]

    async def on_member_join(self, user_id: int, guild_id: int) -> MemberState:
        """新規参加（または再参加）を記録する。"""
        uh, gh = self._hashes(user_id, guild_id)
        return self.store.record_join(uh, gh, track_rejoins=self.track_rejoins)

    async def _confirm_context(
        self,
        *,
        channel_id: int | None,
        context_records: list[MessageRecord],
    ) -> bool:
        """BAN 前の文脈確認。

        チャンネル直近の会話を Jev（信頼バックエンドのみ）で判定し、
        荒らし・詐欺・フィッシングと確認できたら確認済みとする。
        ローカルモデルは文脈確認に使わない（誤BAN防止）。
        """
        if channel_id is None or len(context_records) < 3:
            return False
        state = build_context_state(context_records[-12:])
        if not state.strip():
            return False
        result = await self.router.classify(
            state,
            question=CONVERSATION_QUESTION,
            allowed_kinds={BackendKind.JEV_FREE, BackendKind.JEV_GO},
        )
        if not result.ok:
            return False
        if result.category in MALICIOUS_CONVERSATION_CATEGORIES:
            return True
        if result.p_unhealthy is not None and result.p_unhealthy >= self.unhealthy_threshold:
            return True
        return result.p_malicious is not None and result.p_malicious >= self.conversation_threshold

    async def analyze_message(
        self,
        *,
        user_id: int,
        guild_id: int,
        text: str,
        channel_id: int | None = None,
    ) -> MonitorResult:
        """新規参加者のメッセージを判定する。"""
        uh, gh = self._hashes(user_id, guild_id)
        now = time.time()
        member = self.store.get_member(uh, gh)

        # 監視対象外（既存メンバー・graduation済み・BAN済み・カウント上限）なら何もしない
        if not self.policy.should_watch(member):
            return MonitorResult(action=Action.NONE, policy=PolicyDecision(action=Action.NONE), member_state=member)

        chash = content_hash(text)
        sanitized = sanitize_for_api(text)
        excerpt = excerpt_for_log(text, self.s.alert.excerpt_chars) if self.s.alert.include_excerpt else ""

        # 会話文脈に追加（サニタイズ済み本文のみ）
        buf = self._buffer(channel_id)
        record = MessageRecord(user_key=uh, ts=now, sanitized=sanitized, chash=chash)
        buf.add(record)

        # 1) ルールベース（API消費0）
        rule_hits = [
            {"rule": h.rule, "detail": h.detail}
            for h in self.rules.check(user_key=uh, text=text, now=now, scope=gh)
        ]

        # 2) バックエンド判定（ルール未ヒットのみ。ルール検知済みなら Jev を呼ばない）
        if rule_hits:
            decision = BackendDecision(ok=True, category="rule_hit", backend="rules")
        elif sanitized and self.categories:
            key = (uh, chash)
            cached = self._recent.get(key)
            if cached is not None and now - cached[0] < self._dedup_window and cached[1].ok:
                # 同一内容の短期再投稿は前回の判定を再利用（API消費を抑える）。
                # ルール判定とカウントは上で毎回行っているため、連投検知は弱くならない。
                decision = cached[1]
            else:
                decision = await self.router.classify(sanitized)
                async with self._lock:
                    self._recent[key] = (now, decision)
                    if len(self._recent) > 5000:
                        cutoff = now - self._dedup_window * 10
                        self._recent = {k: v for k, v in self._recent.items() if v[0] >= cutoff}
        else:
            # 空文字、または DETECTION_CATEGORIES=none の場合はモデル判定をしない
            decision = BackendDecision(ok=True, p_malicious=0.0, category="normal", backend="rules")

        # 3) 高確率の BAN 候補だけ文脈確認（API消費を抑える）
        context_confirmed = False
        if (
            decision.ok
            and decision.backend in BAN_CAPABLE_BACKENDS
            and decision.p_malicious is not None
            and decision.p_malicious >= max(
                self.policy.threshold_for(decision.backend), self.policy.ban_p_threshold
            )
        ):
            context_confirmed = await self._confirm_context(
                channel_id=channel_id,
                context_records=buf.recent(now=now),
            )

        # 4) ポリシー決定
        policy_decision = self.policy.decide(
            user_hash=uh,
            guild_hash=gh,
            decision=decision,
            member_state=member,
            rule_hits=rule_hits,
            context_confirmed=context_confirmed,
        )

        # 5) 状態更新
        flagged = policy_decision.action in (
            Action.NOTIFY, Action.PENDING, Action.BAN, Action.TIMEOUT, Action.WARN
        )
        new_state = self.store.record_message(uh, gh, flagged=flagged, now=now)

        graduated = False
        if new_state and not flagged and self.policy.graduate_check(new_state):
            self.store.mark_graduated(uh, gh)
            self.store.resolve_pending(uh, gh)
            graduated = True

        # 6) 監査ログ（実際の処分と状態更新は BOT 側で行う）
        if policy_decision.action == Action.NOTIFY and policy_decision.reason.startswith("Dry Run"):
            dry_action = "timeout" if self.policy.enforcement == "timeout" else "ban"
            self.store.log_ban(
                uh, gh, policy_decision.reason, "; ".join(policy_decision.evidence),
                dry_run=True, now=now, action=dry_action,
            )
        elif policy_decision.action == Action.PENDING and policy_decision.requires_review:
            self.store.log_pending(
                uh, gh, policy_decision.reason, policy_decision.p_malicious, decision.backend,
                now=now, cooldown_seconds=self.pending_cooldown,
            )

        return MonitorResult(
            action=policy_decision.action,
            policy=policy_decision,
            member_state=new_state,
            graduated=graduated,
            excerpt=excerpt,
            context_confirmed=context_confirmed,
        )

    def stats(self) -> dict[str, Any]:
        return {"pending_review": self.store.pending_count()}
