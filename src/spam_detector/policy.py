"""新規参加者監視ポリシーと BAN 判定。

監視仕様:
- 新規参加者の最初の N メッセージのみ監視（既定100、設定で変更可能）。
- N 件の正常判定が完了したユーザーは監視除外（graduation）。
- 退出・再参加は rejoin_count を増やし、監視カウントをリセット（回避対策）。
- 導入前の既存メンバーは監視対象外（BOT 起動時点のメンバーは record_join しない）。

BAN 判定:
- 明確な悪意（高確率 + 文脈確認）のみ自動 BAN 候補。
- 曖昧な判定は管理者確認（pending_review）へ。
- Dry Run モード: 既定で自動 BAN 無効。通知とログのみ。
- バックエンドごとに閾値を調整（JEV_THRESHOLD / LOCAL_THRESHOLD）。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum

from .backends import BackendDecision, BackendKind
from .store import MemberState, StateStore


class Action(str, Enum):
    NONE = "none"                # 何もしない
    NOTIFY = "notify"            # 管理者通知のみ
    PENDING = "pending"          # 管理者確認へ回す
    BAN = "ban"                  # 自動BAN（Dry Run なら通知のみ）


@dataclass
class PolicyDecision:
    action: Action
    reason: str = ""
    p_malicious: float | None = None
    backend: str = ""
    evidence: list[str] = field(default_factory=list)
    requires_review: bool = False


# バックエンドごとの閾値（実測に基づく。docs/evaluation.md 参照）
DEFAULT_THRESHOLDS: dict[str, float] = {
    "jev_free": 0.60,     # Jev: 悪意側最小0.87 vs 正常側最大0.39 のギャップから
    "jev_go": 0.60,       # Jev 1.14 は同系統の尺度と想定（導入時に再校正すること）
    "local": 0.50,        # Laya: 2値choice、F1=0.83 @ 0.5
}

# BAN に要求する確率（通知・保留より厳しい）
BAN_P_THRESHOLD = 0.90
# 保留に回す確率の下限（ここ未満なら NONE）。
# Laya の正常側分布（平均0.38）と恶意側（平均0.62）の境界よりやや下に設定。
REVIEW_P_THRESHOLD = 0.50


class NewMemberPolicy:
    def __init__(
        self,
        store: StateStore,
        *,
        watch_messages: int = 100,
        graduation_normal_count: int = 100,
        thresholds: dict[str, float] | None = None,
        dry_run: bool = True,
        require_context_confirmation: bool = True,
    ) -> None:
        self.store = store
        self.watch_messages = watch_messages
        self.graduation_normal_count = graduation_normal_count
        self.thresholds = thresholds or DEFAULT_THRESHOLDS
        self.dry_run = dry_run
        self.require_context_confirmation = require_context_confirmation

    def threshold_for(self, backend_name: str) -> float:
        return self.thresholds.get(backend_name, 0.6)

    def should_watch(self, state: MemberState | None) -> bool:
        """監視対象か（新規参加且つ graduation 前且つ BAN 済みでない）。"""
        if state is None:
            return False
        if state.banned or state.graduated:
            return False
        return state.messages_seen < self.watch_messages

    def decide(
        self,
        *,
        user_hash: str,
        guild_hash: str,
        decision: BackendDecision,
        member_state: MemberState | None,
        rule_hits: list[dict[str, str]] | None = None,
        context_confirmed: bool = False,
    ) -> PolicyDecision:
        """バックエンド判定とルール結果を統合してアクションを決定する。"""
        evidence: list[str] = []
        if rule_hits:
            for h in rule_hits:
                evidence.append(f"ルール: {h.get('detail', h.get('rule', ''))}")

        # ルールベースの明確検知（連投・大量メンション等）は確率を問わず通知
        if rule_hits:
            return PolicyDecision(
                action=Action.NOTIFY,
                reason="ルールベース検知",
                evidence=evidence,
            )

        if not decision.ok:
            # 全バックエンド障害: 判定保留（無条件で正常扱いしない）
            return PolicyDecision(
                action=Action.PENDING,
                reason=f"判定不能（{decision.error}）",
                requires_review=True,
                evidence=evidence + ["全バックエンドが利用不可"],
            )

        p = decision.p_malicious
        threshold = self.threshold_for(decision.backend)
        if p is None:
            return PolicyDecision(action=Action.PENDING, reason="確率不明", requires_review=True, evidence=evidence)

        if p < REVIEW_P_THRESHOLD:
            # 正常寄り: 監視カウントは record_message 側で進める
            return PolicyDecision(action=Action.NONE, p_malicious=p, backend=decision.backend, evidence=evidence)

        if p < threshold:
            # 曖昧: 管理者確認へ
            return PolicyDecision(
                action=Action.PENDING,
                reason=f"曖昧な判定（p={p:.2f} < 閾値{threshold}）",
                p_malicious=p, backend=decision.backend, requires_review=True, evidence=evidence,
            )

        # 閾値超過: BAN 候補か管理者確認か
        ban_threshold = max(threshold, BAN_P_THRESHOLD)
        if p >= ban_threshold and (not self.require_context_confirmation or context_confirmed):
            if self.dry_run:
                return PolicyDecision(
                    action=Action.NOTIFY,
                    reason=f"Dry Run: 自動BAN候補（p={p:.2f}）",
                    p_malicious=p, backend=decision.backend,
                    evidence=evidence + ["Dry Run モードのため通知のみ"],
                )
            return PolicyDecision(
                action=Action.BAN,
                reason=f"明確な悪意検知（p={p:.2f} >= {ban_threshold}）",
                p_malicious=p, backend=decision.backend,
                evidence=evidence + ["文脈確認済み" if context_confirmed else "文脈未確認"],
            )

        # 閾値超過だが BAN 条件不足 → 管理者確認
        return PolicyDecision(
            action=Action.PENDING,
            reason=f"判定は疑わしいが BAN 条件不足（p={p:.2f}）",
            p_malicious=p, backend=decision.backend, requires_review=True, evidence=evidence,
        )

    def graduate_check(self, state: MemberState) -> bool:
        """graduation 条件（正常判定完了）を満たすか。"""
        return state.normal_count >= self.graduation_normal_count and not state.graduated