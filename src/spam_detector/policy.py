"""新規参加者監視ポリシーと BAN 判定。

監視仕様:
- 新規参加者の最初の N メッセージのみ監視（既定100、設定で変更可能）。
- N 件の正常判定が完了したユーザーは監視除外（graduation）。
- 退出・再参加は rejoin_count を増やし、監視カウントをリセット（回避対策）。
- 導入前の既存メンバーは監視対象外（参加イベントで登録されたユーザーだけを見る）。

自動処分（BAN / タイムアウト）:
- 処分は「信頼できるバックエンド（Jev Free / Jev Go）」の高確率判定と、
  会話文脈の確認（チャンネル直近の会話を Jev で判定）が揃った場合のみ。
- ローカルモデル（Laya）単独の判定では絶対に自動処分しない。管理者確認へ回す。
- 処分方法は `enforcement` で選ぶ（timeout 既定 / ban / none）。
- 曖昧な判定は管理者確認（pending_review）へ。
- Dry Run モード: 既定で自動処分無効。通知とログのみ。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum

from .backends import BackendDecision
from .store import MemberState, StateStore


class Action(str, Enum):
    NONE = "none"                # 何もしない
    NOTIFY = "notify"            # 管理者通知のみ
    PENDING = "pending"          # 管理者確認へ回す
    BAN = "ban"                  # 自動BAN（Dry Run なら通知のみ）
    TIMEOUT = "timeout"          # 自動タイムアウト（投稿禁止）
    WARN = "warn"                # 警告を送り、待機後に再検知で処分


@dataclass
class PolicyDecision:
    action: Action
    reason: str = ""
    p_malicious: float | None = None
    backend: str = ""
    evidence: list[str] = field(default_factory=list)
    requires_review: bool = False


# バックエンドごとの既定閾値（実測に基づく。docs/evaluation.md 参照）
DEFAULT_THRESHOLDS: dict[str, float] = {
    "jev_free": 0.60,     # Jev: 悪意側最小0.60 vs 正常側最大0.19（2026-12 再測）
    "jev_go": 0.60,       # Jev 1.14 は同系統の尺度と想定（導入時に再校正すること）
    "local": 0.50,        # Laya: 2値choice、F1=0.769 @0.5
}

# 自動処分（BAN / タイムアウト）を許可するバックエンド。ローカルは決して含めない。
BAN_CAPABLE_BACKENDS: frozenset[str] = frozenset({"jev_free", "jev_go"})

# 後方互換のための既定値。実際の判定には NewMemberPolicy のインスタンス値を使う。
BAN_P_THRESHOLD = 0.90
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
        ban_p_threshold: float = BAN_P_THRESHOLD,
        review_p_threshold: float = REVIEW_P_THRESHOLD,
        trusted_backends: frozenset[str] = BAN_CAPABLE_BACKENDS,
        enforcement: str = "timeout",
        timeout_minutes: int = 720,
        unhealthy_threshold: float = 0.25,
        unhealthy_auto_threshold: float = 0.25,
        categories: tuple[str, ...] = ("spam", "sensitive", "abuse"),
        warning_mode: str = "warn",
        warning_delay_seconds: int = 180,
        warning_ttl_seconds: int = 86400,
    ) -> None:
        self.store = store
        self.watch_messages = watch_messages
        self.graduation_normal_count = graduation_normal_count
        self.thresholds = dict(thresholds or DEFAULT_THRESHOLDS)
        self.dry_run = dry_run
        self.require_context_confirmation = require_context_confirmation
        self.ban_p_threshold = max(0.0, min(1.0, ban_p_threshold))
        self.review_p_threshold = max(0.0, min(1.0, review_p_threshold))
        # ローカルを誤って信頼済みにしないための固定ガード
        self.trusted_backends = frozenset(trusted_backends) & BAN_CAPABLE_BACKENDS
        self.enforcement = enforcement if enforcement in ("timeout", "ban", "none") else "timeout"
        self.timeout_minutes = max(1, min(40320, int(timeout_minutes)))
        self.unhealthy_threshold = max(0.0, min(1.0, unhealthy_threshold))
        self.unhealthy_auto_threshold = max(0.0, min(1.0, unhealthy_auto_threshold))
        valid = ("spam", "sensitive", "abuse")
        self.categories = tuple(c for c in valid if c in set(categories))
        self.warning_mode = warning_mode if warning_mode in ("immediate", "warn") else "warn"
        self.warning_delay_seconds = max(0, int(warning_delay_seconds))
        self.warning_ttl_seconds = max(0, int(warning_ttl_seconds))

    def threshold_for(self, backend_name: str) -> float:
        return self.thresholds.get(backend_name, 0.60)

    def is_trusted(self, backend_name: str) -> bool:
        return backend_name in self.trusted_backends

    def should_watch(self, state: MemberState | None, now: float | None = None) -> bool:
        """監視対象か（新規参加且つ graduation 前且つ BAN/タイムアウト中でない）。"""
        if state is None:
            return False
        if state.banned or state.graduated:
            return False
        now = time.time() if now is None else now
        if state.timed_out_until is not None and state.timed_out_until > now:
            return False
        # 警告後の待機中は、その利用者の処理を一切止める。
        if state.warning_until is not None and state.warning_until > now:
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

        # ルールベースの明確検知（連投・大量メンション等）は確率を問わず通知。
        # 自動 BAN はしない（誤検知時の被害が大きいため管理者確認に留める）。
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

        if (
            member_state is not None
            and member_state.warning_until is not None
            and member_state.warning_until > time.time()
        ):
            return PolicyDecision(action=Action.NONE, evidence=evidence)

        # センシティブ / 暴言はスパム確率とは独立に判定する。
        p_sensitive = decision.p_sensitive
        p_abuse = decision.p_abuse
        # 後方互換: p_unhealthy しか無い場合は両方に適用する。
        if p_sensitive is None and p_abuse is None and decision.p_unhealthy is not None:
            p_sensitive = decision.p_unhealthy
            p_abuse = decision.p_unhealthy
        if (
            "abuse" in self.categories
            and p_abuse is not None
            and p_abuse >= self.unhealthy_threshold
        ):
            return self._decide_unhealthy(
                decision=decision, p=p_abuse, evidence=evidence,
                label="不健全（暴言・侮辱）", member_state=member_state,
            )
        if (
            "sensitive" in self.categories
            and p_sensitive is not None
            and p_sensitive >= self.unhealthy_threshold
        ):
            return self._decide_unhealthy(
                decision=decision, p=p_sensitive, evidence=evidence,
                label="不健全（センシティブ）", member_state=member_state,
            )

        if "spam" not in self.categories:
            return PolicyDecision(action=Action.NONE, evidence=evidence)

        p = decision.p_malicious
        threshold = self.threshold_for(decision.backend)
        if p is None:
            return PolicyDecision(action=Action.PENDING, reason="確率不明", requires_review=True, evidence=evidence)

        if p < self.review_p_threshold:
            # 正常寄り: 監視カウントは record_message 側で進める
            return PolicyDecision(action=Action.NONE, p_malicious=p, backend=decision.backend, evidence=evidence)

        if p < threshold:
            # 曖昧: 管理者確認へ
            return PolicyDecision(
                action=Action.PENDING,
                reason=f"曖昧な判定（p={p:.2f} < 閾値{threshold:.2f}）",
                p_malicious=p, backend=decision.backend, requires_review=True, evidence=evidence,
            )

        # 閾値超過: BAN 候補か管理者確認か
        ban_threshold = max(threshold, self.ban_p_threshold)
        if p >= ban_threshold:
            if not self.is_trusted(decision.backend):
                return PolicyDecision(
                    action=Action.PENDING,
                    reason=f"ローカル判定のみのため自動処分不可（p={p:.2f}）",
                    p_malicious=p, backend=decision.backend, requires_review=True,
                    evidence=evidence + ["ローカルモデル単独の自動処分は禁止"],
                )
            if self.require_context_confirmation and not context_confirmed:
                return PolicyDecision(
                    action=Action.PENDING,
                    reason=f"高確率だが文脈未確認（p={p:.2f}）",
                    p_malicious=p, backend=decision.backend, requires_review=True,
                    evidence=evidence + ["文脈確認が必要"],
                )
            if self.enforcement == "none":
                return PolicyDecision(
                    action=Action.NOTIFY,
                    reason=f"自動処分は無効（p={p:.2f}）",
                    p_malicious=p, backend=decision.backend,
                    evidence=evidence + ["enforcement=none"],
                )
            if self.dry_run:
                label = "タイムアウト" if self.enforcement == "timeout" else "BAN"
                return PolicyDecision(
                    action=Action.NOTIFY,
                    reason=f"Dry Run: 自動{label}候補（p={p:.2f}）",
                    p_malicious=p, backend=decision.backend,
                    evidence=evidence + ["Dry Run モードのため通知のみ"],
                )
            warn = self._warning_decision(
                member_state=member_state, reason=f"スパムを検知（p={p:.2f}）",
                p=p, backend=decision.backend, evidence=evidence,
            )
            if warn is not None:
                return warn
            if self.enforcement == "ban":
                return PolicyDecision(
                    action=Action.BAN,
                    reason=f"明確な悪意検知（p={p:.2f} >= {ban_threshold:.2f}）→ BAN",
                    p_malicious=p, backend=decision.backend,
                    evidence=evidence + ["文脈確認済み"],
                )
            return PolicyDecision(
                action=Action.TIMEOUT,
                reason=(
                    f"明確な悪意検知（p={p:.2f} >= {ban_threshold:.2f}）"
                    f"→ タイムアウト{self.timeout_minutes}分"
                ),
                p_malicious=p, backend=decision.backend,
                evidence=evidence + ["文脈確認済み"],
            )

        # 閾値超過だが BAN 条件不足 → 管理者確認
        return PolicyDecision(
            action=Action.PENDING,
            reason=f"判定は疑わしいが BAN 条件不足（p={p:.2f}）",
            p_malicious=p, backend=decision.backend, requires_review=True, evidence=evidence,
        )

    def _decide_unhealthy(
        self,
        *,
        decision: BackendDecision,
        p: float,
        evidence: list[str],
        label: str = "不健全",
        member_state: MemberState | None = None,
    ) -> PolicyDecision:
        """不健全表現の判定。高確率ならスパムと同じ処分経路に乗せる。"""
        evidence = evidence + [f"{label}（p={p:.2f}）"]
        if not self.is_trusted(decision.backend):
            return PolicyDecision(
                action=Action.PENDING,
                reason=f"ローカル判定のみのため自動処分不可（不健全 p={p:.2f}）",
                p_malicious=p, backend=decision.backend, requires_review=True,
                evidence=evidence + ["ローカルモデル単独の自動処分は禁止"],
            )
        auto_threshold = max(self.unhealthy_threshold, self.unhealthy_auto_threshold)
        if p < auto_threshold:
            return PolicyDecision(
                action=Action.PENDING,
                reason=f"{label}の疑い（p={p:.2f}）",
                p_malicious=p, backend=decision.backend, requires_review=True,
                evidence=evidence,
            )
        if self.enforcement == "none":
            return PolicyDecision(
                action=Action.NOTIFY,
                reason=f"{label}を検知（自動処分は無効 / p={p:.2f}）",
                p_malicious=p, backend=decision.backend,
                evidence=evidence + ["enforcement=none"],
            )
        if self.dry_run:
            action_label = "タイムアウト" if self.enforcement == "timeout" else "BAN"
            return PolicyDecision(
                action=Action.NOTIFY,
                reason=f"Dry Run: {label}の自動{action_label}候補（p={p:.2f}）",
                p_malicious=p, backend=decision.backend,
                evidence=evidence + ["Dry Run モードのため通知のみ"],
            )
        warn = self._warning_decision(
            member_state=member_state, reason=f"{label}を検知（p={p:.2f}）",
            p=p, backend=decision.backend, evidence=evidence,
        )
        if warn is not None:
            return warn
        if self.enforcement == "ban":
            return PolicyDecision(
                action=Action.BAN,
                reason=f"{label}を検知（p={p:.2f} >= {auto_threshold:.2f}）→ BAN",
                p_malicious=p, backend=decision.backend,
                evidence=evidence,
            )
        return PolicyDecision(
            action=Action.TIMEOUT,
            reason=(
                f"{label}を検知（p={p:.2f} >= {auto_threshold:.2f}）"
                f"→ タイムアウト{self.timeout_minutes}分"
            ),
            p_malicious=p, backend=decision.backend,
            evidence=evidence,
        )

    def _warning_decision(
        self,
        *,
        member_state: MemberState | None,
        reason: str,
        p: float,
        backend: str,
        evidence: list[str],
    ) -> PolicyDecision | None:
        """警告ステージを返す。None なら通常の処分へ進む。"""
        if self.warning_mode != "warn":
            return None
        now = time.time()
        warned_at = member_state.warned_at if member_state is not None else None
        until = member_state.warning_until if member_state is not None else None
        if warned_at is None or until is None:
            return PolicyDecision(
                action=Action.WARN,
                reason=f"{reason} → 警告（{self.warning_delay_seconds}秒後に再検知でタイムアウト）",
                p_malicious=p, backend=backend,
                evidence=evidence + [f"警告後{self.warning_delay_seconds}秒は処理停止"],
            )
        if now < until:
            return PolicyDecision(action=Action.NONE, evidence=evidence)
        if self.warning_ttl_seconds and now - until > self.warning_ttl_seconds:
            # 警告から長時間経過している場合は、新しい警告として扱う
            return PolicyDecision(
                action=Action.WARN,
                reason=f"{reason} → 再警告（{self.warning_delay_seconds}秒後に再検知でタイムアウト）",
                p_malicious=p, backend=backend,
                evidence=evidence + [f"警告後{self.warning_delay_seconds}秒は処理停止"],
            )
        return None

    def graduate_check(self, state: MemberState) -> bool:
        """graduation 条件（正常判定完了）を満たすか。"""
        return state.normal_count >= self.graduation_normal_count and not state.graduated
