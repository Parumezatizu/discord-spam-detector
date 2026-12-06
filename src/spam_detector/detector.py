"""全メッセージ監視版の検知融合ロジック（レガシー）。

注意: 現在の仕様は「新規参加者監視」（newmember.py）がメインフロー。
このモジュールは全メッセージ監視を行う場合や、会話レベル判定の
再利用（ConversationAnalyzer）のために残してある。

判定フロー:
1. ルールベース検知（連投・重複・大量メンション）→ ヒットがあれば即検知（Jev 不要、API消費0）
2. ルール未ヒットの場合のみ Jev の単発意味判定を実行
3. p_malicious >= threshold で検知
4. 会話レベル信号（短消息の連続・笑い連投・類似文バースト等）が立ったら、
   チャンネル直近の文脈を Jev の会話質問に渡して一括判定（cooldown 付き）
5. Jev 障害時は判定をスキップ（有料フォールバック禁止）。ルール結果のみ返す

自動削除・BAN・タイムアウトは行わない（初期状態は検知と通知のみ）。
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from .config import Settings
from .context import ContextStore
from .conversation import ChannelBuffer, ConversationAnalyzer, MessageRecord, build_context_state
from .conversation_judge import CONVERSATION_QUESTION, MALICIOUS_CONVERSATION_CATEGORIES
from .jev import CATEGORY_NORMAL, JevClient, JevResult
from .rules import RulesEngine, content_hash
from .sanitize import excerpt_for_log, sanitize_for_api


@dataclass
class Detection:
    detected: bool
    source: str                      # "rule" / "jev" / "conversation" / "none"
    category: str | None = None      # rule ヒット種別 or Jev カテゴリ
    p_malicious: float | None = None
    rule_hits: list[dict[str, str]] = field(default_factory=list)
    jev_ok: bool = False
    jev_error: str | None = None
    excerpt: str = ""                # ログ用抜粋（マスキング済み）
    latency_ms: int = 0
    conversation_context: list[str] = field(default_factory=list)  # 会話判定時の信号説明


def user_key(user_id: int) -> str:
    """表示用的な生IDを保存しないため、ハッシュ化して扱う。"""
    return hashlib.sha256(f"discord-user:{user_id}".encode()).hexdigest()[:16]


class SpamDetector:
    def __init__(self, settings: Settings, jev: JevClient) -> None:
        self.s = settings
        self.jev = jev
        self.rules = RulesEngine(settings.rules)
        self.context = ContextStore(max_entries=500)
        # 会話レベル検知
        self.analyzer = ConversationAnalyzer()
        self.buffers: dict[int, ChannelBuffer] = {}   # channel_id -> buffer（メモリ内のみ）
        self._conv_cooldown: dict[int, float] = {}    # channel_id -> 最終会話判定時刻
        self._conv_cooldown_seconds = 30.0
        # 重複リクエスト抑制: (user_key, content_hash) -> 最終判定時刻
        self._recent: dict[tuple[str, str], float] = {}
        self._dedup_window = 60.0
        self._lock = asyncio.Lock()

    def _buffer(self, channel_id: int | None) -> ChannelBuffer:
        key = channel_id if channel_id is not None else -1
        if key not in self.buffers:
            self.buffers[key] = ChannelBuffer(max_messages=60, ttl_seconds=900.0)
        return self.buffers[key]

    async def analyze(
        self,
        *,
        user_id: int,
        text: str,
        channel_id: int | None = None,
    ) -> Detection:
        uk = user_key(user_id)
        chash = content_hash(text)
        now = time.monotonic()

        # --- 重複リクエスト抑制（同一ユーザー・同一内容の再判定をスキップ） ---
        async with self._lock:
            last = self._recent.get((uk, chash))
            if last is not None and now - last < self._dedup_window:
                return Detection(detected=False, source="none", excerpt="", jev_ok=True)
            self._recent[(uk, chash)] = now
            # メモリー肥大防止
            if len(self._recent) > 5000:
                cutoff = now - self._dedup_window * 10
                self._recent = {k: v for k, v in self._recent.items() if v >= cutoff}

        sanitized = sanitize_for_api(text)
        excerpt = excerpt_for_log(text, self.s.alert.excerpt_chars) if self.s.alert.include_excerpt else ""

        # --- 1) ルールベース ---
        rule_hits = self.rules.check(user_key=uk, text=text, now=now)
        self.context.add(uk, chash, now)

        if rule_hits:
            return Detection(
                detected=True,
                source="rule",
                category=rule_hits[0].rule,
                rule_hits=[{"rule": h.rule, "detail": h.detail} for h in rule_hits],
                excerpt=excerpt,
            )

        # --- 2) 会話レベル信号の計算（ローカル・API消費0） ---
        buf = self._buffer(channel_id)
        buf.add(MessageRecord(user_key=uk, ts=now, sanitized=sanitized, chash=chash))
        signals = self.analyzer.record(uk, sanitized, now=now)

        if signals.trigger_context:
            conv_result = await self._judge_conversation(channel_id, now, signals)
            if conv_result is not None:
                return conv_result

        # --- 3) Jev 単発意味判定（ルール未ヒット・会話信号なしの場合） ---
        if not sanitized:
            return Detection(detected=False, source="none", excerpt="", jev_ok=True)

        result = await self.jev.classify(sanitized)
        if not result.ok:
            # 障害時: 判定スキップ。有料フォールバックはしない。
            return Detection(
                detected=False,
                source="none",
                jev_ok=False,
                jev_error=result.error,
                excerpt=excerpt,
                latency_ms=result.latency_ms,
            )

        p_mal = result.p_malicious
        detected = p_mal is not None and p_mal >= self.s.jev.threshold
        return Detection(
            detected=detected,
            source="jev" if detected else "none",
            category=result.category if detected else None,
            p_malicious=p_mal,
            jev_ok=True,
            excerpt=excerpt,
            latency_ms=result.latency_ms,
        )

    async def _judge_conversation(
        self, channel_id: int | None, now: float, signals: Any
    ) -> Detection | None:
        """会話レベルの Jev 判定。cooldown 内ならスキップ（None）。"""
        key = channel_id if channel_id is not None else -1
        last = self._conv_cooldown.get(key)
        if last is not None and now - last < self._conv_cooldown_seconds:
            return None
        self._conv_cooldown[key] = now

        buf = self._buffer(channel_id)
        records = buf.recent(now=now, limit=12)
        if len(records) < 3:
            return None
        state = build_context_state(records)
        if not state.strip():
            return None

        result = await self.jev.classify(state, question=CONVERSATION_QUESTION)
        if not result.ok:
            return Detection(detected=False, source="none", jev_ok=False, jev_error=result.error)

        p_mal = result.p_malicious
        conv_threshold = self.s.jev.conversation_threshold
        malicious = (result.category in MALICIOUS_CONVERSATION_CATEGORIES) or (
            p_mal is not None and p_mal >= conv_threshold
        )
        context_notes = [
            f"直近60秒の投稿数: {signals.messages_per_min}",
            f"短消息連続: {signals.short_msg_run}",
            f"笑い終端投稿: {signals.laughing_count}件（比率{signals.laughing_ratio}）",
            f"類似文連続: {signals.similarity_run}",
        ]
        return Detection(
            detected=malicious,
            source="conversation" if malicious else "none",
            category=result.category if malicious else None,
            p_malicious=p_mal,
            jev_ok=True,
            latency_ms=result.latency_ms,
            conversation_context=context_notes,
        )

    def stats(self) -> dict[str, Any]:
        return dict(self.jev.stats)