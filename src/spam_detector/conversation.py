"""複数メッセージをまとめて見る会話レベル検知。

単発では正常でも、一系列を見ないとスパムと分からないパターンへの対策:
- flood（短メッセージの連投で画面を埋める）
- similarity_burst（同一ユーザーの類似文の連続投稿）
- laughing_burst（「笑笑」系で終わるメッセージの大量投稿＝XP荒らし・かき消し）
- link_burst（短時間にURLを複数投稿）
- coordinated（複数人による同種内容の短時間投稿）
- gradual_scam（通常会話から宣伝・詐欺への移行）

ローカル信号（ConversationAnalyzer）はAPI消費ゼロ。
信号が立ったときだけ、チャンネル直近の本文（サニタイズ済み・IDなし）を
Jev の会話レベル質問に渡して意味判定する（cooldown で頻度制御）。

プライバシー:
- チャンネルバッファはメモリ内のみ・TTL付き・上限数で打ち切り。
- Jev に送るのはサニタイズ済み本文のみ。ユーザーID・チャンネルID・表示名は送らない。
"""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass

from .rules import normalize

_LAUGH_RE = re.compile(r"(?:笑{1,}|w{2,}|lol+|lmao|rofl)\s*$", re.IGNORECASE)
_URL_RE = re.compile(r"https?://\S+")


@dataclass(frozen=True)
class MessageRecord:
    user_key: str      # ハッシュ化済みキー（生IDは持たない）
    ts: float
    sanitized: str     # サニタイズ済み本文
    chash: str         # 正規化ハッシュ


_SHORT_MSG_CHARS = 8  # これ未満のメッセージを「短メッセージ」とみなす


@dataclass
class ConversationSignals:
    messages_per_min: int = 0        # 直近60秒の当該ユーザー投稿数
    short_msg_run: int = 0           # 同一ユーザーの短メッセージ連続数
    laughing_count: int = 0          # 直近10分の「笑い」終端投稿数
    laughing_ratio: float = 0.0
    similarity_run: int = 0          # 同一ユーザーの類似文連続数（最長）
    urls_recent: int = 0             # 直近10分の当該ユーザーURL投稿数
    distinct_users_recent: int = 0   # 直近ウィンドウの別ユーザー数
    trigger_context: bool = False    # 会話レベル判定を実行すべきか


def _bigrams(text: str) -> set[str]:
    t = normalize(text).replace(" ", "")
    if len(t) < 2:
        return {t} if t else set()
    return {t[i : i + 2] for i in range(len(t) - 1)}


def _jaccard(a: str, b: str) -> float:
    sa, sb = _bigrams(a), _bigrams(b)
    if not sa or not sb:
        return 0.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / union if union else 0.0


class ChannelBuffer:
    """チャンネル単位の直近メッセージバッファ（メモリ内・TTL付き）。"""

    def __init__(self, max_messages: int = 60, ttl_seconds: float = 900.0) -> None:
        self._buf: deque[MessageRecord] = deque(maxlen=max_messages)
        self._ttl = ttl_seconds

    def add(self, rec: MessageRecord) -> None:
        self._buf.append(rec)

    def recent(self, now: float | None = None, limit: int | None = None) -> list[MessageRecord]:
        now = now or time.monotonic()
        items = [r for r in self._buf if now - r.ts <= self._ttl]
        return items[-limit:] if limit else items


class ConversationAnalyzer:
    """ローカル信号の計算。APIを一切呼ばない。"""

    def __init__(
        self,
        *,
        burst_messages_per_minute: int = 5,
        similarity_threshold: float = 0.55,
        similarity_run: int = 3,
        laughing_burst_count: int = 4,
        laughing_ratio: float = 0.7,
        link_burst_count: int = 2,
        short_msg_burst: int = 3,
        window_seconds: float = 600.0,
    ) -> None:
        self.burst_messages_per_minute = burst_messages_per_minute
        self.similarity_threshold = similarity_threshold
        self.similarity_run = similarity_run
        self.laughing_burst_count = laughing_burst_count
        self.laughing_ratio = laughing_ratio
        self.link_burst_count = link_burst_count
        self.short_msg_burst = short_msg_burst
        self.window_seconds = window_seconds
        # user_key -> deque[(ts, sanitized)]
        self._user_msgs: dict[str, deque[tuple[float, str]]] = {}
        self._recent_users: dict[str, float] = {}  # channel-free: 直近投稿ユーザーのTS

    def record(self, user_key: str, sanitized_text: str, now: float | None = None) -> ConversationSignals:
        now = now or time.monotonic()
        dq = self._user_msgs.setdefault(user_key, deque(maxlen=30))
        dq.append((now, sanitized_text))

        # 直近60秒の投稿数（flood 信号）
        recent_60 = [ts for ts, _ in dq if now - ts <= 60.0]
        messages_per_min = len(recent_60)

        # 直近ウィンドウの笑い終端・URL
        window = [(ts, t) for ts, t in dq if now - ts <= self.window_seconds]
        laughing_count = sum(1 for _, t in window if _LAUGH_RE.search(t))
        urls_recent = sum(1 for _, t in window if _URL_RE.search(t))
        laughing_ratio = laughing_count / len(window) if window else 0.0

        # 類似文の連続（直近最大 similarity_run+3 件と比較）
        similarity_run = self._similarity_run(dq, now)

        # 短メッセージの連続（「よちよち」「まってるお」型の断片を連投する行為）
        short_msg_run = 0
        for _, t in list(dq)[-8:]:
            if len(t.strip()) <= _SHORT_MSG_CHARS:
                short_msg_run += 1
            else:
                short_msg_run = 0

        # 別ユーザー数（coordinated の補助信号）
        distinct = sum(1 for uk, ts in self._recent_users.items() if now - ts <= self.window_seconds)
        self._recent_users[user_key] = now
        distinct = max(distinct, 1)

        # 長期間使われていないユーザーを捨ててメモリ肥大を防ぐ
        if len(self._user_msgs) > 5000:
            cutoff = now - self.window_seconds
            for key in list(self._user_msgs.keys()):
                dq = self._user_msgs[key]
                if not dq or now - dq[-1][0] > cutoff:
                    self._user_msgs.pop(key, None)
        if len(self._recent_users) > 5000:
            cutoff = now - self.window_seconds
            for key in list(self._recent_users.keys()):
                if now - self._recent_users[key] > cutoff:
                    self._recent_users.pop(key, None)

        trigger = (
            messages_per_min >= self.burst_messages_per_minute
            or similarity_run >= self.similarity_run
            or short_msg_run >= self.short_msg_burst
            or laughing_count >= self.laughing_burst_count and laughing_ratio >= self.laughing_ratio
            or urls_recent >= self.link_burst_count
        )
        return ConversationSignals(
            messages_per_min=messages_per_min,
            short_msg_run=short_msg_run,
            laughing_count=laughing_count,
            laughing_ratio=round(laughing_ratio, 2),
            similarity_run=similarity_run,
            urls_recent=urls_recent,
            distinct_users_recent=distinct,
            trigger_context=trigger,
        )

    def _similarity_run(self, dq: deque[tuple[float, str]], now: float) -> int:
        """同一ユーザーの直近投稿との類似度が閾値以上の連続数を返す。"""
        items = [(ts, t) for ts, t in dq if now - ts <= self.window_seconds]
        if len(items) < 2:
            return 0
        best_run = 0
        run = 0
        prev_text = None
        for _, text in items[-(self.similarity_run + 3):]:
            if prev_text is not None and _jaccard(prev_text, text) >= self.similarity_threshold:
                run += 1
                best_run = max(best_run, run)
            else:
                run = 0
            prev_text = text
        return best_run


def build_context_state(records: list[MessageRecord], max_chars: int = 1200) -> str:
    """会話レベル判定用の state を組み立てる。ID・表示名は含めない。"""
    lines: list[str] = []
    total = 0
    for i, rec in enumerate(records, start=1):
        line = f"{i}: {rec.sanitized}"
        if total + len(line) > max_chars:
            break
        lines.append(line)
        total += len(line)
    return "\n".join(lines)