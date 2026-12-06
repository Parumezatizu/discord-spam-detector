"""直近会話文脈のローカル保持。

重要: 文脈は Jev に送らない（送信するのは対象メッセージの sanitized 本文のみ）。
文脈はルールベース補正（例: 直前に同じ内容を送ったユーザーか）にのみ使う。
メモリ内のみ・TTL付き・最大数で打ち切る。個人情報保存を避けるため、
表示名ではなくハッシュキーで保持する。
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class ContextEntry:
    user_key: str      # ハッシュ化済みユーザーキー
    content_hash: str  # 正規化本文のハッシュ
    ts: float


class ContextStore:
    def __init__(self, max_entries: int = 500, ttl_seconds: float = 600.0) -> None:
        self._entries: deque[ContextEntry] = deque(maxlen=max_entries)
        self._ttl = ttl_seconds

    def add(self, user_key: str, content_hash: str, now: float | None = None) -> None:
        self._entries.append(ContextEntry(user_key, content_hash, now or time.monotonic()))

    def recent_same_content_from_others(
        self, user_key: str, content_hash: str, window_seconds: float = 30.0, now: float | None = None
    ) -> int:
        """直近ウィンドウで、他ユーザーが同一内容を投稿した回数を返す。"""
        now = now or time.monotonic()
        return sum(
            1
            for e in self._entries
            if e.content_hash == content_hash
            and e.user_key != user_key
            and now - e.ts <= window_seconds
        )

    def purge(self, now: float | None = None) -> None:
        now = now or time.monotonic()
        while self._entries and now - self._entries[0].ts > self._ttl:
            self._entries.popleft()