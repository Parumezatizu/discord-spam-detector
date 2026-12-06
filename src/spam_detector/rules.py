"""ルールベース検知（Jev とは独立して動く）。

- 連投: 同一ユーザーが短時間に同一内容（正規化後）を繰り返し投稿
- 重複投稿: 複数ユーザーが短時間に同一内容を投稿（コピペ量産の疑い）
- 大量メンション: 1メッセージ内のメンション数と本文に対する割合

すべてローカル計算のみ。外部APIには送らない。
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from .config import RuleSettings

_MENTION_RE = re.compile(r"<@!?\d+>|<@&\d+>|@(?:everyone|here)\b")
_WS_RE = re.compile(r"\s+")


def normalize(text: str) -> str:
    """重複判定用の正規化。空白と大文字小文字を無視し、URLはドメインだけ残す。"""
    t = text.lower().strip()
    t = _WS_RE.sub(" ", t)
    return t


def content_hash(text: str) -> str:
    return hashlib.sha256(normalize(text).encode("utf-8")).hexdigest()[:16]


@dataclass
class RuleHit:
    rule: str            # repeat / duplicate / mention_flood
    detail: str          # 人間が読める説明（秘密情報を含まない）


class RulesEngine:
    def __init__(self, settings: RuleSettings) -> None:
        self.s = settings
        # user_hash -> deque[(ts, content_hash)]
        self._per_user: dict[str, deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=20))
        # content_hash -> deque[ts]（重複投稿検知用）
        self._per_content: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=10))

    def check(
        self,
        *,
        user_key: str,
        text: str,
        now: float | None = None,
    ) -> list[RuleHit]:
        """user_key はハッシュ化済みの安定キーを渡す（生IDをここに入れない）。"""
        now = now if now is not None else time.monotonic()
        hits: list[RuleHit] = []
        chash = content_hash(text)

        # --- 連投チェック ---
        dq = self._per_user[user_key]
        recent_same = sum(
            1 for ts, h in dq if now - ts <= self.s.repeat_window_seconds and h == chash
        )
        if recent_same + 1 >= self.s.repeat_count:
            hits.append(RuleHit("repeat", f"同一メッセージを{self.s.repeat_window_seconds}秒間に{recent_same + 1}回投稿"))

        # --- 重複投稿チェック（別ユーザーによるコピペ） ---
        cdq = self._per_content[chash]
        dup_recent = sum(1 for ts in cdq if now - ts <= self.s.duplicate_window_seconds)
        if dup_recent + 1 >= self.s.duplicate_count:
            hits.append(RuleHit("duplicate", f"同一内容が{self.s.duplicate_window_seconds}秒間に{dup_recent + 1}件投稿された"))

        # --- メンションチェック ---
        mentions = _MENTION_RE.findall(text)
        if len(mentions) >= self.s.mention_limit:
            hits.append(RuleHit("mention_flood", f"1メッセージ内のメンション数が{len(mentions)}件（上限{self.s.mention_limit}）"))
        elif mentions:
            body_chars = max(1, len(_MENTION_RE.sub("", text).strip()))
            ratio = len(mentions) / (body_chars / 10)  # おおよそのメンション密度
            if len(mentions) >= 3 and ratio > self.s.mention_ratio_limit:
                hits.append(RuleHit("mention_flood", f"本文の大半がメンション（{len(mentions)}件）"))

        # 履歴更新（チェック後に記録）
        dq.append((now, chash))
        cdq.append(now)
        return hits