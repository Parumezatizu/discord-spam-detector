"""ルールベース検知（Jev とは独立して動く）。

- 連投: 同一ユーザーが短時間に同一内容（正規化後）を繰り返し投稿
- 重複投稿: 複数の異なるユーザーが短時間に同一内容を投稿（コピペ量産の疑い）
- 大量メンション: 1メッセージ内のメンション数と、本文に占めるメンション文字の割合

すべてローカル計算のみ。外部APIには送らない。
状態はギルド単位（scope）で分離し、別サーバーの投稿と混ざらないようにする。
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from .config import RuleSettings

_MENTION_RE = re.compile(r"<@!?\d+>|<@&\d+>|@(?:everyone|here)")
_WS_RE = re.compile(r"\s+")


def normalize(text: str) -> str:
    """重複判定用の正規化。空白と大文字小文字を無視する。"""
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
        # (guild_scope, user_hash) -> deque[(ts, content_hash)]
        self._per_user: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=20))
        # (guild_scope, content_hash) -> deque[(ts, user_hash)]
        self._per_content: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=20))
        self._calls = 0

    def _purge(self, now: float) -> None:
        """長期間使われていないキーを捨ててメモリ肥大を防ぐ。"""
        self._calls += 1
        if self._calls % 500 != 0:
            return
        max_window = max(self.s.repeat_window_seconds, self.s.duplicate_window_seconds, 60)
        for key in list(self._per_user.keys()):
            dq = self._per_user[key]
            if not dq or now - dq[-1][0] > max_window * 2:
                self._per_user.pop(key, None)
        for key in list(self._per_content.keys()):
            dq = self._per_content[key]
            if not dq or now - dq[-1][0] > max_window * 2:
                self._per_content.pop(key, None)

    def check(
        self,
        *,
        user_key: str,
        text: str,
        now: float | None = None,
        scope: str = "",
    ) -> list[RuleHit]:
        """user_key はハッシュ化済みの安定キーを渡す（生IDをここに入れない）。

        scope はギルドのハッシュなど。省略時は全ギルド共通の旧来動作。
        """
        now = now if now is not None else time.monotonic()
        self._purge(now)
        hits: list[RuleHit] = []
        chash = content_hash(text)
        ukey = (scope, user_key)
        ckey = (scope, chash)

        # --- 連投チェック ---
        dq = self._per_user[ukey]
        recent_same = sum(
            1 for ts, h in dq if now - ts <= self.s.repeat_window_seconds and h == chash
        )
        if recent_same + 1 >= self.s.repeat_count:
            hits.append(RuleHit("repeat", f"同一メッセージを{self.s.repeat_window_seconds}秒間に{recent_same + 1}回投稿"))

        # --- 重複投稿チェック（異なるユーザーによるコピペ） ---
        cdq = self._per_content[ckey]
        recent_users = {
            u for ts, u in cdq
            if now - ts <= self.s.duplicate_window_seconds
        }
        distinct_users = set(recent_users)
        distinct_users.add(user_key)
        if len(distinct_users) >= self.s.duplicate_count:
            hits.append(
                RuleHit(
                    "duplicate",
                    f"同一内容が{self.s.duplicate_window_seconds}秒間に"
                    f"{len(distinct_users)}人から投稿された",
                )
            )

        # --- メンションチェック ---
        mentions = _MENTION_RE.findall(text)
        if len(mentions) >= self.s.mention_limit:
            hits.append(RuleHit("mention_flood", f"1メッセージ内のメンション数が{len(mentions)}件（上限{self.s.mention_limit}）"))
        elif mentions:
            body_chars = max(1, len(text.strip()))
            mention_chars = sum(len(m) for m in mentions)
            ratio = mention_chars / body_chars
            if len(mentions) >= 3 and ratio > self.s.mention_ratio_limit:
                hits.append(RuleHit("mention_flood", f"本文の大半がメンション（{len(mentions)}件）"))

        # 履歴更新（チェック後に記録）
        dq.append((now, chash))
        cdq.append((now, user_key))
        return hits
