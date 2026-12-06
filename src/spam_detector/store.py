"""監視状態の永続化（SQLite）。

BOT再起動後も監視状況を維持するためのストア。
- 新規参加者の監視進捗（何件判定したか、正常何件）
- 退出・再参加の記録（監視回避対策）
- バックエンドヘルスの状態
- BAN履歴と解除記録

プライバシー:
- ユーザーIDはハッシュ化して保存する（生IDを残さない）。
- 本文は保存しない（判定結果とハッシュのみ）。
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path


def hash_id(raw: int | str, salt: str = "discord-spam-detector") -> str:
    """表示用・保存用の安定ハッシュ。生IDは残さない。"""
    return hashlib.sha256(f"{salt}:{raw}".encode()).hexdigest()[:16]


@dataclass
class MemberState:
    user_hash: str
    guild_hash: str
    joined_ts: float
    messages_seen: int = 0
    normal_count: int = 0
    flagged_count: int = 0
    graduated: bool = False          # 正常判定完了で監視除外
    rejoin_count: int = 0            # 退出・再参加回数（回避対策）
    last_seen_ts: float = 0.0
    banned: bool = False
    ban_ts: float | None = None


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS members (
                user_hash TEXT NOT NULL,
                guild_hash TEXT NOT NULL,
                joined_ts REAL NOT NULL,
                messages_seen INTEGER NOT NULL DEFAULT 0,
                normal_count INTEGER NOT NULL DEFAULT 0,
                flagged_count INTEGER NOT NULL DEFAULT 0,
                graduated INTEGER NOT NULL DEFAULT 0,
                rejoin_count INTEGER NOT NULL DEFAULT 0,
                last_seen_ts REAL NOT NULL DEFAULT 0,
                banned INTEGER NOT NULL DEFAULT 0,
                ban_ts REAL,
                PRIMARY KEY (user_hash, guild_hash)
            );
            CREATE TABLE IF NOT EXISTS backend_health (
                name TEXT PRIMARY KEY,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                open_until REAL,
                last_success_ts REAL,
                total_requests INTEGER NOT NULL DEFAULT 0,
                total_tokens_in INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS ban_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                user_hash TEXT NOT NULL,
                guild_hash TEXT NOT NULL,
                reason TEXT NOT NULL,
                evidence TEXT NOT NULL,
                dry_run INTEGER NOT NULL DEFAULT 1,
                unbanned INTEGER NOT NULL DEFAULT 0,
                unban_ts REAL
            );
            CREATE TABLE IF NOT EXISTS pending_review (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                user_hash TEXT NOT NULL,
                guild_hash TEXT NOT NULL,
                reason TEXT NOT NULL,
                p_malicious REAL,
                backend TEXT,
                resolved INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # --- メンバー状態 ---

    def get_member(self, user_hash: str, guild_hash: str) -> MemberState | None:
        row = self._conn.execute(
            "SELECT * FROM members WHERE user_hash=? AND guild_hash=?", (user_hash, guild_hash)
        ).fetchone()
        if not row:
            return None
        cols = [d[0] for d in self._conn.execute("SELECT * FROM members LIMIT 1").description]
        return MemberState(**dict(zip(cols, row)))

    def upsert_member(self, state: MemberState) -> None:
        self._conn.execute(
            """INSERT INTO members (user_hash, guild_hash, joined_ts, messages_seen, normal_count,
               flagged_count, graduated, rejoin_count, last_seen_ts, banned, ban_ts)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(user_hash, guild_hash) DO UPDATE SET
               messages_seen=excluded.messages_seen, normal_count=excluded.normal_count,
               flagged_count=excluded.flagged_count, graduated=excluded.graduated,
               rejoin_count=excluded.rejoin_count, last_seen_ts=excluded.last_seen_ts,
               banned=excluded.banned, ban_ts=excluded.ban_ts""",
            (state.user_hash, state.guild_hash, state.joined_ts, state.messages_seen,
             state.normal_count, state.flagged_count, int(state.graduated), state.rejoin_count,
             state.last_seen_ts, int(state.banned), state.ban_ts),
        )
        self._conn.commit()

    def record_join(self, user_hash: str, guild_hash: str, now: float | None = None) -> MemberState:
        """新規参加を記録。既存メンバーの再参加は rejoin_count を増やす。"""
        now = now or time.time()
        existing = self.get_member(user_hash, guild_hash)
        if existing:
            # 退出・再参加: 監視カウントをリセットしつつ rejoin_count を加算（回避対策）
            existing.joined_ts = now
            existing.messages_seen = 0
            existing.normal_count = 0
            existing.flagged_count = 0
            existing.graduated = False
            existing.rejoin_count += 1
            existing.last_seen_ts = now
            self.upsert_member(existing)
            return existing
        state = MemberState(user_hash=user_hash, guild_hash=guild_hash, joined_ts=now, last_seen_ts=now)
        self.upsert_member(state)
        return state

    def record_message(self, user_hash: str, guild_hash: str, flagged: bool, now: float | None = None) -> MemberState | None:
        """メッセージ判定結果を記録。graduation 判定もここで行う。"""
        now = now or time.time()
        state = self.get_member(user_hash, guild_hash)
        if not state:
            return None
        state.messages_seen += 1
        state.last_seen_ts = now
        if flagged:
            state.flagged_count += 1
        else:
            state.normal_count += 1
        self.upsert_member(state)
        return state

    def mark_graduated(self, user_hash: str, guild_hash: str) -> None:
        state = self.get_member(user_hash, guild_hash)
        if state:
            state.graduated = True
            self.upsert_member(state)

    def mark_banned(self, user_hash: str, guild_hash: str, now: float | None = None) -> None:
        state = self.get_member(user_hash, guild_hash)
        if state:
            state.banned = True
            state.ban_ts = now or time.time()
            self.upsert_member(state)

    def unban(self, user_hash: str, guild_hash: str, now: float | None = None) -> bool:
        """誤BAN時の解除。ban_log も unban 済みにする。"""
        now = now or time.time()
        state = self.get_member(user_hash, guild_hash)
        if not state or not state.banned:
            return False
        state.banned = False
        state.ban_ts = None
        # 再参加扱いで監視を再開（回避対策）
        state.rejoin_count += 1
        state.messages_seen = 0
        state.normal_count = 0
        self.upsert_member(state)
        self._conn.execute(
            "UPDATE ban_log SET unbanned=1, unban_ts=? WHERE user_hash=? AND guild_hash=? AND unbanned=0",
            (now, user_hash, guild_hash),
        )
        self._conn.commit()
        return True

    # --- バックエンドヘルス ---

    def backend_failures(self, name: str) -> int:
        row = self._conn.execute("SELECT consecutive_failures FROM backend_health WHERE name=?", (name,)).fetchone()
        return row[0] if row else 0

    def record_backend_result(self, name: str, ok: bool, tokens_in: int = 0, now: float | None = None) -> None:
        now = now or time.time()
        row = self._conn.execute("SELECT consecutive_failures, total_requests, total_tokens_in FROM backend_health WHERE name=?", (name,)).fetchone()
        failures, total_req, total_tok = row if row else (0, 0, 0)
        if ok:
            self._conn.execute(
                """INSERT INTO backend_health (name, consecutive_failures, open_until, last_success_ts, total_requests, total_tokens_in)
                   VALUES (?,0,NULL,?,1,?)
                   ON CONFLICT(name) DO UPDATE SET consecutive_failures=0, open_until=NULL,
                   last_success_ts=excluded.last_success_ts, total_requests=total_requests+1,
                   total_tokens_in=total_tokens_in+excluded.total_tokens_in""",
                (name, now, tokens_in),
            )
        else:
            self._conn.execute(
                """INSERT INTO backend_health (name, consecutive_failures, open_until, last_success_ts, total_requests, total_tokens_in)
                   VALUES (?,1,NULL,NULL,1,0)
                   ON CONFLICT(name) DO UPDATE SET consecutive_failures=consecutive_failures+1,
                   total_requests=total_requests+1""",
                (name,),
            )
        self._conn.commit()

    def backend_open_until(self, name: str) -> float | None:
        row = self._conn.execute("SELECT open_until FROM backend_health WHERE name=?", (name,)).fetchone()
        return row[0] if row else None

    def set_backend_open_until(self, name: str, until: float | None) -> None:
        self._conn.execute(
            """INSERT INTO backend_health (name, consecutive_failures, open_until)
               VALUES (?,0,?) ON CONFLICT(name) DO UPDATE SET open_until=excluded.open_until""",
            (name, until),
        )
        self._conn.commit()

    # --- BAN・保留ログ ---

    def log_ban(self, user_hash: str, guild_hash: str, reason: str, evidence: str, dry_run: bool, now: float | None = None) -> int:
        cur = self._conn.execute(
            "INSERT INTO ban_log (ts, user_hash, guild_hash, reason, evidence, dry_run) VALUES (?,?,?,?,?,?)",
            (now or time.time(), user_hash, guild_hash, reason, evidence, int(dry_run)),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def log_pending(self, user_hash: str, guild_hash: str, reason: str, p_malicious: float | None, backend: str, now: float | None = None) -> int:
        cur = self._conn.execute(
            "INSERT INTO pending_review (ts, user_hash, guild_hash, reason, p_malicious, backend) VALUES (?,?,?,?,?,?)",
            (now or time.time(), user_hash, guild_hash, reason, p_malicious, backend),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def pending_count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM pending_review WHERE resolved=0").fetchone()
        return row[0] if row else 0