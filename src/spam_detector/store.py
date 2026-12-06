"""監視状態の永続化（SQLite）。

BOT再起動後も監視状況を維持するためのストア。
- 新規参加者の監視進捗（何件判定したか、正常何件）
- 退出・再参加の記録（監視回避対策）
- バックエンドヘルスの状態
- BAN履歴と解除記録
- Go の消費額などの実行時メタデータ

プライバシー:
- ユーザーIDはソルト付きハッシュにして保存する（生IDを残さない）。
  ソルトは data/.hash_salt に初回生成し、Git 管理外・権限600で保持する。
- 本文は保存しない（判定結果とハッシュのみ）。

同時実行:
- 1プロセス内は RLock で直列化し、カウンタ更新は SQL の加算で行う。
- SQLite は WAL + busy_timeout を使い、複数プロセスからの短時間アクセスに耐える。
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_DEFAULT_SALT = "discord-spam-detector"
_SALT: str = os.environ.get("HASH_SALT", _DEFAULT_SALT)

_MEMBER_COLUMNS: tuple[str, ...] = (
    "user_hash", "guild_hash", "joined_ts", "messages_seen", "normal_count",
    "flagged_count", "graduated", "rejoin_count", "last_seen_ts", "banned", "ban_ts",
    "timed_out_until", "warned_at", "warning_until", "warning_reason", "warning_category",
)


def set_hash_salt(salt: str) -> None:
    """プロセス内のハッシュソルトを設定する（StateStore が起動時に呼ぶ）。"""
    global _SALT
    if salt:
        _SALT = salt


def get_hash_salt() -> str:
    return _SALT


def hash_id(raw: int | str, salt: str | None = None) -> str:
    """表示用・保存用の安定ハッシュ。生IDは残さない。"""
    return hashlib.sha256(f"{salt or _SALT}:{raw}".encode()).hexdigest()[:16]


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
    timed_out_until: float | None = None
    warned_at: float | None = None
    warning_until: float | None = None
    warning_reason: str | None = None
    warning_category: str | None = None


class StateStore:
    def __init__(self, path: Path, salt: str | None = None) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._closed = False
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
            if salt is None:
                salt = os.environ.get("HASH_SALT") or self._load_or_create_salt(path.parent)
        if salt:
            set_hash_salt(salt)
        self._conn = sqlite3.connect(str(path), timeout=10.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=10000")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()

    @staticmethod
    def _load_or_create_salt(directory: Path) -> str:
        """インストール固有のソルトを読み込む。無ければ安全な乱数で生成する。"""
        path = directory / ".hash_salt"
        try:
            if path.exists():
                existing = path.read_text(encoding="utf-8").strip()
                if existing:
                    return existing
                # 空ファイルは壊れた状態とみなし、作り直す
                salt = secrets.token_hex(16)
                path.write_text(salt, encoding="utf-8")
                path.chmod(0o600)
                return salt
            salt = secrets.token_hex(16)
            # 生成直後から 0600 にする（write_text の既定 0644 を避ける）
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(salt)
            return salt
        except OSError:
            # 読み書きできない環境では既定ソルトにフォールバック（互換性優先）
            return _DEFAULT_SALT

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
                timed_out_until REAL,
                warned_at REAL,
                warning_until REAL,
                warning_reason TEXT,
                warning_category TEXT,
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
                unban_ts REAL,
                action TEXT NOT NULL DEFAULT 'ban',
                until REAL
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
            CREATE TABLE IF NOT EXISTS runtime_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pending_user
                ON pending_review (user_hash, guild_hash, resolved, ts);
            CREATE INDEX IF NOT EXISTS idx_ban_user
                ON ban_log (user_hash, guild_hash, unbanned);
            """
        )
        self._ensure_column("members", "timed_out_until", "REAL")
        self._ensure_column("members", "warned_at", "REAL")
        self._ensure_column("members", "warning_until", "REAL")
        self._ensure_column("members", "warning_reason", "TEXT")
        self._ensure_column("members", "warning_category", "TEXT")
        self._ensure_column("ban_log", "action", "TEXT NOT NULL DEFAULT 'ban'")
        self._ensure_column("ban_log", "until", "REAL")
        self._conn.commit()

    def _ensure_column(self, table: str, column: str, declaration: str) -> None:
        """既存 DB に後から列を足す（CREATE TABLE IF NOT EXISTS では足されないため）。"""
        existing = {str(row[1]) for row in self._conn.execute(f"PRAGMA table_info({table})")}
        if column not in existing:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()

    # --- メンバー状態 ---

    @staticmethod
    def _row_to_member(row: tuple[Any, ...]) -> MemberState:
        data = dict(zip(_MEMBER_COLUMNS, row))
        data["graduated"] = bool(data["graduated"])
        data["banned"] = bool(data["banned"])
        return MemberState(**data)

    def get_member(self, user_hash: str, guild_hash: str) -> MemberState | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT user_hash, guild_hash, joined_ts, messages_seen, normal_count, "
                "flagged_count, graduated, rejoin_count, last_seen_ts, banned, ban_ts, "
                "timed_out_until, warned_at, warning_until, warning_reason, warning_category "
                "FROM members WHERE user_hash=? AND guild_hash=?",
                (user_hash, guild_hash),
            ).fetchone()
        return self._row_to_member(row) if row else None

    def upsert_member(self, state: MemberState) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO members (user_hash, guild_hash, joined_ts, messages_seen, normal_count,
                   flagged_count, graduated, rejoin_count, last_seen_ts, banned, ban_ts,
                   timed_out_until, warned_at, warning_until, warning_reason, warning_category)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(user_hash, guild_hash) DO UPDATE SET
                   joined_ts=excluded.joined_ts,
                   messages_seen=excluded.messages_seen, normal_count=excluded.normal_count,
                   flagged_count=excluded.flagged_count, graduated=excluded.graduated,
                   rejoin_count=excluded.rejoin_count, last_seen_ts=excluded.last_seen_ts,
                   banned=excluded.banned, ban_ts=excluded.ban_ts,
                   timed_out_until=excluded.timed_out_until,
                   warned_at=excluded.warned_at, warning_until=excluded.warning_until,
                   warning_reason=excluded.warning_reason, warning_category=excluded.warning_category""",
                (state.user_hash, state.guild_hash, state.joined_ts, state.messages_seen,
                 state.normal_count, state.flagged_count, int(state.graduated), state.rejoin_count,
                 state.last_seen_ts, int(state.banned), state.ban_ts, state.timed_out_until,
                 state.warned_at, state.warning_until, state.warning_reason, state.warning_category),
            )
            self._conn.commit()

    def record_join(
        self,
        user_hash: str,
        guild_hash: str,
        now: float | None = None,
        *,
        track_rejoins: bool = True,
    ) -> MemberState:
        """新規参加を記録。既存メンバーの再参加は rejoin_count を増やす。

        track_rejoins=False の場合、再参加でも監視カウントをリセットしない
        （プライバシー・監査方針で再参加追跡を無効にする運用向け）。
        """
        now = now or time.time()
        with self._lock:
            existing = self.get_member(user_hash, guild_hash)
            if existing:
                if not track_rejoins:
                    return existing
                # 同一参加イベントの重複配送（数秒以内・未発言）は再参加として数えない
                if now - existing.last_seen_ts < 5.0 and existing.messages_seen == 0:
                    return existing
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
        """メッセージ判定結果を記録する。

        読み込み→加算→書き込みではなく SQL の加算で更新するため、
        同時投稿でもカウントが失われない。
        """
        now = now or time.time()
        with self._lock:
            cur = self._conn.execute(
                """UPDATE members SET
                   messages_seen = messages_seen + 1,
                   last_seen_ts = ?,
                   normal_count = normal_count + ?,
                   flagged_count = flagged_count + ?
                   WHERE user_hash=? AND guild_hash=?""",
                (now, 0 if flagged else 1, 1 if flagged else 0, user_hash, guild_hash),
            )
            if cur.rowcount == 0:
                return None
            self._conn.commit()
            return self.get_member(user_hash, guild_hash)

    def mark_graduated(self, user_hash: str, guild_hash: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE members SET graduated=1 WHERE user_hash=? AND guild_hash=?",
                (user_hash, guild_hash),
            )
            self._conn.commit()

    def mark_warned(
        self,
        user_hash: str,
        guild_hash: str,
        until: float,
        reason: str,
        category: str = "",
        now: float | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE members SET warned_at=?, warning_until=?, warning_reason=?, "
                "warning_category=? WHERE user_hash=? AND guild_hash=?",
                (now or time.time(), until, reason, category, user_hash, guild_hash),
            )
            self._conn.commit()

    def clear_warning(self, user_hash: str, guild_hash: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE members SET warned_at=NULL, warning_until=NULL, warning_reason=NULL, "
                "warning_category=NULL WHERE user_hash=? AND guild_hash=? AND warned_at IS NOT NULL",
                (user_hash, guild_hash),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def mark_banned(self, user_hash: str, guild_hash: str, now: float | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE members SET banned=1, ban_ts=?, timed_out_until=NULL, "
                "warned_at=NULL, warning_until=NULL, warning_reason=NULL, warning_category=NULL "
                "WHERE user_hash=? AND guild_hash=?",
                (now or time.time(), user_hash, guild_hash),
            )
            self._conn.commit()

    def mark_timed_out(
        self, user_hash: str, guild_hash: str, until: float, now: float | None = None
    ) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE members SET timed_out_until=?, warned_at=NULL, warning_until=NULL, "
                "warning_reason=NULL, warning_category=NULL "
                "WHERE user_hash=? AND guild_hash=?",
                (until, user_hash, guild_hash),
            )
            self._conn.commit()

    def release_timeout(self, user_hash: str, guild_hash: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE members SET timed_out_until=NULL, warned_at=NULL, warning_until=NULL, "
                "warning_reason=NULL, warning_category=NULL "
                "WHERE user_hash=? AND guild_hash=? AND timed_out_until IS NOT NULL",
                (user_hash, guild_hash),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def unban(self, user_hash: str, guild_hash: str, now: float | None = None) -> bool:
        """誤BAN時の解除。ban_log / pending_review も解決済みにし、監視を再開する。"""
        now = now or time.time()
        with self._lock:
            cur = self._conn.execute(
                """UPDATE members SET banned=0, ban_ts=NULL, timed_out_until=NULL,
                   warned_at=NULL, warning_until=NULL, warning_reason=NULL, warning_category=NULL,
                   rejoin_count=rejoin_count+1,
                   messages_seen=0, normal_count=0, flagged_count=0, graduated=0
                   WHERE user_hash=? AND guild_hash=? AND banned=1""",
                (user_hash, guild_hash),
            )
            if cur.rowcount == 0:
                return False
            self._conn.execute(
                "UPDATE ban_log SET unbanned=1, unban_ts=? WHERE user_hash=? AND guild_hash=? AND unbanned=0",
                (now, user_hash, guild_hash),
            )
            self._conn.execute(
                "UPDATE pending_review SET resolved=1 WHERE user_hash=? AND guild_hash=? AND resolved=0",
                (user_hash, guild_hash),
            )
            self._conn.commit()
            return True

    def resolve_pending(self, user_hash: str, guild_hash: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE pending_review SET resolved=1 WHERE user_hash=? AND guild_hash=? AND resolved=0",
                (user_hash, guild_hash),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    # --- バックエンドヘルス ---

    def backend_failures(self, name: str) -> int:
        with self._lock:
            row = self._conn.execute("SELECT consecutive_failures FROM backend_health WHERE name=?", (name,)).fetchone()
        return row[0] if row else 0

    def record_backend_result(self, name: str, ok: bool, tokens_in: int = 0, now: float | None = None) -> None:
        now = now or time.time()
        with self._lock:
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
        with self._lock:
            row = self._conn.execute("SELECT open_until FROM backend_health WHERE name=?", (name,)).fetchone()
        return row[0] if row and row[0] is not None else None

    def set_backend_open_until(self, name: str, until: float | None) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO backend_health (name, consecutive_failures, open_until)
                   VALUES (?,0,?) ON CONFLICT(name) DO UPDATE SET open_until=excluded.open_until""",
                (name, until),
            )
            self._conn.commit()

    # --- BAN・保留ログ ---

    def log_ban(
        self,
        user_hash: str,
        guild_hash: str,
        reason: str,
        evidence: str,
        dry_run: bool,
        now: float | None = None,
        *,
        action: str = "ban",
        until: float | None = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO ban_log "
                "(ts, user_hash, guild_hash, reason, evidence, dry_run, action, until) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (now or time.time(), user_hash, guild_hash, reason, evidence, int(dry_run), action, until),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def log_pending(
        self,
        user_hash: str,
        guild_hash: str,
        reason: str,
        p_malicious: float | None,
        backend: str,
        now: float | None = None,
        *,
        cooldown_seconds: float = 0.0,
    ) -> int:
        """保留ログを記録する。cooldown 内に同一ユーザーの未解決ログがあれば省略。"""
        now = now or time.time()
        with self._lock:
            if cooldown_seconds > 0:
                row = self._conn.execute(
                    "SELECT 1 FROM pending_review WHERE user_hash=? AND guild_hash=? AND resolved=0 AND ts>=? LIMIT 1",
                    (user_hash, guild_hash, now - cooldown_seconds),
                ).fetchone()
                if row:
                    return 0
            cur = self._conn.execute(
                "INSERT INTO pending_review (ts, user_hash, guild_hash, reason, p_malicious, backend) VALUES (?,?,?,?,?,?)",
                (now, user_hash, guild_hash, reason, p_malicious, backend),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def pending_count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM pending_review WHERE resolved=0").fetchone()
        return row[0] if row else 0

    # --- 実行時メタデータ（Go の消費額など） ---

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM runtime_meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO runtime_meta (key, value) VALUES (?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)),
            )
            self._conn.commit()
