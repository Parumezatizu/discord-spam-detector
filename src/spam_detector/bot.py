"""Discord BOT 本体（新規参加者監視版）。

動作:
- 新規参加者の最初の N メッセージのみを監視（既定100、設定で変更可能）
- 判定バックエンドは Jev Free → Go → Local の優先順（Circuit Breaker 付き）
- 検知時は管理者チャンネルへ通知し、JSONL ログと SQLite に記録する
- 自動 BAN は Dry Run が既定（settings.ban.dry_run=True）。有効化は明示設定のみ
- 誤BAN解除コマンド（!unban）を提供（管理者のみ）

秘密情報の扱い:
- DISCORD_TOKEN / OPENCODE_API_KEY は環境変数（.env）からのみ読む
- ログ・通知・例外出力にトークンや生IDを出さない（ハッシュのみ保存）
"""

from __future__ import annotations

import asyncio
import logging

import discord

from .alerts import AlertSender
from .backends import BackendKind, BackendRouter, CircuitBreaker, GoBudgetGuard, JevBackend, LocalBackend
from .config import Settings, load_settings
from .logging_utils import DetectionLog, setup_logging
from .newmember import NewMemberMonitor
from .policy import Action
from .store import StateStore

logger = logging.getLogger("spam_detector")


class SpamBot(discord.Client):
    def __init__(self, settings: Settings) -> None:
        intents = discord.Intents.default()
        intents.message_content = True   # 監視にはメッセージ本文が必要（Developer Portal で有効化）
        intents.members = True           # 新規参加の検知に必要
        super().__init__(intents=intents)
        self.settings = settings
        self.store = StateStore(settings.alert.log_path.parent / "state.db")
        self.router = self._build_router()
        self.monitor = NewMemberMonitor(settings, self.store, self.router)
        self.alerts = AlertSender(settings.alert.channel_id)
        self.detection_log = DetectionLog(settings.alert.log_path)
        self._tasks: set[asyncio.Task] = set()
        self._known_members: set[int] = set()  # 起動時点の既存メンバー（監視対象外）

    def _build_router(self) -> BackendRouter:
        """優先順位: Jev Free → Go（有効時・予算内）→ Local。"""
        backends = []
        s = self.settings

        # 1. Jev Free（Zen）
        if s.opencode_api_key:
            backends.append(JevBackend(
                "jev_free", BackendKind.JEV_FREE,
                s.opencode_api_key,
                endpoint=s.jev.endpoint, model=s.jev.model,
                timeout_seconds=s.jev.timeout_seconds,
                max_concurrency=s.jev.max_concurrency,
                rate_limit_per_min=s.jev.rate_limit_per_min,
                breaker=CircuitBreaker(failure_threshold=3, recovery_seconds=120.0),
            ))

        # 2. Jev 1.14（Go、有効かつ予算>0 の場合のみ）
        go_guard = None
        if s.go.enabled and s.go.budget_usd > 0 and s.opencode_api_key:
            backends.append(JevBackend(
                "jev_go", BackendKind.JEV_GO,
                s.opencode_api_key,
                endpoint=s.jev.go_endpoint, model=s.go.model,
                timeout_seconds=s.jev.timeout_seconds,
                max_concurrency=2, rate_limit_per_min=10,
                breaker=CircuitBreaker(failure_threshold=2, recovery_seconds=300.0),
            ))
            go_guard = GoBudgetGuard(s.opencode_api_key, s.go.budget_usd, s.go.usage_endpoint)

        # 3. Local（Laya、常に最後の砦）
        if s.local.enabled:
            backends.append(LocalBackend(
                model_id=s.local.model_id,
                threshold=s.local.threshold,
                max_threads=s.local.max_threads,
            ))

        return BackendRouter(backends, go_guard=go_guard)

    async def setup_hook(self) -> None:
        logger.info(
            "スパム検知BOT起動（新規参加者監視）。監視メッセージ数=%d 閾値(Jev)=%.2f DryRun=%s",
            self.settings.watch.watch_messages, self.settings.jev.threshold, self.settings.ban.dry_run,
        )

    async def on_ready(self) -> None:
        logger.info("Discord 接続完了: %s", self.user)
        # 起動時点の既存メンバーを記録（これらは監視対象外）
        for guild in self.guilds:
            try:
                async for member in guild.fetch_members(limit=None):
                    self._known_members.add(member.id)
            except discord.Forbidden:
                logger.warning("メンバー一覧の取得権限がありません（guilds.members を確認）")

    async def on_member_join(self, member: discord.Member) -> None:
        """新規参加を監視登録。再参加は rejoin_count を加算（回避対策）。"""
        if member.bot:
            return
        # 起動時に既知のメンバーは登録しない（導入前の既存メンバー）
        if member.id in self._known_members:
            return
        state = await self.monitor.on_member_join(member.id, member.guild.id)
        logger.info("新規参加を監視登録: rejoin=%d", state.rejoin_count)

    async def on_message(self, message: discord.Message) -> None:
        if message.author.bot or message.guild is None:
            return
        # 起動前の既存メンバーは監視しない
        if message.author.id in self._known_members:
            return
        text = (message.content or "").strip()
        if not text:
            return

        task = asyncio.create_task(self._handle(message, text))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _handle(self, message: discord.Message, text: str) -> None:
        try:
            result = await self.monitor.analyze_message(
                user_id=message.author.id,
                guild_id=message.guild.id,
                text=text,
            )
        except Exception as exc:
            logger.error("判定処理で例外: %s", type(exc).__name__)
            return

        if result.action == Action.NONE and not result.graduated:
            return

        channel_name = getattr(message.channel, "name", None) or "不明"
        import time as _time

        self.detection_log.write({
            "ts": _time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "action": result.action.value,
            "reason": result.policy.reason,
            "p_malicious": round(result.policy.p_malicious, 4) if result.policy.p_malicious is not None else None,
            "backend": result.policy.backend,
            "evidence": result.policy.evidence,
            "graduated": result.graduated,
            "messages_seen": result.member_state.messages_seen if result.member_state else None,
            "excerpt": result.excerpt,
        })

        if result.action in (Action.NOTIFY, Action.PENDING, Action.BAN):
            from .detector import Detection  # 互換のため既存 alerts を使用

            det = Detection(
                detected=True,
                source=result.policy.backend or "policy",
                category=result.policy.reason,
                p_malicious=result.policy.p_malicious,
                rule_hits=[{"rule": e, "detail": e} for e in result.policy.evidence],
                jev_ok=True,
                excerpt=result.excerpt,
            )
            await self.alerts.send(self, det, channel_name, self.settings.jev.threshold)

        if result.graduated:
            logger.info("graduation: ユーザー %s を監視除外", "hashed")

    async def on_message_command(self, message: discord.Message) -> None:
        """誤BAN解除コマンド（!unban）。管理者のみ実行可能。"""
        if message.author.bot or message.guild is None:
            return
        cmd = self.settings.ban.unban_command
        if not message.content.startswith(cmd + " "):
            return
        # 管理者権限チェック
        perms = message.author.guild_permissions
        if not (perms.ban_members or perms.administrator):
            await message.channel.send("このコマンドを実行する権限がありません。")
            return
        # 対象ユーザーID（数値）を受け取る
        try:
            target_id = int(message.content.split()[1])
        except (IndexError, ValueError):
            await message.channel.send(f"使い方: `{cmd} <ユーザーID>`")
            return
        from .store import hash_id

        uh = hash_id(target_id)
        gh = hash_id(message.guild.id)
        ok = self.store.unban(uh, gh)
        if ok:
            await message.channel.send("BANを解除し、監視を再開しました。")
            logger.info("BAN解除実行")
        else:
            await message.channel.send(" BAN 記録が見つかりませんでした。")

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        await self.router.close()
        self.store.close()
        await super().close()


def run_bot(settings: Settings | None = None) -> None:
    setup_logging()
    settings = settings or load_settings()
    if not settings.discord_token:
        raise SystemExit("DISCORD_TOKEN が未設定です。.env を確認してください。")

    bot = SpamBot(settings)

    @bot.event
    async def on_ready() -> None:  # noqa: D401
        logger.info("Discord 接続完了: %s", bot.user)

    bot.run(settings.discord_token, log_handler=None)


if __name__ == "__main__":
    run_bot()