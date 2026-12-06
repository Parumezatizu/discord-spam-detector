"""Discord BOT 本体（新規参加者監視版）。

動作:
- 新規参加者の最初の N メッセージのみを監視（既定100、設定で変更可能）
- 判定バックエンドは Jev Free → Go → Local の優先順（Circuit Breaker 付き）
- 検知時は管理者チャンネルへ通知し、JSONL ログと SQLite に記録する
- 自動処分は Dry Run が既定（settings.ban.dry_run=True）。有効化は明示設定のみ
- 処分方法は timeout（既定）/ ban を設定で選べる
- 自動処分は Jev の高確率判定 + 文脈確認が揃った場合だけ。ローカル単独では処分しない
- 解除コマンド（!unban / !untimeout）を提供（管理者のみ）

秘密情報の扱い:
- DISCORD_TOKEN / OPENCODE_API_KEY は環境変数（.env）からのみ読む
- ログ・通知・例外出力にトークンや生IDを出さない（ハッシュのみ保存）
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import timedelta

import discord

from .alerts import AlertSender
from .backends import BackendKind, BackendRouter, CircuitBreaker, GoBudgetGuard, JevBackend, LocalBackend
from .config import Settings, load_settings
from .logging_utils import DetectionLog, setup_logging
from .newmember import MonitorResult, NewMemberMonitor
from .policy import Action
from .store import StateStore, hash_id

logger = logging.getLogger("spam_detector")


class SpamBot(discord.Client):
    def __init__(self, settings: Settings) -> None:
        intents = discord.Intents.default()
        intents.message_content = True   # 監視にはメッセージ本文が必要（Developer Portal で有効化）
        intents.members = True           # 新規参加の検知に必要
        super().__init__(intents=intents)
        self.settings = settings
        data_dir = settings.alert.log_path.parent
        self.store = StateStore(data_dir / "state.db")
        self.router = self._build_router()
        self.monitor = NewMemberMonitor(settings, self.store, self.router)
        self.alerts = AlertSender(settings.alert.channel_id, settings.alert.channel_map)
        self.detection_log = DetectionLog(settings.alert.log_path)
        self._tasks: set[asyncio.Task] = set()
        self._inflight = 0
        self._max_inflight = max(1, settings.runtime.max_inflight)
        self._dropped = 0
        self._last_alert: dict[int, float] = {}
        self._enforcing: set[int] = set()  # 同一ユーザーへの処分二重実行を防ぐ
        self._edit_budget: dict[tuple[int, int], tuple[float, int]] = {}

    def _build_router(self) -> BackendRouter:
        """優先順位: Jev Free → Go（有効時・予算内）→ Local。"""
        backends = []
        s = self.settings

        # DETECTION_CATEGORIES=none の場合はモデル判定を登録しない（ルールのみ）。
        if not s.detection.categories:
            return BackendRouter([], state_store=self.store, timeout_seconds=s.runtime.router_timeout_seconds)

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
                user_agent=s.jev.user_agent,
                categories=s.detection.categories,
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
                user_agent=s.jev.user_agent,
                categories=s.detection.categories,
            ))
            go_guard = GoBudgetGuard(
                s.opencode_api_key,
                s.go.budget_usd,
                s.go.usage_endpoint,
                input_cost_per_million_usd=s.go.input_cost_per_million_usd,
                store=self.store,
            )

        # 3. Local（Laya、最後の砦）。未インストールなら登録しない。
        if s.local.enabled:
            if LocalBackend.available():
                backends.append(LocalBackend(
                    model_id=s.local.model_id,
                    threshold=s.local.threshold,
                    max_threads=s.local.max_threads,
                ))
            else:
                logger.warning(
                    "ローカルバックエンドは有効ですが laya が未インストールのため登録しません"
                )

        return BackendRouter(
            backends,
            go_guard=go_guard,
            state_store=self.store,
            timeout_seconds=s.runtime.router_timeout_seconds,
        )

    async def setup_hook(self) -> None:
        logger.info(
            "スパム検知BOT起動（新規参加者監視）。監視メッセージ数=%d 閾値(Jev)=%.2f "
            "DryRun=%s 監視チャンネル=%s 除外ロール=%s",
            self.settings.watch.watch_messages,
            self.settings.jev.threshold,
            self.settings.ban.dry_run,
            len(self.settings.watch.channel_ids) or "全",
            len(self.settings.watch.exclude_role_ids) or "なし",
        )
        # ローカルモデルは初回メッセージの遅延を避けるため事前ロードする
        for backend in self.router.backends.values():
            if backend.kind == BackendKind.LOCAL:
                asyncio.create_task(backend.warmup())

    async def on_ready(self) -> None:
        logger.info("Discord 接続完了: %s", self.user)
        if not self.alerts.enabled:
            logger.warning("ALERT_CHANNEL_ID が未設定です。検知ログのみ記録します")

    # --- フィルタ ---

    def _guild_allowed(self, guild_id: int) -> bool:
        allowed = self.settings.watch.guild_ids
        return not allowed or guild_id in allowed

    def _channel_allowed(self, channel: discord.abc.GuildChannel | discord.Thread | None) -> bool:
        allowed = self.settings.watch.channel_ids
        if not allowed:
            return True
        if channel is None:
            return False
        if channel.id in allowed:
            return True
        parent_id = getattr(channel, "parent_id", None)
        return parent_id is not None and parent_id in allowed

    def _role_excluded(self, member: discord.Member) -> bool:
        excluded = self.settings.watch.exclude_role_ids
        if not excluded:
            return False
        return any(role.id in excluded for role in getattr(member, "roles", ()))

    # --- イベント ---

    async def on_member_join(self, member: discord.Member) -> None:
        """新規参加を監視登録。再参加は rejoin_count を加算（回避対策）。"""
        if member.bot and self.settings.watch.exclude_bot_messages:
            return
        if not self._guild_allowed(member.guild.id):
            return
        state = await self.monitor.on_member_join(member.id, member.guild.id)
        logger.info("新規参加を監視登録: rejoin=%d", state.rejoin_count)
        if state.banned:
            logger.warning("BAN 済みユーザーの再参加を検知しました。管理者確認が必要です")

    async def on_message(self, message: discord.Message) -> None:
        if message.guild is None:
            return
        if message.author.bot and self.settings.watch.exclude_bot_messages:
            return
        if not self._guild_allowed(message.guild.id):
            return

        # 解除コマンドは監視対象外でも受け付ける（管理者のみ）
        if self._is_unban_command(message.content):
            await self._handle_unban(message)
            return
        if self._is_untimeout_command(message.content):
            await self._handle_untimeout(message)
            return

        if not self._channel_allowed(message.channel):
            return
        if isinstance(message.author, discord.Member) and self._role_excluded(message.author):
            return

        text = (message.content or "").strip()
        if not text:
            return
        if not self.monitor.is_watched(message.author.id, message.guild.id):
            return

        # 同時実行数の上限。超過時はタスクを積まずに捨て、ログに残す。
        if self._inflight >= self._max_inflight:
            self._dropped += 1
            if self._dropped == 1 or self._dropped % 100 == 0:
                logger.warning(
                    "処理待ちが上限に達したためメッセージをスキップしました（累計 %d）", self._dropped
                )
            return

        self._inflight += 1
        task = asyncio.create_task(self._handle(message, text))
        self._tasks.add(task)

        def _done(t: asyncio.Task) -> None:
            self._inflight = max(0, self._inflight - 1)
            self._tasks.discard(t)
            try:
                exc = t.exception()
            except (asyncio.CancelledError, Exception):
                exc = None
            if exc is not None:
                logger.error("メッセージ処理タスクで例外: %s", type(exc).__name__)

        task.add_done_callback(_done)

    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        """編集後の本文も再判定する（編集による検知回避を防ぐ）。

        短時間に同一メッセージを何度も編集して API を消費する攻撃を避けるため、
        メッセージ単位で再判定回数に上限を設ける。
        """
        if before.content == after.content or after.guild is None:
            return
        key = (after.guild.id, after.id)
        now = time.monotonic()
        first, count = self._edit_budget.get(key, (now, 0))
        if now - first > 600.0:
            first, count = now, 0
        if count >= 5:
            logger.warning("同一メッセージの編集回数が上限に達したため再判定をスキップしました")
            return
        self._edit_budget[key] = (first, count + 1)
        if len(self._edit_budget) > 5000:
            cutoff = now - 600.0
            self._edit_budget = {k: v for k, v in self._edit_budget.items() if v[0] >= cutoff}
        await self.on_message(after)

    # --- 判定処理 ---

    async def _handle(self, message: discord.Message, text: str) -> None:
        try:
            result = await self.monitor.analyze_message(
                user_id=message.author.id,
                guild_id=message.guild.id,
                text=text,
                channel_id=message.channel.id,
            )
        except Exception as exc:
            logger.error("判定処理で例外: %s", type(exc).__name__)
            return

        uh = hash_id(message.author.id)
        gh = hash_id(message.guild.id)
        enforced_action: str | None = None
        timeout_until: float | None = None
        warning_until: float | None = None

        if result.action == Action.WARN:
            warning_until = await self._send_warning(message, result)
            if warning_until is not None:
                self.store.mark_warned(
                    uh, gh, warning_until, result.policy.reason,
                    category=result.policy.reason, now=time.time(),
                )
                enforced_action = "warn"
            else:
                self.store.log_pending(
                    uh, gh,
                    f"警告送信失敗: {result.policy.reason}",
                    result.policy.p_malicious, result.policy.backend,
                    cooldown_seconds=self.settings.runtime.pending_cooldown_seconds,
                )
                result.action = Action.PENDING
                result.policy.action = Action.PENDING
                result.policy.reason = f"警告送信失敗（要確認）: {result.policy.reason}"

        if result.action in (Action.BAN, Action.TIMEOUT):
            uid = message.author.id
            if uid in self._enforcing:
                # 同時に届いた別メッセージが先に処分中。二重実行を避ける。
                result.action = Action.PENDING
                result.policy.action = Action.PENDING
                result.policy.reason = f"処分処理中のため保留: {result.policy.reason}"
            else:
                self._enforcing.add(uid)
                try:
                    enforced, timeout_until = await self._enforce_member(message, result)
                    if result.action in (Action.BAN, Action.TIMEOUT):
                        if enforced:
                            enforced_action = result.action.value
                            self.store.log_ban(
                                uh, gh, result.policy.reason, "; ".join(result.policy.evidence),
                                dry_run=False, action=enforced_action, until=timeout_until,
                            )
                            if result.action == Action.BAN:
                                self.store.mark_banned(uh, gh)
                            elif timeout_until is not None:
                                self.store.mark_timed_out(uh, gh, timeout_until)
                            self.store.resolve_pending(uh, gh)
                        else:
                            # 処分に失敗した場合は状態を確定させず、管理者確認へ回す
                            self.store.log_pending(
                                uh, gh,
                                f"{result.action.value}実行失敗: {result.policy.reason}",
                                result.policy.p_malicious,
                                result.policy.backend,
                                cooldown_seconds=self.settings.runtime.pending_cooldown_seconds,
                            )
                            result.action = Action.PENDING
                            result.policy.action = Action.PENDING
                            result.policy.reason = f"処分実行失敗（要確認）: {result.policy.reason}"
                finally:
                    self._enforcing.discard(uid)

        if result.action == Action.NONE and not result.graduated:
            return

        channel_name = getattr(message.channel, "name", None) or "不明"
        self.detection_log.write({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "action": result.action.value,
            "enforced_action": enforced_action,
            "timeout_until": timeout_until,
            "warning_until": warning_until,
            "reason": result.policy.reason,
            "p_malicious": round(result.policy.p_malicious, 4) if result.policy.p_malicious is not None else None,
            "backend": result.policy.backend,
            "evidence": result.policy.evidence,
            "graduated": result.graduated,
            "messages_seen": result.member_state.messages_seen if result.member_state else None,
            "channel_hash": hash_id(message.channel.id),
            "excerpt": result.excerpt,
            "ban_executed": enforced_action == "ban",
        })

        if result.action in (
            Action.NOTIFY, Action.PENDING, Action.BAN, Action.TIMEOUT, Action.WARN
        ):
            if not self._should_alert(
                message.author.id, force=result.action in (Action.BAN, Action.TIMEOUT, Action.WARN)
            ):
                return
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
            await self.alerts.send(
                self, det, channel_name, self.settings.jev.threshold,
                enforced_action=enforced_action,
                source_channel_id=message.channel.id,
                parent_channel_id=getattr(message.channel, "parent_id", None),
            )

        if result.graduated:
            logger.info("graduation: ユーザーを監視除外（ハッシュ非表示）")

    def _should_alert(self, user_id: int, *, force: bool = False) -> bool:
        now = time.monotonic()
        cooldown = self.settings.runtime.alert_cooldown_seconds
        if not force and cooldown > 0:
            last = self._last_alert.get(user_id)
            if last is not None and now - last < cooldown:
                return False
        self._last_alert[user_id] = now
        if len(self._last_alert) > 5000:
            cutoff = now - max(cooldown, 60) * 10
            self._last_alert = {k: v for k, v in self._last_alert.items() if v >= cutoff}
        return True

    async def _send_warning(
        self, message: discord.Message, result: MonitorResult
    ) -> float | None:
        """警告を送信し、待機終了時刻を返す。送信できなければ None。"""
        delay = max(0, self.settings.warning.delay_seconds)
        until = time.time() + delay
        values = {
            "user": message.author.mention,
            "reason": result.policy.reason,
            "delay": str(delay),
            "timeout_minutes": str(self.settings.ban.timeout_minutes),
            "category": result.policy.reason,
            "p": f"{result.policy.p_malicious:.2f}" if result.policy.p_malicious is not None else "-",
        }
        template = self.settings.warning.message or ""
        try:
            text = template.format_map(values)
        except (KeyError, ValueError):
            text = (
                f"{message.author.mention} 警告: 不健全な投稿を検知しました。"
                f"\n対象: {result.policy.reason}\n"
                f"{delay}秒後に再検知した場合はタイムアウトします。"
            )

        delivery = self.settings.warning.delivery
        sent = False
        if delivery in ("dm", "both"):
            try:
                await message.author.send(text)
                sent = True
            except discord.Forbidden:
                logger.warning("警告DMを送信できません（DMが閉じています）")
            except Exception as exc:
                logger.warning("警告DMの送信に失敗しました: %s", type(exc).__name__)
        if delivery in ("channel", "both") or (not sent and self.settings.warning.fallback_channel):
            try:
                await message.channel.send(
                    text,
                    allowed_mentions=discord.AllowedMentions(users=True, roles=False, everyone=False),
                )
                sent = True
            except Exception as exc:
                logger.warning("警告メッセージの送信に失敗しました: %s", type(exc).__name__)
        return until if sent else None

    async def _enforce_member(
        self, message: discord.Message, result: MonitorResult
    ) -> tuple[bool, float | None]:
        """設定された処分（BAN / タイムアウト）を実行する。失敗しても例外を投げない。

        戻り値: (成功したか, タイムアウト終了時刻 epoch)。BAN のときは None。
        """
        guild = message.guild
        member = message.author
        reason = f"spam-detector: {result.policy.reason}"[:512]
        try:
            if not isinstance(member, discord.Member):
                member = await guild.fetch_member(member.id)

            if result.action == Action.TIMEOUT:
                minutes = max(1, min(40320, self.settings.ban.timeout_minutes))
                until = time.time() + minutes * 60
                await member.timeout(timedelta(minutes=minutes), reason=reason)
                logger.warning("タイムアウトを実行しました（%d分 / 理由: %s）", minutes, result.policy.reason)
                return True, until

            try:
                await guild.ban(member, reason=reason, delete_message_seconds=0)
            except TypeError:  # 古い discord.py 互換
                await guild.ban(member, reason=reason, delete_message_days=0)
            logger.warning("自動BANを実行しました（理由: %s）", result.policy.reason)
            return True, None
        except discord.Forbidden:
            logger.error("処分権限がありません（Ban Members / Moderate Members を確認）")
            return False, None
        except discord.NotFound:
            logger.warning("処分対象のメンバーが見つかりませんでした")
            return False, None
        except Exception as exc:
            logger.error("処分の実行に失敗しました: %s", type(exc).__name__)
            return False, None

    # --- 解除コマンド ---

    def _is_unban_command(self, content: str) -> bool:
        cmd = (self.settings.ban.unban_command or "").strip()
        if not cmd:
            return False
        return content == cmd or content.startswith(cmd + " ")

    async def _handle_unban(self, message: discord.Message) -> None:
        """誤BAN解除コマンド（!unban）。管理者のみ実行可能。"""
        perms = getattr(message.author, "guild_permissions", None)
        if perms is None or not (perms.ban_members or perms.administrator):
            # 権限のないユーザーへの返信はチャンネル荒らしの材料になるため行わない
            logger.info("!unban の権限がないため無視しました")
            return
        parts = message.content.split()
        try:
            target_id = int(parts[1])
        except (IndexError, ValueError):
            await message.channel.send(f"使い方: `{self.settings.ban.unban_command} <ユーザーID>`")
            return

        guild = message.guild
        discord_unbanned = True
        try:
            await guild.unban(discord.Object(id=target_id), reason="manual unban via spam-detector")
        except discord.NotFound:
            discord_unbanned = False  # Discord 側は既に BAN されていない
        except discord.Forbidden:
            await message.channel.send("BAN 解除の権限がありません。")
            return
        except Exception as exc:
            logger.error("BAN 解除に失敗しました: %s", type(exc).__name__)
            await message.channel.send("BAN 解除に失敗しました。ログを確認してください。")
            return

        self.store.clear_warning(hash_id(target_id), hash_id(guild.id))
        ok = self.store.unban(hash_id(target_id), hash_id(guild.id))
        if ok:
            await message.channel.send("BANを解除し、監視を再開しました。")
            logger.info("BAN解除実行（実行者・対象はハッシュのみ記録）")
        elif not discord_unbanned:
            await message.channel.send("Discord 上に BAN 記録がなく、監視記録も見つかりませんでした。")
        else:
            await message.channel.send("Discord の BAN は解除しましたが、監視記録が見つかりませんでした。")

    def _is_untimeout_command(self, content: str) -> bool:
        cmd = (self.settings.ban.untimeout_command or "").strip()
        if not cmd:
            return False
        return content == cmd or content.startswith(cmd + " ")

    async def _handle_untimeout(self, message: discord.Message) -> None:
        """タイムアウト解除コマンド（!untimeout）。管理者のみ実行可能。"""
        perms = getattr(message.author, "guild_permissions", None)
        if perms is None or not (perms.moderate_members or perms.administrator):
            logger.info("!untimeout の権限がないため無視しました")
            return
        parts = message.content.split()
        try:
            target_id = int(parts[1])
        except (IndexError, ValueError):
            await message.channel.send(f"使い方: `{self.settings.ban.untimeout_command} <ユーザーID>`")
            return

        guild = message.guild
        member = None
        try:
            member = await guild.fetch_member(target_id)
        except discord.NotFound:
            member = None
        except discord.Forbidden:
            await message.channel.send("メンバー情報の取得権限がありません。")
            return
        except Exception as exc:
            logger.error("タイムアウト解除の対象取得に失敗: %s", type(exc).__name__)
            await message.channel.send("タイムアウト解除に失敗しました。ログを確認してください。")
            return

        if member is not None:
            try:
                await member.timeout(None, reason="manual untimeout via spam-detector")
            except discord.Forbidden:
                await message.channel.send("タイムアウト解除の権限がありません。")
                return
            except Exception as exc:
                logger.error("タイムアウト解除に失敗: %s", type(exc).__name__)
                await message.channel.send("タイムアウト解除に失敗しました。ログを確認してください。")
                return

        timeout_ok = self.store.release_timeout(hash_id(target_id), hash_id(guild.id))
        warning_ok = self.store.clear_warning(hash_id(target_id), hash_id(guild.id))
        ok = timeout_ok or warning_ok
        if ok:
            await message.channel.send("タイムアウト／警告を解除し、監視を継続します。")
            logger.info("タイムアウト解除実行（実行者・対象はハッシュのみ記録）")
        elif member is None:
            await message.channel.send("Discord 上にメンバーが見つからず、タイムアウト記録もありません。")
        else:
            await message.channel.send("タイムアウト記録が見つかりませんでした。")

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        await self.router.close()
        self.store.close()
        await super().close()


def run_bot(settings: Settings | None = None) -> None:
    setup_logging()
    settings = settings or load_settings()
    if not settings.discord_token:
        raise SystemExit("DISCORD_TOKEN が未設定です。.env を確認してください。")

    bot = SpamBot(settings)
    if not bot.router.backends and settings.detection.categories:
        bot.store.close()
        raise SystemExit(
            "判定バックエンドがありません。OPENCODE_API_KEY を設定するか、"
            "ローカル推論を使う場合は laya と torch をインストールしてください。"
        )
    bot.run(settings.discord_token, log_handler=None)


if __name__ == "__main__":
    run_bot()
