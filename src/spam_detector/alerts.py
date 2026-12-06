"""管理者への検知通知（Discord 埋め込み）。

通知に含めるもの:
- 検知理由（ルール or Jev カテゴリと確率）
- マスキング済みの本文抜粋
- チャンネル名（実IDは含めない。ハッシュのみログへ）

自動削除・BAN・タイムアウトは一切行わない。通知のみ。
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # 型付け専用（実行時依存を避ける）
    from discord.ext.commands import Bot  # pragma: no cover

from .detector import Detection

logger = logging.getLogger("spam_detector")

_CATEGORY_LABELS = {
    "spam": "スパム",
    "scam": "詐欺",
    "phishing": "フィッシング",
    "normal": "正常",
    "repeat": "連投（ルール）",
    "duplicate": "重複投稿（ルール）",
    "mention_flood": "大量メンション（ルール）",
}


def build_embed(
    detection: Detection,
    channel_name: str,
    threshold: float,
    *,
    enforced_action: str | None = None,
    ban_executed: bool = False,
) -> "object":
    """discord.Embed を組み立てる。discord が未インストールでもテストできるよう遅延参照。

    enforced_action: "ban" / "timeout" / None。ban_executed は旧引数の互換用。
    """
    import discord  # 実行時にのみインポート

    action = enforced_action or ("ban" if ban_executed else None)
    color = discord.Color.orange() if detection.source == "rule" else discord.Color.red()
    title = "🚨 スパム検知"
    if action == "ban":
        title = "🚨 スパム検知（BAN実行）"
    elif action == "timeout":
        title = "🚨 スパム検知（タイムアウト実行）"
    elif action == "warn":
        title = "⚠️ スパム検知（警告送信）"
    embed = discord.Embed(title=title, color=color)

    if detection.source == "rule":
        reasons = " / ".join(h["detail"] for h in detection.rule_hits) or detection.category or ""
        embed.description = f"**理由:** ルールベース検知\n{reasons}"
    else:
        label = _CATEGORY_LABELS.get(detection.category or "", detection.category or "不明")
        p = detection.p_malicious
        if p is not None:
            embed.description = (
                f"**理由:** モデル意味判定（カテゴリ: {label}）\n"
                f"悪意確率: {p:.2f}（閾値 {threshold:.2f}）"
            )
        else:
            embed.description = f"**理由:** モデル意味判定（カテゴリ: {label}）"

    if detection.excerpt:
        embed.add_field(name="本文抜粋（マスキング済み）", value=f"```\n{detection.excerpt[:300]}\n```", inline=False)
    embed.add_field(name="チャンネル", value=channel_name, inline=True)
    if action == "ban":
        embed.set_footer(text="自動BANを実行しました。誤BANの場合は !unban <ユーザーID> で解除してください")
    elif action == "timeout":
        embed.set_footer(text="タイムアウトを実行しました。解除する場合は !untimeout <ユーザーID> を実行してください")
    elif action == "warn":
        embed.set_footer(text="警告を送信しました。待機後に再検知した場合はタイムアウトします")
    else:
        embed.set_footer(text="自動削除・BAN・タイムアウトは行っていません（検知と通知のみ）")
    return embed


class AlertSender:
    def __init__(self, channel_id: int | None, channel_map: dict[int, int] | None = None) -> None:
        self.channel_id = channel_id
        self.channel_map = dict(channel_map or {})
        self._sent_count = 0

    @property
    def enabled(self) -> bool:
        return self.channel_id is not None or bool(self.channel_map)

    def resolve_target(
        self,
        source_channel_id: int | None = None,
        parent_channel_id: int | None = None,
    ) -> int | None:
        """監視チャンネルに対応する警告チャンネルIDを返す。

        対応がなければ既定の channel_id にフォールバックする。
        スレッドの場合は親チャンネルIDでも照合する。
        """
        for cid in (source_channel_id, parent_channel_id):
            if cid is not None and cid in self.channel_map:
                return self.channel_map[cid]
        return self.channel_id

    async def send(
        self,
        bot: "Bot",
        detection: Detection,
        channel_name: str,
        threshold: float,
        *,
        enforced_action: str | None = None,
        ban_executed: bool = False,
        source_channel_id: int | None = None,
        parent_channel_id: int | None = None,
    ) -> bool:
        """通知を送る。失敗しても例外を投げない（BOT を落とさない）。"""
        target_id = self.resolve_target(source_channel_id, parent_channel_id)
        if target_id is None:
            logger.info("警告チャンネルが未設定のため通知をスキップしました")
            return False
        try:
            channel = bot.get_channel(target_id)
            if channel is None:
                try:
                    channel = await bot.fetch_channel(target_id)
                except Exception as exc:  # 権限・存在しない場合
                    logger.warning("通知チャンネルを取得できません: %s", type(exc).__name__)
                    return False
            embed = build_embed(
                detection, channel_name, threshold,
                enforced_action=enforced_action, ban_executed=ban_executed,
            )
            await channel.send(embed=embed)
            self._sent_count += 1
            return True
        except Exception as exc:
            logger.warning("通知送信に失敗しました: %s", type(exc).__name__)
            return False
