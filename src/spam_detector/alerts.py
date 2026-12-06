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


def build_embed(detection: Detection, channel_name: str, threshold: float) -> "object":
    """discord.Embed を組み立てる。discord が未インストールでもテストできるよう遅延参照。"""
    import discord  # 実行時にのみインポート

    color = discord.Color.orange() if detection.source == "rule" else discord.Color.red()
    title = "🚨 スパム検知"
    embed = discord.Embed(title=title, color=color)

    if detection.source == "rule":
        reasons = " / ".join(h["detail"] for h in detection.rule_hits) or detection.category or ""
        embed.description = f"**理由:** ルールベース検知\n{reasons}"
    else:
        label = _CATEGORY_LABELS.get(detection.category or "", detection.category or "不明")
        p = detection.p_malicious
        embed.description = (
            f"**理由:** Jev 意味判定（カテゴリ: {label}）\n"
            f"悪意確率: {p:.2f}（閾値 {threshold:.2f}）" if p is not None else "**理由:** Jev 意味判定"
        )

    if detection.excerpt:
        embed.add_field(name="本文抜粋（マスキング済み）", value=f"```\n{detection.excerpt[:300]}\n```", inline=False)
    embed.add_field(name="チャンネル", value=channel_name, inline=True)
    embed.set_footer(text="自動削除・BAN は行っていません（検知と通知のみ）")
    return embed


class AlertSender:
    def __init__(self, channel_id: int | None) -> None:
        self.channel_id = channel_id
        self._sent_count = 0

    @property
    def enabled(self) -> bool:
        return self.channel_id is not None

    async def send(self, bot: "Bot", detection: Detection, channel_name: str, threshold: float) -> bool:
        """通知を送る。失敗しても例外を投げない（BOT を落とさない）。"""
        if not self.enabled:
            logger.info("ALERT_CHANNEL_ID 未設定のため通知をスキップしました")
            return False
        try:
            channel = bot.get_channel(self.channel_id)
            if channel is None:
                try:
                    channel = await bot.fetch_channel(self.channel_id)
                except Exception as exc:  # 権限・存在しない場合
                    logger.warning("通知チャンネルを取得できません: %s", type(exc).__name__)
                    return False
            embed = build_embed(detection, channel_name, threshold)
            await channel.send(embed=embed)
            self._sent_count += 1
            return True
        except Exception as exc:
            logger.warning("通知送信に失敗しました: %s", type(exc).__name__)
            return False