"""検知ログ（JSONL）と標準ロギング。

秘密情報を出力しないこと:
- トークン・APIキー・ユーザーの生ID・サーバーID・チャンネルの実IDは書かない。
- 本文抜粋は sanitize_for_api を通したマスキング済みもののみ。
- ログファイルは .gitignore で data/ 配下を除外済み。
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

logger = logging.getLogger("spam_detector")


def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )


class DetectionLog:
    """検知イベントを JSONL に追記する。書込失敗は BOT 本体を落とさない。"""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, event: dict[str, Any]) -> None:
        # 秘密情報フィールドを念のため除去（万が一混入しても出力しない）
        forbidden = {"token", "api_key", "authorization", "discord_token", "opencode_api_key"}
        safe = {k: v for k, v in event.items() if k.lower() not in forbidden}
        try:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(safe, ensure_ascii=False) + "\n")
        except OSError as exc:
            logger.warning("検知ログの書込みに失敗しました: %s", type(exc).__name__)

    def log_detection(
        self,
        *,
        detection: Any,
        channel_hash: str,
        message_hash: str,
        threshold: float,
    ) -> None:
        event = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "detected": detection.detected,
            "source": detection.source,
            "category": detection.category,
            "p_malicious": round(detection.p_malicious, 4) if detection.p_malicious is not None else None,
            "threshold": threshold,
            "rule_hits": detection.rule_hits,
            "jev_ok": detection.jev_ok,
            "jev_error": detection.jev_error,
            "channel_hash": channel_hash,
            "message_hash": message_hash,
            "latency_ms": detection.latency_ms,
        }
        if detection.excerpt:
            event["excerpt"] = detection.excerpt
        self.write(event)