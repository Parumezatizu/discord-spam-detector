"""設定の読み込み。秘密情報は環境変数（.env）からのみ取得する。

.env / config.yaml のどちらにも秘密情報を置かないこと。
config.yaml は公開リポジトリに含めない（.gitignore で除外、config.example.yaml を雛形とする）。
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:  # .env は任意。環境変数が直接あってもよい
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    def load_dotenv(*_a: object, **_k: object) -> bool:
        return False


@dataclass(frozen=True)
class JevSettings:
    model: str = "jev-1.13-free"
    endpoint: str = "https://opencode.ai/inference/systemone/v1/systemone"
    go_endpoint: str = "https://opencode.ai/inference/go/systemone/v1/systemone"
    timeout_seconds: float = 20.0
    max_concurrency: int = 3
    rate_limit_per_min: int = 30
    # 判定閾値。p_malicious = 1 - p_normal がこの値以上で検知。
    # 実測（docs/evaluation.md）に基づく既定値。
    threshold: float = 0.60
    # 会話レベル判定の閾値。単発より文脈依存で確率が下がる傾向があるため
    # やや緩く設定する（実測: cv02=0.68, cv03=0.60 で検知、正常会話=0.0）。
    conversation_threshold: float = 0.50


@dataclass(frozen=True)
class GoSettings:
    """OpenCode Go（Jev 1.14）のセカンダリバックエンド設定。"""
    enabled: bool = False                 # 既定は無効（追加課金禁止の原則）
    model: str = "jev-1.14"
    budget_usd: float = 0.0               # BOT 専用消費上限（USD）。0 = 使わない
    usage_endpoint: str = "https://opencode.ai/inference/go/v1/usage"


@dataclass(frozen=True)
class LocalSettings:
    """ローカル推論バックエンド（Laya multilingual）設定。"""
    enabled: bool = True                 # 既定で有効（無料・オフライン動作）
    model_id: str = "convaiinnovations/laya-multilingual"
    threshold: float = 0.50              # 2値choice の閾値（実測 F1=0.83）
    max_threads: int = 4                 # CPU スレッド上限（既存サービスへの影響最小化）


@dataclass(frozen=True)
class RuleSettings:
    repeat_window_seconds: int = 120
    repeat_count: int = 4          # ウィンドウ内の同一メッセージ回数
    duplicate_window_seconds: int = 300
    duplicate_count: int = 3       # 別ユーザーによる同一内容の投稿回数
    mention_limit: int = 5         # 1メッセージあたりのメンション上限
    mention_ratio_limit: float = 0.5  # メンションが本文のこの割合を超えると検知


@dataclass(frozen=True)
class WatchSettings:
    """新規参加者監視の設定。"""
    watch_messages: int = 100               # 参加後に監視するメッセージ数
    graduation_normal_count: int = 100      # この数の正常判定で監視除外
    exclude_bot_messages: bool = True
    track_rejoins: bool = True             # 退出・再参加の記録とリセット


@dataclass(frozen=True)
class BanSettings:
    """自動 BAN の設定。初期状態では無効（Dry Run）。"""
    dry_run: bool = True                   # 既定: 自動BANしない（通知のみ）
    ban_p_threshold: float = 0.90          # この確率以上かつ文脈確認で BAN 候補
    require_context_confirmation: bool = True  # BAN 前に文脈確認を要求
    unban_command: str = "!unban"          # 誤BAN解除コマンド（管理者のみ）


@dataclass(frozen=True)
class AlertSettings:
    channel_id: int | None = None          # 管理者通知チャンネル
    log_path: Path = Path("data/detections.jsonl")
    include_excerpt: bool = True           # 検知ログに本文冒頭を含める（既定: 含める）
    excerpt_chars: int = 120


@dataclass(frozen=True)
class Settings:
    discord_token: str = ""
    opencode_api_key: str = ""
    jev: JevSettings = field(default_factory=JevSettings)
    go: GoSettings = field(default_factory=GoSettings)
    local: LocalSettings = field(default_factory=LocalSettings)
    rules: RuleSettings = field(default_factory=RuleSettings)
    watch: WatchSettings = field(default_factory=WatchSettings)
    ban: BanSettings = field(default_factory=BanSettings)
    alert: AlertSettings = field(default_factory=AlertSettings)


def _split_ids(raw: str | None) -> tuple[int, ...]:
    if not raw:
        return ()
    out: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit():
            out.append(int(part))
    return tuple(out)


def load_settings(env_file: str | Path | None = None, yaml_path: str | Path | None = None) -> Settings:
    """環境変数と任意の YAML を読み込み Settings を返す。

    秘密情報（トークン・APIキー）は環境変数からのみ読む。YAML には書かない。
    """
    load_dotenv(env_file) if env_file else load_dotenv()

    ydata: dict[str, Any] = {}
    if yaml_path and Path(yaml_path).exists():
        import yaml

        with open(yaml_path, encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        if isinstance(loaded, dict):
            ydata = loaded

    def yget(section: str, key: str, default: Any) -> Any:
        return (ydata.get(section) or {}).get(key, default)

    jev = JevSettings(
        model=str(yget("jev", "model", JevSettings.model)),
        endpoint=str(yget("jev", "endpoint", JevSettings.endpoint)),
        go_endpoint=str(yget("jev", "go_endpoint", JevSettings.go_endpoint)),
        timeout_seconds=float(yget("jev", "timeout_seconds", JevSettings.timeout_seconds)),
        max_concurrency=int(os.environ.get("JEV_MAX_CONCURRENCY", yget("jev", "max_concurrency", JevSettings.max_concurrency))),
        rate_limit_per_min=int(os.environ.get("JEV_RATE_LIMIT_PER_MIN", yget("jev", "rate_limit_per_min", JevSettings.rate_limit_per_min))),
        threshold=float(os.environ.get("DETECTION_THRESHOLD", yget("jev", "threshold", JevSettings.threshold))),
        conversation_threshold=float(os.environ.get("CONVERSATION_THRESHOLD", yget("jev", "conversation_threshold", JevSettings.conversation_threshold))),
    )
    go = GoSettings(
        enabled=bool(os.environ.get("GO_ENABLED", str(yget("go", "enabled", False))).lower() in ("1", "true", "yes")),
        model=str(yget("go", "model", GoSettings.model)),
        budget_usd=float(os.environ.get("GO_BUDGET_USD", yget("go", "budget_usd", GoSettings.budget_usd))),
        usage_endpoint=str(yget("go", "usage_endpoint", GoSettings.usage_endpoint)),
    )
    local = LocalSettings(
        enabled=bool(yget("local", "enabled", LocalSettings.enabled)),
        model_id=str(yget("local", "model_id", LocalSettings.model_id)),
        threshold=float(os.environ.get("LOCAL_THRESHOLD", yget("local", "threshold", LocalSettings.threshold))),
        max_threads=int(os.environ.get("LOCAL_MAX_THREADS", yget("local", "max_threads", LocalSettings.max_threads))),
    )
    rules = RuleSettings(
        repeat_window_seconds=int(yget("rules", "repeat_window_seconds", RuleSettings.repeat_window_seconds)),
        repeat_count=int(yget("rules", "repeat_count", RuleSettings.repeat_count)),
        duplicate_window_seconds=int(yget("rules", "duplicate_window_seconds", RuleSettings.duplicate_window_seconds)),
        duplicate_count=int(yget("rules", "duplicate_count", RuleSettings.duplicate_count)),
        mention_limit=int(yget("rules", "mention_limit", RuleSettings.mention_limit)),
        mention_ratio_limit=float(yget("rules", "mention_ratio_limit", RuleSettings.mention_ratio_limit)),
    )
    watch = WatchSettings(
        watch_messages=int(os.environ.get("WATCH_MESSAGES", yget("watch", "watch_messages", WatchSettings.watch_messages))),
        graduation_normal_count=int(yget("watch", "graduation_normal_count", WatchSettings.graduation_normal_count)),
        exclude_bot_messages=bool(yget("watch", "exclude_bot_messages", True)),
        track_rejoins=bool(yget("watch", "track_rejoins", True)),
    )
    ban = BanSettings(
        dry_run=bool(os.environ.get("BAN_DRY_RUN", str(yget("ban", "dry_run", BanSettings.dry_run))).lower() in ("1", "true", "yes")),
        ban_p_threshold=float(os.environ.get("BAN_P_THRESHOLD", yget("ban", "ban_p_threshold", BanSettings.ban_p_threshold))),
        require_context_confirmation=bool(yget("ban", "require_context_confirmation", True)),
        unban_command=str(yget("ban", "unban_command", BanSettings.unban_command)),
    )
    alert = AlertSettings(
        channel_id=int(os.environ.get("ALERT_CHANNEL_ID") or yget("alert", "channel_id", 0)) or None,
        log_path=Path(str(yget("alert", "log_path", str(AlertSettings.log_path)))),
        include_excerpt=bool(yget("alert", "include_excerpt", True)),
        excerpt_chars=int(yget("alert", "excerpt_chars", 120)),
    )

    return Settings(
        discord_token=os.environ.get("DISCORD_TOKEN", ""),
        opencode_api_key=os.environ.get("OPENCODE_API_KEY", ""),
        jev=jev,
        go=go,
        local=local,
        rules=rules,
        watch=watch,
        ban=ban,
        alert=alert,
    )