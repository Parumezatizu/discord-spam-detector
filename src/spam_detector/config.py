"""設定の読み込み。秘密情報は環境変数（.env）からのみ取得する。

.env / config.yaml のどちらにも秘密情報を置かないこと。
config.yaml は公開リポジトリに含めない（.gitignore で除外、config.example.yaml を雛形とする）。

設定値の優先順位は「環境変数 > YAML > 既定値」。真偽値は "true"/"false" などの
文字列も正しく解釈する（YAML でクォートした "false" が True になる事故を防ぐ）。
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


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _env(name: str) -> str | None:
    """空文字の環境変数は「未設定」として扱う（.env の空欄で既定値を壊さない）。"""
    value = os.environ.get(name)
    return value if value not in (None, "") else None


def _split_ids(raw: str | None) -> tuple[int, ...]:
    if not raw:
        return ()
    out: list[int] = []
    for part in str(raw).split(","):
        part = part.strip()
        if part.isdigit():
            out.append(int(part))
    return tuple(out)


VALID_DETECTION_CATEGORIES: tuple[str, ...] = ("spam", "sensitive", "abuse")


def _categories(value: Any) -> tuple[str, ...]:
    """判定カテゴリを読む。"none" でモデル判定を無効化（ルールのみ）。"""
    if value is None:
        return VALID_DETECTION_CATEGORIES
    if isinstance(value, str):
        parts = [p.strip().lower() for p in value.split(",") if p.strip()]
    elif isinstance(value, (list, tuple, set)):
        parts = [str(p).strip().lower() for p in value if str(p).strip()]
    else:
        return VALID_DETECTION_CATEGORIES
    if "none" in parts or "off" in parts or "disabled" in parts:
        return ()
    selected = tuple(p for p in VALID_DETECTION_CATEGORIES if p in set(parts))
    return selected or VALID_DETECTION_CATEGORIES


def _channel_map(value: Any) -> dict[int, int]:
    """監視チャンネルID -> 警告チャンネルID の対応を読む。

    "123:456,789:456" 形式、YAML の mapping、[[123,456], ...] を受け付ける。
    """
    out: dict[int, int] = {}
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, str):
        items = []
        for pair in value.split(","):
            if ":" in pair:
                k, v = pair.split(":", 1)
                items.append((k, v))
    elif isinstance(value, (list, tuple)):
        items = value
    else:
        items = []
    for item in items:
        try:
            k, v = item
            out[int(k)] = int(v)
        except (TypeError, ValueError):
            continue
    return out


def _ids_from(value: Any) -> tuple[int, ...]:
    """カンマ区切り文字列・YAML リストのどちらも受け付ける。"""
    if value is None:
        return ()
    if isinstance(value, (list, tuple, set)):
        out: list[int] = []
        for part in value:
            try:
                out.append(int(part))
            except (TypeError, ValueError):
                continue
        return tuple(out)
    return _split_ids(str(value))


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
    # やや緩く設定する。
    conversation_threshold: float = 0.50
    # 公式ドキュメントは「クライアント自身の User-Agent で識別すること」を求めている。
    # ブラウザ偽装は行わない。
    user_agent: str = "discord-spam-detector/0.1"


@dataclass(frozen=True)
class GoSettings:
    """OpenCode Go（Jev 1.14）のセカンダリバックエンド設定。"""
    enabled: bool = False                 # 既定は無効（追加課金禁止の原則）
    model: str = "jev-1.14"
    budget_usd: float = 0.0               # BOT 専用消費上限（USD）。0 = 使わない
    usage_endpoint: str = "https://opencode.ai/inference/go/v1/usage"
    # 公式価格: Jev 1.14 は入力 $0.042 / 1M tokens、出力は無料。
    input_cost_per_million_usd: float = 0.042


@dataclass(frozen=True)
class LocalSettings:
    """ローカル推論バックエンド（Laya multilingual）設定。"""
    enabled: bool = True                 # 既定で有効（無料・オフライン動作）
    model_id: str = "convaiinnovations/laya-multilingual"
    threshold: float = 0.50              # 2値choice の閾値（実測 F1=0.769 @0.5）
    max_threads: int = 4                 # CPU スレッド上限（既存サービスへの影響最小化）


@dataclass(frozen=True)
class RuleSettings:
    repeat_window_seconds: int = 120
    repeat_count: int = 4          # ウィンドウ内の同一メッセージ回数
    duplicate_window_seconds: int = 300
    duplicate_count: int = 3       # 別ユーザーによる同一内容の投稿回数
    mention_limit: int = 5         # 1メッセージあたりのメンション上限
    mention_ratio_limit: float = 0.5  # メンション文字が本文に占める割合の上限


@dataclass(frozen=True)
class WatchSettings:
    """新規参加者監視の設定。"""
    watch_messages: int = 100               # 参加後に監視するメッセージ数
    graduation_normal_count: int = 100      # この数の正常判定で監視除外
    exclude_bot_messages: bool = True
    track_rejoins: bool = True             # 退出・再参加の記録とリセット
    # 監視対象の限定（空 = 全チャンネル / 全ロール / 全ギルド）
    channel_ids: tuple[int, ...] = ()
    exclude_role_ids: tuple[int, ...] = ()
    guild_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class BanSettings:
    """自動 BAN の設定。初期状態では無効（Dry Run）。"""
    dry_run: bool = True                   # 既定: 自動BANしない（通知のみ）
    ban_p_threshold: float = 0.90          # この確率以上かつ文脈確認で BAN 候補
    review_p_threshold: float = 0.50       # これ未満は正常、以上は管理者確認
    require_context_confirmation: bool = True  # 自動処分前に文脈確認を要求
    unban_command: str = "!unban"          # 誤BAN解除コマンド（管理者のみ）
    untimeout_command: str = "!untimeout"  # タイムアウト解除コマンド（管理者のみ）
    enforcement: str = "timeout"           # 自動処分: timeout / ban / none
    timeout_minutes: int = 720             # タイムアウト期間（1〜40320分）
    unhealthy_threshold: float = 0.25      # 不健全表現として検知・保留にする下限
    unhealthy_auto_threshold: float = 0.25 # 不健全表現を自動処分する下限


DEFAULT_WARNING_MESSAGE = (
    "{user} 警告: 不健全な投稿を検知しました。\n"
    "対象: {reason}\n"
    "{delay}秒間は投稿の処理を停止します。"
    "その後、再度検知した場合は{timeout_minutes}分のタイムアウトを行います。"
)


@dataclass(frozen=True)
class WarningSettings:
    """警告 → 待機 → 再検知でタイムアウトするステージ制御。"""
    mode: str = "warn"                    # immediate / warn
    delay_seconds: int = 180              # 警告後の待機秒数
    delivery: str = "dm"                  # dm / channel / both
    message: str = DEFAULT_WARNING_MESSAGE
    ttl_seconds: int = 86400              # 警告状態を保持する秒数
    fallback_channel: bool = False        # DM失敗時にチャンネルへ出す


@dataclass(frozen=True)
class AlertSettings:
    channel_id: int | None = None          # 管理者通知チャンネル
    log_path: Path = Path("data/detections.jsonl")
    include_excerpt: bool = True           # 検知ログに本文冒頭を含める（既定: 含める）
    excerpt_chars: int = 120
    # 監視チャンネルID -> 警告チャンネルID。未指定なら channel_id を使う。
    channel_map: dict[int, int] = field(default_factory=dict)


@dataclass(frozen=True)
class DetectionSettings:
    """Jev に問い合わせる判定カテゴリ。

    spam: スパム・詐欺・フィッシングの4分類
    sensitive: 性的・暴力・グロ・自殺助長・差別・個人情報晒しなど
    abuse: 暴言・侮辱・脅迫・排泄物卑語など
    複数指定できる。空（none）ならモデル判定を行わない。
    """
    categories: tuple[str, ...] = VALID_DETECTION_CATEGORIES


@dataclass(frozen=True)
class RuntimeSettings:
    """同時実行・通知の暴走を防ぐ運用パラメータ。"""
    max_inflight: int = 64                 # 同時に処理するメッセージ数の上限
    alert_cooldown_seconds: int = 60       # 同一ユーザーへの通知間隔
    pending_cooldown_seconds: int = 600    # 同一ユーザーの保留ログ間隔
    router_timeout_seconds: float = 45.0   # バックエンド全体の上限時間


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
    detection: DetectionSettings = field(default_factory=DetectionSettings)
    warning: WarningSettings = field(default_factory=WarningSettings)
    alert: AlertSettings = field(default_factory=AlertSettings)
    runtime: RuntimeSettings = field(default_factory=RuntimeSettings)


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
        sec = ydata.get(section)
        if not isinstance(sec, dict):
            return default
        value = sec.get(key, default)
        return default if value is None or value == "" else value

    jev = JevSettings(
        model=str(yget("jev", "model", JevSettings.model)),
        endpoint=str(yget("jev", "endpoint", JevSettings.endpoint)),
        go_endpoint=str(yget("jev", "go_endpoint", JevSettings.go_endpoint)),
        timeout_seconds=float(yget("jev", "timeout_seconds", JevSettings.timeout_seconds)),
        max_concurrency=int(_env("JEV_MAX_CONCURRENCY") or yget("jev", "max_concurrency", JevSettings.max_concurrency)),
        rate_limit_per_min=int(_env("JEV_RATE_LIMIT_PER_MIN") or yget("jev", "rate_limit_per_min", JevSettings.rate_limit_per_min)),
        threshold=_clamp01(float(_env("DETECTION_THRESHOLD") or yget("jev", "threshold", JevSettings.threshold))),
        conversation_threshold=_clamp01(float(_env("CONVERSATION_THRESHOLD") or yget("jev", "conversation_threshold", JevSettings.conversation_threshold))),
        user_agent=str(_env("JEV_USER_AGENT") or yget("jev", "user_agent", JevSettings.user_agent)),
    )
    go = GoSettings(
        enabled=_as_bool(_env("GO_ENABLED"), _as_bool(yget("go", "enabled", GoSettings.enabled))),
        model=str(yget("go", "model", GoSettings.model)),
        budget_usd=float(_env("GO_BUDGET_USD") or yget("go", "budget_usd", GoSettings.budget_usd)),
        usage_endpoint=str(yget("go", "usage_endpoint", GoSettings.usage_endpoint)),
        input_cost_per_million_usd=float(
            yget("go", "input_cost_per_million_usd", GoSettings.input_cost_per_million_usd)
        ),
    )
    local = LocalSettings(
        enabled=_as_bool(_env("LOCAL_ENABLED"), _as_bool(yget("local", "enabled", LocalSettings.enabled))),
        model_id=str(yget("local", "model_id", LocalSettings.model_id)),
        threshold=_clamp01(float(_env("LOCAL_THRESHOLD") or yget("local", "threshold", LocalSettings.threshold))),
        max_threads=max(1, int(_env("LOCAL_MAX_THREADS") or yget("local", "max_threads", LocalSettings.max_threads))),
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
        watch_messages=max(1, int(_env("WATCH_MESSAGES") or yget("watch", "watch_messages", WatchSettings.watch_messages))),
        graduation_normal_count=max(
            1,
            int(
                _env("GRADUATION_NORMAL_COUNT")
                or yget("watch", "graduation_normal_count", WatchSettings.graduation_normal_count)
            ),
        ),
        exclude_bot_messages=_as_bool(yget("watch", "exclude_bot_messages", True)),
        track_rejoins=_as_bool(yget("watch", "track_rejoins", True)),
        channel_ids=_ids_from(_env("WATCH_CHANNEL_IDS") or yget("watch", "channel_ids", "")),
        exclude_role_ids=_ids_from(_env("EXCLUDE_ROLE_IDS") or yget("watch", "exclude_role_ids", "")),
        guild_ids=_ids_from(_env("WATCH_GUILD_IDS") or yget("watch", "guild_ids", "")),
    )
    enforcement = str(
        _env("ENFORCEMENT") or yget("ban", "enforcement", BanSettings.enforcement)
    ).strip().lower()
    if enforcement not in ("timeout", "ban", "none"):
        enforcement = "timeout"
    ban = BanSettings(
        dry_run=_as_bool(_env("BAN_DRY_RUN"), _as_bool(yget("ban", "dry_run", BanSettings.dry_run))),
        ban_p_threshold=_clamp01(float(_env("BAN_P_THRESHOLD") or yget("ban", "ban_p_threshold", BanSettings.ban_p_threshold))),
        review_p_threshold=_clamp01(float(_env("REVIEW_P_THRESHOLD") or yget("ban", "review_p_threshold", BanSettings.review_p_threshold))),
        require_context_confirmation=_as_bool(
            yget("ban", "require_context_confirmation", BanSettings.require_context_confirmation)
        ),
        unban_command=str(yget("ban", "unban_command", BanSettings.unban_command)),
        untimeout_command=str(yget("ban", "untimeout_command", BanSettings.untimeout_command)),
        enforcement=enforcement,
        timeout_minutes=max(
            1,
            min(
                40320,
                int(_env("TIMEOUT_MINUTES") or yget("ban", "timeout_minutes", BanSettings.timeout_minutes)),
            ),
        ),
        unhealthy_threshold=_clamp01(
            float(_env("UNHEALTHY_THRESHOLD") or yget("ban", "unhealthy_threshold", BanSettings.unhealthy_threshold))
        ),
        unhealthy_auto_threshold=_clamp01(
            float(
                _env("UNHEALTHY_AUTO_THRESHOLD")
                or yget("ban", "unhealthy_auto_threshold", BanSettings.unhealthy_auto_threshold)
            )
        ),
    )
    alert_raw = _env("ALERT_CHANNEL_ID") or yget("alert", "channel_id", 0)
    try:
        alert_id = int(alert_raw) or None
    except (TypeError, ValueError):
        alert_id = None
    alert = AlertSettings(
        channel_id=alert_id,
        log_path=Path(str(yget("alert", "log_path", str(AlertSettings.log_path)))),
        include_excerpt=_as_bool(yget("alert", "include_excerpt", True)),
        excerpt_chars=max(20, int(yget("alert", "excerpt_chars", 120))),
        channel_map=_channel_map(
            _env("ALERT_CHANNEL_MAP") or yget("alert", "channel_map", {})
        ),
    )
    detection = DetectionSettings(
        categories=_categories(
            _env("DETECTION_CATEGORIES") or yget("detection", "categories", None)
        )
    )
    warning_mode = str(
        _env("WARNING_MODE") or yget("warning", "mode", WarningSettings.mode)
    ).strip().lower()
    if warning_mode not in ("immediate", "warn"):
        warning_mode = "warn"
    warning_delivery = str(
        _env("WARNING_DELIVERY") or yget("warning", "delivery", WarningSettings.delivery)
    ).strip().lower()
    if warning_delivery not in ("dm", "channel", "both"):
        warning_delivery = "dm"
    warning = WarningSettings(
        mode=warning_mode,
        delay_seconds=max(
            0,
            int(_env("WARNING_DELAY_SECONDS") or yget("warning", "delay_seconds", WarningSettings.delay_seconds)),
        ),
        delivery=warning_delivery,
        message=str(_env("WARNING_MESSAGE") or yget("warning", "message", DEFAULT_WARNING_MESSAGE)),
        ttl_seconds=max(
            0,
            int(_env("WARNING_TTL_SECONDS") or yget("warning", "ttl_seconds", WarningSettings.ttl_seconds)),
        ),
        fallback_channel=_as_bool(
            _env("WARNING_FALLBACK_CHANNEL"),
            _as_bool(yget("warning", "fallback_channel", WarningSettings.fallback_channel)),
        ),
    )
    runtime = RuntimeSettings(
        max_inflight=max(1, int(_env("MAX_INFLIGHT") or yget("runtime", "max_inflight", RuntimeSettings.max_inflight))),
        alert_cooldown_seconds=max(0, int(_env("ALERT_COOLDOWN_SECONDS") or yget("runtime", "alert_cooldown_seconds", RuntimeSettings.alert_cooldown_seconds))),
        pending_cooldown_seconds=max(0, int(_env("PENDING_COOLDOWN_SECONDS") or yget("runtime", "pending_cooldown_seconds", RuntimeSettings.pending_cooldown_seconds))),
        router_timeout_seconds=max(1.0, float(_env("ROUTER_TIMEOUT_SECONDS") or yget("runtime", "router_timeout_seconds", RuntimeSettings.router_timeout_seconds))),
    )

    return Settings(
        discord_token=(_env("DISCORD_TOKEN") or "").strip(),
        opencode_api_key=(_env("OPENCODE_API_KEY") or "").strip(),
        jev=jev,
        go=go,
        local=local,
        rules=rules,
        watch=watch,
        ban=ban,
        detection=detection,
        warning=warning,
        alert=alert,
        runtime=runtime,
    )
