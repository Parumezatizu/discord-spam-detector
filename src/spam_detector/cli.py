"""CLI エントリポイント。

サブコマンド:
- run        : BOT を起動（本番運用）
- selfcheck  : 設定・認証情報の存在確認と Jev API の疎通テスト（秘密情報は出力しない）
- evaluate   : テストデータで検知精度を実測し、レポートを出力

使い方:
    python -m spam_detector.cli run
    python -m spam_detector.cli selfcheck
    python -m spam_detector.cli evaluate [--limit N]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path

from .config import load_settings


def _read_env_values(path: Path) -> dict[str, str]:
    try:
        from dotenv import dotenv_values
    except ImportError:  # pragma: no cover
        return {}
    if not path.exists():
        return {}
    return {k: v for k, v in dotenv_values(path).items() if v is not None}


def _dotenv_quote(value: str) -> str:
    if any(ch in value for ch in ' \t#"\''):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return value


def _write_env_values(path: Path, updates: dict[str, str]) -> None:
    """既存のコメントと未知のキーを残しつつ、指定キーだけ更新する。"""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    seen: set[str] = set()
    pattern = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=")
    for i, line in enumerate(lines):
        match = pattern.match(line)
        if not match:
            continue
        key = match.group(1)
        if key in updates:
            value = updates[key].replace("\n", " ").replace("\r", " ")
            lines[i] = f"{key}={_dotenv_quote(value)}"
            seen.add(key)
    for key, value in updates.items():
        if key not in seen:
            lines.append(f"{key}={_dotenv_quote(value.replace(chr(10), ' ').replace(chr(13), ' '))}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")
    os.replace(tmp, path)
    path.chmod(0o600)


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        value = input(f"{prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\n中断しました。", file=sys.stderr)
        raise SystemExit(1)
    return value or default


def _ask_secret(prompt: str) -> str:
    import getpass

    try:
        return getpass.getpass(f"{prompt}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\n中断しました。", file=sys.stderr)
        raise SystemExit(1)


def cmd_setup(args: argparse.Namespace) -> int:
    """対話形式で .env を作成・更新する（秘密情報は画面に出さない）。"""
    env_path = Path(args.env_file)
    current = _read_env_values(env_path)
    updates: dict[str, str] = {}

    if args.non_interactive:
        token = os.environ.get("DISCORD_TOKEN", "").strip() or current.get("DISCORD_TOKEN", "")
        api_key = os.environ.get("OPENCODE_API_KEY", "").strip() or current.get("OPENCODE_API_KEY", "")
        alert_channel = os.environ.get("ALERT_CHANNEL_ID", "").strip() or current.get("ALERT_CHANNEL_ID", "")
        alert_map = os.environ.get("ALERT_CHANNEL_MAP", "").strip() or current.get("ALERT_CHANNEL_MAP", "")
        watch_channels = os.environ.get("WATCH_CHANNEL_IDS", "").strip() or current.get("WATCH_CHANNEL_IDS", "")
        watch_messages = os.environ.get("WATCH_MESSAGES", "").strip() or current.get("WATCH_MESSAGES", "100")
        graduation_count = os.environ.get("GRADUATION_NORMAL_COUNT", "").strip() or current.get("GRADUATION_NORMAL_COUNT", "100")
        categories = os.environ.get("DETECTION_CATEGORIES", "").strip() or current.get("DETECTION_CATEGORIES", "spam,sensitive,abuse")
        warning_mode = os.environ.get("WARNING_MODE", "").strip() or current.get("WARNING_MODE", "warn")
        warning_delay = os.environ.get("WARNING_DELAY_SECONDS", "").strip() or current.get("WARNING_DELAY_SECONDS", "180")
        warning_delivery = os.environ.get("WARNING_DELIVERY", "").strip() or current.get("WARNING_DELIVERY", "dm")
        enforcement = os.environ.get("ENFORCEMENT", "").strip() or current.get("ENFORCEMENT", "timeout")
        timeout_minutes = os.environ.get("TIMEOUT_MINUTES", "").strip() or current.get("TIMEOUT_MINUTES", "720")
        unhealthy_threshold = os.environ.get("UNHEALTHY_THRESHOLD", "").strip() or current.get("UNHEALTHY_THRESHOLD", "0.25")
        unhealthy_auto = os.environ.get("UNHEALTHY_AUTO_THRESHOLD", "").strip() or current.get("UNHEALTHY_AUTO_THRESHOLD", "0.25")
        dry_run = os.environ.get("BAN_DRY_RUN", "").strip() or current.get("BAN_DRY_RUN", "true")
    else:
        print("スパム検知BOT のセットアップを開始します。秘密情報は入力時に表示されません。")
        token = _ask_secret("Discord BOT トークン（必須）") or current.get("DISCORD_TOKEN", "")
        api_key = _ask_secret("OpenCode APIキー（空 = ローカルのみ）") or current.get("OPENCODE_API_KEY", "")
        alert_channel = _ask("警告チャンネルID（空 = ログのみ）", current.get("ALERT_CHANNEL_ID", ""))
        alert_map = _ask(
            "チャンネル別の警告先（監視ID:警告ID,... / 空 = 全体設定）",
            current.get("ALERT_CHANNEL_MAP", ""),
        )
        watch_channels = _ask(
            "監視チャンネルID（カンマ区切り / 空 = 全チャンネル）",
            current.get("WATCH_CHANNEL_IDS", ""),
        )
        categories = _ask(
            "判定カテゴリ（spam,sensitive,abuse / カンマ区切り / none）",
            current.get("DETECTION_CATEGORIES", "spam,sensitive,abuse"),
        )
        watch_messages = _ask(
            "参加後に監視するメッセージ数",
            current.get("WATCH_MESSAGES", "100"),
        )
        graduation_count = _ask(
            "正常判定で監視除外する件数",
            current.get("GRADUATION_NORMAL_COUNT", "100"),
        )
        if args.advanced:
            enforcement = _ask("自動処分 (timeout/ban/none)", current.get("ENFORCEMENT", "timeout"))
            timeout_minutes = _ask("タイムアウト分数", current.get("TIMEOUT_MINUTES", "720"))
            unhealthy_threshold = _ask("不健全として検知する確率", current.get("UNHEALTHY_THRESHOLD", "0.25"))
            unhealthy_auto = _ask("不健全で自動処分する確率", current.get("UNHEALTHY_AUTO_THRESHOLD", "0.25"))
            warning_mode = _ask("処分前の警告 (warn/immediate)", current.get("WARNING_MODE", "warn"))
            warning_delay = _ask("警告後の待機秒数", current.get("WARNING_DELAY_SECONDS", "180"))
            warning_delivery = _ask("警告の送信先 (dm/channel/both)", current.get("WARNING_DELIVERY", "dm"))
            dry_run = "true" if _ask("Dry Run のままにする (y/n)", "y").lower().startswith("y") else "false"
        else:
            # 単純セットアップでは安全側の既定値を使う
            enforcement = current.get("ENFORCEMENT", "timeout")
            timeout_minutes = current.get("TIMEOUT_MINUTES", "720")
            unhealthy_threshold = current.get("UNHEALTHY_THRESHOLD", "0.25")
            unhealthy_auto = current.get("UNHEALTHY_AUTO_THRESHOLD", "0.25")
            warning_mode = current.get("WARNING_MODE", "warn")
            warning_delay = current.get("WARNING_DELAY_SECONDS", "180")
            warning_delivery = current.get("WARNING_DELIVERY", "dm")
            dry_run = current.get("BAN_DRY_RUN", "true")

    if not token:
        print("[NG] DISCORD_TOKEN がありません。", file=sys.stderr)
        return 1
    if not api_key:
        try:
            from .backends import LocalBackend
            local_ok = LocalBackend.available()
        except Exception:
            local_ok = False
        if not local_ok:
            print("[警告] OpenCode APIキーも laya もありません。判定バックエンドが 0 件になります。", file=sys.stderr)

    enforcement = enforcement if enforcement in ("timeout", "ban", "none") else "timeout"
    try:
        timeout_minutes = str(max(1, min(40320, int(timeout_minutes))))
    except ValueError:
        timeout_minutes = "720"
    try:
        watch_messages = str(max(1, int(watch_messages)))
    except ValueError:
        watch_messages = "100"
    try:
        graduation_count = str(max(1, int(graduation_count)))
    except ValueError:
        graduation_count = "100"
    try:
        warning_delay = str(max(0, int(warning_delay)))
    except ValueError:
        warning_delay = "180"
    warning_mode = warning_mode if warning_mode in ("warn", "immediate") else "warn"
    warning_delivery = warning_delivery if warning_delivery in ("dm", "channel", "both") else "dm"
    try:
        unhealthy_threshold = str(max(0.0, min(1.0, float(unhealthy_threshold))))
    except ValueError:
        unhealthy_threshold = "0.25"
    try:
        unhealthy_auto = str(max(0.0, min(1.0, float(unhealthy_auto))))
    except ValueError:
        unhealthy_auto = "0.25"
    from .config import VALID_DETECTION_CATEGORIES

    cat_parts = [c.strip().lower() for c in str(categories).split(",") if c.strip()]
    if "none" in cat_parts or "off" in cat_parts or "disabled" in cat_parts:
        categories = "none"
    else:
        selected_cats = [c for c in VALID_DETECTION_CATEGORIES if c in set(cat_parts)]
        categories = ",".join(selected_cats) if selected_cats else "spam,sensitive,abuse"

    updates["DISCORD_TOKEN"] = token
    updates["OPENCODE_API_KEY"] = api_key
    updates["ALERT_CHANNEL_ID"] = alert_channel
    updates["ALERT_CHANNEL_MAP"] = alert_map
    updates["WATCH_CHANNEL_IDS"] = watch_channels
    updates["WATCH_MESSAGES"] = watch_messages
    updates["GRADUATION_NORMAL_COUNT"] = graduation_count
    updates["DETECTION_CATEGORIES"] = categories
    updates["WARNING_MODE"] = warning_mode
    updates["WARNING_DELAY_SECONDS"] = warning_delay
    updates["WARNING_DELIVERY"] = warning_delivery
    updates["ENFORCEMENT"] = enforcement
    updates["TIMEOUT_MINUTES"] = timeout_minutes
    updates["UNHEALTHY_THRESHOLD"] = unhealthy_threshold
    updates["UNHEALTHY_AUTO_THRESHOLD"] = unhealthy_auto
    updates["BAN_DRY_RUN"] = dry_run

    try:
        _write_env_values(env_path, updates)
    except OSError as exc:
        print(f"[NG] .env の書き込みに失敗しました: {type(exc).__name__}", file=sys.stderr)
        return 1

    print(f"[OK] {env_path} を更新しました（権限600）。値は表示しません。")
    print(
        f"  判定カテゴリ: {categories} / 監視: {watch_messages}件 / "
        f"警告: {warning_mode} {warning_delay}秒 ({warning_delivery}) / "
        f"自動処分: {enforcement} / タイムアウト: {timeout_minutes}分 / Dry Run: {dry_run}"
    )
    print("次の手順:")
    print("  python -m spam_detector.cli selfcheck")
    print("  python -m spam_detector.cli run")
    return 0


_PUBLIC_CONFIG_KEYS = {
    "DETECTION_CATEGORIES": lambda s: list(s.detection.categories),
    "DETECTION_THRESHOLD": lambda s: s.jev.threshold,
    "CONVERSATION_THRESHOLD": lambda s: s.jev.conversation_threshold,
    "JEV_USER_AGENT": lambda s: s.jev.user_agent,
    "LOCAL_ENABLED": lambda s: s.local.enabled,
    "LOCAL_THRESHOLD": lambda s: s.local.threshold,
    "LOCAL_MAX_THREADS": lambda s: s.local.max_threads,
    "GO_ENABLED": lambda s: s.go.enabled,
    "GO_BUDGET_USD": lambda s: s.go.budget_usd,
    "ENFORCEMENT": lambda s: s.ban.enforcement,
    "TIMEOUT_MINUTES": lambda s: s.ban.timeout_minutes,
    "UNHEALTHY_THRESHOLD": lambda s: s.ban.unhealthy_threshold,
    "UNHEALTHY_AUTO_THRESHOLD": lambda s: s.ban.unhealthy_auto_threshold,
    "BAN_DRY_RUN": lambda s: s.ban.dry_run,
    "BAN_P_THRESHOLD": lambda s: s.ban.ban_p_threshold,
    "REVIEW_P_THRESHOLD": lambda s: s.ban.review_p_threshold,
    "WATCH_MESSAGES": lambda s: s.watch.watch_messages,
    "GRADUATION_NORMAL_COUNT": lambda s: s.watch.graduation_normal_count,
    "WARNING_MODE": lambda s: s.warning.mode,
    "WARNING_DELAY_SECONDS": lambda s: s.warning.delay_seconds,
    "WARNING_DELIVERY": lambda s: s.warning.delivery,
    "WARNING_TTL_SECONDS": lambda s: s.warning.ttl_seconds,
    "WARNING_MESSAGE": lambda s: s.warning.message,
    "WARNING_FALLBACK_CHANNEL": lambda s: s.warning.fallback_channel,
    "WATCH_CHANNEL_IDS": lambda s: list(s.watch.channel_ids),
    "EXCLUDE_ROLE_IDS": lambda s: list(s.watch.exclude_role_ids),
    "WATCH_GUILD_IDS": lambda s: list(s.watch.guild_ids),
    "ALERT_CHANNEL_ID": lambda s: s.alert.channel_id,
    "ALERT_CHANNEL_MAP": lambda s: {str(k): v for k, v in s.alert.channel_map.items()},
    "MAX_INFLIGHT": lambda s: s.runtime.max_inflight,
    "ALERT_COOLDOWN_SECONDS": lambda s: s.runtime.alert_cooldown_seconds,
    "PENDING_COOLDOWN_SECONDS": lambda s: s.runtime.pending_cooldown_seconds,
    "ROUTER_TIMEOUT_SECONDS": lambda s: s.runtime.router_timeout_seconds,
}

_SECRET_CONFIG_KEYS = {"DISCORD_TOKEN", "OPENCODE_API_KEY", "HASH_SALT"}


def cmd_config(args: argparse.Namespace) -> int:
    """有効設定の表示・取得・変更（秘密情報は表示しない）。"""
    env_path = Path(args.env_file)
    if args.action == "show":
        s = load_settings(env_file=str(env_path), yaml_path=getattr(args, "config", None))
        data = {k: fn(s) for k, fn in _PUBLIC_CONFIG_KEYS.items()}
        data["DISCORD_TOKEN_SET"] = bool(s.discord_token)
        data["OPENCODE_API_KEY_SET"] = bool(s.opencode_api_key)
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
        return 0

    if not args.key:
        print("[NG] key を指定してください。", file=sys.stderr)
        return 1
    key = args.key.upper()
    if key in _SECRET_CONFIG_KEYS:
        print("[NG] 秘密情報は setup で設定してください。", file=sys.stderr)
        return 1
    if key not in _PUBLIC_CONFIG_KEYS:
        print(f"[NG] 変更できないキーです: {key}", file=sys.stderr)
        print("利用可能: " + ", ".join(sorted(_PUBLIC_CONFIG_KEYS)), file=sys.stderr)
        return 1

    if args.action == "get":
        s = load_settings(env_file=str(env_path), yaml_path=getattr(args, "config", None))
        print(json.dumps(_PUBLIC_CONFIG_KEYS[key](s), ensure_ascii=False, default=str))
        return 0

    if args.action == "set":
        if args.value is None:
            print("[NG] value を指定してください。", file=sys.stderr)
            return 1
        if key == "DETECTION_CATEGORIES":
            parts = [p.strip().lower() for p in args.value.split(",") if p.strip()]
            valid = {"spam", "sensitive", "abuse", "none", "off", "disabled"}
            if not parts or any(p not in valid for p in parts):
                print("[NG] DETECTION_CATEGORIES は spam,sensitive,abuse または none です。", file=sys.stderr)
                return 1
        if key == "ENFORCEMENT" and args.value.lower() not in ("timeout", "ban", "none"):
            print("[NG] ENFORCEMENT は timeout / ban / none です。", file=sys.stderr)
            return 1
        if key == "WARNING_MODE" and args.value.lower() not in ("warn", "immediate"):
            print("[NG] WARNING_MODE は warn / immediate です。", file=sys.stderr)
            return 1
        if key == "WARNING_DELIVERY" and args.value.lower() not in ("dm", "channel", "both"):
            print("[NG] WARNING_DELIVERY は dm / channel / both です。", file=sys.stderr)
            return 1
        old = _read_env_values(env_path).get(key)
        try:
            _write_env_values(env_path, {key: args.value})
            load_settings(env_file=str(env_path), yaml_path=getattr(args, "config", None))
        except Exception as exc:
            if old is None:
                # 失敗時は追加した行を消せないため、空値に戻す
                try:
                    _write_env_values(env_path, {key: ""})
                except Exception:
                    pass
            else:
                try:
                    _write_env_values(env_path, {key: old})
                except Exception:
                    pass
            print(f"[NG] 設定値を反映できませんでした: {type(exc).__name__}", file=sys.stderr)
            return 1
        print(f"[OK] {key}={args.value} を {env_path} に保存しました（権限600）")
        return 0

    print("[NG] 不明な操作です。", file=sys.stderr)
    return 1


def cmd_run(args: argparse.Namespace) -> int:
    from .bot import run_bot

    settings = load_settings(yaml_path=args.config)
    run_bot(settings)
    return 0


def cmd_selfcheck(args: argparse.Namespace) -> int:
    """設定とAPI疎通を確認する。秘密情報は一切出力しない。"""
    from .jev import JevClient

    settings = load_settings(yaml_path=args.config)
    problems: list[str] = []

    if not settings.discord_token:
        problems.append("DISCORD_TOKEN が未設定（.env を確認）")
    else:
        print("[OK] DISCORD_TOKEN 設定済み")
    if settings.opencode_api_key:
        print("[OK] OPENCODE_API_KEY 設定済み")
    else:
        from .backends import LocalBackend
        if settings.local.enabled and LocalBackend.available():
            print("[OK] OPENCODE_API_KEY 未設定のためローカルバックエンドを使用")
        else:
            problems.append(
                "判定バックエンドがありません（OPENCODE_API_KEY を設定するか、laya をインストールしてください）"
            )

    env_path = Path(".env")
    if env_path.exists():
        mode = env_path.stat().st_mode & 0o777
        if mode != 0o600:
            problems.append(f".env の権限が {oct(mode)} です（chmod 600 を推奨）")
        else:
            print("[OK] .env 権限 600")

    if problems:
        for p in problems:
            print(f"[NG] {p}", file=sys.stderr)
        return 1

    if not settings.detection.categories:
        print("[OK] DETECTION_CATEGORIES=none（モデル判定なし・ルールのみ）")
        return 0
    if not settings.opencode_api_key:
        # ローカルバックエンドのみで運用する場合は API 疎通確認をしない
        return 0

    async def _check() -> int:
        client = JevClient(
            settings.opencode_api_key,
            endpoint=settings.jev.endpoint,
            model=settings.jev.model,
            timeout_seconds=settings.jev.timeout_seconds,
            categories=settings.detection.categories,
        )
        try:
            result = await client.classify("これは接続確認用のテストメッセージです。")
            if result.ok:
                print(f"[OK] Jev API 疎通確認: category={result.category} "
                      f"latency={result.latency_ms}ms tokens_in={result.input_tokens} cost={result.cost}")
                return 0
            print(f"[NG] Jev API 呼び出し失敗: {result.error}", file=sys.stderr)
            return 1
        finally:
            await client.close()

    return asyncio.run(_check())


def cmd_evaluate(args: argparse.Namespace) -> int:
    """テストデータで実測評価を行う（docs/evaluation.md のスクリプト）。"""
    from .evaluate import run_evaluation, run_local_evaluation

    settings = load_settings(yaml_path=args.config)
    reports = {}
    try:
        if args.backend in ("jev", "both"):
            if not settings.opencode_api_key:
                print("[NG] OPENCODE_API_KEY が未設定のため Jev 評価を実行できません", file=sys.stderr)
                return 1
            reports["jev"] = asyncio.run(
                run_evaluation(
                    settings,
                    data_path=Path(args.data),
                    limit=args.limit,
                    concurrency_levels=tuple(args.parallel) if args.parallel else (),
                    include_conversation=args.include_conversation,
                    split=args.split,
                )
            )
        if args.backend in ("local", "both"):
            reports["local"] = asyncio.run(
                run_local_evaluation(
                    settings,
                    data_path=Path(args.data),
                    limit=args.limit,
                    include_conversation=args.include_conversation,
                    split=args.split,
                )
            )
    except (RuntimeError, ValueError) as exc:
        print(f"[NG] 評価に失敗しました: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(reports, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spam-detector", description="Discord スパム検知 BOT（Jev 利用）")
    parser.add_argument("--config", default=None, help="設定 YAML のパス（任意。既定は config.yaml）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="BOT を起動")
    p_run.set_defaults(func=cmd_run)

    p_setup = sub.add_parser("setup", help=".env を対話形式で作成・更新")
    p_setup.add_argument("--env-file", default=".env", help="更新する .env（既定: .env）")
    p_setup.add_argument("--advanced", action="store_true", help="チャンネル別警告先や処分方法も設定")
    p_setup.add_argument("--non-interactive", action="store_true", help="環境変数から設定（プロンプトなし）")
    p_setup.set_defaults(func=cmd_setup)

    p_cfg = sub.add_parser("config", help="有効設定の表示・取得・変更")
    p_cfg.add_argument("action", choices=("show", "get", "set"))
    p_cfg.add_argument("key", nargs="?", help="設定キー（get/set）")
    p_cfg.add_argument("value", nargs="?", help="設定値（set）")
    p_cfg.add_argument("--env-file", default=".env", help="対象の .env（既定: .env）")
    p_cfg.set_defaults(func=cmd_config)

    p_check = sub.add_parser("selfcheck", help="設定とAPI疎通を確認")
    p_check.set_defaults(func=cmd_selfcheck)

    p_eval = sub.add_parser("evaluate", help="テストデータで実測評価")
    p_eval.add_argument("--data", default="tests/data/messages.jsonl", help="評価データ JSONL")
    p_eval.add_argument("--limit", type=int, default=0, help="最大評価件数（0=全件）")
    p_eval.add_argument("--backend", choices=("jev", "local", "both"), default="jev", help="評価するバックエンド")
    p_eval.add_argument("--split", choices=("tune", "test"), default=None, help="データ分割（未指定=全件）")
    p_eval.add_argument("--include-conversation", action="store_true", help="会話ケース（cv）も単発として評価")
    p_eval.add_argument("--parallel", type=int, nargs="*", default=None, help="並列スループット測定の同時実行数（追加API消費あり）")
    p_eval.set_defaults(func=cmd_evaluate)

    args = parser.parse_args(argv)
    if args.command == "run" and args.config is None:
        default_cfg = Path("config.yaml")
        args.config = str(default_cfg) if default_cfg.exists() else None
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())