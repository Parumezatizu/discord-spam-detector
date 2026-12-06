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
        enforcement = os.environ.get("ENFORCEMENT", "").strip() or current.get("ENFORCEMENT", "timeout")
        timeout_minutes = os.environ.get("TIMEOUT_MINUTES", "").strip() or current.get("TIMEOUT_MINUTES", "60")
        unhealthy_threshold = os.environ.get("UNHEALTHY_THRESHOLD", "").strip() or current.get("UNHEALTHY_THRESHOLD", "0.25")
        unhealthy_auto = os.environ.get("UNHEALTHY_AUTO_THRESHOLD", "").strip() or current.get("UNHEALTHY_AUTO_THRESHOLD", "0.90")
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
        if args.advanced:
            enforcement = _ask("自動処分 (timeout/ban/none)", current.get("ENFORCEMENT", "timeout"))
            timeout_minutes = _ask("タイムアウト分数", current.get("TIMEOUT_MINUTES", "60"))
            unhealthy_threshold = _ask("不健全として検知する確率", current.get("UNHEALTHY_THRESHOLD", "0.25"))
            unhealthy_auto = _ask("不健全で自動処分する確率", current.get("UNHEALTHY_AUTO_THRESHOLD", "0.90"))
            dry_run = "true" if _ask("Dry Run のままにする (y/n)", "y").lower().startswith("y") else "false"
        else:
            # 単純セットアップでは安全側の既定値を使う
            enforcement = current.get("ENFORCEMENT", "timeout")
            timeout_minutes = current.get("TIMEOUT_MINUTES", "60")
            unhealthy_threshold = current.get("UNHEALTHY_THRESHOLD", "0.25")
            unhealthy_auto = current.get("UNHEALTHY_AUTO_THRESHOLD", "0.90")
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
        timeout_minutes = "60"
    try:
        unhealthy_threshold = str(max(0.0, min(1.0, float(unhealthy_threshold))))
    except ValueError:
        unhealthy_threshold = "0.25"
    try:
        unhealthy_auto = str(max(0.0, min(1.0, float(unhealthy_auto))))
    except ValueError:
        unhealthy_auto = "0.90"

    updates["DISCORD_TOKEN"] = token
    updates["OPENCODE_API_KEY"] = api_key
    updates["ALERT_CHANNEL_ID"] = alert_channel
    updates["ALERT_CHANNEL_MAP"] = alert_map
    updates["WATCH_CHANNEL_IDS"] = watch_channels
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
    print(f"  自動処分: {enforcement} / タイムアウト: {timeout_minutes}分 / Dry Run: {dry_run}")
    print("次の手順:")
    print("  python -m spam_detector.cli selfcheck")
    print("  python -m spam_detector.cli run")
    return 0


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

    if not settings.opencode_api_key:
        # ローカルバックエンドのみで運用する場合は API 疎通確認をしない
        return 0

    async def _check() -> int:
        client = JevClient(
            settings.opencode_api_key,
            endpoint=settings.jev.endpoint,
            model=settings.jev.model,
            timeout_seconds=settings.jev.timeout_seconds,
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