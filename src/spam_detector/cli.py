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
import sys
import time
from pathlib import Path

from .config import load_settings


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
    if not settings.opencode_api_key:
        problems.append("OPENCODE_API_KEY が未設定（.env を確認）")
    else:
        print("[OK] OPENCODE_API_KEY 設定済み")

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
    from .evaluate import run_evaluation

    settings = load_settings(yaml_path=args.config)
    report = asyncio.run(run_evaluation(settings, data_path=Path(args.data), limit=args.limit))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="spam-detector", description="Discord スパム検知 BOT（Jev 利用）")
    parser.add_argument("--config", default=None, help="設定 YAML のパス（任意。既定は config.yaml）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="BOT を起動")
    p_run.set_defaults(func=cmd_run)

    p_check = sub.add_parser("selfcheck", help="設定とAPI疎通を確認")
    p_check.set_defaults(func=cmd_selfcheck)

    p_eval = sub.add_parser("evaluate", help="テストデータで実測評価")
    p_eval.add_argument("--data", default="tests/data/messages.jsonl", help="評価データ JSONL")
    p_eval.add_argument("--limit", type=int, default=0, help="最大評価件数（0=全件）")
    p_eval.set_defaults(func=cmd_evaluate)

    args = parser.parse_args(argv)
    if args.command == "run" and args.config is None:
        default_cfg = Path("config.yaml")
        args.config = str(default_cfg) if default_cfg.exists() else None
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())