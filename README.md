# Discord 新規参加者スパム検知 BOT

OpenCode の判断特化モデル **Jev 1.13 Free**（SystemOne API）と、ローカル推論モデル **Laya multilingual** を組み合わせた、Discord 新規参加者向けの荒らし・スパム・詐欺・フィッシング検知 BOT です。

## 特徴

- **新規参加者特化**: サーバーへの新規参加者の最初の100メッセージのみを監視（設定で変更可能）。導入前の既存メンバーは監視対象外
- **再起動後も監視維持**: SQLite に状態を永続化。BOT 再起動後も監視カウントや graduation 状態を保持
- **退出・再参加対策**: 再参加を検出し、監視カウントをリセットして再監視（回避対策）
- **3段バックエンド**: Jev Free（無料）→ OpenCode Go（Jev 1.14、設定時・予算内のみ）→ ローカル Laya（無料・オフライン）
- **Circuit Breaker**: 連続失敗でバックエンドを一時的に隔離し、自動復帰
- **自動 BAN は Dry Run が既定**: 初期状態では検知と通知のみ。誤BAN防止のため複数回の確認と管理者レビューを挟む
- **プライバシー重視**: 外部 API にはメッセージ本文（サニタイズ済み）のみ送信。ユーザーID・サーバーIDはハッシュ化してローカル保存

## クイックスタート

### 1. 必要条件

- Python 3.11 以上
- Discord BOT トークン（[Developer Portal](https://discord.com/developers/applications)）
  - Intents: **Message Content** / **Server Members** を有効化
- OpenCode Console APIキー（[opencode.ai/console](https://opencode.ai/console)）
  - `jev-1.13-free` が有効化されていること（Console > Models > Decisions）

### 2. セットアップ

```bash
git clone <repository-url>
cd discord-spam-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# 秘密情報は .env に記入（Git管理外）
cp .env.example .env
chmod 600 .env
# .env を編集して DISCORD_TOKEN と OPENCODE_API_KEY を設定
```

### 3. 起動

```bash
# 設定とAPI疎通の確認
python -m spam_detector.cli selfcheck

# BOT 起動
python -m spam_detector.cli run
```

### 4. ローカルバックエンド（オプション）

Jev が利用できない環境でも動作するよう、ローカル推論（Laya multilingual）を同梱しています。

```bash
# 追加依存のインストール（約1.3GBのモデルを自動ダウンロード）
pip install laya torch --index-url https://download.pytorch.org/whl/cpu

# 初回起動時にモデルが自動取得される（~/.cache/huggingface/）
python -m spam_detector.cli run
```

CPU 専用環境でも動作します（GPU 不要）。必要スペックは [docs/specs.md](docs/specs.md) を参照してください。

## 運用モード

`config.yaml` または環境変数で設定します（[config.example.yaml](config.example.yaml) 参照）。

| モード | 説明 |
|---|---|
| `local.enabled=true, go.enabled=false` | **Local Only**: Jev を使わずローカルのみ（完全オフライン運用） |
| `go.enabled=false` | **Jev Only**（Free のみ）: Go を使わない |
| 既定 | **Auto**: Jev Free → Go（予算内）→ Local の優先順で自動選択 |

Circuit Breaker により、あるバックエンドが障害でも BOT は停止せず、次のバックエンドへ自動フォールバックします。全バックエンドが障害の場合は判定を保留（PENDING）し、管理者に通知します。無条件で正常扱いすることはありません。

## 監視仕様

- 新規参加者の最初の `WATCH_MESSAGES`（既定100）メッセージを監視
- `GRADUATION_NORMAL_COUNT`（既定100）件の正常判定で監視除外（graduation）
- 退出・再参加は `rejoin_count` を加算し、カウントをリセット（回避対策）
- 監視状態は `data/state.db`（SQLite）に永続化。再起動後も維持

## BAN 仕様

- **Dry Run が既定**（`BAN_DRY_RUN=true`）: 自動 BAN せず、管理者チャンネルへ通知のみ
- 自動 BAN を有効にするには、実測による精度検証後に `BAN_DRY_RUN=false` を設定
- BAN には確率閾値（`BAN_P_THRESHOLD`、既定0.90）と文脈確認の両方が必要
- 曖昧な判定は管理者確認（pending_review）へ回す
- 誤 BAN 時は `!unban <ユーザーID>`（管理者権限必要）で解除し、監視を再開

## セキュリティ

- 秘密情報は `.env` のみ（`.gitignore` で除外済み、権限600推奨）
- `.env.example` は秘密情報を含まない（Git管理対象）
- ログ・通知・例外出力にトークンや生IDを出さない
- 外部 API 送信内容はサニタイズ済みメッセージ本文のみ（メール・電話・メンションはマスク）
- 検知ログは `data/detections.jsonl`（Git管理外）

詳細は [docs/security.md](docs/security.md) を参照してください。

## テスト

```bash
# ユニットテスト（ダミー認証情報・架空データのみ）
python -m pytest tests/ -q

# 実APIテスト（OPENCODE_API_KEY が必要）
python -m pytest tests/test_backends_real.py tests/test_conversation_real.py -q -s

# 評価スクリプト（精度・レイテンシ・スループットの実測）
python -m spam_detector.cli evaluate --data tests/data/messages.jsonl
```

実測結果は [docs/evaluation.md](docs/evaluation.md) にまとめてあります。

## ドキュメント

- [docs/evaluation.md](docs/evaluation.md) — 実測評価レポート（精度・閾値根拠・バックエンド比較）
- [docs/specs.md](docs/specs.md) — 必要スペックと実測性能
- [docs/security.md](docs/security.md) — セキュリティ方針と GitHub 公開時のチェックリスト
- [docs/deployment.md](docs/deployment.md) — systemd による常時稼働設定

## ライセンス

MIT（[LICENSE](LICENSE) 参照）。ローカルモデル Laya multilingual は Apache-2.0 です。

## 謝辞

- [Jev](https://opencode.ai/docs/console/models) / [SystemOne API](https://docs.typesafe.ai/) — TypeSafe AI / OpenCode
- [Laya](https://huggingface.co/convaiinnovations/laya-multilingual) — Embedding Space（Apache-2.0）
- [discord.py](https://discordpy.readthedocs.io/) — Discord API ライブラリ