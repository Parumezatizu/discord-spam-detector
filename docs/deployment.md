# デプロイ（systemd による常時稼働）

最終更新: 2026-12-06

## 前提

- Ubuntu 24.04 LTS 以上
- Python 3.11 以上
- BOT 用 Discord Application（Intents: Message Content / Server Members 有効）
- OpenCode Console APIキー（`jev-1.13-free` が有効化済み）

## 手順

### 1. ディレクトリ準備

```bash
sudo mkdir -p /opt/discord-spam-detector
sudo chown $USER:$USER /opt/discord-spam-detector
cd /opt/discord-spam-detector
git clone <repository-url> .
python3 -m venv .venv
.venv/bin/pip install -e .
# ローカルバックエンドを使う場合のみ:
# .venv/bin/pip install laya torch --index-url https://download.pytorch.org/whl/cpu
```

### 2. 環境変数設定

```bash
cp .env.example .env
chmod 600 .env
# .env を編集して DISCORD_TOKEN / OPENCODE_API_KEY を設定
```

### 3. systemd サービス作成

`/etc/systemd/system/discord-spam-detector.service`:

```ini
[Unit]
Description=Discord Spam Detector Bot (new-member monitoring)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=discordbot
WorkingDirectory=/opt/discord-spam-detector
EnvironmentFile=/opt/discord-spam-detector/.env
ExecStart=/opt/discord-spam-detector/.venv/bin/python -m spam_detector.cli run
Restart=on-failure
RestartSec=10
# リソース制限（任意）
MemoryMax=3G
CPUQuota=200%

[Install]
WantedBy=multi-user.target
```

専用ユーザーの作成:

```bash
sudo useradd -r -s /usr/sbin/nologin discordbot
sudo chown -R discordbot:discordbot /opt/discord-spam-detector
```

### 4. 起動確認

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now discord-spam-detector
sudo systemctl status discord-spam-detector
journalctl -u discord-spam-detector -f
```

## 運用メモ

- **再起動後も監視維持**: 状態は `data/state.db`（SQLite）に永続化される。サービス再起動で監視カウントは失われない
- **ログ**: `journalctl -u discord-spam-detector` と `data/detections.jsonl`
- **更新**: `git pull && .venv/bin/pip install -e . && sudo systemctl restart discord-spam-detector`
- **モデル更新**: Laya のモデルは `~/.cache/huggingface/` にキャッシュされる。再ダウンロードは自動
- **RAM 目安**: BOT本体のみ約80MB、ローカル推論込みで約2.5GB（MemoryMax=3G を推奨）

## トラブルシュート

| 症状 | 確認事項 |
|---|---|
| 起動しない | `.env` の権限600、トークンの有効性、Intents 有効化 |
| Jev が使えない | APIキー、Console で `jev-1.13-free` が有効か、無料枠枯渇（Local へ自動フォールバックする） |
| ローカルが遅い | `LOCAL_MAX_THREADS` を増やす、または Jev のみ運用にする |
| 通知が届かない | `ALERT_CHANNEL_ID`、BOT にチャンネルの送信権限があるか |