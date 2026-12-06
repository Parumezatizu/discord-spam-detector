# デプロイ（systemd による常時稼働）

最終更新: 2026-12-06（監査時更新）

## 前提

- Ubuntu 24.04 LTS 以上
- Python 3.11 以上
- BOT 用 Discord Application（Intents: Message Content / Server Members 有効）
- OpenCode Console APIキー（`jev-1.13-free` が有効化済み）
- タイムアウト処分を使う場合（既定）、BOT に `Moderate Members` 権限を付与
- BAN 処分を使う場合のみ、BOT に `Ban Members` 権限を付与

## 手順

### 1. ディレクトリ準備

```bash
sudo mkdir -p /opt/discord-spam-detector
sudo chown $USER:$USER /opt/discord-spam-detector
cd /opt/discord-spam-detector
git clone <repository-url> .
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
# ローカルバックエンドを使う場合のみ:
# .venv/bin/pip install -e ".[local]" --extra-index-url https://download.pytorch.org/whl/cpu
```

### 2. 環境変数設定

```bash
# 対話セットアップ（.env を自動作成・権限600。秘密情報は表示されない）
.venv/bin/python -m spam_detector.cli setup

# 処分方法・タイムアウト分数・不健全閾値・Dry Run まで設定する場合
.venv/bin/python -m spam_detector.cli setup --advanced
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
Group=discordbot
WorkingDirectory=/opt/discord-spam-detector
EnvironmentFile=/opt/discord-spam-detector/.env
Environment=HF_HOME=/opt/discord-spam-detector/.cache/huggingface
ExecStart=/opt/discord-spam-detector/.venv/bin/python -m spam_detector.cli run
Restart=on-failure
RestartSec=10
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
# ローカル推論（Laya）を使う場合は 4G 程度を推奨
MemoryMax=4G
CPUQuota=400%

[Install]
WantedBy=multi-user.target
```

専用ユーザーの作成:

```bash
sudo useradd -r -m -d /opt/discord-spam-detector/.home -s /usr/sbin/nologin discordbot
sudo mkdir -p /opt/discord-spam-detector/.cache/huggingface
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
- **ハッシュソルト**: `data/.hash_salt` が初回生成される。**バックアップ対象**に含める。失うと既存の監視状態を復元できない。旧バージョンから更新する場合は `HASH_SALT=discord-spam-detector` を設定して既存ハッシュを維持する
- **ログ**: `journalctl -u discord-spam-detector` と `data/detections.jsonl`
- **更新**: `git pull && .venv/bin/pip install -e ".[dev]" && sudo systemctl restart discord-spam-detector`
- **モデル更新**: Laya のモデルは `HF_HOME` 配下にキャッシュされる。再ダウンロードは自動
- **RAM 目安**: BOT本体のみ約45MB（アイドル実測）、ローカル推論込みで約2.7GB（`MemoryMax=4G` を推奨）
- **Go を使う場合**: Console の **Extra Usage を無効**にし、`GO_ENABLED=true` と `GO_BUDGET_USD` を設定する。BOT は利用枠が取得できない場合 Go を使わない（fail-closed）
- **Jev Free の可用性**: 期間限定提供であり、公式には OpenCode 外からの無料対話モデル利用が制限されている。403 が続く場合は Go かローカルへ切り替える
- **警告ステージ**: `WARNING_MODE=warn`（既定）なら、初回検知で警告 → `WARNING_DELAY_SECONDS` 待機 → 再検知でタイムアウト。`immediate` で即時処分
- **監視件数**: `WATCH_MESSAGES`（既定100）、`GRADUATION_NORMAL_COUNT`（既定100）で変更可能
- **自動処分**: 既定は Dry Run（`BAN_DRY_RUN=true`）。`false` にしても、Jev の高確率 + 文脈確認が揃わなければ処分しない。ローカル単独では処分しない
- **処分方法**: `ENFORCEMENT=timeout`（既定、`TIMEOUT_MINUTES` 分の投稿禁止）/ `ban` / `none`
- **タイムアウト解除**: 管理者が `!untimeout <ユーザーID>`（`Moderate Members` または `Administrator`）
- **誤 BAN 解除**: 管理者が `!unban <ユーザーID>` を実行すると、Discord の BAN を解除し、監視を再開する。Discord の UI で解除しただけでは BOT の監視状態（banned）が残るため、必ず `!unban` を使う
- **警告先の対応**: `ALERT_CHANNEL_ID` が全体の既定。`ALERT_CHANNEL_MAP=監視ID:警告ID,...` でチャンネル別に指定できる。スレッドは親チャンネルIDで照合する

## トラブルシュート

| 症状 | 確認事項 |
|---|---|
| 起動しない | `.env` の権限600、トークンの有効性、Intents 有効化 |
| `!unban` が効かない | 実行者に `Ban Members` または `Administrator` があるか、BOT に `Ban Members` があるか |
| `!untimeout` が効かない | 実行者に `Moderate Members` または `Administrator` があるか、BOT に `Moderate Members` があるか |
| Jev が使えない | APIキー、Console で `jev-1.13-free` が有効か、無料枠枯渇、403（公式制限）。Local へ自動フォールバックする |
| ローカルが遅い | `LOCAL_MAX_THREADS` を増やす、または Jev のみ運用にする。モデルロードは起動時に warmup される |
| ローカルが動かない | `laya` / `torch` が入っているか。未導入なら起動ログに警告が出る |
| 通知が届かない | `ALERT_CHANNEL_ID` / `ALERT_CHANNEL_MAP`、BOT にチャンネルの送信権限があるか |
| メモリ不足 | `MemoryMax` を増やす。ローカル推論は約2.7GB を使う |
| 監視対象が多すぎる | `WATCH_CHANNEL_IDS` / `EXCLUDE_ROLE_IDS` / `WATCH_GUILD_IDS` で限定する |
