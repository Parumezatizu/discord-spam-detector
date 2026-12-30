# Discord 新規参加者スパム検知 BOT

OpenCode の判断特化モデル **Jev 1.13 Free**（SystemOne API）と、ローカル推論モデル **Laya multilingual** を組み合わせた、Discord 新規参加者向けの荒らし・スパム・詐欺・フィッシング検知 BOT です。

> **重要（2026-12 時点）**: Jev 1.13 Free は期間限定提供です。公式ドキュメントは
> 「無料枠の対話モデルは OpenCode 内からのみ利用可能で、他のクライアントは API キーが
> あっても HTTP 403 になる」としています。判断モデル（Jev）は現時点では直接呼び出せますが、
> 無保証です。本 BOT は 403 をブラウザ偽装 UA で回避しません。長期的な運用では
> OpenCode Go（有料）またはローカルバックエンドを併用してください。

## 特徴

- **新規参加者特化**: サーバーへの新規参加者の最初の100メッセージのみを監視（設定で変更可能）。導入前の既存メンバーは監視対象外
- **再起動後も監視維持**: SQLite に状態を永続化。BOT 再起動後も監視カウントや graduation 状態を保持
- **退出・再参加対策**: 再参加を検出し、監視カウントをリセットして再監視（回避対策）
- **3段バックエンド**: Jev Free（無料・期間限定）→ OpenCode Go（Jev 1.14、設定時・予算内のみ）→ ローカル Laya（無料・オフライン）
- **Circuit Breaker**: 連続失敗でバックエンドを一時的に隔離し、半開きでは1回だけ試行して自動復帰
- **自動処分は Dry Run が既定**: 初期状態では検知と通知のみ。処分方法は **タイムアウト（既定）** または BAN を選べる
- **タイムアウト方式**: Discord の投稿禁止（既定720分＝12時間）を使う。BAN より影響を小さくでき、誤検知時の復旧も容易
- **判定カテゴリを選択可能**: `spam`（スパム・詐欺・フィッシング）/ `sensitive`（性的・暴力・ヘイト等）/ `abuse`（暴言・侮辱）を個別または複数選択
- **不健全表現を独立判定**: 性的・猥褻・暴言・侮辱・脅迫・冷笑・見下し・煽り・ヘイト・暴力・自傷助長・未成年不適切・位置情報晒しを、スパム4分類とは別の質問で判定
- **自動処分は Jev の高確率判定と会話文脈の確認が揃った場合だけ**。ローカル単独では処分しない
- **チャンネル別の警告先**: `ALERT_CHANNEL_MAP` で監視チャンネルIDごとに警告チャンネルIDを指定可能
- **プライバシー重視**: 外部 API にはメッセージ本文（サニタイズ済み）のみ送信。ユーザーID・サーバーIDはインストール固有のソルトでハッシュ化してローカル保存

## クイックスタート

### 1. 必要条件

- Python 3.11 以上
- Discord BOT トークン（[Developer Portal](https://discord.com/developers/applications)）
  - Intents: **Message Content** / **Server Members** を有効化
  - BOT 権限: メッセージ閲覧、メンバー閲覧、チャンネル送信（通知用）
    - タイムアウト処分を使う場合: **Moderate Members**
    - BAN 処分を使う場合: **Ban Members**
- OpenCode Console APIキー（[opencode.ai/console](https://opencode.ai/console)）
  - `jev-1.13-free` が有効化されていること（Console > Models > Decisions）

### 2. セットアップ

```bash
git clone <repository-url>
cd discord-spam-detector
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 対話セットアップ（.env を自動作成・権限600。秘密情報は入力時に非表示）
python -m spam_detector.cli setup

# より細かく設定する場合（警告ステージ・監視件数・処分方法・しきい値など）
python -m spam_detector.cli setup --advanced

# 既存の .env を手で編集する場合
# cp .env.example .env && chmod 600 .env
```

### 3. 起動

```bash
# 設定とAPI疎通の確認
python -m spam_detector.cli selfcheck

# BOT 起動
python -m spam_detector.cli run
```

### 4. ローカルバックエンド（オプション）

Jev が利用できない環境でも動作するよう、ローカル推論（Laya multilingual）を利用できます。

```bash
# 追加依存のインストール（torch は CPU 版を推奨）
pip install -e ".[local]" --extra-index-url https://download.pytorch.org/whl/cpu

# 初回起動時にモデルが自動取得される（~/.cache/huggingface/）
python -m spam_detector.cli run
```

`laya` が未インストールの場合、`local.enabled=true` でもバックエンド登録時に自動で除外されます（警告ログのみ）。CPU 専用環境でも動作します（GPU 不要）。必要スペックは [docs/specs.md](docs/specs.md) を参照してください。

## 設定変更

対話セットアップ:

```bash
python -m spam_detector.cli setup
python -m spam_detector.cli setup --advanced
```

個別の設定変更（秘密情報は表示されません）:

```bash
# 現在の有効設定を表示
python -m spam_detector.cli config show

# タイムアウトを12時間に変更
python -m spam_detector.cli config set TIMEOUT_MINUTES 720

# 監視するメッセージ数を変更
python -m spam_detector.cli config set WATCH_MESSAGES 100

# 正常判定で監視終了する件数
python -m spam_detector.cli config set GRADUATION_NORMAL_COUNT 100

# 警告 → 3分待機 → 再検知でタイムアウト
python -m spam_detector.cli config set WARNING_MODE warn
python -m spam_detector.cli config set WARNING_DELAY_SECONDS 180

# 判定カテゴリを sensitive と abuse だけにする
python -m spam_detector.cli config set DETECTION_CATEGORIES sensitive,abuse

# 値を確認
python -m spam_detector.cli config get DETECTION_CATEGORIES
```

判定カテゴリ:

| 値 | 内容 |
|---|---|
| `spam` | スパム・詐欺・フィッシングの4分類 |
| `sensitive` | 性的・暴力・グロ・自殺助長・差別・ヘイト・個人情報晒し |
| `abuse` | 暴言・侮辱・脅迫・排泄物卑語 |
| `none` | モデル判定をしない（ルールのみ） |

既定は `spam,sensitive,abuse`（全部）です。複数指定できます。

## 運用モード

`config.yaml` または環境変数で設定します（[config.example.yaml](config.example.yaml) 参照）。

| モード | 説明 |
|---|---|
| `local.enabled=true, go.enabled=false` | **Local Only**: Jev を使わずローカルのみ（完全オフライン運用） |
| `go.enabled=false` | **Jev Only**（Free のみ）: Go を使わない |
| 既定 | **Auto**: Jev Free → Go（予算・利用枠内）→ Local の優先順で自動選択 |

Circuit Breaker により、あるバックエンドが障害でも BOT は停止せず、次のバックエンドへ自動フォールバックします。全バックエンドが障害の場合は判定を保留（PENDING）し、管理者に通知します。無条件で正常扱いすることはありません。

Go を使う場合は、Console 側で **Extra Usage を無効**にしてください。BOT の `GO_BUDGET_USD` は BOT 自身の消費上限であり、アカウント全体の追加課金を防ぐものではありません。

## 監視仕様

- 新規参加者の最初の `WATCH_MESSAGES`（既定100）メッセージを監視
- `GRADUATION_NORMAL_COUNT`（既定100）件の正常判定で監視除外（graduation）
- 退出・再参加は `rejoin_count` を加算し、カウントをリセット（回避対策）
- `WATCH_CHANNEL_IDS` / `EXCLUDE_ROLE_IDS` / `WATCH_GUILD_IDS` で監視対象を限定可能（空 = 全対象）
- 監視状態は `data/state.db`（SQLite）に永続化。再起動後も維持
- メッセージ編集後の本文も再判定（編集による回避対策）
- 同時処理数は `MAX_INFLIGHT`（既定64）で上限を設け、超過分はログに記録してスキップ

## 自動処分（タイムアウト / BAN）

- **Dry Run が既定**（`BAN_DRY_RUN=true`）: 自動処分せず、警告チャンネルへ通知のみ
- 処分方法は `ENFORCEMENT` で選択:
  - `timeout`（既定）: Discord のタイムアウト。`TIMEOUT_MINUTES`（既定720分（12時間）、最大28日）
  - `ban`: Discord の BAN
  - `none`: 通知のみ
- 警告ステージ（`WARNING_MODE=warn` が既定）:
  - 初回検知で警告を送信
  - `WARNING_DELAY_SECONDS`（既定180秒）の間、その利用者の処理を停止
  - 待機後に再検知したらタイムアウト/BAN
  - 警告文は `WARNING_MESSAGE` で変更可能。`{user}` `{reason}` `{delay}` `{timeout_minutes}` が使える
  - `WARNING_DELIVERY=dm`（非公開）/ `channel`（チャンネルにメンション）/ `both`
  - `WARNING_MODE=immediate` で従来の即時処分
- 自動処分の条件（すべて満たす場合のみ）:
  1. 判定バックエンドが **Jev Free / Jev Go**（ローカル単独は不可）
  2. 次のいずれか:
     - スパム判定: `p_malicious >= max(検知閾値, BAN_P_THRESHOLD)`（既定0.90）かつ文脈確認済み
     - 不健全判定: `p_unhealthy >= UNHEALTHY_AUTO_THRESHOLD`（既定0.25）
  3. `BAN_DRY_RUN=false`
- ローカルモデルが高確率を出しても、自動処分せず管理者確認（pending_review）へ回す
- 曖昧な判定は管理者確認（pending_review）へ回す
- 処分に失敗した場合は状態を確定せず、管理者確認へ回す
- 誤 BAN 時は `!unban <ユーザーID>`（`Ban Members` または `Administrator`）
- タイムアウト解除は `!untimeout <ユーザーID>`（`Moderate Members` または `Administrator`）
- 自動処分を有効にする場合は、必ず Dry Run で十分な期間運用し、実データで精度を確認してください

## 不健全表現の判定

Jev へのリクエストに、スパム4分類とは別の「不健全」質問を追加しています。

- 対象: 性的に露骨な表現、性器・性行為の卑語、侮辱的な暴言、冷笑・見下し・煽り、ヘイトスピーチ、未成年者に不適切な内容
- 医学・教育・注意喚起のための客観的な言及は、文脈上必要な範囲なら除外する指示にしています
- `UNHEALTHY_THRESHOLD`（既定0.25）以上: 検知して管理者確認（PENDING）
- `UNHEALTHY_AUTO_THRESHOLD`（既定0.25）以上: 自動処分の候補（Dry Run 中は通知のみ）
- 既定では「検知した不健全はすべて自動処分候補」に寄せています。実際に止めるには `BAN_DRY_RUN=false` が必要です
- ローカルモデルは不健全判定を行いません。Jev の判定だけを使います
- 完全な判定ではありません。暴言の見逃し・文脈依存の誤検知は残るため、Dry Run と管理者確認を併用してください

## セキュリティ

- 秘密情報は `.env` のみ（`.gitignore` で除外済み、権限600推奨）
- `.env.example` は秘密情報を含まない（Git管理対象）
- ログ・通知・例外出力にトークンや生IDを出さない
- 外部 API 送信内容はサニタイズ済みメッセージ本文のみ（メール・電話・メンション・カード番号をマスク、ゼロ幅文字を除去）
- 検知ログは `data/detections.jsonl`（Git管理外）
- 警告先は `ALERT_CHANNEL_ID`（全体）と `ALERT_CHANNEL_MAP`（監視チャンネルID:警告チャンネルID）で指定
- 保存IDのハッシュソルトは `data/.hash_salt` に初回生成（Git管理外・権限600）。`HASH_SALT` で固定可能

詳細は [docs/security.md](docs/security.md) を参照してください。

## テスト

```bash
# ユニットテスト（ダミー認証情報・架空データのみ）
python -m pytest tests/ -q

# 実APIテスト（無料枠を消費するため明示指定時のみ。.env からキーを読み込む）
RUN_REAL_API_TESTS=1 python -m pytest tests/test_backends_real.py tests/test_conversation_real.py -q -s

# 評価スクリプト（外部APIを消費する）
python -m spam_detector.cli evaluate --backend jev --split test

# ローカル評価（外部APIを消費しない）
python -m spam_detector.cli evaluate --backend local --split test
```

CI（`.github/workflows/ci.yml`）は Python 3.11/3.12 の単体テスト、ruff の未定義名チェック、gitleaks によるシークレットスキャンを実行します。

実測結果は [docs/evaluation.md](docs/evaluation.md) にまとめてあります。評価データは42件（単発36件 + 会話6件）の合成データで、`tune` / `test` に層化分割しています。件数が少ないため、結果は参考値として扱ってください。

## ドキュメント

- [docs/evaluation.md](docs/evaluation.md) — 実測評価レポート（精度・閾値根拠・バックエンド比較）
- [docs/specs.md](docs/specs.md) — 必要スペックと実測性能
- [docs/security.md](docs/security.md) — セキュリティ方針と GitHub 公開時のチェックリスト
- [docs/deployment.md](docs/deployment.md) — systemd による常時稼働設定

## ライセンス

MIT（[LICENSE](LICENSE) 参照）。ローカルモデル Laya multilingual を含むサードパーティのライセンス・謝辞は [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) を参照してください。
Jev / SystemOne API の利用条件は OpenCode の規約に従ってください。

## 謝辞

- [Jev](https://opencode.ai/docs/console/models) / [SystemOne API](https://docs.typesafe.ai/) — TypeSafe AI / OpenCode
- [Laya](https://huggingface.co/convaiinnovations/laya-multilingual) — Embedding Space（Apache-2.0）
- [discord.py](https://discordpy.readthedocs.io/) — Discord API ライブラリ
