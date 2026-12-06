# 必要スペックと実測性能

最終更新: 2026-12-06（監査時に再測）

> 測定値は開発環境（Ryzen 5 3600 / 32GB / Ubuntu 24.04 / PyTorch CPU）のものです。
> 環境・モデル版・負荷で変動します。低スペック環境の数値は特に断りがない限り推定です。

## BOT 本体（discord.py + SQLite）

| 項目 | 最低 | 推奨 |
|---|---|---|
| CPU | 1コア | 2コア以上 |
| RAM | 256MB | 512MB以上 |
| ストレージ | 100MB | 500MB（ログ・DB） |
| OS | Linux / Windows / macOS | Ubuntu 24.04 LTS 等 |
| Python | 3.11 | 3.12 |

- アイドル時 RAM: 約45MB（実測、discord.py + BOT モジュール。負荷・OSで変動）
- 24時間常時稼働時の負荷: 新規参加者が少ないサーバーではほぼ0（イベント駆動）
- Raspberry Pi 4（4GB）でも BOT 本体の動作は可能（ローカル推論は別項参照）

## ローカル推論バックエンド（Laya multilingual、CPU）

実測環境: Ryzen 5 3600（6C12T）、DDR4-3200 32GB、Ubuntu 24.04、PyTorch CPU のみ
モデル: `convaiinnovations/laya-multilingual`（safetensors、約644MB）

| 項目 | 値 | 区分 |
|---|---|---|
| モデルサイズ | 約644MB（safetensors） | 実測 |
| モデルロード時間 | 約5.5秒（コールドスタート） | 実測 |
| RAM使用量（ロード後） | 約2,660MB（torch込み、最大RSS） | 実測 |
| レイテンシ p50 | 約191ms | 実測 |
| レイテンシ p95 | 約212ms | 実測 |
| レイテンシ最大 | 約222ms | 実測 |
| スループット（4スレッド・ウォーム） | 約5.16 msg/s | 実測 |
| スループット（モデルロード込み） | 約2.97 msg/s | 実測 |
| CPU使用率（推論中） | 約300%（4スレッド） | 実測 |
| CPU使用率（アイドル） | ほぼ0% | 実測 |

> 旧ドキュメントの「モデル約1.3GB」「4.5 msg/s」は現在の環境では再現しませんでした。
> モデルファイルは約644MBで、スループットはウォーム時 約5.16 msg/s です。

### 低スペック環境での運用可能性

- **Raspberry Pi 5（8GB）**: モデルロードは可能だが、レイテンシは数秒規模と推定（未実測）
- **旧世代PC（4コア/8GB）**: 動作可能。スループットは1 msg/s 程度と推定（未実測）
- **低スペックVPS（2GB RAM）**: RAM 不足でモデルロード不可の可能性大。Jev のみ運用を推奨

### INT8 量子化について

Laya は ONNX エクスポートと INT8 量子化の対応例があります（[nvkudva/laya-onnx-q8](https://huggingface.co/nvkudva/laya-onnx-q8)）。
ただし本 BOT の実測では fp32 のままでもリソースは許容範囲だったため、量子化はオプションとして保留しています。
量子化版を使う場合は精度検証（F1 の劣化確認）を事前に行ってください。

## GPU

- 本 BOT は **GPU 不要**（CPU 推論で実用十分）
- GPU を使う場合: Laya の T4 実測で 32.8ms/question（公式ベンチマーク、第三者報告）
- GeForce GT 710 のような旧世代 GPU は PyTorch の CUDA サポート外のため使用不可（実測で確認）

## Jev API（OpenCode Zen / Go）

| 項目 | 値 | 区分 |
|---|---|---|
| レイテンシ p50 | 269.5ms | 実測（36件） |
| レイテンシ p95 | 321ms | 実測（36件） |
| レイテンシ最大 | 455ms | 実測（36件） |
| トークン消費 | 第2質問（不健全）追加前は入力平均 約616。追加後は再測が必要 | 実測（36件・旧） |
| コスト | 0円（jev-1.13-free、`usage.cost=0`） | 実測（36件） |
| 無料枠制限 | 総リクエスト数は非公開。第三者計測で450〜766 req/day の報告あり | 第三者報告 |
| Go（Jev 1.14）価格 | 入力 $0.042 / 1M tokens、出力無料 | 公式 |

### Jev 無料枠の調査結果（2026-12 時点）

- **公式情報**: OpenCode Console のドキュメントに無料枠の具体的なリクエスト数は記載なし。「期間限定提供」と明記
- **重要**: 公式ドキュメントは「無料枠の対話モデルは OpenCode 内からのみ利用可能。他のクライアントは
  API キーがあっても HTTP 403」としている。Jev は判断モデルであり、監査時点では
  スクリプトから直接呼び出せた（HTTP 200）が、これは無保証である
- **403 対策**: ブラウザ偽装 UA による回避は行わない。403 が返る場合は公式の利用条件に従い、
  Go（有料）またはローカルへ切り替える
- **第三者報告**: [blog.chuanxilu.net](https://blog.chuanxilu.net/en/posts/2026/08/opencode-zen-go-misconceptions/) で450〜766 requests/day の計測報告
- **利用枠枯渇時のレスポンス**: 「Free limit reached — Subscribe to OpenCode Go...」という状態になる（[GitHub issue](https://github.com/anomalyco/opencode/issues/24473) で言及）
- **残量確認手段**: Free の残量 API は未確認。Go は `/inference/go/v1/usage` で rolling / weekly / monthly の percent を確認可能
- **リセット周期**: 第三者報告では日次リセットとの情報あり（公式確認できず）

### Go の利用枠と課金

- Go の判断モデル（Jev 1.14）は `/inference/go/systemone/v1/systemone` で呼び出せる
- 利用枠は 5時間（rolling）/ 週次 / 月次の3つ。`/inference/go/v1/usage` が
  `status` と `percent` を返す
- BOT は以下のいずれかで Go を使わない（fail-closed）:
  - `percent >= 100` または `status == "rate-limited"`
  - BOT 専用予算 `GO_BUDGET_USD` を超過
  - 利用枠の取得に失敗
- **Extra Usage** が Console で有効だと、利用枠超過後に従量課金へ落ちる。
  BOT 側ではアカウント設定を変更できないため、運用者が Console で無効にする必要がある

**設計上の対応**: 無料枠の上限が不透明なため、Circuit Breaker と Local バックエンドで
完全依存を回避する構成にしています。
