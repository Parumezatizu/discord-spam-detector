# 必要スペックと実測性能

最終更新: 2026-12-06

## BOT 本体（discord.py + SQLite）

| 項目 | 最低 | 推奨 |
|---|---|---|
| CPU | 1コア | 2コア以上 |
| RAM | 256MB | 512MB以上 |
| ストレージ | 100MB | 500MB（ログ・DB） |
| OS | Linux / Windows / macOS | Ubuntu 24.04 LTS 等 |
| Python | 3.11 | 3.12 |

- アイドル時 RAM: 約80MB（discord.py のみ）
- 24時間常時稼働時の負荷: 新規参加者が少ないサーバーではほぼ0（イベント駆動）
- Raspberry Pi 4（4GB）でも BOT 本体の動作は可能（ローカル推論は別項参照）

## ローカル推論バックエンド（Laya multilingual、CPU）

実測環境: Ryzen 5 3600（6C12T）、DDR4-3200 32GB、Ubuntu 24.04、PyTorch CPU のみ

| 項目 | 値 | 区分 |
|---|---|---|
| モデルサイズ | 約1.3GB（safetensors fp32） | 実測 |
| モデルロード時間 | 約19秒（コールドスタート） | 実測 |
| RAM使用量（ロード後） | 約2.5GB（torch込み） | 実測 |
| レイテンシ p50 | 221ms | 実測 |
| レイテンシ p95 | 250ms | 実測 |
| スループット（単一スレッド） | 約4.5 msg/s | 実測 |
| CPU使用率（推論中） | 約300%（4スレッド） | 実測 |
| CPU使用率（アイドル） | ほぼ0% | 実測 |

### 低スペック環境での運用可能性

- **Raspberry Pi 5（8GB）**: モデルロードは可能だが、レイテンシは数秒規模と推定（理論値、未実測）
- **旧世代PC（4コア/8GB）**: 動作可能。スループットは1 msg/s 程度と推定（理論値）
- **低スペックVPS（2GB RAM）**: RAM 不足でモデルロード不可の可能性大。Jev のみ運用を推奨

### INT8 量子化について

Laya は ONNX エクスポートと INT8 量子化の対応例があります（[nvkudva/laya-onnx-q8](https://huggingface.co/nvkudva/laya-onnx-q8)、1688MB→524MB）。
ただし本 BOT の実測では fp32 のままでもリソースは許容範囲だったため、量子化はオプションとして保留しています。
量子化版を使う場合は精度検証（F1 の劣化確認）を事前に行ってください。

## GPU

- 本 BOT は **GPU 不要**（CPU 推論で実用十分）
- GPU を使う場合: Laya の T4 実測で 32.8ms/question（公式ベンチマーク、第三者報告）
- GeForce GT 710 のような旧世代 GPU は PyTorch の CUDA サポート外のため使用不可（実測で確認）

## Jev API（OpenCode Zen / Go）

| 項目 | 値 | 区分 |
|---|---|---|
| レイテンシ p50 | 276ms | 実測 |
| レイテンシ最大 | 20秒（タイムアウト1件、リトライで回復） | 実測 |
| トークン消費 | 入力約330 / 出力約22（1リクエスト） | 実測 |
| コスト | 0円（jev-1.13-free、billing_source=free） | 実測 |
| 無料枠制限 | 総リクエスト数は非公開。第三者計測で450〜766 req/day の報告あり | 第三者報告 |

### Jev 無料枠の調査結果（2026-12 時点）

- **公式情報**: OpenCode Console のドキュメントに無料枠の具体的なリクエスト数は記載なし。「期間限定提供」と明記
- **第三者報告**: [blog.chuanxilu.net](https://blog.chuanxilu.net/en/posts/2026/08/opencode-zen-go-misconceptions/) で450〜766 requests/day の計測報告
- **利用枠枯渇時のレスポンス**: 「Free limit reached — Subscribe to OpenCode Go...」という状態になる（[GitHub issue](https://github.com/anomalyco/opencode/issues/24473) で言及）
- **残量確認手段**: 公式の残量 API は未確認。Go の場合は `/inference/go/v1/usage` で percent を確認可能
- **リセット周期**: 第三者報告では日次リセットとの情報あり（公式確認できず）

**設計上の対応**: 無料枠の上限が不透明なため、Circuit Breaker と Local バックエンドで完全依存を回避する構成にしています。
