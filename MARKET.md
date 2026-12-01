# Discord Bot 市場調査（2026-11-25）

管理形式の設計判断のための調査。出典は末尾。

## 1. 言語・ライブラリの分布

- **JavaScript/TypeScript（discord.js）が最大勢力**。「最も広く使われている Node.js ライブラリ」とされ、公式ガイドも整備されている
- **Python（discord.py）が第 2 勢力**。2022 年以降メンテナンスが活発化し、スラッシュコマンド（app_commands）対応
- 続いて Java（JDA）、C#（Discord.Net）、Rust（serenity）がそれぞれ成熟した選択肢として定着。Go（discordgo）、JVM の Discord4J、.NET の DSharpPlus なども存在
- 実務ガイドの表現も「Discord Bot は一般に JavaScript/TypeScript（discord.js）か Python（discord.py 系）で書かれる」で一致

→ 含意: Python 先行は第 2 勢力を押さえる判断として妥当。ただし最大勢力は Node のため、拡張の余地を設計に残す価値が高い（§4 のランタイムアダプタ方式）。

## 2. 運用形態: コンソールで完結が標準、専用 UI は例外

- 標準形は「**常駐コンソールプロセス + プロセスマネージャ**」。素の `node bot.js` / `python bot.py` はシェルと共に死ぬため、systemd / PM2 / supervisord の下で再起動・ブート時起動・ログ確保を担わせるのが定石とされる
- ホスティングパネルの共通仕様もこのモデルの UI 化: ライブコンソール（stdout/stderr のストリーミング）、stdin への送信、環境変数エディタ、git デプロイ、自動再起動（バックオフ付き）が「期待される機能」として並ぶ
- **Bot 固有の専用 Web UI は例外側**。大手 SaaS Bot（MEE6 等）のダッシュボードは「Bot の機能設定」用でありホスティング管理ではない。セルフホストの代表格 Red-DiscordBot は公式 Web ダッシュボードを持たず、チャット内コマンドとターミナルで管理する設計（有志のダッシュボードが RPC 経由で接続する形で存在）

→ 含意: 本プロジェクトの「ホスティング管理パネル」という位置づけは市場の標準形に沿っている。Bot 固有設定 UI には踏み込まない（競合しないし、Bot 作者の領域）。

## 3. ログ出力の実態

- 実務の推奨は「**stdout/stderr へ出し、回転付きでファイルに捕捉する**」。本番構成の例では「構造化 JSON ログを stdout に出し、集約基盤へ送る」が先進形
- ライブラリ側の既定: discord.py は Python 標準 logging（出力先は利用者設定、既定では stderr 方向）、discord.js は console.log（stdout）。Node では winston / pino、Python では logging モジュールが事実上の標準
- つまり「標準出力（＋標準エラー）」が共通分母であり、ファイル出力はアプリ側設定に依存する。パネルは stdout/stderr を捕捉できれば市場のほぼ全ての Bot をそのまま扱える

→ 含意: 本計画の「stdout/stderr をファイルへリダイレクトして捕捉」は市場の共通分母と一致する。表示側では (a) stdout/stderr を時系列マージ＋出所タグ、(b) ANSI カラーコードの安全な処理（除去または色付け。XSS 対策と一体）、(c) JSON 構造化ログ行の検出と整形表示（後段の拡張）を要件にする。

## 4. 本プロジェクトへの反映（管理形式の決定）

1. **ランタイムアダプタ方式を導入する**（PLAN.md §2.7 に追加）
   - Supervisor 本体は言語非依存のままにし、「検出・依存解決・起動コマンド生成」をランタイム別アダプタに分離する
   - MVP は Python アダプタのみ実装。Node アダプタ（package.json / npm ci / `npm start`）は同じ境界で後から追加でき、プロセス分離モデルとは矛盾しない（想定どおり）
   - さらに「任意コマンド」アダプタ（起動コマンドを手で指定）を用意すれば、Java/Go/Rust の Bot も当座は扱える
2. **コンソール体験を一級機能にする**: ライブログ画面は市場の「リアルコンソール」相当（マージ表示、検索・フィルタ、出所タグ）
3. **stdin コンソールは任意機能として後段に追加**: パネル市場では stdin 送信が売り文句に並ぶが、discord.py Bot では需要が低く、かつ管理側死亡時に Bot へ EOF が届く副作用があるため、Bot ごとの opt-in とする（PLAN.md §1.1 を改訂）
4. **設定の慣習に合わせる**: トークンの環境変数名は DISCORD_TOKEN 等の慣習を初期値に提示。起動コマンドと依存インストールコマンドはアダプタ既定＋Bot ごとの上書き可
5. **シャーディングは当面 Bot 側の責務**とし、パネルは環境変数・引数の素通しで支援する（大規模 Bot 向けのシャード管理は将来課題として明記）

## 出典

- ライブラリ比較（言語別勢力）: botnetwork.tech "discord.js vs discord.py and other Discord bot libraries in 2026"
- 運用ベストプラクティス（プロセスマネージャ、stdout/stderr の回転付き捕捉、環境変数分離）: Victus Cloud "Discord Bot Hosting Best Practices"
- 本番構成例（構造化 JSON ログを stdout へ）: Renzom "Discord Bot Hosting 2026: Production Guide"
- パネルの期待機能（ライブコンソール、stdin、git デプロイ、バックオフ再起動）: Survival Hosting / Veltramon の Discord Bot ホスティング説明
- Red-DiscordBot の管理形態（Web ダッシュボードなし、チャット+ターミナル、RPC 経由の有志ダッシュボード）: discord-media.com "Red-DiscordBot Mastery"、PyPI の Red-Dashboard / Red-Web-Dashboard
