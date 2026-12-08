<div align="center">

<img src="docs/banner.svg" alt="OsintHunter 2.0" width="100%">

<br>

[English](README.md) · [Español](README.es.md) · **日本語**

<br>

[![Release](https://img.shields.io/github/v/release/letox4/OsintHunter?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=github)](https://github.com/letox4/OsintHunter/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/letox4/OsintHunter/total?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=windows)](https://github.com/letox4/OsintHunter/releases)
[![Python](https://img.shields.io/badge/Python-3.11+-ff6e14?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=python&logoColor=ffd08a)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-ff6e14?style=for-the-badge&labelColor=0b0a0e)](LICENSE)

[![Modules](https://img.shields.io/badge/modules-62+-ffa14e?style=flat-square&labelColor=16141a)](#-主な機能)
[![Sites](https://img.shields.io/badge/username_sites-3,000+-ffa14e?style=flat-square&labelColor=16141a)](#-主な機能)
[![Cost](https://img.shields.io/badge/paid_APIs-$0-34d399?style=flat-square&labelColor=16141a)](#)
[![Local](https://img.shields.io/badge/100%25-local-34d399?style=flat-square&labelColor=16141a)](#-セキュリティとプライバシー)

<br>

### ${\color{#ffa14e}\textsf{探す。検証する。証明する。}}$

**3,000 以上の OSINT ソース**、**画像・文書フォレンジック**、**GEOINT（太陽位置・OSM 三角測量）**、**FININT フロー分析**、**CIA ACH マトリクス**を 1 つに統合した、**完全ローカル・有料 API 不要（$0）**のデスクトップ調査ワークベンチです。

</div>

<br>

<div align="center">
<img src="docs/screenshots/v2/01_grafo_v2.png" alt="OsintHunter 2.0 調査グラフ" width="100%">
<sub><i>OsintHunter v2.0 のライブ調査グラフ。すべてのスクリーンショットは架空の人物と <code>.example</code> ドメインを使用しています。</i></sub>
</div>

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## 主な機能（v2.0）

- **OSINT グラフ＆証拠チェーン（3,000+ サイト / 62+ モジュール）:** Sherlock + WhatsMyName + Maigret の重複排除スキャン（`curl_cffi` Chrome TLS フォールバック付き）、45 以上のノーアラートメール登録チェック、Google Analytics / AdSense 逆引きピボット、自動**証拠チェーン・ドシエ**。
- **画像フォレンジック・ラボ:** **ELA ヒートマップ**、センサーノイズ分散マップ、**Copy-Move クローン検出**、輝度勾配、編集ソフト／AI 署名、EOF 以降の隠しデータ検出。
- **文書フォレンジック＆計量文体学:** **PDF の不完全な黒塗り検出**、増分リビジョン、Word 変更履歴の削除テキスト復元、2 文書の金額差分（Diff）、**Burrows' Delta** による著者推定。
- **GEOINT ＆クロノロケーション:** OpenStreetMap（Overpass）視覚手がかり三角測量、**NOAA SunCalc** による影からの時刻推定、Open-Meteo 過去気象検証、ダークマップ上のカメラ FOV コーン描画。
- **構造化分析＆ OPSEC:** CIA **ACH** マトリクス、CSV 金融フロー分析（循環取引・分割送金・中継口座検出）、フォレンジック ID デコーダー（Discord/X Snowflake、UUIDv1 MAC アドレス、ObjectId、ULID、JWT）、DuckDB ローカルデータセット検索、**AES-256-GCM** 暗号化ケース保管庫（`.osintenc`）、匿名化エクスポート、**CLI ＆ MCP サーバー**。

## クイックスタート

```bash
git clone https://github.com/letox4/OsintHunter.git
cd OsintHunter
start.bat            # Windows
# Linux / macOS:
python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt && python -m app
```

## セキュリティとプライバシー

- すべて `127.0.0.1` 上で完全ローカル実行（テレメトリなし）。
- DNS リバインディング対策の `Host` 検証、セッションごとの CSRF トークン、Windows 資格情報マネージャー／DPAPI による API キー暗号化を標準搭載しています。

## 責任ある利用

> [!WARNING]
> OsintHunter は**公開情報源のみ**を参照し、提供されたファイルのローカル・フォレンジック分析を行います。正当なサイバーセキュリティ、不正調査、報道検証、自身のデジタルフットプリント監査のために使用してください。嫌がらせやプライバシー侵害には使用しないでください。

<div align="center"><sub>MIT © 2026 letox4</sub></div>
