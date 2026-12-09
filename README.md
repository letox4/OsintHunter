<div align="center">

<img src="docs/banner.svg" alt="OsintHunter 2.0" width="100%">

<br>

**English** · [Español](README.es.md) · [日本語](README.ja.md)

<br>

[![Release](https://img.shields.io/github/v/release/letox4/OsintHunter?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=github)](https://github.com/letox4/OsintHunter/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/letox4/OsintHunter/total?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=windows)](https://github.com/letox4/OsintHunter/releases)
[![Python](https://img.shields.io/badge/Python-3.11+-ff6e14?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=python&logoColor=ffd08a)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-ff6e14?style=for-the-badge&labelColor=0b0a0e)](LICENSE)

[![Modules](https://img.shields.io/badge/modules-62+-ffa14e?style=flat-square&labelColor=16141a)](#-modules--capabilities)
[![Sites](https://img.shields.io/badge/username_sites-3,000+-ffa14e?style=flat-square&labelColor=16141a)](#-modules--capabilities)
[![Email](https://img.shields.io/badge/email_checks-45+-ffa14e?style=flat-square&labelColor=16141a)](#-modules--capabilities)
[![Cost](https://img.shields.io/badge/paid_APIs_required-$0-34d399?style=flat-square&labelColor=16141a)](#-optional-api-keys)
[![Local](https://img.shields.io/badge/architecture-100%25_local-34d399?style=flat-square&labelColor=16141a)](#-security--privacy)

<br>

### ${\color{#ffa14e}\textsf{Investigate.\ Verify.\ Prove.}}$

**Local-first desktop intelligence workbench** combining **OSINT across 3,000+ sources**, **Image & Document Forensics**, **GEOINT chronolocation**, **FININT flow analysis**, **CIA ACH matrices** and **explainable proof-chain graphs** — running 100% on your machine with **$0 in paid APIs**.

[**Download .exe**](https://github.com/letox4/OsintHunter/releases/latest) ·
[**Quick Start**](#-quick-start) ·
[**v2.0 Showcase**](#-v20-showcase) ·
[**Modules**](#-modules--capabilities) ·
[**CLI & MCP**](#-cli--mcp-server)

</div>

<br>

<div align="center">
<img src="docs/screenshots/v2/01_grafo_v2.png" alt="OsintHunter 2.0 Investigation Graph" width="100%">
<sub><i>OsintHunter v2.0 live graph with confidence scoring and proof signals. Every screenshot uses a <b>100% fictional</b> subject and <code>.example</code> domains.</i></sub>
</div>

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## Why OsintHunter 2.0

Most OSINT scripts dump raw URLs and leave you guessing who is real and who is a namesake. **OsintHunter 2.0** turns a single clue into an auditable intelligence workspace:

| Pillar | What it actually does |
|---|---|
| **OSINT Graph & Proof Chains** | Sweeps **3,000+ username sites** (Sherlock + WhatsMyName + Maigret, deduplicated, with `curl_cffi` Chrome TLS fallback), **45+ zero-alert email checks** with negative control, alias families, reverse Google Analytics/AdSense domain pivoting, and an automated **Proof-Chain Dossier** (`Alias → GitHub → same photo 98% → Instagram`). |
| **Image Forensics Lab** | Detect tampered photos, receipts or screenshots locally: **ELA Heatmap**, **Sensor Noise Variance Map**, **Copy-Move Clone Detection**, **Luminance Gradient**, software/AI markers, LSB entropy, and **hidden data appended after EOF**. |
| **Document Forensics & Stylometry** | Detect **fake PDF redactions** (selectable text left under black boxes), incremental PDF revisions, **recovered deleted text** from Word Tracked Changes, leaked local paths, **2-document financial diff**, and **Burrows' Delta authorship stylometry**. |
| **GEOINT & Chronolocation** | Triangulate photos without EXIF via **OpenStreetMap Overpass** visual clues (*"pharmacy + metro + park within 180m"*), calculate exact time-of-day from shadows (**NOAA SunCalc**), verify **historical weather** (Open-Meteo), and project **camera FOV cones** onto the dark map. |
| **Structured Intel (ACH & FININT)** | Built-in **CIA Analysis of Competing Hypotheses (ACH)** matrix, **FININT CSV flow analyzer** (triangulation cycles `A→B→C→A`, smurfing below threshold, pass-through mule hubs), Spanish-aware fuzzy entity resolution, temporal/spatial co-presence, and **Forensic ID Decoder** (Discord/X Snowflakes, UUIDv1 MAC address, MongoDB ObjectId, ULID, JWT). |
| **Local AI, Datasets & OPSEC** | Cross-case FTS5 search, **DuckDB** gigabyte-scale local datasets, reverse image search (local multi-hash + 8 web engines + `Ctrl+V` clipboard paste), optional **Ollama** chat/copilot + **RapidOCR** + **faster-whisper**, **AES-256-GCM** encrypted case vaults (`.osintenc`), automated **Redaction Mode**, custom YARA-like rules, OpenTimestamps evidence vault, **CLI & MCP Server**. |

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## v2.0 Showcase

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/v2/02_forense_imagen_manipulada.png" alt="Image Forensics ELA and Clone Detection"><br>
      <b>Image Forensics Lab</b> · ELA heatmap, noise variance, Copy-Move clone detection, Photoshop/AI signatures &amp; hidden EOF bytes
    </td>
    <td width="50%">
      <img src="docs/screenshots/v2/03_dossier_cadenas_prueba.png" alt="Proof Chain Dossier"><br>
      <b>Proof-Chain Dossier</b> · shortest-path proof chains from root target to every confirmed account, location &amp; breach
    </td>
  </tr>
  <tr>
    <td>
      <img src="docs/screenshots/v2/05_finint_ciclos_pitufeo.png" alt="FININT Flow Analyzer"><br>
      <b>FININT Flow Analyzer</b> · automatic triangulation cycles, smurfing under threshold &amp; pass-through mule detection from CSV
    </td>
    <td>
      <img src="docs/screenshots/v2/06_geoint_mapa_fov.png" alt="GEOINT Camera FOV Cone"><br>
      <b>GEOINT &amp; Chronolocation</b> · OpenStreetMap clue triangulation, NOAA solar shadows, historical weather &amp; camera FOV cones
    </td>
  </tr>
  <tr>
    <td>
      <img src="docs/screenshots/v2/04_decodificador_ids_uuid_mac.png" alt="Forensic ID Decoder"><br>
      <b>Forensic ID &amp; Timestamp Decoder</b> · extracts millisecond UTC timestamps &amp; physical MAC addresses from Snowflakes, UUIDv1, ObjectId, ULID &amp; JWT
    </td>
    <td>
      <img src="docs/screenshots/en/timeline.png" alt="Timeline and Activity Heatmap"><br>
      <b>Timeline &amp; 7×24 Timezone Heatmap</b> · chronological history plus sleep-window estimation across platforms
    </td>
  </tr>
</table>

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## Quick Start

### Option 1 · Windows Executable

1. Download **`OsintHunter.exe`** from [Releases](https://github.com/letox4/OsintHunter/releases/latest).
2. Place it in any folder and run it — your browser opens at `http://127.0.0.1:8787`.
3. Create a case, enter any target (or drop/paste `Ctrl+V` a file/image) and click **Investigate**.

> [!NOTE]
> Local databases live in a `data/` folder next to the executable. Windows SmartScreen may warn because the binary is unsigned: *More info → Run anyway*.

### Option 2 · From Source (Recommended for full v2.0 + Local AI)

```bash
git clone https://github.com/letox4/OsintHunter.git
cd OsintHunter
start.bat            # Windows: creates .venv, installs dependencies and launches
```

Linux / macOS:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m app
```

Optional local AI & browser engines (OCR, Whisper transcription, Playwright captures/PDF):

```bash
pip install -r requirements-local-ai.txt
python -m playwright install chromium
```

### Build your own `.exe`

```bash
build_exe.bat        # outputs dist\OsintHunter.exe
```

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## Modules & Capabilities

<details open>
<summary><b>62+ OSINT modules</b> + <b>Forensics, GEOINT, FININT, ACH &amp; OPSEC Lab</b></summary>

<br>

| Domain | Included Capabilities |
|---|---|
| **Username (3,000+ sites)** | Deep profiles (GitHub, Instagram, TikTok, Reddit, Telegram, Steam, Bluesky, Mastodon…), deduplicated **Sherlock + WhatsMyName + Maigret** sweep with automatic `curl_cffi` Chrome TLS fallback, site health canaries, mute list, alias families &amp; variants, dev platforms (NPM, PyPI, Crates, Hugging Face, Kaggle, Gists, Letterboxd), link aggregators (Linktree, Beacons, Carrd, Bento, About.me). |
| **Email (45+ checks)** | MX / SPF / DMARC / DKIM validation, Gravatar, **45+ zero-alert registration checks** with negative control, PGP keyservers (`keys.openpgp.org`), breaches (XposedOrNot, HIBP, **Hudson Rock Cavalier** free endpoint), `.eml` header hop analyzer. |
| **Domain, IP &amp; Infra** | DNS, RDAP/WHOIS, crt.sh subdomains, Wayback CDX, favicon `mmh3` hash, **Reverse Google Analytics / AdSense &amp; Shared Host pivoting**, tech stack fingerprinting, `robots.txt`/`security.txt`, RIPEstat BGP, Shodan InternetDB, AbuseIPDB, GreyNoise, NetAPI compromised lists, VirusTotal, URLScan, Ahmia `.onion` search (with optional Tor SOCKS5 proxy). |
| **People, Phone &amp; LatAm** | Web search (DDG/Bing/Serper/Brave), dorks, Wikidata, OpenAlex/ORCID academic papers, carrier/line analysis, **Chilean public sources** (RUT, license plates, NIC Chile, InfoProbidad, companies, Mercado Público, InfoLobby, theses) + LatAm ID validators (AR CUIT, PE RUC, CO NIT, MX RFC, ES NIF). |
| **Crypto &amp; FININT** | Multi-hop free crypto tracing (BTC Mempool.space, ETH/EVM Blockscout, ENS `.eth`) + generic **FININT CSV analyzer** (triangulation cycles, smurfing alerts, pass-through mule hubs). |
| **Forensics &amp; GEOINT Lab** | Image ELA / Noise / Copy-Move / Luminance / Stego-EOF · PDF fake redactions &amp; revisions · Office Tracked Changes recovery · 2-doc diff · Burrows' Delta stylometry · OSM Overpass visual clue triangulation · NOAA SunCalc solar chronolocation · Open-Meteo historical weather · Map FOV cones · Forensic ID/Snowflake/UUIDv1/JWT decoder · CIA ACH matrix · Fuzzy duplicate resolution · Co-presence. |
| **Data, Export &amp; Extensibility** | Universal drag-and-drop / `Ctrl+V` ingestion (Images+OCR, PDF, DOCX, XLSX, EML, Audio/Video, ZIP), **DuckDB** local datasets, cross-case FTS5 search, Watchlists (Windows Toast / Discord / Telegram alerts), OpenTimestamps SHA-256 vault, **10 export formats** (HTML, PDF, PNG, JSON, CSV, Gephi GEXF, KML, GeoJSON, STIX 2.1, Obsidian Vault `.zip`) and **declarative YAML plugins** (`plugins/*.yaml`). |

</details>

## CLI & MCP Server

Automate investigations from the terminal or connect OsintHunter directly to local AI agents via **Model Context Protocol (MCP)**:

```bash
# CLI: scan, cross-case search, export, or query local DuckDB datasets
python -m app.cli scan example.com --preset infra --export stix --out report.json
python -m app.cli search "nyxaluna"
python -m app.cli datasets "valparaiso"

# MCP Server (stdio JSON-RPC 2.0: exposes case, scan, graph, global search & DuckDB tools)
python -m app.mcp_server
```

## Optional API Keys

OsintHunter **works completely with zero API keys**. Adding optional keys in *Settings* unlocks additional third-party sources:

<details>
<summary>View the 13 optional integrations</summary>

<br>

| Service | Purpose |
|---|---|
| Serper.dev / Brave Search | Higher-recall web search for people |
| GitHub Token | Raises rate limit from 60 to 5,000 req/h |
| Have I Been Pwned | Commercial breach database |
| Hunter.io · Numverify | Email &amp; phone enrichment |
| Shodan · AbuseIPDB · GreyNoise | IP threat intelligence |
| VirusTotal · URLScan · abuse.ch | Domain, URL &amp; hash reputation |
| AI Provider | Optional cloud LLM (not needed with local Ollama) |

</details>

## Security & Privacy

- **100% local execution** on `127.0.0.1` — zero telemetry, zero relay servers.
- **Hardened local server:** strict `Host` validation against DNS rebinding, per-session CSRF tokens (`X-Osint-Token`), and strict `/api/import` validation.
- **Encrypted secrets &amp; cases:** API keys are stored encrypted in **Windows Credential Manager (`keyring`) / DPAPI**; full cases can be exported as password-locked **AES-256-GCM `.osintenc`** vaults or sanitized via **Redaction Mode**.

## Responsible Use

> [!WARNING]
> OsintHunter queries **publicly available sources** and performs **local forensic analysis on files you provide**. It is built for defensive cybersecurity, fraud prevention, journalism, digital forensics, missing-person research and auditing your own digital footprint.
> **Do not use it to harass, stalk or violate privacy.** Respect applicable data-protection laws and service terms. The author assumes no liability for misuse.

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

<div align="center">

### ${\color{#ffa14e}\textsf{Built\ by\ letox4}}$

If OsintHunter helps your work, leave a ⭐ — it makes a huge difference.

<sub>MIT © 2026 letox4</sub>

</div>
