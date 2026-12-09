<div align="center">

<img src="docs/banner-es.svg" alt="OsintHunter 2.0" width="100%">

<br>

[English](README.md) · **Español** · [日本語](README.ja.md)

<br>

[![Release](https://img.shields.io/github/v/release/letox4/OsintHunter?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=github)](https://github.com/letox4/OsintHunter/releases/latest)
[![Descargas](https://img.shields.io/github/downloads/letox4/OsintHunter/total?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=windows)](https://github.com/letox4/OsintHunter/releases)
[![Python](https://img.shields.io/badge/Python-3.11+-ff6e14?style=for-the-badge&color=ff6e14&labelColor=0b0a0e&logo=python&logoColor=ffd08a)](https://www.python.org/)
[![Licencia](https://img.shields.io/badge/Licencia-MIT-ff6e14?style=for-the-badge&labelColor=0b0a0e)](LICENSE)

[![Módulos](https://img.shields.io/badge/m%C3%B3dulos-62+-ffa14e?style=flat-square&labelColor=16141a)](#-m%C3%B3dulos-y-capacidades)
[![Sitios](https://img.shields.io/badge/sitios_por_usuario-3.000+-ffa14e?style=flat-square&labelColor=16141a)](#-m%C3%B3dulos-y-capacidades)
[![Email](https://img.shields.io/badge/checks_email-45+-ffa14e?style=flat-square&labelColor=16141a)](#-m%C3%B3dulos-y-capacidades)
[![Costo](https://img.shields.io/badge/APIs_de_pago-$0-34d399?style=flat-square&labelColor=16141a)](#-claves-de-api-opcionales)
[![Local](https://img.shields.io/badge/arquitectura-100%25_local-34d399?style=flat-square&labelColor=16141a)](#-seguridad-y-privacidad)

<br>

### ${\color{#ffa14e}\textsf{Investiga.\ Verifica.\ Demuestra.}}$

**Plataforma local de inteligencia de escritorio** que reúne **OSINT en +3.000 fuentes**, **Forense de Imágenes y Documentos**, **GEOINT y cronolocalización**, **análisis financiero FININT**, **matrices ACH de la CIA** y **grafos con Cadenas de Prueba** — corriendo 100 % en tu equipo y con **$0 en APIs de pago**.

[**Descargar .exe**](https://github.com/letox4/OsintHunter/releases/latest) ·
[**Inicio rápido**](#-inicio-rápido) ·
[**Capturas v2.0**](#-capturas-v20) ·
[**Módulos**](#-módulos-y-capacidades) ·
[**CLI y MCP**](#-cli-y-servidor-mcp)

</div>

<br>

<div align="center">
<img src="docs/screenshots/v2/01_grafo_v2.png" alt="Grafo de investigación OsintHunter 2.0" width="100%">
<sub><i>Grafo en vivo de OsintHunter v2.0 con puntuación de confianza y señales explicables. Todas las capturas usan personas <b>100 % ficticias</b> y dominios <code>.example</code>.</i></sub>
</div>

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## Qué hace distinta a OsintHunter 2.0

La mayoría de scripts OSINT escupen enlaces sueltos sin decirte si es la persona real o un homónimo. **OsintHunter 2.0** convierte un solo dato en una estación de investigación y análisis forense auditable:

| Pilar | Qué hace en la práctica |
|---|---|
| **Grafo OSINT y Cadenas de Prueba** | Barrido en **+3.000 sitios** (Sherlock + WhatsMyName + Maigret deduplicados, con fallback TLS Chrome vía `curl_cffi`), **+45 checks de email sin aviso** con control negativo, familias de alias, pivoteo inverso de Google Analytics/AdSense y **Dossier automático de Cadenas de Prueba** (`Alias → GitHub → misma foto 98% → Instagram`). |
| **Laboratorio Forense de Imágenes** | Descubre en segundos si una foto, boleta o captura fue manipulada: **ELA Heatmap**, **Mapa de Ruido de Sensor**, **Detección de Clonado (Copy-Move)**, **Gradiente de Luminancia**, firmas de Photoshop/IA, entropía LSB y **datos ocultos anexados tras EOF**. |
| **Forense de Documentos y Estilometría** | Detecta **tachados falsos en PDF** (texto aún seleccionable bajo cajas negras), revisiones incrementales, **texto borrado recuperado** en *Tracked Changes* de Word, rutas locales filtradas, **Diff forense de cifras** entre 2 documentos y **estilometría Burrows' Delta** para atribución de autoría. |
| **GEOINT y Cronolocalización** | Ubica fotos sin EXIF cruzando pistas visuales en **OpenStreetMap Overpass** (*"farmacia + metro + parque a ≤180 m"*), calcula la hora exacta por el ángulo/largo de sombras (**NOAA SunCalc**), verifica el **clima histórico real** (Open-Meteo) y dibuja **conos de visión de cámara (FOV)** en el mapa oscuro. |
| **Inteligencia Estructurada (ACH y FININT)** | **Matriz ACH (metodología CIA)** para evitar sesgos de confirmación, **analizador de flujos CSV (FININT)** que detecta triangulaciones (`A→B→C→A`), pitufeo bajo umbral y cuentas puente, resolución difusa (*Fuzzy*) en español, co-presencia y **Decodificador Forense de IDs** (Snowflakes Discord/X, MAC en UUIDv1, MongoDB ObjectId, ULID, JWT). |
| **IA Local, Datasets y OPSEC** | Búsqueda global FTS5 entre casos, **DuckDB** para consultar gigabytes de datasets locales, búsqueda inversa de imágenes (multi-hash local + 8 motores web + `Ctrl+V`), **Ollama** local (Chat + Copiloto) + **RapidOCR** + **faster-whisper**, bóvedas cifradas **AES-256-GCM** (`.osintenc`), **Modo Redacción** (anonimización automática), reglas tipo YARA, OpenTimestamps, **CLI y Servidor MCP**. |

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## Capturas v2.0

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/v2/02_forense_imagen_manipulada.png" alt="Forense de Imágenes ELA y Clonado"><br>
      <b>Laboratorio Forense de Imágenes</b> · ELA heatmap, ruido de sensor, detección de clonado Copy-Move, firmas de edición y bytes ocultos tras EOF
    </td>
    <td width="50%">
      <img src="docs/screenshots/v2/03_dossier_cadenas_prueba.png" alt="Dossier de Cadenas de Prueba"><br>
      <b>Dossier de Cadenas de Prueba</b> · reconstruye automáticamente la cadena exacta desde el objetivo hasta cada cuenta, ubicación y filtración
    </td>
  </tr>
  <tr>
    <td>
      <img src="docs/screenshots/v2/05_finint_ciclos_pitufeo.png" alt="Analizador de Flujos FININT"><br>
      <b>Analizador FININT (CSV)</b> · detección automática de triangulaciones, pagos fraccionados bajo umbral y cuentas puente
    </td>
    <td>
      <img src="docs/screenshots/v2/06_geoint_mapa_fov.png" alt="Cono de Cámara FOV en GEOINT"><br>
      <b>GEOINT y Cronolocalización</b> · triangulación OSM, sombras solares NOAA, clima histórico y cono de cámara FOV sobre el mapa oscuro
    </td>
  </tr>
  <tr>
    <td>
      <img src="docs/screenshots/v2/04_decodificador_ids_uuid_mac.png" alt="Decodificador Forense de IDs"><br>
      <b>Decodificador Forense de IDs</b> · extrae timestamps al milisegundo y direcciones MAC físicas desde Snowflakes, UUIDv1, ObjectId, ULID y JWT
    </td>
    <td>
      <img src="docs/screenshots/es/timeline.png" alt="Cronología y Mapa de Calor"><br>
      <b>Cronología y Patrón Horario 7×24</b> · historial ordenado y estimación de ventana de sueño / zona horaria
    </td>
  </tr>
</table>

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## Inicio rápido

### Opción 1 · Ejecutable (Windows)

1. Descarga **`OsintHunter.exe`** desde [Releases](https://github.com/letox4/OsintHunter/releases/latest).
2. Ponlo en cualquier carpeta y ábrelo — se abrirá tu navegador en `http://127.0.0.1:8787`.
3. Crea un caso, escribe un objetivo (o pega una foto/archivo con `Ctrl+V`) y pulsa **Investigar objetivo**.

> [!NOTE]
> Los datos se guardan en una carpeta `data/` junto al ejecutable. Windows SmartScreen puede avisar porque no está firmado: *Más información → Ejecutar de todas formas*.

### Opción 2 · Desde el código (recomendado para v2.0 + IA local)

```bash
git clone https://github.com/letox4/OsintHunter.git
cd OsintHunter
start.bat            # Windows: crea .venv, instala dependencias y arranca
```

En Linux / macOS:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m app
```

Motores opcionales de IA local y navegador (OCR, transcripción Whisper, capturas/PDF con Playwright):

```bash
pip install -r requirements-local-ai.txt
python -m playwright install chromium
```

### Generar tu propio `.exe`

```bash
build_exe.bat        # genera dist\OsintHunter.exe
```

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

## Módulos y capacidades

<details open>
<summary><b>62+ módulos OSINT</b> + <b>Laboratorio Forense, GEOINT, FININT, ACH y OPSEC</b></summary>

<br>

| Área | Capacidades incluidas |
|---|---|
| **Usuario (+3.000 sitios)** | Perfiles detallados (GitHub, Instagram, TikTok, Reddit, Telegram, Steam, Bluesky, Mastodon…), barrido deduplicado **Sherlock + WhatsMyName + Maigret** con reintento automático `curl_cffi` (Chrome TLS), canarios de salud, silenciado permanente, familias y variantes de alias, plataformas dev (NPM, PyPI, Crates, Hugging Face, Kaggle, Gists, Letterboxd) y agregadores (Linktree, Beacons, Carrd, Bento, About.me). |
| **Email (+45 checks)** | Validación MX / SPF / DMARC / DKIM, Gravatar, **+45 checks de registro sin aviso** con control negativo, llaves PGP (`keys.openpgp.org`), filtraciones (XposedOrNot, HIBP, **Hudson Rock Cavalier** gratis) y analizador de cabeceras `.eml`. |
| **Dominio, IP e Infra** | DNS, RDAP/WHOIS, subdominios crt.sh, Wayback CDX, hash `mmh3` de favicon, **pivoteo inverso de Google Analytics / AdSense y servidor compartido**, detección de stack, `robots.txt`/`security.txt`, RIPEstat BGP, Shodan InternetDB, AbuseIPDB, GreyNoise, listas comprometidas de NetAPI, VirusTotal, URLScan y búsqueda Ahmia `.onion` (con proxy Tor SOCKS5 opcional). |
| **Personas, Teléfonos y LatAm** | Búsqueda web (DDG/Bing/Serper/Brave), dorks, Wikidata, publicaciones académicas (OpenAlex/ORCID), operador/tipo de línea, **fuentes públicas de Chile** (RUT, patentes, NIC Chile, InfoProbidad, empresas, Mercado Público, InfoLobby, tesis) y validadores LatAm (CUIT AR, RUC PE, NIT CO, RFC MX, NIF ES). |
| **Cripto y FININT** | Seguimiento cripto multi-salto gratis (BTC Mempool.space, ETH/EVM Blockscout, ENS `.eth`) + **analizador FININT de CSV** (triangulaciones, pitufeo bajo umbral, cuentas puente). |
| **Laboratorio Forense y GEOINT** | ELA / Ruido / Copy-Move / Luminancia / Estego-EOF · Tachados falsos y revisiones en PDF · Texto borrado en Word · Diff de 2 documentos · Estilometría Burrows' Delta · Triangulación visual OSM Overpass · Cronolocalización solar NOAA · Clima histórico Open-Meteo · Conos FOV en mapa · Decodificador IDs/Snowflakes/UUIDv1/JWT · Matriz ACH · Duplicados Fuzzy · Co-presencia. |
| **Datos, Exportes y Plugins** | Ingesta universal drag-and-drop / `Ctrl+V` (Imágenes+OCR, PDF, DOCX, XLSX, EML, Audio/Video, ZIP), **DuckDB** para datasets locales, búsqueda global FTS5 entre casos, Vigía/Watchlists (alertas Windows Toast / Discord / Telegram), bóveda SHA-256 con OpenTimestamps, **10 formatos de exportación** (HTML, PDF, PNG, JSON, CSV, Gephi GEXF, KML, GeoJSON, STIX 2.1, Obsidian Vault `.zip`) y **plugins declarativos YAML** (`plugins/*.yaml`). |

</details>

## CLI y Servidor MCP

Automatiza escaneos desde consola o conecta OsintHunter a tus agentes de IA mediante **Model Context Protocol (MCP)**:

```bash
# CLI: escanear, buscar entre casos, exportar o consultar datasets DuckDB
python -m app.cli scan ejemplo.cl --preset infra --export stix --out reporte.json
python -m app.cli search "nyxaluna"
python -m app.cli datasets "valparaiso"

# Servidor MCP (stdio JSON-RPC 2.0: expone casos, escaneo, grafo, búsqueda global y DuckDB)
python -m app.mcp_server
```

## Claves de API opcionales

OsintHunter **funciona completamente sin ninguna clave**. Si añades claves opcionales en *Ajustes*, se habilitan fuentes adicionales:

<details>
<summary>Ver las 13 integraciones opcionales</summary>

<br>

| Servicio | Para qué |
|---|---|
| Serper.dev / Brave Search | Búsqueda web más fiable para personas |
| GitHub Token | Sube el límite de 60 a 5.000 peticiones/h |
| Have I Been Pwned | Base comercial de filtraciones |
| Hunter.io · Numverify | Enriquecimiento de email y teléfono |
| Shodan · AbuseIPDB · GreyNoise | Reputación e inteligencia de IPs |
| VirusTotal · URLScan · abuse.ch | Reputación de dominios, URLs y hashes |
| Proveedor de IA | LLM en la nube (no hace falta con Ollama local) |

</details>

## Seguridad y privacidad

- **Ejecución 100 % local** en `127.0.0.1` — sin telemetría ni servidores intermedios.
- **Servidor local endurecido:** validación estricta de `Host` contra DNS rebinding, token CSRF por sesión (`X-Osint-Token`) y validación estricta en `/api/import`.
- **Claves y casos cifrados:** las claves API se guardan cifradas en el **Administrador de credenciales de Windows (`keyring`) / DPAPI**; además puedes exportar casos enteros en bóvedas **AES-256-GCM (`.osintenc`)** o compartirlos censurados con el **Modo Redacción**.

## Uso responsable

> [!WARNING]
> OsintHunter consulta **únicamente fuentes públicas abiertas** y realiza **análisis forense local sobre archivos que tú aportas**. Está pensado para ciberseguridad defensiva, prevención de fraude, periodismo de verificación, peritaje, búsqueda de personas desaparecidas y auditar tu propia huella digital.
> **No lo uses para acosar, acechar ni vulnerar la privacidad de nadie.** Respeta las leyes de protección de datos y términos de cada servicio. El autor no se hace responsable del mal uso.

<p align="center"><img src="docs/divider.svg" width="100%" alt=""></p>

<div align="center">

### ${\color{#ffa14e}\textsf{Hecho\ por\ letox4}}$

Si te sirve, deja una ⭐ en GitHub. Ayuda muchísimo.

<sub>MIT © 2026 letox4</sub>

</div>
