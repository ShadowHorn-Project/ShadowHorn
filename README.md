<div align="center">
  <img src="src/assets/README_imgs/githubreadme.png" alt="ShadowHorn" width="68%" />

  <h1>ShadowHorn</h1>

  <p><strong>Open-Source OSINT, Attack-Surface Recon &amp; Cyber Threat Intelligence Workbench — live-streaming Go CLI, Unified Target Profiler, interactive Entity Graphs, multi-provider AI analyst, and SOC-grade PDF/STIX 2.1 reporting.</strong></p>

  <p>
    <a href="https://shadowhorn-project.github.io/">Website &amp; Docs</a> &middot;
    <a href="#why-shadowhorn">Why ShadowHorn</a> &middot;
    <a href="#quick-start">Quick Start</a> &middot;
    <a href="#cli-reference">CLI</a> &middot;
    <a href="#capabilities">Capabilities</a> &middot;
    <a href="#optional-api-keys">API Keys</a> &middot;
    <a href="#security-architecture">Security</a> &middot;
    <a href="https://discord.gg/AxBskSe5Yb">Discord</a>
  </p>

  <p>
    <a href="https://github.com/ShadowHorn-Project/ShadowHorn/releases"><img src="https://img.shields.io/github/v/release/ShadowHorn-Project/ShadowHorn?color=18181b&label=release" alt="Latest Release" /></a>
    <a href="https://github.com/ShadowHorn-Project/ShadowHorn/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ShadowHorn-Project/ShadowHorn/ci.yml?branch=main&label=CI" alt="CI" /></a>
    <a href="https://github.com/ShadowHorn-Project/ShadowHorn/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-18181b" alt="MIT License" /></a>
    <a href="https://github.com/ShadowHorn-Project/ShadowHorn"><img src="https://img.shields.io/badge/tests-111%20Python%20%7C%2029%20Go-10b981" alt="Tests" /></a>
    <a href="https://discord.gg/AxBskSe5Yb"><img src="https://img.shields.io/badge/Discord-Shadow%20HNR-5865F2" alt="Discord" /></a>
  </p>
</div>

---

## Why ShadowHorn?

Most OSINT tools stop at a flat list of links. **ShadowHorn** replaces a fragmented stack of username scripts, passive recon tools, threat-intel portals, and manual graph builders with **one self-hosted platform** that works **out of the box with zero API keys**:

1. **Stream results live in your terminal** — `shadowhorn scan torvalds --correlate --open` hunts **454+ platforms** in real time, mines emails/websites/locations, pivots into breach/stealer checks, domain/IP/port/CVE recon, and CISA KEV/EPSS enrichment, and opens the correlated **Interactive Entity Graph Case** in your browser.
2. **Correlate across identity + infrastructure + CTI** — connect handles, emails, domains, subdomains, IPs, open ports, CVEs, breaches, info-stealers, and malware indicators in a single scored target dossier.
3. **Export analyst-ready deliverables** — generate dark/light **Executive PDFs**, standalone CSP-hardened **HTML dossiers**, **Markdown**, **STIX 2.1 bundles**, and **formula-safe CSVs** with FIRST TLP 2.0 classification badges.

### How ShadowHorn Compares

| Feature | **ShadowHorn** | Sherlock | Maigret | Blackbird | SpiderFoot |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Multi-platform Username OSINT** | **454+ sites (94 JSON API)** | ~400+ | 3,000+ | ~700 | Limited |
| **Email Intel (DNS, PGP, Gravatar, Breaches, Stealers)** | **Built-in (Keyless)** | No | Partial | Partial | Plugins |
| **Domain / IP Attack-Surface (DNS, crt.sh, TLS, Ports, CVEs)** | **Built-in (Keyless)** | No | No | No | Plugins |
| **CTI Enrichment (CISA KEV, EPSS, NVD, VT, Shodan, OTX, abuse.ch)** | **Built-in + Unified 0–100 Score** | No | No | No | Partial |
| **Auto Cross-Entity Chaining (`handle → email → domain → IP → CVE`)** | **Yes** | No | Handles only | No | Yes |
| **Interactive Entity Graph + Saved Cases + Live Pivots** | **Cytoscape Tree/Force + 25+ Logos** | No | Static HTML | No | Basic |
| **Multi-Provider AI Analyst (Gemini, Claude, GPT, DeepSeek, Local)** | **Yes (Graph + Dossier + Correlation)** | No | No | Basic | No |
| **STIX 2.1, Formula-Safe CSV, Dark/Light Executive PDFs** | **Yes (with TLP 2.0)** | No | PDF/HTML | CSV/PDF | CSV/JSON |
| **Single-Binary Go CLI + Modern React Web UI** | **Both (1-command install)** | CLI only | CLI only | CLI + basic UI | Web + CLI |

<div align="center">
  <img src="src/assets/README_imgs/Workflow.png" alt="ShadowHorn Investigation Architecture" width="82%" />
</div>

---

## Quick Start

### Option 1: One-Line Go CLI Installer (Recommended — Linux, Kali, macOS, Windows)

Only requires [Docker](https://docs.docker.com/get-docker/) (on Linux/Kali, `shadowhorn` also offers guided Docker & Compose v2 setup via `shadowhorn doctor --fix`). All release downloads are **fail-closed SHA-256 verified over TLS 1.2+**.

**Linux / Kali / macOS:**
```bash
curl -fsSL https://raw.githubusercontent.com/ShadowHorn-Project/ShadowHorn/main/scripts/install.sh | sh
shadowhorn
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/ShadowHorn-Project/ShadowHorn/main/scripts/install.ps1 | iex
shadowhorn
```

On first launch, `shadowhorn` runs a quick setup wizard, generates a unique 256-bit `JWT_SECRET` and random initial password in `~/.shadowhorn/` (`0600`), starts the Docker stack, waits for `/api/health`, and opens **`http://127.0.0.1:8080`**.

> **First-Time Credentials:** Default username is `shadowhorn`.
> - Installed via CLI? Run `shadowhorn creds --reveal` to view your generated password.
> - Changed your password in the Web UI? Run `shadowhorn login` once to sync the CLI.
> - Forgot your password? Run `shadowhorn creds reset` (or `shadowhorn creds reset --pass <newpass>`).

---

### Terminal-to-Graph in One Command

```bash
# Live-streaming username hunt + automatic cross-entity correlation + open Entity Graph
shadowhorn scan torvalds --correlate --open

# Ultra-fast API-only scan (94 JSON API platforms, zero HTML noise) + save JSON report
shadowhorn scan torvalds --fast --high-only --out torvalds.json

# Attack-surface recon on a domain or public IP
shadowhorn scan scanme.nmap.org --open

# Email intelligence (SPF/DMARC, Gravatar, PGP, breaches, HudsonRock stealers)
shadowhorn scan security@example.com --open

# Instant CVE / Hash / IP Threat Intelligence lookup (NVD, CISA KEV, EPSS, feeds)
shadowhorn scan CVE-2021-44228 --json

# Full correlated Unified Target Profile + AI brief + persistent Graph Case
shadowhorn profile torvalds --hint kernel.org --open
```

Example live terminal output:
```text
  ███████╗██╗  ██╗  SHADOWHORN v1.3.0
  ██╔════╝██║  ██║  OSINT · Attack-Surface Recon · Cyber Threat Intel
  ███████╗███████║  Target: torvalds  │  Mode: USERNAME
  ╚══════╝╚═╝  ╚═╝  github.com/ShadowHorn-Project/ShadowHorn
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  HIT  SRC   CONF  PLATFORM              CATEGORY      PROFILE URL
  ────────────────────────────────────────────────────────────────────────────────────────
  [+]  API   HIGH  GitHub                Developer     https://github.com/torvalds  · Linus Torvalds · Portland, OR
  [+]  API   HIGH  DockerHub             Packages      https://hub.docker.com/u/torvalds
  [+]  API   HIGH  Keybase               Security      https://keybase.io/torvalds
  [+]  HTML  HIGH  PyPI                  Packages      https://pypi.org/user/torvalds/

  ┌─ Correlated Intelligence & Entity Graph ──────────────────────────────────────────────
  │ Found         42 found / 454 sites (high-confidence: 37) in 28.4s
  │ Correlation   [MEDIUM] (38/100)  │  64 nodes · 63 relationships
  │ Emails        torvalds@linux-foundation.org
  │ Domains       kernel.org
  │ Profile UI    http://127.0.0.1:8080/profiler?id=prof_8a4c1d9e2b
  │ Tree Graph    http://127.0.0.1:8080/node-visualization?case=case_5f10c3e7a1
  └───────────────────────────────────────────────────────────────────────────────────────
```

---

### Option 2: Docker Compose (Build from Source)

```bash
git clone https://github.com/ShadowHorn-Project/ShadowHorn.git
cd ShadowHorn
docker compose up -d --build
```

Open `http://127.0.0.1:8080`. On first database initialization, the backend container prints a one-time initial credentials banner in logs (`shadowhorn` / `ShadowHorn@2026` unless `SHADOWHORN_INIT_PASSWORD` is set in `.env`; password rotation is enforced on first login).

> **Tip (Local Dev / Kali Source Mode):** To manage a local git clone with the CLI (rebuilding locally without GHCR pulls), run:
> ```bash
> shadowhorn config set source_dir "$HOME/ShadowHorn"
> shadowhorn start --build
> ```

---

## Capabilities

### 1. Recon Suite (Zero API Keys Required)

| Module | What It Collects |
| --- | --- |
| **Username Engine** | Async enumeration across **454 sites (94 JSON API-backed)** with live SSE streaming, multi-signal false-positive rejection (audited weekly via GitHub Actions), bio/avatar/location extraction, website & social link mining, and GitHub commit email discovery. |
| **Email Intelligence** | MX/SPF/DMARC DNS posture, mail provider detection, Gravatar profile & linked accounts, OpenPGP keyserver lookup (`alternate_emails`), XposedOrNot breach history, HudsonRock info-stealer telemetry, and GitHub commit attribution. |
| **Domain & Infrastructure Recon** | DNS-over-HTTPS records + DNSSEC across all RR types, passive subdomains (`crt.sh`, HackerTarget), SSRF-guarded active HTTP probing & technology detection, TLS certificate inspection, HTTP security header grading, multi-label public-suffix RDAP/ASN/BGP ownership, `security.txt`/`robots.txt`/Wayback endpoints, and Shodan InternetDB open ports & CVEs. |

### 2. Unified Target Profiler & Persistent Graph Cases

- Enter a `@username`, email, domain, or public IP once (with an optional 2nd hint such as an email, domain, or CVE).
- ShadowHorn automatically chains recon + CTI engines, deduplicates entities (`www.`, handle, email, CVE normalization), computes explainable 0–100 risk scores with actionable findings, and persists the dossier in MongoDB.
- Continuously evolve investigations: attach analyst notes, tags, manual artifacts (phones, hashes, URLs, notes), or append live clues (`POST /enrich`) — changes sync cleanly with linked **Graph Cases**.

### 3. Interactive Entity Graph (Vector Logos + Tidy Trees)

- Switch between **Tree: Left → Right**, **Tree: Top → Down**, **Concentric**, **Grid**, and **Force** layouts with orthogonal tree connectors and curved cross-links.
- Renders crisp inline SVG brand icons for **25+ platforms** (GitHub, GitLab, Reddit, X, LinkedIn, Medium, StackOverflow, HackerOne, Keybase, Telegram, etc.) plus distinct typed icons for emails, domains, IPs, ports, CVEs, and threat intelligence artifacts.
- Automatic collapsible category sub-trees (`Accounts (N)`, `Subdomains (N)`, `CVEs (N)`) with **smart pagination** (`+N more`, sorted highest-signal first), **zoom-adaptive label LOD**, **1-hop / 2-hop Neighborhood Focus**, live risk/search filtering, custom analyst nodes, and persistent node positions.

### 4. Multi-Provider AI Analyst & Correlation

Configure any supported provider under **Settings → API Keys** (encrypted at rest in MongoDB):

| Provider | Supported Models | Notes |
| --- | --- | --- |
| **OpenRouter** | Gemini 2.5/3 Flash, Claude Haiku/Sonnet, GPT-4o Mini, DeepSeek V4.1, `openrouter/free` | Recommended — one key unlocks all model families |
| **Google Gemini (Direct)** | `gemini-2.5-flash`, `gemini-3-flash-preview` | Free tier via Google AI Studio |
| **Anthropic Claude (Direct)** | `claude-3-5-haiku-latest`, `claude-sonnet-4` | Direct Anthropic API key |
| **OpenAI (Direct)** | `gpt-4o-mini` | Direct OpenAI API key |
| **Offline Local Engine** | Rule-based (zero deps) or `flan-t5-small` | 100% air-gapped (`INSTALL_LOCAL_AI=true` for FLAN-T5) |

In **Entity Graph**, the **AI Analyst** panel produces an executive summary, clickable attack/exposure paths, dashed violet AI-inferred edges, and one-click recommended pivots.

### 5. Cyber Threat Intelligence (CTI) & Executive Reporting

- Simultaneous single & bulk IOC enrichment for IPv4/IPv6, domains, URLs, MD5/SHA1/SHA256 hashes, and CVEs across **VirusTotal**, **Shodan** (full API + keyless InternetDB fallback), **AbuseIPDB**, **AlienVault OTX**, **abuse.ch** (ThreatFox, URLhaus, MalwareBazaar), **CISA KEV + FIRST EPSS**, and **NVD/CVE** with 24-hour smart caching.
- Group IOCs into named **Investigations**, compute unified 0–100 threat scores, and export:
  - **Executive PDFs** (OSINT, CTI Investigation, Single-IOC deep-dive) in **Dark** and **Print-Friendly Light** themes with FIRST **TLP 2.0** badges, severity bars, and zero-overflow wrapped SHA-256 hashes & URLs.
  - **Standalone HTML & Markdown Dossiers** (CSP-hardened, toggleable dark/light, print-to-PDF ready).
  - **STIX 2.1 JSON Bundles** & **Formula-Safe CSVs** (SIEM/SOAR ready).

### 6. Batch Data Collection & Data Management

Collect and persist raw platform records across **13 sources** (`Username Hunter`, `Email Intel`, `Domain Recon`, `GitHub`, `Reddit`, `StackOverflow`, `Compromise Check`, `Medium`, `Twitter`, `Snapchat`, `ProfileOSINT`, `Search Engines`, `BreachDirectory`) with per-platform alias mapping:

```text
generic=alice;github=alice-dev;reddit=alice_sec
```

Selective cleanup in **Data Management** lets you purge individual collections, Unified Profiles, Graph Cases, CTI lookups, or disk caches safely with atomic file writes.

---

## CLI Reference

| Command | Description |
| --- | --- |
| `shadowhorn` | Smart launch (first-time setup wizard, or start & open Web UI) |
| `shadowhorn scan <target> [flags]` | Live-streaming scan for username, email, domain, IP, hash, or CVE (`--fast`, `--high-only`, `--categories`, `--correlate`, `--open`, `--raw`, `--out file.json`, `--json`, `--no-color`) |
| `shadowhorn profile <target> [--hint ...] [--open] [--out ...]` | Run a full correlated Unified Target Profile and optionally open its Graph Case |
| `shadowhorn login [--url ...] [--user ...] [--pass ...]` | Authenticate & sync local CLI credentials with your Web UI password |
| `shadowhorn status` | Show live container state, backend health, and active URLs |
| `shadowhorn start [--build] [--no-open]` | Start services and wait for `/api/health` |
| `shadowhorn stop` / `restart` | Stop or recreate services (`restart` applies updated config/.env immediately) |
| `shadowhorn doctor [--fix] [--yes]` | Diagnose Docker, Compose v2, ports, config & health (auto-installs missing Docker/Compose on Linux) |
| `shadowhorn logs [backend\|frontend\|mongo] [-f] [--tail N]` | Stream container logs (supports flags before or after service name) |
| `shadowhorn creds [--reveal]` / `creds reset [--pass ...]` | View credentials or reset the admin password securely over stdin |
| `shadowhorn config show` / `config set <key> <val>` / `path` | Inspect or update `~/.shadowhorn/config.json` (`port`, `bind_address`, `image_tag`, `source_dir`, etc.) |
| `shadowhorn upgrade [--tag vX.Y.Z]` | Pull latest images (or rebuild local `source_dir`) and restart without losing data |
| `shadowhorn reset [--yes]` | Stop services and wipe all MongoDB & OSINT volumes |
| `shadowhorn version` | Print CLI version, commit, and platform |

---

## Optional API Keys

ShadowHorn works immediately with **zero API keys** for Username Hunter (454 sites), Email Intel, Domain Recon, Shodan InternetDB, CISA KEV, FIRST EPSS, NVD/CVE, StackOverflow, Reddit, Medium, and Compromise Check.

Add optional free-tier keys in **Settings → API Keys** (stored encrypted at rest; never returned in plaintext over HTTP):

| Service | Tier | Free Limit | Purpose |
| --- | --- | --- | --- |
| **OpenRouter** | Free + PAYG | Free models + multi-provider | One key unlocks Gemini, Claude, GPT-4o Mini & DeepSeek |
| **Google Gemini** | Free tier | Generous RPM/RPD | Direct AI Graph Analyst, Profile Assessment & Correlation |
| **Anthropic Claude / OpenAI** | Optional | Direct key | Direct Claude or GPT model routing |
| **GitHub PAT** | Free | 5,000 req/hr | Raises GitHub API limit from 60 to 5,000 req/hr for commit email mining |
| **VirusTotal** | Free | 500 lookups/day | Multi-AV file hash, URL, IP & domain reputation |
| **Shodan** | Free | Query credits | Deep host banners, orgs & reverse hostnames (InternetDB works keyless) |
| **AbuseIPDB** | Free | 1,000 checks/day | IP abuse confidence scores, Tor flags & ISP telemetry |
| **AlienVault OTX** | Free | 10,000 req/day | Community threat pulses & passive DNS |
| **abuse.ch Auth-Key** | Free | Free key (`auth.abuse.ch`) | Unlocks ThreatFox, URLhaus & MalwareBazaar malware/C2 feeds |
| **Twitter / X** | Optional | Developer Bearer Token | Legacy Twitter/X profile & tweet collection |
| **BreachDirectory** | Optional | RapidAPI subscription | Additional breach records (XposedOrNot works keyless) |

---

## Security Architecture

ShadowHorn is engineered for defensive investigations and hardened end-to-end:

- **Authentication & Sessions:** PBKDF2-SHA256 (600,000 iterations) with constant-time verification, sliding-window login rate limiting (`429 Retry-After`), 256-bit persisted JWT signing secret (rejecting weak/placeholder secrets), server-side token revocation (`token_version`) on logout/password rotation, and mandatory first-login password rotation.
- **Secrets at Rest:** All user API keys in MongoDB are protected with authenticated encryption (`enc:v1:`), returned strictly masked with `Cache-Control: no-store`, and never exposed to the browser DOM.
- **SSRF & Input Hardening:** Active domain/TLS/HTTP recon validates resolved DNS targets against private, loopback, link-local, and cloud metadata ranges on every redirect hop; API routes enforce 10 MB request limits, clamped pagination, `ObjectId` validation, and sanitized 500/502 errors.
- **Report & Export Safety:** ReportLab XML/TLP allowlisting, CSP-hardened HTML dossiers, `http(s)`-only link sanitization, formula-injection-hardened CSV exports, and STIX 2.1 validation.
- **Container & Supply-Chain Hardening:** Loopback-only default port binding (`127.0.0.1`), `no-new-privileges:true`, `cap_drop: [ALL]`, non-root backend user with read-only `/app`, CSP + security headers in Nginx, fail-closed SHA-256 checksum verification in all installers, and **0 npm audit vulnerabilities**.

---

## Offline Local AI & Manual Development

### Offline Local FLAN Build (Air-Gapped AI)

```bash
INSTALL_LOCAL_AI=true docker compose build --no-cache
GUNICORN_WORKERS=1 GUNICORN_TIMEOUT=600 docker compose up -d
```

| Deployment | Frontend | Backend | MongoDB | Total |
| --- | --- | --- | --- | --- |
| Standard (API AI or Keyless) | ~73 MB | ~410 MB | ~878 MB | ~1.36 GB |
| With Offline Local FLAN (`torch` + `flan-t5-small`) | ~73 MB | ~5.6 GB | ~878 MB | ~6.55 GB |

### Manual Development Setup

Requires Python 3.13+, Node.js 22+, Go 1.25+ (for CLI), and MongoDB 7.

```bash
# Backend (:5000)
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python app.py

# Frontend (:5173)
npm ci
npm run dev
```

---

## Testing

ShadowHorn runs automated CI across Python, Go (with `-race`), and Vite on every push:

```bash
# Python backend unit tests (111 tests)
PYTHONPATH=backend python -m unittest discover -s backend/tests -v

# Go CLI vet & race-tested unit suite (29 tests)
cd cli && go vet ./... && go test -race -v ./...

# Frontend production build
npm ci && npm run build

# Live Docker E2E smoke test
docker compose exec backend python scripts/smoke_e2e.py \
  --url http://frontend:80 --username shadowhorn --password <your-password>
```

---

## Community, Documentation & Troubleshooting

- **Website & Full Docs:** [shadowhorn-project.github.io](https://shadowhorn-project.github.io/)
- **Video Walkthrough:** [Installation & Basic Usage on YouTube](https://www.youtube.com/watch?v=SGoNOTvT9C0)
- **Discord:** [Join Shadow HNR](https://discord.gg/AxBskSe5Yb) (`#installation-help`, `#feature-requests`, `#general-chat`)

<details>
<summary><strong>Quick Troubleshooting</strong></summary>

- **Port 8080 already in use?** Run `shadowhorn config set port 9090 && shadowhorn restart`.
- **CLI says password out of sync after Web UI change?** Run `shadowhorn login`.
- **Want to expose ShadowHorn on your LAN?** Run `shadowhorn config set bind_address 0.0.0.0 && shadowhorn restart` (and set `CORS_ORIGINS` if accessing from another origin).
- **Docker permission denied on Linux/Kali?** Run `shadowhorn doctor --fix` to add your user to the `docker` group and verify Compose v2.

</details>

## Contributing

Issues and pull requests are welcome. Please keep PRs focused and verify that `backend/tests`, `cli` tests (`go test -race ./...`), and `npm run build` pass before opening a PR.

## License & Legal Notice

Released under the [MIT License](LICENSE).

ShadowHorn is built for authorized security assessments, defensive threat intelligence, and educational research. Users are solely responsible for ensuring their investigations comply with applicable laws and organizational authorization.
