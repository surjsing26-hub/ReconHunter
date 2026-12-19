<div align="center">

<img src="assets/banner.svg" alt="ReconHunter Animated Banner" width="100%" />

<br/>

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform WSL / Linux](https://img.shields.io/badge/Platform-WSL%20%2F%20Linux-00B4D8?style=for-the-badge&logo=linux&logoColor=white)](https://learn.microsoft.com/en-us/windows/wsl/)
[![License: MIT](https://img.shields.io/badge/License-MIT-4ADE80?style=for-the-badge)](LICENSE)
[![Author sura-1](https://img.shields.io/badge/Author-sura--1-E879F9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sura-1)

**A scope-safe, resumable bug bounty reconnaissance orchestrator for WSL & Linux — combining subdomain discovery, live probing, URL/parameter mining, SHA-256 deduplicated JavaScript analysis, Nuclei template scanning, validated secret/exposure detection, and run-over-run diffing.**

[Live Demo](#-live-terminal-demo) • [Architecture](#-pipeline-architecture) • [High-Value Detections](#-validated-detections--false-positive-reduction) • [Installation](#-installation) • [Usage](#-usage) • [Output Structure](#-workspace-output-structure)

</div>

---

## 🎬 Live Terminal Demo

<div align="center">
  <img src="assets/demo.gif" alt="ReconHunter Animated Terminal Demo" width="92%" />
</div>

---

## ⚡ Why ReconHunter?

Bug bounty recon pipelines often break on three pain points: **out-of-scope drift** (especially via redirects or crawled third-party links), **duplicate noise** (hundreds of identical JS chunks and parameterized URLs), and **false-positive floods** (regex scanners flagging doc examples, public keys, timezones, and substring collisions).

**ReconHunter** solves these in one deterministic, resumable 6-stage workflow:

- **Strict Scope Enforcement (`ScopeGuard`):** Filters subdomains, HTTP redirects, crawled URLs, JS files, and source maps against `--in-scope` (domains, `*.wildcards`, `regex:...`) and `--out-of-scope` rules.
- **Resumable Checkpoints & Diffing:** Tracks stage completion in `state.json` (`--resume`), archives previous runs to `history/<timestamp>/`, and highlights newly discovered assets in `summary.md`.
- **SHA-256 JS Bundle Deduplication:** Hashes live `.js`/`.mjs` bundles so identical chunks served across multiple subdomains are downloaded and parsed **only once**.
- **Validated Findings & Low False Positives:** Runs structural validation (JSON-decoded JWT verification, Shannon entropy checks, placeholder filtering, HTML soft-404 rejection, and live JSON source-map verification) instead of naive pattern dumping.
- **Zero Python Runtime Dependencies:** Pure Python 3.11+ standard library orchestration wrapping battle-tested Go recon tools (`subfinder`, `dnsx`, `httpx-toolkit`, `gau`, `katana`, `nuclei`) with automatic `~/go/bin` discovery.

---

## 🧭 Pipeline Architecture

```mermaid
flowchart LR
    T["Target & Scope Rules"] --> S1["Stage 1: Subdomains<br/>(subfinder + dnsx)"]
    S1 -->|"resolved.txt"| S2["Stage 2: Live Hosts<br/>(httpx-toolkit + clustering)"]
    S2 -->|"live_urls.txt"| S3["Stage 3: URLs & Params<br/>(gau + katana + normalizer)"]
    S3 -->|"js_candidates.txt"| S4["Stage 4: JS Recon<br/>(SHA-256 + AST/Regex + Live .map Check)"]
    S2 -->|"live_urls.txt"| S5["Stage 5: Nuclei Scan<br/>(scope-filtered templates)"]
    S3 -->|"url_findings.jsonl"| S6["Stage 6: Diff & Report<br/>(history/ snapshot + summary.md)"]
    S4 -->|"js_findings.jsonl"| S6
    S5 -->|"nuclei_findings.jsonl"| S6
```

| Stage | Tools / Engine | Key Responsibilities |
| :--- | :--- | :--- |
| **1. Subdomains** | `subfinder` + `dnsx` | Passive enumeration, strict scope filtering, DNS resolution, wildcard filtering (`-wd`) |
| **2. Live Hosts** | `httpx-toolkit` | Multi-port HTTP(S) probing, redirect scope validation, status/title/length clustering of parked hosts |
| **3. URLs & Params** | `gau` + `katana` + `url_normalizer` | Historical + JS-aware crawling, ID/UUID/ULID/JWT canonicalization, token-aware endpoint ranking, URL secret/path scanning |
| **4. JS Recon** | `httpx-toolkit` + `js_extractor` + `patterns` | Live `.js`/`.mjs` probing, HTML soft-404 rejection, SHA-256 bundle dedup, route/template-literal extraction, live `.map` verification |
| **5. Nuclei** | `nuclei` | Scope-filtered template scanning of live URLs, emitted as structured JSONL findings |
| **6. Diff & Report** | `report` + `workspace` | Snapshot diffing against previous `history/` runs and prioritized Markdown + terminal HUD reporting |

---

## 🔍 Validated Detections & False-Positive Reduction

Every finding produced in `url_findings.jsonl` and `js_findings.jsonl` includes `severity`, `confidence`, and `validation` (`live_verified`, `validated`, `pattern_only`, or `example_placeholder`), sorted by priority in `summary.md`.

<details>
<summary><strong>Click to expand all supported high-value regex patterns & validators</strong></summary>

### Cloud, SaaS & Cryptographic Findings
| Kind | What It Detects | Validation / Hygiene Applied |
| :--- | :--- | :--- |
| `aws_access_key_pattern` | AWS `AKIA`/`ASIA`/`ABIA`/`ACCA` keys | Entropy check + base64-neighbor isolation; doc examples tagged `example_placeholder` and masked |
| `aws_secret_access_key` | Context-anchored 40-char AWS secret keys | High Shannon entropy threshold, placeholder/path rejection, masked preview |
| `gcp_api_key` / `google_oauth_token` / `gcp_oauth_client_id` | `AIza...`, `ya29....`, `*.apps.googleusercontent.com` | Base64 boundary isolation, entropy & placeholder filtering |
| `github_token` / `gitlab_pat` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `glpat-` | Entropy & placeholder check, masked output |
| `stripe_secret_key` | `sk_live_...`, `rk_live_...` (and `_test_`) | Publishable `pk_*` keys excluded; `_live_` prioritized `critical` |
| `slack_token` / `slack_webhook` / `discord_webhook` | `xox[bpars]-...`, Slack & Discord webhook URLs | Masked secret segment, format & entropy validation |
| `sendgrid_api_key` / `twilio_api_key` / `mailgun_api_key` | `SG....`, Twilio `SK...`, Mailgun `key-...` | Twilio/Mailgun context-gated to prevent random 32-hex FPs |
| `openai_api_key` / `anthropic_api_key` / `huggingface_token` | `sk-proj-...`, `sk-ant-api03-...`, `hf_...` | Prefix + entropy checks, masked output |
| `shopify_token` / `npm_token` / `pypi_token` / `square_token` | `shpat_...`, `npm_...`, `pypi-...`, `sq0...` | Prefix + entropy checks, masked output |
| `jwt_token` | `eyJ...eyJ...` JSON Web Tokens | Base64url-decodes & parses header + payload JSON (`alg`/`typ` check); non-JSON strings rejected |
| `private_key_block` | PEM private key headers (`RSA`, `EC`, `OPENSSH`, `PGP`) | Immediate `critical` alert |
| `db_connection_string` / `url_embedded_credentials` | `postgres://`, `mysql://`, `mongodb://`, `redis://`, `https://user:pass@...` | Rejects placeholder passwords & localhost; masks password in output (`user:***@host`) |
| `generic_secret_assignment` | Context-anchored `api_key`, `client_secret`, `jwt_secret`, etc. | Strict entropy (`>= 3.4`), mixed-class requirement, rejects camelCase identifiers & URLs |
| `s3_bucket_url` / `gcs_bucket_url` / `azure_storage_url` / `firebase_url` | Virtual-hosted/path-style S3, `s3://`, GCS/`gs://`, Azure Blob/SAS (`sig=`), Firebase | Elevates Azure URLs containing SAS signatures (`sv=` + `sig=`) |
| `cloud_metadata_url` / `internal_domain_hint` | `169.254.169.254`, `metadata.google.internal`, `.internal`/`.local`/RFC1918 | Excludes public `.dev` TLDs (`web.dev`, `pages.dev`) to eliminate false positives |
| `source_map_exposed` / `inline_source_map` | External `.js.map` & inline `data:application/json` source maps | Fetches external `.map` URLs in-scope and verifies valid SourceMap JSON (`version` + `mappings`/`sources`) |
| `api_docs_hint` / `graphql_hint` / `sensitive_file_hint` | Swagger/OpenAPI, GraphQL/GraphiQL, `.env`, `.git/config`, `actuator/*`, `heapdump` | Rejects static `.js`/`.css`/image asset filenames |

### Noise & False-Positive Controls
- **JS Soft-404 Rejection:** Skips `text/html`, image, font, and HTML-body responses returned with HTTP `200` by SPAs on missing `.js` paths.
- **Smart JS Endpoint Extraction:** Captures modern template literal routes (`` `/api/v1/users/${id}/orders` ``) and high-signal single-segment routes (`/graphql`, `/openapi.json`) while filtering IANA timezones (`America/New_York`), date formats (`YYYY/MM/DD`), npm/ES module imports (`core-js/...`, `./utils/...`), and XML/W3C namespace URLs.
- **Token-Aware URL Classification:** Eliminates substring collisions (e.g., `"sso"` no longer matches `forgot-password`, `"dev"` no longer matches `developer-guide`, `"internal"` no longer matches `international`, and `"valid"`/`"android"` are not tagged as `id_object`).

</details>

---

## 🛠 Installation

ReconHunter targets **WSL / Linux** with **Python 3.11+** and **Go 1.22+** (for the external ProjectDiscovery/tomnomnom/lc Go binaries).

### 1. Clone the repository
```bash
git clone https://github.com/surjsing26-hub/ReconHunter.git
cd ReconHunter
```

### 2. Install Go reconnaissance binaries
```bash
bash scripts/install_tools.sh
```
This installs `subfinder`, `dnsx`, `httpx` (aliased as `httpx-toolkit`), `katana`, `gau`, and `nuclei` into `$(go env GOPATH)/bin`. ReconHunter automatically searches `PATH`, `$GOBIN`, `$GOPATH/bin`, `~/go/bin`, `/usr/local/go/bin`, and `~/.local/bin`.

### 3. Run directly from the checkout (no virtual environment or package installation)
From the cloned repository directory:
```bash
python3 -m reconhunter doctor
python3 -m reconhunter run example.com --in-scope "*.example.com"
```
ReconHunter has no third-party Python runtime dependencies.

### Optional: Install into your user Python environment
```bash
python3 -m pip install --user .
export PATH="$HOME/.local/bin:$PATH"
```
After installation, you can use the `reconhunter` command without activating a virtual environment.

### 4. Verify toolchain health
```bash
python3 -m reconhunter doctor
```

---

## 🚀 Usage

### Basic Full Recon Scan
```bash
python3 -m reconhunter run example.com \
  --in-scope "*.example.com" \
  --out-of-scope "blog.example.com" \
  --header "X-Bug-Bounty: your-handle" \
  --rate-limit 40
```

### Common Workflows
```bash
# Resume an interrupted scan using saved stage checkpoints (state.json)
python3 -m reconhunter run example.com --resume

# Dry run: initialize workspace and validate scope rules without calling external binaries
python3 -m reconhunter run example.com --in-scope "*.example.com" --dry-run

# Recompute diff & regenerate summary.md against the latest snapshot in history/
python3 -m reconhunter diff example.com

# Disable terminal animations & spinners (ideal for CI logs or piping)
python3 -m reconhunter --no-anim run example.com

# Check CLI version
python3 -m reconhunter --version
```

### CLI Options (`reconhunter run`)
| Flag | Default | Description |
| :--- | :--- | :--- |
| `target` | *(required)* | Primary target domain (e.g., `example.com`) |
| `--in-scope` | `[target]` | Repeatable allow rule: domain, `*.wildcard`, or `regex:...` |
| `--out-of-scope` | `[]` | Repeatable exclude rule: domain or `regex:...` |
| `--output` | `targets` | Root output directory |
| `--header` | `[]` | Repeatable custom HTTP header (e.g., `X-Bug-Bounty: handle`) |
| `--rate-limit` | `50` | Maximum requests per second |
| `--concurrency` | `25` | Worker thread concurrency |
| `--crawl-depth` | `2` | `katana` crawl depth |
| `--timeout` | `10` | HTTP request timeout in seconds |
| `--no-save-js` | `False` | Skip saving deduplicated JS bundles to `downloads/` |
| `--resume` | `False` | Skip stages already marked `done` in `state.json` |
| `--dry-run` | `False` | Validate scope and workspace layout without running external binaries |

---

## 📂 Workspace Output Structure

Each target gets an isolated workspace under `targets/<target>/`:

```text
targets/example.com/
├── scope.json                     # Persisted allow/deny scope rules & run settings
├── state.json                     # Stage checkpoints & metrics for --resume
├── summary.md                     # Prioritized report: overview, diffs, top endpoints & findings
├── history/
│   └── 20261216T140000Z/          # Archived snapshots for run-over-run diffing
├── 01_subdomains/
│   ├── passive_raw.txt            # In-scope passive subdomains from subfinder
│   ├── resolved.txt               # DNS-validated subdomains from dnsx (wildcard filtered)
│   ├── live_hosts.jsonl           # httpx-toolkit metadata + cluster duplicate tags
│   └── live_urls.txt              # Unique primary live host URLs for crawling
├── 02_urls_and_params/
│   ├── all_urls.txt               # Clean in-scope historical + crawled URLs
│   ├── canonical_urls.txt         # Deduplicated URLs (numeric/UUID/ULID/hex/JWT collapsed)
│   ├── parameters.txt             # Unique parameter inventory with risk tags & counts
│   ├── endpoints_ranked.jsonl     # Weighted endpoint buckets (sensitive_exposure, admin_ops, auth...)
│   └── url_findings.jsonl         # Validated secrets, tokens & sensitive paths found in URLs
├── 03_javascript/
    ├── js_candidates.txt          # Discovered .js / .mjs candidate URLs
    ├── js_urls.txt                # Live HTTP 200 JS URLs
    ├── hashes.json                # SHA-256 deduplication map of unique bundles
    ├── js_endpoints.jsonl         # Extracted relative & in-scope absolute routes
    ├── js_findings.jsonl          # Validated secrets, live-verified source maps & recon hints
    └── downloads/                 # Unique JS bundles saved by SHA-256 prefix
└── 04_nuclei/
    └── nuclei_findings.jsonl      # Scope-filtered Nuclei template findings
```

---

## 🧪 Running Tests

All unit tests run using Python's built-in `unittest` (or `pytest` if installed):

```bash
python3 -m unittest discover -s tests -v
```

---

## ⚖️ Responsible Use

ReconHunter is designed **strictly for authorized security testing and bug bounty programs**. Always configure `--in-scope` and `--out-of-scope` to match your program's rules of engagement, attach any required program headers via `--header`, and respect rate limits.

---

## 🌟 Credits

<div align="center">

<a href="https://github.com/sura-1">
  <img src="assets/credit-sura1.svg" alt="Crafted by sura-1" width="760" />
</a>

<br/><br/>

Built with precision by **[sura-1](https://github.com/sura-1)** • Powered by ProjectDiscovery (`subfinder`, `dnsx`, `httpx`, `katana`) & `gau`

</div>
