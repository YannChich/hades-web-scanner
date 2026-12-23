# Hades — Features & Report Guide

> Full feature reference for Hades. For a quick overview, install and quick-start, see the
> [README](../README.md). Usage, flags and profiles live in [`docs/USAGE.md`](USAGE.md); the
> module catalogue lives in [`docs/MODULES.md`](MODULES.md).

## Why Hades

Most scanners hand you a list of *maybe*. Hades is built around a different promise: **every finding is
evidence**, and every piece of evidence comes with the next move.

- **Proof, not noise.** Injection modules confirm the bug (evaluated math for SSTI, scaling time delays
  for blind injection, command output for RCE, file content for LFI) before reporting it.
- **Context for every finding.** CWE, OWASP category, MITRE ATT&CK technique, a representative CVSS
  score, a stable finding ID, a reproducible PoC command, the matching expert playbook, and the relevant
  offensive tools — attached automatically.
- **A path, not a pile.** All actionable findings are ordered into one kill-chain attack path
  (Reconnaissance to Impact), with copy-paste commands at each step.
- **Client-ready output.** A dark, self-contained HTML report is generated for *every* scan and opens in
  your browser automatically.

---

## Features

**Detection engine**
- 74 modules across reconnaissance, web/misconfiguration analysis and active vulnerability detection.
- Shared, rate-limited crawler feeds every module the same parameters, forms, links and emails.
- Anti-noise baselines (catch-all 200, blanket 403/5xx, accept-all ports, soft-404) keep results accurate.
- **Evidence-grade findings:** every actionable finding carries a structured proof block — the exact
  request Hades sent, the response status/size/content-type, and the specific indicator that triggered it
  (`raw["evidence"]`) — rendered as a `⧉ evidence` line in the console, a green evidence box in the HTML
  report and an `evidence` array in JSON, so each finding is verifiable at a glance. Confidence is derived
  from real signals (`scanner/evidence.py`), and each path-prober calibrates its own soft-404 baseline to
  suppress catch-all `200` responses.
- **Exploitation walkthrough:** every exploitable finding ships an ordered, copy-paste **kill chain**
  (`raw["exploitation"]`) tailored to the real URL/parameter — sqlmap for SQLi (detect → DBs → tables →
  columns → dump), commix for command injection, tplmap for SSTI, file-read→RCE for LFI, cloud-metadata
  pivot for SSRF, dalfox for XSS, jwt_tool for JWT, git-dumper/aws-s3 for exposed `.git`/buckets, and more —
  shown as a `⛓ exploit chain` block in the console and a collapsible **Exploitation walkthrough** in HTML.
- Sensitive-file checks never confirm an exposure on HTTP 200 alone — each hit is validated by body
  length, content-type and file-specific indicators (e.g. `.htaccess` rewrite/auth directives, `.env`
  `KEY=VALUE`, `web.config` XML, `.git/HEAD` ref) and graded confirmed / likely / needs-manual; an empty
  or signature-mismatched body degrades to a calm low finding instead of a false-positive critical.
- Resilient, fast orchestration: a **concurrent token-bucket rate limiter** lets the thread pool
  actually parallelise (heavy modules finish instead of being cut off), a **pre-flight** reachability
  check fails fast on a dead target, a per-module **timeout watchdog** means one hung module never
  stalls the scan, a **circuit breaker** backs off when the target stops responding, and a
  **shared-response cache** fetches the homepage/robots/sitemap once (not ~12×) — with a per-module
  timing/run summary. Safe/passive mode stays a single polite lane.

**Offensive injection arsenal (active verification)**
- SQLi, XSS, command injection, SSTI, LFI/path traversal, open redirect and SSRF — each *proven*, with a
  clickable proof link and a ready exploitation command.
- **XSS in three passes**: context-aware **reflected**, **stored** (re-checks display pages after a
  submit, not just the submission's own response), and **DOM-based / stored** verified in a real headless
  browser (optional Playwright) — catching client-rendered sinks (`innerHTML`, …) that never appear in
  the HTTP response and only execute in a browser.
- JWT attacks (`alg:none`, weak-secret cracking, **RS256→HS256 algorithm confusion** when the public
  key is retrievable via JWKS / OpenID discovery, claim disclosure), 401/403 access-control bypass,
  CVE mapping via the NVD, and a default-credentials advisory.
- **IDOR / BOLA** (broken access control): tampers object-reference ids in URL params and path segments
  to surface other users' objects, and — when scanning with a session — flags objects served without it.
  With `--exploit` + a session it *actively confirms* a cross-object read: it re-requests the neighbour
  object **without** the session, and when that is denied (login wall / 401 / 403 / a different page)
  while the session reads it, the finding is upgraded to **verified** and the request/response
  differential is written to `loot/` as proof. A publicly-readable object stays an unverified indicator.
- **Authenticated scanning**: log in once (`--login-url` / `--login-data`, CSRF tokens auto-replayed) and
  the shared crawler *and every active module* test the logged-in surface, not just the anonymous one.

**Dedicated red-team profiles**
- `db_scan` — database exposure audit across **18+ engines** (Redis, MongoDB *(modern OP_MSG)*,
  Elasticsearch, CouchDB, ClickHouse, etcd, InfluxDB, Neo4j, Zookeeper, Cassandra, MySQL/PostgreSQL/MSSQL…):
  port/banner fingerprint, unauthenticated access with live data extraction, default-credential checks,
  SQL/NoSQL injection, secret-file & connection-string hunting, cloud DB exposure (Firebase/Firestore/
  Supabase RLS), **version→CVE correlation**, a DB Exposure Score, and an ordered exploitation kill-chain.
  With `--exploit` it proves impact — dumps Mongo/Redis/ClickHouse data, reuses harvested credentials,
  tests Supabase RLS live — writing evidence to `loot/`.
- `ai_scan` — offensive AI/LLM attack surface mapped to the OWASP LLM Top 10 (2025) and MITRE ATLAS:
  SDK/framework fingerprinting, exposed AI keys (25+ providers incl. GCP/Vertex service accounts),
  unauthenticated local-LLM & AI-infra servers (Ollama, vLLM, LM Studio, **Ray/ShadowRay, MLflow, ComfyUI,
  Langflow, Xinference…**), **unauthenticated vector DBs** (Qdrant/Weaviate/Chroma/Milvus), exposed AI UIs,
  agent/plugin & **MCP** manifests, **version→CVE correlation** (Ollama CVE-2024-37032, Gradio, Ray
  ShadowRay, MLflow…), and the prompt-injection surface. With `--exploit` it proves impact with benign
  payloads — confirmed prompt injection, **system-prompt leakage** (multi-technique), **jailbreak**,
  LLM-driven XSS, **PII/training-data extraction**, **MCP tool enumeration** (excessive agency), vector-DB
  dumps and free inference — with an AI Exposure Score, an ATLAS kill-chain and evidence in `loot/`.
- `engage` — exploitation-first engagement that actively proves impact with benign payloads (RCE proof
  via `id`, arbitrary file read, SSRF to cloud metadata) and writes evidence files. It then surfaces a
  short, ordered **exploit chain** — *reconnaissance → initial access/entry → impact* — reorganised from
  the findings already gathered, with a copy-paste command per step (authorised testing only, no new
  offensive tooling).
- `oob_scan` — out-of-band (OAST) detection of blind SSRF / RCE / stored XSS via a self-hosted callback
  listener, with an automatic public tunnel (cloudflared / ngrok) so it works behind NAT.
- `cve_scan` (interactive **menu option 8**) — CVE Vulnerability Intelligence: fingerprints the target's
  stack broadly (HTTP headers, JS/CSS/CMS/framework signatures, and SSH/FTP/mail/DB service banners),
  matches it to real CVEs from a local vulnerability database, and ranks each by a Hades CVE
  Priority Score that fuses CVSS, FIRST EPSS exploit probability and the CISA KEV catalog. 100% free,
  no API key — built from CISA KEV, FIRST EPSS and the NVD 2.0 API; the local SQLite database is
  auto-created and auto-refreshed. Run `python tools/build_vulndb.py` once to bulk-load the **entire
  NVD corpus** (~270k CVEs) for fully **offline** matching — incrementally refreshed thereafter.
  Reports only CVEs from **2020 onward** (older ones are filtered out as noise).
- `tls_scan` (interactive **menu option 9**) — offensive TLS/SSL attack-surface audit via the **SSLyze**
  handshake engine: legacy protocols (SSLv2/3, TLS 1.0/1.1), weak/anonymous/NULL ciphers, missing
  forward secrecy, certificate trust/expiry/hostname/weak-signature issues, TLS compression (CRIME),
  insecure renegotiation, and confirmable TLS vulns (**Heartbleed, ROBOT, OpenSSL CCS injection**) —
  each rated by what it enables on the wire (downgrade, sniffing, AitM) and mapped to CWE / OWASP /
  ATT&CK. Handshake-only and read-only; `sslyze` is an optional dependency.

**Intelligence and reporting layer**
- Framework mapping (CWE / OWASP / ATT&CK / CVSS), expert playbooks, per-finding RedTeam tools, and a
  unified kill-chain attack path — surfaced in the console, JSON and HTML.
- Backed by the **754-skill Anthropic-Cybersecurity-Skills library**: findings are matched to playbooks
  by ATT&CK technique + tags (not just a hardcoded list), and each finding pairs an **offensive**
  playbook (how to exploit it) with a curated **blue-team remediation** playbook (how to detect/fix it).
- Browse the whole library as a searchable **Skills Library** page (`--skills` / menu **10**) — all
  754 playbooks grouped by subdomain, with offensive/defensive markers and ATT&CK chips.
- Every reference badge in the HTML report is **clickable** — CVE → NVD, CVSS → the FIRST calculator,
  CWE → cwe.mitre.org, OWASP → owasp.org, ATT&CK → attack.mitre.org, tool → GitHub — just like the playbooks.
- Weighted 0-100 risk score with an A-F grade (informational findings never affect the grade).
- Every finding carries a **confidence** level (high/medium/low) shown in the terminal and the reports.
- **Verified findings**: when Hades holds *active proof* tying a finding to a concrete
  request/response — a reflected XSS breakout, a boolean/time-based SQLi split, OS-command output,
  an evaluated template expression, a disclosed file, an open redirect, server-fetched SSRF content —
  it is marked **✓ verified** with a one-line note on how it was confirmed. The marker shows as a
  green tick in the console and a badge in the HTML report, and the JSON report carries
  `verified` + `verification` fields so downstream tools can filter proven findings from heuristic ones.
- **Software component inventory (SBOM-lite)**: Hades collates every technology + version it detected
  (`tech_stack`, `js_libs`, `cms_detect`, PHP/Java runtime) into a single de-duplicated
  **CycloneDX-lite** component list — embedded in the JSON report under `components` and shown as a
  **Components** panel in the HTML report. Each component carries its type, category, detecting
  module(s), any known CVE ids and a best-effort `purl`, so the inventory feeds straight into
  SCA/CI tooling. Pure aggregation — no extra requests are sent.
- **SARIF export**: every scan also writes a SARIF 2.1.0 report (`reports/*.sarif`) that **GitHub
  code scanning**, Azure DevOps and most CI dashboards ingest natively — findings show up in a PR's
  Security tab with CWE/OWASP tags and a CVSS-derived severity, and stable fingerprints so re-scans
  dedupe. Sits alongside the HTML and JSON reports.
- **Markdown export**: every scan also writes a Markdown report (`reports/*.md`) — a header with the
  score/grade, a severity-count table and one section per finding (CWE/OWASP/MITRE, evidence, a
  `curl` PoC and the fix) — so results drop straight into a GitHub/GitLab issue, a ticket or a client
  email without reformatting. Informational findings are folded into a collapsed block.
- **Noise governor**: the concurrent rate limiter adds timing **jitter** (so traffic isn't perfectly
  periodic) and **adapts** to the target — a `429`/`503` throttles it (honouring `Retry-After`) and
  each success eases it back. `--quiet` and `--aggressive` profiles tune the lanes, delay and jitter
  for how stealthy or fast a scan should be.
- **Coverage ledger**: every scan records what it actually *tested* — which modules ran, which were
  skipped (e.g. safe mode), which errored or timed out, and which catalog modules were never
  attempted — plus the attack surface the crawl discovered (pages, parametrised URLs, forms,
  parameters) and whether an input-probing module exercised it. Shown as a **Coverage** section in
  the console and HTML report, and a `coverage` object in JSON, so a clean report is never mistaken
  for a thorough one.
- **Retest / diff loop** (`--retest`): re-scan a target and Hades diffs against the previous run —
  every finding is labelled **new**, **still-present** or **fixed**, with the score delta and a diff
  panel in the console and HTML report. Each run is recorded under `reports/history/<host>.json`
  (a rolling window of the last runs), so you can track remediation progress across engagements.
  Add **`--diff-only`** to render just the findings that are *new* since the last scan — ideal for a
  focused re-test — while the score still reflects the full posture. The history store also tracks
  each finding's **first-seen** date, so the console and HTML retest panels show the **longest-standing
  open issues** ("open 12d since 2026-11-16") and the JSON report carries `first_seen` / `days_open` —
  a direct read on how long an issue has gone unremediated.
- **Scan resume / checkpoint** (`--resume`): long scans run dozens of modules — if one is
  interrupted (Ctrl-C, a dropped connection, a killed process) you normally lose everything and start
  over. With `--resume` Hades writes progress to `reports/checkpoints/<host>.json` as **each module
  finishes**, so a later run of the same target + profile **skips the modules already done** (restoring
  their findings) and runs only what is left. Checkpointing is at **module granularity** — the atomic
  boundary, so a half-finished module is simply retried, never half-saved. A clean, complete run clears
  the checkpoint. The checkpoint is keyed by a profile + module-set signature, so it never splices one
  scan's progress into a different scan shape.
- **JSON report schema** (`--schema`): print the published JSON Schema (draft 2020-12) for
  `reports/*.json` to stdout — a stable contract for CI dashboards, triage scripts and ticket
  importers that consume Hades output. The test-suite validates a real report against it, so the
  schema and the report can never silently drift (`hades --schema > report.schema.json`).
- **Project config** (`hades.toml`): drop a `hades.toml` in a project to set default flags once —
  profile, scope, `--no-open`, `--ignore-file`, thread count, and so on — under a `[hades]` table, so
  repeated engagements don't retype the same options. A flag passed on the command line always wins
  over the file, which wins over the built-in default (point elsewhere with `--config`).
- **Scope / deny rules** (`--scope`, `--deny`, `--scope-file`): keep a scan inside an authorised
  boundary. Allow/deny patterns (host, `host:port`, host/path-prefix, `*.wildcard` subdomains, CIDR
  ranges) are enforced **before any request leaves**, on every redirect hop, in the headless browser
  and for port probes. Out-of-scope requests are blocked and counted, with deny always taking
  precedence. A scope that can't be read stops the scan.
- **Session containment**: the session given with `--cookies` / `--auth-token` is sent to the target's
  own host only, never to the third parties a scan also contacts.
- **False-positive suppression** (`--ignore-file`, defaults to `./.hadesignore`): record triaged
  false positives once — by `module:`, `id:`, `fingerprint:` or a `title:` glob (a bare line matches
  a finding ID or fingerprint) — and later scans drop them **before scoring and reporting**, so
  accepted FPs neither skew the risk score nor reappear. Same idea as `.gitignore`.
- **CI gate** (`--fail-on <severity>`): make Hades **block a pipeline**. The scan and reports are
  unchanged; Hades just exits non-zero (**code 3**) when any finding is at or above the chosen
  severity (`info` / `low` / `medium` / `high` / `critical`), honouring `.hadesignore`. Same contract
  as `nuclei -severity` or `trivy --exit-code`:
  ```bash
  hades --url https://staging.example.com --fail-on high --no-open --ignore-file .hadesignore
  ```
  An unknown or absent severity is **fail-open** (exit 0), so a typo can never silently block a merge.
- Every scan writes an **HTML report** (auto-opened) **and a JSON report**, plus a timestamped log.

> A plain-language guide to every module — what it checks, the consequence of a finding, and the attack
> it enables — is generated as a PDF: [`docs/Hades_Modules_Guide.pdf`](Hades_Modules_Guide.pdf).

---

## Reports Preview

Every scan produces a dark, self-contained HTML report in Hades' unified **Kali red-team theme**
(clickable framework badges, a security-score gauge, the kill-chain attack path, matched playbooks,
and the DB/AI panels) — heavy per-finding detail tucks into an expandable section, and **vulnerabilities
are kept separate from informational/recon items** (an "Information" section) so you see what's wrong
at a glance. Same split in the terminal output.

<p align="center">
  <img src="../assets/screenshots/hades-report.png" alt="Hades HTML report" width="850">
</p>

> 📄 **Full example report:** a real, self-contained scan of `http://testaspnet.vulnweb.com/`
> (evidence boxes, exploitation walkthroughs, attack path, playbooks). GitHub shows `.html` as source,
> so view it rendered via **[➜ open the live report](https://raw.githack.com/YannChich/hades-web-scanner/main/docs/example-report/hades-report.html)**
> (raw.githack.com CDN), or download [`docs/example-report/hades-report.html`](example-report/hades-report.html)
> and open it in your browser.

---

## Understanding the Report Badges

Every finding in the HTML report is tagged with a row of small **badges** that turn a raw result into
context you can act on. **Every badge is a clickable link** to its authoritative reference page (opens
in a new tab) — so one click takes you from a finding to the definition of the weakness, the scoring
calculator, or the attacker technique. Here is how to read each one.

**Score & grade (top of the report)**

| Indicator | Looks like | Meaning |
|-----------|------------|---------|
| Security score | a `0–100` gauge | Weighted risk score — **higher is safer**. Only actionable findings count; INFO items never lower it. |
| Grade | `A` … `F` | Letter grade derived from the score (A green &rarr; F red). |

**Severity badge** — one per finding, on the left

| Badge | Meaning | Lowers the score? |
|-------|---------|-------------------|
| `CRITICAL` | Directly exploitable now — confirmed injection, exposed secret/`.env`, world-readable bucket. | Yes |
| `HIGH` | Serious; a likely path to compromise — LFI, reflected XSS, exposed admin panel or `.git`. | Yes |
| `MEDIUM` | Worth fixing; helps an attacker or leaks info — missing CSP/HSTS, in-band SSRF, open redirect. | Yes |
| `LOW` | Minor hardening gap, little direct risk on its own. | Yes (slightly) |
| `INFO` | Context only — load time, detected technology, "none found". | **No** |

**Reference badges** — the coloured pills under each finding title (each one is a link)

| Badge | Looks like | What it tells you | Click opens |
|-------|------------|-------------------|-------------|
| ID / CVE | `SQLI-3F9A` or `CVE-2021-23017` | A stable Hades ID for the finding (`MODULE-XXXX`) — or, for CVE findings, the **real CVE number**. | The NVD page for the CVE |
| CVSS | `CVSS 9.8` | Industry severity score 0–10 (&ge;9 critical, &ge;7 high, &ge;4 medium). Coloured to match the finding. | The FIRST CVSS calculator (pre-filled with the vector when known) |
| CWE | `CWE-79` | The **class** of weakness (CWE-79 = Cross-Site Scripting). The root-cause category. | cwe.mitre.org definition |
| OWASP | `A03:2021` | The **OWASP Top 10 (2021)** category the issue falls under. | owasp.org Top 10 page |
| ATT&CK | `T1190` | The **MITRE ATT&CK** technique an attacker uses to exploit it — the finding mapped to real adversary behaviour. | attack.mitre.org technique |
| Tool | `sqlmap` | The offensive **tool** best suited to verify or exploit this finding. | The tool's GitHub repository |
| Playbook | `<name>` | A step-by-step **offensive expert playbook** (detection &rarr; exploitation) matched to the finding. | The full playbook, **rendered as a readable HTML page** (dark theme, code/tables) — not raw Markdown |
| Fix | `Fix: <name>` | A curated **blue-team remediation** playbook — how to **detect and fix** the issue (the defensive complement to the offensive playbook). | The remediation write-up (rendered HTML page, or GitHub) |

> **How to read a finding at a glance:** the **severity** badge says *how urgent*; **CWE / OWASP** say
> *what kind of bug*; **CVSS** says *how severe in the abstract*; **ATT&CK** says *how it's abused*; and
> the **tool + playbook** badges say *what to do next*. Click any badge to open its reference.
