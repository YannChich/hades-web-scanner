<p align="center">
  <img src="assets/hades.png" alt="Hades" width="760">
</p>

<h3 align="center">Find the vulnerability. Prove it. Map the path to impact. Find the tool for the job.</h3>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-b3122a?style=for-the-badge&labelColor=0d0d0d" alt="License">
  <img src="https://img.shields.io/badge/python-3.10+-7b2fbf?style=for-the-badge&labelColor=0d0d0d&logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/github/repo-size/YannChich/hades-web-scanner?style=for-the-badge&labelColor=0d0d0d&color=b3122a" alt="Repo size">
  <img src="https://img.shields.io/badge/platform-Linux%20|%20macOS%20|%20Windows-7b2fbf?style=for-the-badge&labelColor=0d0d0d" alt="Platform">
  <img src="https://img.shields.io/badge/status-active-b3122a?style=for-the-badge&labelColor=0d0d0d" alt="Status: active">
</p>

<p align="center">
  <a href="#quick-start"><img src="https://img.shields.io/badge/Install%20Now-b3122a?style=for-the-badge&labelColor=0d0d0d&logo=gnubash&logoColor=white" alt="Install Now"></a>
  &nbsp;
  <a href="https://github.com/YannChich/hades-web-scanner/issues/new"><img src="https://img.shields.io/badge/Suggest%20a%20tool%20%2F%20module-7b2fbf?style=for-the-badge&labelColor=0d0d0d&logo=github&logoColor=white" alt="Suggest a tool or module"></a>
</p>

---

**Hades is a terminal-based, red-team web security scanner that does not just *find* weaknesses — it *proves* them.**

It runs 56 modules across reconnaissance, misconfiguration and vulnerability detection, confirms each
finding with an evaluated payload / timing / content signature (no blind guessing), maps it to
**CWE / OWASP / MITRE ATT&CK** with a CVSS score, links a step-by-step **expert playbook**, and weaves
everything into a single copy-paste **kill-chain attack path** — then exports a polished, self-contained
HTML report. On top of the standard scan, dedicated red-team profiles audit **databases**, the
**AI/LLM** attack surface, run an **active exploitation engagement**, catch **blind, out-of-band**
vulnerabilities other scanners miss, and rank a target's **CVEs** by real-world exploitability
(**KEV + EPSS**). It also ships a searchable **RedTeam Arsenal** — a curated list of **175 offensive
tools** grouped by attack type — so you can jump straight from a finding to the right tool. One command.

```text
python hades.py --url https://target.tld
```

> [!IMPORTANT]
> Hades is for **authorised security testing only**. See the [Disclaimer](#disclaimer).

---

## Quick Start

```bash
git clone https://github.com/YannChich/hades-web-scanner.git
cd hades-web-scanner
pip install -r requirements.txt
python hades.py --url https://example.com
```

**What you get, immediately:**
- a clean, colour-coded terminal report — **severity + confidence**, technical evidence and remediation per finding;
- a styled **HTML report** that opens in your browser automatically;
- a machine-readable **JSON report** (+ **SARIF**, **Markdown** and **CSV**) for tooling, CI and tickets;
- an overall **security score (0–100) and A–F grade**, plus a kill-chain attack path.

All reports are written to `reports/` and the run log to `logs/` (the exact paths are printed at the end
of every scan). Run `python hades.py` with no `--url` for an interactive menu (quick scan, full scan, the
red-team profiles, CVE intelligence, TLS audit…). The install is clean on Linux, macOS and Windows; the
optional extras (`playwright`, `sslyze`) are skipped gracefully if you don't install them.

<p align="center">
  <img src="assets/screenshots/hades-menu.svg" alt="Hades interactive menu — scan options 1 to 11 and 666" width="820">
</p>

---

## Why Hades

Most scanners hand you a list of *maybe*. Hades is built around a different promise: **every finding is
evidence**, and every piece of evidence comes with the next move.

- **Proof, not noise.** Injection modules confirm the bug (evaluated math for SSTI, scaling time delays
  for blind injection, command output for RCE, file content for LFI) before reporting it.
- **Context for every finding.** CWE, OWASP, MITRE ATT&CK, a CVSS score, a stable ID, a reproducible PoC,
  the matching expert playbook and the relevant offensive tools — attached automatically.
- **A path, not a pile.** All actionable findings are ordered into one kill-chain attack path
  (Reconnaissance to Impact), with copy-paste commands at each step.
- **Client-ready output.** A dark, self-contained HTML report is generated for *every* scan and opens in
  your browser automatically.

**Red-team profiles** go beyond the standard scan: a database exposure audit (`db_scan`), an AI/LLM
attack-surface audit (`ai_scan`), an active exploitation engagement (`engage`), out-of-band blind-vuln
detection (`oob_scan`), CVE intelligence with KEV + EPSS prioritisation (`cve_scan`) and an offensive
TLS/SSL audit (`tls_scan`). Detection-only by default — active steps are gated behind `--exploit`.

➡ **Full feature reference:** [`docs/FEATURES.md`](docs/FEATURES.md).

---

## Documentation

| Guide | What's in it |
|-------|--------------|
| **[Features & Report Guide](docs/FEATURES.md)** | The complete feature set, verified findings, exports (SARIF/Markdown/CSV), retest/diff, coverage ledger, CI gate — and how to read every report badge. |
| **[Installation & Usage](docs/USAGE.md)** | Full install (incl. Docker + optional extras), every command-line flag, the scan profiles, external-tool integrations and example output. |
| **[Module Catalogue](docs/MODULES.md)** | All recon / web / vulnerability modules and the red-team profiles, each mapped to CWE/OWASP/ATT&CK. |
| **[Modules Guide (PDF)](docs/Hades_Modules_Guide.pdf)** | Plain-language explanation of every module — what it checks, the consequence, and the attack it enables. |
| **[Flags Cheatsheet (PDF)](docs/Hades_Flags_Cheatsheet.pdf)** | One-page quick reference of the command-line flags. |
| **[Roadmap](docs/ROADMAP.md)** &middot; **[Changelog](CHANGELOG.md)** | What's planned / in progress, and what recently changed. |

---

## Installation

**Requirements:** Python 3.10+

```bash
git clone https://github.com/YannChich/hades-web-scanner.git
cd hades-web-scanner
pip install -r requirements.txt
python hades.py --url https://example.com      # HTML + JSON reports are generated automatically
```

Optional extras (`playwright`, `sqlmap`, `nmap`/`gobuster`), Docker, and the recommended local
knowledge-base clones are covered in **[docs/USAGE.md](docs/USAGE.md#installation)** — Hades runs fine
without any of them and degrades gracefully.

---

## Usage

Run with just a URL for the interactive menu, or drive it from the command line:

```bash
python hades.py --url http://testphp.vulnweb.com/        # interactive — pick a scan type
python hades.py --url https://example.com --profile full # full scan (default profile)
python hades.py --url https://example.com --profile db_scan   # database security audit
python hades.py --arsenal                                # RedTeam Arsenal (175 tools, no scan)
```

Every scan writes an HTML report (auto-opened) and a JSON report; `--no-open` disables the browser.
The **full flag reference, scan profiles and authenticated-scan examples** are in
**[docs/USAGE.md](docs/USAGE.md#usage)**.

---

## Tech Stack

`httpx` (HTTP) &middot; `Rich` (terminal UI) &middot; `dnspython` &middot; `python-whois` &middot;
`cryptography` (TLS) &middot; `BeautifulSoup4` / `lxml` &middot; `Markdown` &middot; `loguru` &middot;
`mmh3` &middot; optional: `Playwright` (screenshots + browser-verified XSS) &middot; `SSLyze` (TLS audit) &middot;
`sqlmap` (`--exploit`) &middot; external tools: `Nmap` / `Gobuster` (auto-detected, run via `--module`).
Reports: self-contained **HTML** + structured **JSON** (+ SARIF / Markdown / CSV).

---

## Project Structure

```text
hades-web-scanner/
├── hades.py                 # Entry point — `python hades.py --url …`
├── main.py                  # CLI, interactive menu, argument parsing (cli() lives here)
├── config.py                # Profiles, taxonomy, cross-reference maps, constants
├── scanner/
│   ├── engine.py            # Orchestration, threading, rate limiting, HTML auto-open
│   ├── crawler.py           # Shared site crawler
│   ├── severity.py          # Single source of truth for severity ordering/styles
│   ├── recon/  web/  vulns/ # The scan modules
│   ├── db/   ai/   offensive/   oob/   # Red-team profiles (db_scan, ai_scan, engage, oob_scan)
│   ├── cve/                 # CVE Vulnerability Intelligence (cve_scan, menu option 8)
│   ├── tls/                 # Offensive TLS/SSL audit via SSLyze (tls_scan, menu option 9)
│   ├── intel/               # Skills-library enrichment (ATT&CK/tag matching, red+blue playbooks) + Skills Library page
│   ├── integrations/        # Optional external tools: Nmap, Gobuster (standalone single-modules)
│   └── output/              # Console, scoring, attack path, HTML + JSON reports
├── data/vulndb/            # CVE module: aliases.json (tracked) + local SQLite DB (git-ignored)
├── docs/                    # Reference docs + PDFs + their generator scripts
├── tools/                   # Dev utilities (import check, playbook bundle builder)
├── tests/                   # pytest suite
└── docker/                  # Dockerfile + compose
```

---

## Contributing

Contributions are welcome.

1. Fork and create a feature branch: `git checkout -b feature/new-module`.
2. Add at least one test under `tests/` (the suite is split by theme — `test_vulns.py`, `test_web.py`, …).
3. Open a pull request describing what the module detects.

New scan modules follow the `run(engine: ScanEngine) -> list[Finding]` signature and must handle their
own exceptions without crashing the engine. Active injection modules reuse `scanner/vulns/_common.py`
(crawler parameters/forms, safe-mode check, proof URLs). See [CONTRIBUTING.md](CONTRIBUTING.md) for the
quality gate, and [CHANGELOG.md](CHANGELOG.md) for recent changes.

---

## Disclaimer

Hades is intended for **authorised security testing only** — your own systems, or targets you have
**explicit written permission** to assess. Scanning or exploiting systems without authorisation is
illegal in most jurisdictions. Active exploitation is opt-in and gated behind a per-target confirmation;
the project ships detection-only by default. The author accepts no liability for misuse.

---

## License

Released under the [MIT License](LICENSE).

<p align="center"><sub>If Hades is useful to you, consider leaving a star — it helps the project grow.</sub></p>
