# Hades — Installation & Usage

> Full install, command-line and profile reference for Hades. For a quick overview see the
> [README](../README.md); the feature deep-dive is in [`docs/FEATURES.md`](FEATURES.md) and the
> module catalogue in [`docs/MODULES.md`](MODULES.md).

## Installation

**Requirements:** Python 3.10+

```bash
git clone https://github.com/YannChich/hades-web-scanner.git
cd hades-web-scanner

pip install -r requirements.txt

python hades.py --url https://example.com      # that's it — HTML + JSON reports are generated

# Optional extras (Hades runs fine without them):
playwright install chromium    # homepage screenshots + browser-verified DOM/stored XSS
pip install sqlmap             # enables the --exploit sqlmap launcher
sudo apt install nmap gobuster # service/version + content-discovery integrations (run via --module)
```

**Install as a command** — once packaged, Hades installs with `pip` and runs as `hades`:

```bash
pip install .
hades --url https://example.com
```

**Docker**

```bash
docker compose -f docker/docker-compose.yml build
docker compose -f docker/docker-compose.yml run --rm webscan --url https://example.com
```

**Recommended — full local experience (optional)**

Hades cross-references two external knowledge bases. Clone them *next to* the project so every playbook
link and the RedTeam-Tools PDF resolve locally. Without them Hades still runs and falls back to GitHub
links — nothing breaks.

```bash
# run in the PARENT folder, alongside hades-web-scanner/
git clone https://github.com/mukul975/Anthropic-Cybersecurity-Skills   # expert playbooks
git clone https://github.com/A-poc/RedTeam-Tools                        # red-team tool catalogue
```

See [Cross-Referenced Integrations](MODULES.md#cross-referenced-integrations) for how the clone affects
playbook and tool references.

---

## Usage

**Interactive (menu-driven, minimal flags)** — run with just a URL and Hades walks you through the
scan type and exploitation choices:

```bash
python hades.py --url http://testphp.vulnweb.com/
# or fully interactive (also prompts for the URL):
python hades.py
```

Every scan always generates the HTML report and auto-opens it (`--no-open` to disable).

**Command line**

```bash
# Full scan (default profile)
python hades.py --url https://example.com --profile full

# Quick passive surface scan
python hades.py --url https://example.com --profile quick

# Database security audit (red-team)
python hades.py --url https://example.com --profile db_scan

# AI / LLM attack-surface audit
python hades.py --url https://example.com --profile ai_scan

# Active exploitation engagement (asks for authorisation)
python hades.py --url https://example.com --profile engage

# Out-of-band / blind vulnerabilities (auto-tunnels via cloudflared behind NAT)
python hades.py --url https://example.com --profile oob_scan

# Upgrade in-band SSRF/XXE to OUT-OF-BAND PROOF (authorised targets only):
# with --exploit + a reachable --oob-host, the full-profile SSRF and XXE modules
# also fire a callback payload and mark a finding verified only on a real hit.
python hades.py --url https://example.com --profile full --exploit --oob-host <reachable-ip>

# CVE Vulnerability Intelligence — run the interactive menu and pick option 8
python hades.py --url https://example.com          # then choose [8] CVE Vulnerability Intelligence

# Offensive TLS/SSL audit (SSLyze) — protocols, ciphers, certs, Heartbleed/ROBOT/CCS
python hades.py --url https://example.com --profile tls_scan

# RedTeam Arsenal — a searchable reference page of 175 offensive tools by attack type
python hades.py --arsenal          # opens an HTML catalogue (no scan; also menu option 666)

# Skills Library — a searchable page of the 754 expert playbooks Hades draws on, by subdomain
python hades.py --skills           # opens an HTML catalogue (no scan; also menu option 10)

# (one-time) bulk-load the full NVD corpus for offline CVE matching — optional NVD_API_KEY speeds it up
python tools/build_vulndb.py                       # then cve_scan matches ~270k CVEs locally, offline

# Every scan writes both an HTML report (auto-opened) and a JSON report — no flag needed.

# Authenticated scan — log in first, then crawl + test the logged-in surface (IDOR/BOLA included)
python hades.py --url https://example.com \
  --login-url https://example.com/login \
  --login-data "username=admin&password=secret" --login-check "Logout"

# Through a proxy, with a session cookie
python hades.py --url https://example.com --proxy http://127.0.0.1:8080 --cookies "session=abc123"

# Authenticated + active IDOR confirmation (authorised targets only): proven cross-object reads are
# upgraded to "verified" and the differential written to loot/
python hades.py --url https://example.com \
  --login-url https://example.com/login --login-data "username=admin&password=secret" \
  --login-check "Logout" --exploit
```

### All command-line options

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--url` | `-u` | — | Target URL (required, or prompted interactively) |
| `--profile` | `-p` | `full` | `quick` `passive` `cms` `full` `db_scan` `ai_scan` `engage` `oob_scan` `tls_scan` (`cve_scan` is menu option 8) |
| `--module` | `-m` | — | Run a single module only (e.g. `headers_check`); overrides `--profile` |
| `--no-open` | | `false` | Do not auto-open the HTML report in a browser (both HTML + JSON are always written) |
| `--arsenal` | | `false` | Open the **RedTeam Arsenal** — a searchable HTML catalogue of 175 offensive tools by attack type, each with its project/GitHub link (no scan; also menu option **666**) |
| `--skills` | | `false` | Open the **Skills Library** — a searchable HTML catalogue of the 754 expert playbooks Hades draws on, grouped by subdomain, each linking to its full write-up (no scan; also menu option **10**) |
| `--retest` | | `false` | Diff the scan against the target's previous run — labels every finding **new / still-present / fixed**, shows the score delta, and records the run under `reports/history/` (first run becomes the baseline) |
| `--diff-only` | | `false` | With `--retest`: show only the findings **new** since the last scan (the retest panel still reports fixed / still-present). The score reflects the full posture |
| `--resume` | | `false` | Persist scan progress to `reports/checkpoints/` as each module finishes; if an earlier run of the same target + profile was interrupted, skip the modules already done and run only the rest. A clean, complete run clears the checkpoint |
| `--scope` | | — | Allowlist a host or host/path for the engagement (repeatable; e.g. `*.example.com`, `example.com/api`, `example.com:8443`, `10.0.0.0/24`). The target host is always in scope on its own port; anything not allowed is blocked before the request leaves, redirects included. An invalid pattern stops Hades |
| `--deny` | | — | Denylist a host or host/path (repeatable); **deny wins** over `--scope` (e.g. `logout.example.com`) |
| `--scope-file` | | — | Read scope patterns from a file (one per line; `!` prefix = deny, `#` = comment). Merged with `--scope` / `--deny`. A missing or empty file stops Hades |
| `--ignore-file` | | `./.hadesignore` | Suppress triaged false positives listed in a `.hadesignore` file. Rules: `module:<name>`, `id:<finding_id>`, `fingerprint:<hex>`, `title:<glob>`; a bare line matches a finding ID or fingerprint. Suppressed findings are dropped before scoring/reporting |
| `--fail-on` | | — | **CI gate**: exit non-zero (**code 3**) if any finding is at or above this severity (`info` / `low` / `medium` / `high` / `critical`). Honours `.hadesignore`; the scan and reports are unchanged. Unknown/absent = fail-open (exit 0) |
| `--schema` | | — | Print the JSON Schema (draft 2020-12) for the JSON report to stdout and exit (no scan). A stable contract for tooling that consumes `reports/*.json` |
| `--config` | | `./hades.toml` | Read default flag values from a TOML file (keys under a `[hades]` table). An explicit flag on the command line always overrides the config |
| `--exploit` | | `false` | Launch sqlmap on confirmed SQL injections (authorised targets only) |
| `--bruteforce` | | `false` | Spray common credentials at login forms and Basic-Auth (authorised only) |
| `--oob-host` | | auto | Reachable callback address for `oob_scan` (public IP / tunnel) |
| `--oob-port` | | `0` | OAST callback listener port (`0` = auto-pick) |
| `--proxy` | | — | HTTP/HTTPS proxy URL |
| `--threads` | `-t` | `10` | Concurrent thread count |
| `--quiet` | | `false` | Noise profile: slow and polite — a single request lane, long delay and extra timing jitter to stay under the radar (authorised engagements) |
| `--aggressive` | | `false` | Noise profile: fast and loud — maximum request lanes, minimal delay, no jitter (robust, authorised targets only) |
| `--ignore-robots` | | `false` | Ignore robots.txt restrictions |
| `--wordlist` | `-w` | built-in | Custom wordlist path |
| `--cookies` | | — | Cookie header string |
| `--auth-token` | | — | Bearer token for the Authorization header |
| `--login-url` | | — | Log in before scanning so the crawler + active modules run **authenticated** (form action / login page; relative to `--url` is fine). Use with `--login-data` |
| `--login-data` | | — | Login credentials as form data (e.g. `"username=admin&password=secret"`); CSRF hidden fields are auto-replayed |
| `--login-check` | | — | Text proving the session is authenticated (e.g. `"Logout"`) — confirms the login |

---

## Scan Profiles

| Profile | Type | Description |
|---------|------|-------------|
| `quick` | Fast | Passive surface scan (basic info, headers, SSL, robots) |
| `passive` | Moderate | All recon and passive web modules, no active probing |
| `cms` | Targeted | CMS detection, admin panels, CVE mapping |
| `full` | Thorough | Everything, including the injection arsenal (default) |
| `db_scan` | Red team | Database security audit |
| `ai_scan` | Red team | AI/LLM attack surface (OWASP LLM Top 10 + ATLAS) |
| `engage` | Offensive | Active engagement — auto-exploit confirmed RCE/LFI/SSRF |
| `oob_scan` | Offensive | Out-of-band detection of blind SSRF/RCE/XSS |
| `cve_scan` | Intelligence | CVE Vulnerability Intelligence (menu option 8) — CVE matching + KEV/EPSS prioritisation |
| `tls_scan` | Red team | Offensive TLS/SSL audit (menu option 9) — SSLyze protocols/ciphers/certs + Heartbleed/ROBOT/CCS |

---

## External Tool Integrations

Hades optionally drives two best-in-class external scanners, offered as **standalone single-modules**
(the interactive **Single module** menu, or `--module <name>`) — not bundled into a scan profile. Each
runs the real tool when it's installed and degrades gracefully to a single INFO install-hint when it's
not; Hades **never hard-depends** on them and shells out rather than reimplementing the engine. Active →
**skipped in safe mode**. Findings flow through the normal pipeline (severity, evidence, CWE/OWASP/ATT&CK,
playbooks).

| Tool | Module | What Hades does with it |
|------|--------|------------------------|
| **[Nmap](https://nmap.org/)** | `nmap_scan` | `-sV` service/version (+ OS) fingerprinting on the resolved host — the depth the built-in socket `port_scan` can't reach; each open port rated by exposure |
| **[Gobuster](https://github.com/OJ/gobuster)** | `gobuster_scan` | Fast Go content/directory discovery with Hades' wordlist (proxy/cookies/UA honoured); defers classification to `dir_scan`/`sensitive_files` |

```bash
sudo apt install nmap gobuster                              # install the engines you want
python hades.py --url https://example.com --module nmap_scan     # run a single tool
python hades.py --url https://example.com --module gobuster_scan
```

---

## Example Output

The unified kill-chain attack path, grouped by MITRE ATT&CK tactic with copy-paste commands:

```text
────────────────────────── Attack Path — Kill Chain ───────────────────────────
  4 actionable step(s) across 3 ATT&CK phase(s), in attacker order.

▼ Initial Access  TA0001
   1.  CRITICAL  SQL Injection (error): id            SQLI-D65F · T1190
                 $ sqlmap -u 'http://t/p?id=1' --batch --dbs
                 playbook: exploiting-sql-injection-vulnerabilities    tools: nuclei
▼ Credential Access  TA0006
   2.  CRITICAL  .env file exposed                    SENSIT-7EDB · T1552.001
                 $ curl -sk "http://t/.env"
   3.  HIGH      Exposed .git directory               GIT-0D07 · T1552.001
                 $ git-dumper http://t/.git/ ./loot_src
▼ Discovery  TA0007
   4.  LOW       Open port 6379 (Redis)               PORT-1F15
                 $ nmap -sV -p 6379 10.0.0.5
```

Reports are written to `reports/` (HTML and JSON, every scan) and logs to `logs/`.
