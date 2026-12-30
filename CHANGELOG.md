# Changelog

All notable changes to **Hades** are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project aims to keep the CLI and the
JSON report backward-compatible.

## [Unreleased]

### Added
- **Framework HTML-binding sink detection** (`js_recon` / `js_sinks`, CWE-79 / CWE-1336). A static companion to
  the browser-driven DOM-XSS and `csti_detect` passes: it reads the site's own templates/scripts and flags an
  Angular `[innerHTML]`/`bind-innerHTML` or Vue `v-html` binding whose expression references an explicit
  attacker-influenced source (a URL member, `document.referrer`/`window.name`, or a router query/param accessor)
  with no visible sanitiser. Low-false-positive by design — a plain component field, text interpolation or a
  guarded value (DOMPurify, `.sanitize()`, a `| sanitize` pipe) is never flagged. An Angular
  `DomSanitizer.bypassSecurityTrust…` call is noted as disabling Angular's built-in HTML sanitiser (Vue's
  `v-html` never sanitises). Detection-only; reported LOW.
- **Client-side template injection detection** (`csti_detect`, CWE-1336). Server-side template injection is caught
  by `ssti_detect`; this new module catches a reflected `{{7*7}}`/`${7*7}` that a client-side framework
  (AngularJS/Vue) evaluates to `49` **in the browser**, where an HTTP-only scanner is blind. It drives headless
  Chromium and confirms the computed product (two independent prime expressions) appears in the rendered DOM while
  the literal does not, with a benign-baseline guard. Detection-only, skipped in safe mode and when no browser is
  available. Added to the `full` vulnerability profile (77 modules).
- **XPath and LDAP injection now test forms, not just URL parameters.** `xpath_detect` and `ldap_detect` run over
  the shared injector plumbing, so an XML- or directory-backed login form (the classic sink) is probed as well as
  query parameters. CSRF/framework tokens refresh before each submit and the probe value never exceeds the
  metacharacter payload.
- **Request bodies read from JavaScript.** `js_endpoints` now extracts the fields each request's body sends —
  object literals (including nested `address.city` and `items[].id`), `JSON.stringify(...)`,
  `new URLSearchParams(...)`, `FormData.append(...)`, `"a="+e+"&b="`-style query strings, and a body written in a
  variable just above the call. `js_recon` adds a **"Sensitive Fields Sent by the Client"** finding (INFO, CWE-915)
  listing requests whose body sets a role, an amount or an owner — the places to test for mass assignment by hand.
- **Coverage** now reports how many data-changing requests were read in the site's JavaScript and never sent.

### Changed
- **`csti_detect` now verifies client-side template injection through path segments and reflected headers**
  (`Referer` / `X-Forwarded-Host`), not only query parameters. Any reflected input that lands in a region the
  framework compiles is the same sink, so the reflection pre-filter and the headless-browser confirmation now
  cover all three input classes (the two independent-product + benign-baseline guard is unchanged). Findings name
  the input class and, for a header, carry a replay hint.
- **Injection modules test each input per endpoint.** Inputs were deduped by name alone, so a parameter such as
  `id` was probed on one page and its finding title collided with the same name elsewhere. Inputs are now selected
  per endpoint (path ids normalised so `/users/1` and `/users/2` count once, spread bounded), and finding titles
  carry the endpoint (`SQL Injection: id in /product`). Anti-CSRF tokens and framework state are tested once.

### Fixed
- **Retest and IDs** no longer change when only a count in a title does ("Archived URLs Discovered (112)" → "(113)"
  was reported as one fixed finding and one new one). IDs of findings whose title holds a count change once:
  update any `id:` or `fingerprint:` rule in `.hadesignore` that targets them.
- **`headers_check`** reads the CSP and the referrer policy a page sets with `<meta>` tags, and keeps the last
  value of a `Referrer-Policy` fallback list, as browsers do.
- **`js_recon`** no longer calls "hidden" an endpoint that the site links to.
- **CSP analysis** follows browsers: several policies all apply, a repeated directive is ignored, and hosts,
  schemes and `'unsafe-inline'` don't count next to `'strict-dynamic'`. Google's recommended strict policy no longer
  raises warnings, nor do allowlisted hosts limited to a harmless path (`https://www.google.com/recaptcha/`).
- **`clickjacking`** reports a page whose CSP `frame-ancestors *` cancels `X-Frame-Options: DENY`, and accepts an
  `X-Frame-Options` header sent twice.
- **Source scanners read the site's own scripts.** `secrets_scan` (already), `llm_recon` (AI keys + SDK
  fingerprints), `db_security` (connection strings) and `cloud_buckets` (referenced buckets) scanned only the
  crawled HTML, so a secret that lives in a bundled `.js` — where secrets usually are — was missed.
- **`websocket_detect`** looks for endpoints in the site's scripts too, including addresses built from
  `location.host`; calls the Origin validated only when the site's own Origin is accepted; and with `--exploit`
  finds the pong of a server that speaks first.
- **`js_libs`** identifies self-hosted libraries whose file name carries no version (`jquery.min.js`), from the
  version banner of 13 libraries. It used to look for banners in inline scripts only.
- **`secrets_scan`** really reads source maps: it looked for them among the crawled pages, which never include
  scripts. `js_recon`, `js_libs` and `secrets_scan` now share one download of the site's scripts.
- **Scope in the headless browser.** Popups, WebSockets, shared workers and service workers opened by the site
  could reach out-of-scope hosts. A scoped browser pass now goes through a local proxy that refuses them. Only an
  `http://` `--proxy` can be combined with it; with another kind, Hades warns that these are not checked.
- **Hung modules** no longer keep the modules queued behind them from starting, nor delay the end of the process
  (Ctrl+C included). External tools still running are killed on exit.
- **Scope enforcement.** `--scope` / `--deny` now apply to every redirect hop, to the headless browser and
  to raw port probes, and can no longer be sidestepped by a port, an encoded path or a `..` segment.
  Patterns accept `host:port` and CIDR ranges. An unreadable scope file, config or pattern stops Hades.
- **Operator session.** `--cookies` / `--auth-token` are no longer sent to third-party hosts, and are kept
  across the target's own redirects (the cookie used to be dropped, logging the scan out).
- **`--proxy`** works with an intercepting proxy (Burp, ZAP) on HTTPS targets.
- **`subdomain_scan`** no longer enumerates `co.uk` or `github.io` for a target below them;
  **`websocket_detect`** no longer probes third-party sockets.
- **Crawler** follows a site to its canonical `www.` host and ignores pages that land on another site.
- **`ssl_check`** detects TLS 1.0/1.1 left enabled behind a modern default, untrusted chains and
  certificates without SAN, and accepts certificates issued for an IP address.
- **`dns_check`** examines the registrable domain, and no longer reports a failed lookup as a missing record.

### Added
- **Endpoints read from JavaScript** (`scanner/js_endpoints.py`): API calls are rebuilt from bundles and source maps
  with their method, parameters and placeholders. `js_recon` lists the unlinked ones and the application's routes; the
  plain GET requests with parameters are tested by the injection modules, which used to see only crawled links.
- **`sri_check`** reports third-party scripts without `integrity` that a restrictive CSP lets in.
- **`headers_check`** reports crawled pages whose CSP is missing or weaker than the home page's.
- The HTML report shows the evidence of information findings; the coverage panel counts inputs found in JavaScript.
- **`subdomain_scan` — aliases of names that no longer exist.** A sub-domain whose CNAME target is gone doesn't
  resolve and used to be dropped, although it is the usual takeover case. HIGH when the target belongs to a cloud
  service that lets the name be created again (Azure, Elastic Beanstalk) or to a missing domain, LOW otherwise.
- **`sourcemap_exposure`** — reports source maps served in production: LOW when they embed the site's own code,
  INFO when they only name files or cover public libraries. Outside the passive profile and safe mode, it also
  tries `<script>.map` for scripts that announce none. CWE-540.
- **`dns_check` — SPF lookup limit**: flags a record needing more than 10 DNS lookups, includes counted.
- **`http2_check` — H2.TE front-end posture** (`--exploit`): checks whether an HTTP/2 front-end refuses a
  `transfer-encoding` header, using a self-consistent request that cannot desynchronise a connection. The
  `h2` dependency is now part of the `[full]` extra (and `[http2]` alone).
- **`http2_check` — passive HTTP/2 negotiation posture.** A new read-only recon module that opens one
  HTTP/2-capable connection and reports whether the target negotiates HTTP/2 over TLS (ALPN `h2`) or is
  HTTP/1.1 only. HTTP/2 → INFO plus a `smuggling_scaffold` marker (groundwork for a later H2-downgrade
  request-smuggling indicator); HTTP/1.1-only → INFO downgrade-only posture. Sends no smuggling payload,
  is not gated behind `--exploit`, honours the engagement scope, and degrades gracefully to an INFO
  "skipped" finding when the optional `h2` package is absent. Wired into the passive/full profiles and
  taxonomy (CWE-16, A05). 7 tests.
- **`graphql_detect` — batching-amplification and missing-CSRF-defence indicators.** Two new
  detection-first checks on a discovered GraphQL endpoint, both sending only benign `__typename`
  payloads: a single bounded 5-operation JSON-array POST flags unbounded query batching (LOW, CWE-770)
  when the server resolves the whole array — a DoS multiplier that also bypasses per-request rate
  limiting; and a form-encoded POST + `?query=` GET probe flags a missing CSRF defence (MEDIUM,
  CWE-352) when the endpoint answers those CORS "simple requests" that skip the preflight. +4 tests.
- **`xmlrpc_detect` — exposed XML-RPC endpoint + high-risk method detection.** A new detection-first
  web module. A single GET discovers a conventional XML-RPC endpoint (WordPress `/xmlrpc.php` and
  others) by its fingerprint; then, outside safe mode, one benign read-only `system.listMethods` POST
  enumerates the advertised methods and flags the two classic abuse vectors **by name only** —
  `pingback.ping` (SSRF / reflective-DDoS, CWE-918) and `system.multicall` (brute-force amplification,
  CWE-307), both MEDIUM. The method list is parsed with a plain regex (no XML entity resolution → the
  scanner can't be XXE'd), and a catch-all/WAF that echoes the fingerprint on a random bogus path is
  suppressed to avoid a false positive. Hades never sends a pingback, issues a multicall or submits a
  credential. Wired into the `full` profile, taxonomy (default CWE-749) and nuclei map. 8 tests.
  *Extended 2026-12-13:* discovery broadened to Drupal `/services/xmlrpc`, Ghost and generic `/RPC2`
  mounts with engine-agnostic fingerprints, and the endpoint finding now labels the stack
  (wordpress/drupal/ghost/generic). A `--exploit`-gated, detection-first **pingback liveness**
  confirmation sends one ping with an unroutable `.invalid` source (RFC 6761): a pingback-family fault
  proves the SSRF handler is live without the probe reaching any real host, and tells a wired handler
  apart from a listed-but-unimplemented `-32601`. An **authentication-surface** note flags advertised
  `wp.*`/`metaWeblog.*`/`blogger.*`/`mt.*` credential methods (LOW + CWE-307 when `system.multicall`
  amplifies brute force, else INFO + CWE-287). A further gated stage (`--exploit` **+** `--oob-host`)
  reuses the `scanner/oob` listener: Hades sends one pingback whose source is a unique callback URL and
  upgrades the finding MEDIUM → HIGH / `verified` / `oob_confirmed` **only** on a genuine inbound hit —
  real out-of-band proof the SSRF vector is live, never fabricated. +12 tests total.
- **`websocket_detect` — gated active CSWSH confirmation (`--exploit`).** After a cross-origin
  handshake is accepted, `--exploit` opens a raw socket, repeats the foreign-`Origin` handshake and
  sends a single RFC 6455 ping control frame; a matching pong upgrades the CSWSH finding MEDIUM → HIGH
  (`active_confirmed`, verified) by proving a live, usable cross-origin channel. A ping carries no
  application data, so the confirmation never transmits an application message; the step is skipped
  behind a proxy and in safe mode, and the default run stays handshake-only. 11 tests.
- **`headers_check` — over-permissive Permissions-Policy.** A present Permissions-Policy that grants a
  powerful, privacy-sensitive feature (camera, microphone, geolocation, payment, usb, display-capture,
  …) to every origin via `*` is now flagged MEDIUM, since any embedded iframe can then use the
  capability on the page's behalf. (Missing-header posture and over-permissive `Referrer-Policy` were
  already covered.) 6 tests.
- **`cookie_analysis` — broad-Domain scoping check.** A session/auth cookie served with an explicit
  `Domain` attribute is shared with that domain and every sub-domain (RFC 6265), so a compromised or
  attacker-registered sub-domain receives the session cookie. `cookie_analysis` now flags this as a
  LOW hardening indicator (host-only cookies are the safe default), normalising a leading dot and
  noting a two-label registrable apex; `__Host-` cookies stay with the prefix check and non-session
  cookies are ignored to stay low-FP. The existing `SameSite=None`-without-`Secure` and
  `__Host-`/`__Secure-` prefix-violation checks gained explicit regression tests. 8 tests.
- **Software component inventory (SBOM-lite)** (`scanner/output/components.py`). A new, pure
  aggregation of the technologies + versions Hades already detects (`tech_stack`, `js_libs`,
  `cms_detect`, and the version-based `php2shell`/`java4shell` CVE modules) into a single,
  de-duplicated CycloneDX-lite component list — no new requests are sent. Each component carries its
  CycloneDX type (library/framework/application), category, detecting source module(s), the known CVE
  ids surfaced by `js_libs`, and a best-effort `purl` coordinate for recognised packages. The list is
  embedded in the JSON report under `components` (schema bumped to 1.1.0) and rendered as a
  DA-consistent **Components** panel in the HTML report. A credibility + downstream-tooling win that
  feeds SCA/CI directly. 13 tests.
- **Known-vulnerable JavaScript library detection** (`scanner/web/js_libs.py`, retire.js-style). A
  passive, detection-only check (CWE-1104 / A06:2021 Vulnerable and Outdated Components) that reads the
  library + version from `<script>` URLs (filenames, CDN path segments, WordPress `?ver=`) and flags a
  version that falls inside a documented vulnerable range, naming the CVE — jQuery (<3.5.0), jQuery UI
  (<1.13.2), AngularJS (1.x), Bootstrap (<3.4.1 / <4.3.1), Lodash (<4.17.21), Moment.js (<2.29.4) and
  Handlebars (<4.7.7, HIGH/RCE). To stay low-false-positive it reports only a confidently-extracted
  version in a tracked range; a library whose version can't be read is left unreported. Wired into the
  passive + full profiles, taxonomy and tool map. 12 tests.
- **`js_libs` breadth.** The detector now also reads versions from `<link rel=stylesheet/preload>`
  CSS URLs (so Bootstrap's version is caught even when it only appears in the stylesheet), accepts the
  CDN `@version` separator (jsdelivr/unpkg) across libraries, and tracks eight more widely-deployed
  libraries against documented CVE ranges: jQuery Validation (<1.19.5, ReDoS), Vue 2.x (end-of-life),
  DOMPurify (<2.5.0 / <3.1.3, mXSS bypass), Underscore (1.3.2–1.12.0, `_.template` injection),
  Select2 (<4.0.8, XSS), TinyMCE (<5.10.7 / 6.0–6.3.0, mXSS), Axios (<0.21.1 SSRF; <0.28.0 / 1.x
  <1.6.0 CSRF) and SWFObject (Flash EOL). jQuery's `?ver=` matching was tightened so a plug-in such
  as `jquery.validate.min.js?ver=…` is no longer misattributed to jQuery. +20 tests.

## [1.0.0] - 2026-12-10

### Added
- **Versioned releases (release process).** A pushed `vX.Y.Z` tag now produces a GitHub Release via
  `.github/workflows/release.yml`: it verifies the tag against the single-sourced `_version.py`, runs
  the quality gate, builds the sdist + wheel, and publishes a release whose notes are the matching
  `CHANGELOG.md` section — single-sourced through `tools/extract_changelog.py`, never re-typed. The
  process is documented in `docs/RELEASING.md`. This is the first cut tag, so `main` stops being the
  only citable reference.
- **HTTP request-smuggling (desync) indicator** (`scanner/vulns/smuggle_detect.py`). A detection-first,
  **timing-only** CL.TE / TE.CL probe (CWE-444 / A05, MITRE T1190): it times a well-formed request
  against two deliberately-ambiguous Content-Length + Transfer-Encoding payloads sent on an isolated,
  immediately-closed `Connection: close` socket. A reproducible hang while the baseline stays fast flags
  a desync (HIGH) — so a slow or unresponsive target can't false-positive. It **never splits a request
  or poisons a shared queue**; request-splitting confirmation is deliberately not implemented (that
  would make Hades an attack framework). Gated out of safe/passive mode and skipped when a proxy is
  configured; wired into the `full` vuln profile, taxonomy and tool map. `--exploit` adds a stricter
  timing-only confirmation round (extra repetitions + a fast control between them) that upgrades the
  indicator to `verified`.

### Changed
- **README slimmed** from 767 to ~205 lines. The deep per-feature / per-flag / per-module content moved
  into `docs/FEATURES.md` (full feature set + report-badge guide), `docs/USAGE.md` (install, every flag,
  scan profiles, external-tool integrations, example output) and `docs/MODULES.md` (module catalogue +
  red-team profiles + cross-referenced integrations); the README now opens with the overview, quick
  start, one screenshot and a Documentation table linking all three. Content was moved, nothing deleted.

### Added (earlier)
- **External tool integrations** (`scanner/integrations/`). Hades optionally drives **Nmap** (`-sV`
  service/version + OS on the resolved host) and **Gobuster** (fast content discovery) when they're
  installed, degrading gracefully to a single INFO install-hint when they're not — offered as
  **standalone single-modules** (the Single-module menu / `--module nmap_scan` / `--module
  gobuster_scan`), not bundled into a scan profile. Active → skipped in safe mode; findings flow through
  the normal report pipeline.
- **Stored & DOM-based XSS detection (`xss_detect`).** Beyond the existing context-aware *reflected*
  pass, `xss_detect` now (1) detects **server-rendered stored XSS** — it submits a form field and
  re-checks the *display* pages, not just the submission's own response — and (2) ships an optional
  **browser-verified DOM/stored** pass (`scanner/vulns/dom_xss.py`, headless Chromium via Playwright)
  that catches payloads written into the DOM by client-side JS (`innerHTML`, `location.hash`, …) which
  never appear in the HTTP response and only execute in a browser — covering **form-field**, **URL
  `#fragment`** and **reflected query-parameter** sinks. The last catches event-handler-attribute XSS
  (`onload="…('PARAM')…"`) where the server entity-encodes the quote (`&#39;`) but the browser decodes
  it before running the JS — which an HTTP-only check wrongly reads as safe; a browser-verified HIGH
  there supersedes the old "reflected but encoded" LOW. Benign, token-based, detection-only; degrades to an
  install hint when Playwright/Chromium is absent. A shared `scanner/browser.py` helper centralises the
  self-healing Chromium bootstrap (also used by `screenshot`).
- **Evidence-grade findings.** Every actionable finding now carries a structured proof block
  (`raw["evidence"]`) — the exact request sent, the response status/size/content-type, and the
  indicator that triggered it — rendered as a `⧉ evidence` line in the console, a green evidence box
  in the HTML report, and the `evidence` array in JSON. Backed by a single shared builder
  (`scanner/evidence.py`).
- **Exploitation walkthroughs.** Every exploitable finding ships an ordered, copy-paste kill chain
  (`raw["exploitation"]`) tailored to the real URL/parameter — sqlmap for SQLi, commix for command
  injection, tplmap for SSTI, file-read→RCE for LFI, cloud-metadata pivot for SSRF, dalfox for XSS,
  jwt_tool for JWT, git-dumper/aws-s3 for exposed `.git`/buckets, and more — shown as a `⛓ exploit
  chain` in the console and a collapsible **Exploitation walkthrough** in HTML.
- **Database audit (`db_scan`) red-team upgrades.** Modern MongoDB detection (OP_MSG 2013), new
  unauthenticated probes (ClickHouse, etcd, InfluxDB, Neo4j, Zookeeper, Cassandra), MSSQL default
  credentials, deeper `--exploit` extraction (Mongo/ClickHouse/Redis + richer in-band SQLi + Supabase
  RLS test), and version→CVE correlation.
- **AI/LLM audit (`ai_scan`) red-team upgrades.** More AI-infra engines (Ray/ShadowRay, MLflow,
  ComfyUI, Langflow, Xinference…), unauthenticated vector-DB detection (Qdrant/Weaviate/Chroma/Milvus),
  more provider key patterns + a GCP/Vertex service-account detector, MCP tool enumeration, model
  fingerprint + PII extraction under `--exploit`, and version→CVE correlation.
- A self-contained **example HTML report** under `docs/example-report/`.
- This `CHANGELOG.md`.

### Changed
- **Concurrent token-bucket rate limiter** so the thread pool actually parallelises (heavy modules
  finish instead of being cut off); safe/passive mode stays a single polite lane.
- Full-scan **orchestration hardening**: per-module timeout watchdog, pre-flight reachability check,
  shared idempotent-GET cache (homepage/robots/sitemap fetched once), a **circuit breaker** that backs
  off when the target stops responding, and an end-of-run timing summary.
- **Informational (INFO) findings are presented separately** from real vulnerabilities in both the
  console and the HTML report, so context never looks like a vulnerability.
- Safe-mode detection is now centralised on `ScanEngine.is_safe_mode()` (removing four duplicate
  per-module copies).

### Fixed
- **Subdomain-takeover false positives**: a takeover is now reported only when the sub-domain's DNS
  actually points at the suspected service (CNAME chain matches e.g. `*.amazonaws.com` /
  `*.herokudns.com`, or the IP is in a service range) **and** the page carries that service's
  unclaimed-resource fingerprint. A generic 404 alone (e.g. an App Engine `*.appspot.com` page) no
  longer matches, and services whose only fingerprint is a generic 404 (Unbounce) report Medium
  "verify" instead of High.
- **Sensitive-file false positives**: a `200` is validated by body length, content-type and
  file-specific indicators before it is confirmed; an empty/served-but-blank file (e.g. an empty
  `/.htaccess`) degrades to a calm low finding instead of a false-positive critical.
- **`dir_scan` no longer double-reports** specialist-owned sensitive/backup/VCS paths now present in
  the expanded wordlists — it defers them to the dedicated, content-validating modules.
- **Reflected XSS / injection in stateful (ASP.NET) POST forms** is detected by re-fetching fresh
  hidden tokens (`__VIEWSTATE`/`__EVENTVALIDATION`/CSRF) before each submission.

[Unreleased]: https://github.com/YannChich/hades-web-scanner/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/YannChich/hades-web-scanner/releases/tag/v1.0.0
