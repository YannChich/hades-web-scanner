# Hades — Roadmap & Backlog

> Working backlog for Hades. The daily autonomous session reads this file, picks the
> **top unchecked task** in **In progress / Next up**, implements it in small atomic
> commits, ticks the box, and moves the entry to **Done** with its date.

## How the daily session works

- Runs ~1h/day. Scope is **building the tool** (code, modules, tests, docs, refactors) —
  never running Hades against live external targets.
- Keep the project's DA: a cohesive dark Kali / red-team aesthetic, detection-only by default,
  offensive actions gated behind `--exploit`.
- Quality gate before every push: `python tools/check_imports.py`, `pytest`, `ruff check .` **and**
  `mypy scanner main.py config.py` must pass. All are BLOCKING in CI, so a green `pytest` alone is not
  enough (auto-fix trivial lint issues with `ruff check --fix .`).
  Never leave `main` broken. No filler/empty commits.
- Atomic commits: one coherent change = one commit. Add/extend tests for new behaviour.
- When a backlog item is done, check it off here and append a one-line entry under **Done**.

---

## In progress / Next up (priority order)

> **Standing emphasis (set 2026-11-24):** sessions should keep a **balanced mix** across three
> tracks — (1) **new detection modules** (broaden vulnerability coverage), (2) **new active
> capabilities gated behind `--exploit`** (verified exploitation/proof, detection-first by default),
> and (3) **improving existing modules** (accuracy / fewer false positives, more payloads, hardening,
> test coverage). Rotate between the three rather than draining one. Always: detection-only by
> default, active actions gated behind `--exploit`, authorised targets only, no malware, nothing
> illegal. If an idea drifts toward an "attack framework" rather than a detection/verification
> scanner, reframe it as detection/verification and note it in the end-of-session summary.

> **Engineering-hardening sprint (added 2026-12-05, from a full repo audit — priority, do these
> first).** The feature surface is broad and mature; the real gaps are project **plumbing** and
> **repo hygiene**, not scan coverage. This is a fourth, temporary track to clear BEFORE resuming the
> three-track feature rotation above. Each item is one atomic commit, keeps `main` green
> (`check_imports` + `pytest` must still pass), and changes **no** scan behaviour or the detection-first
> philosophy. Order below is the recommended priority.

- [x] **Packaging — `pyproject.toml` + console entry point.** Add project metadata (name, version,
  description, authors, license, Python `>=3.10`, dependencies mirroring `requirements.txt`) and a
  `[project.scripts]` `hades = "main:cli"` entry point so the tool installs with `pip install .` and
  runs as a `hades` command. Single-source the version (e.g. `__version__` in the root package) and
  have `main.py`/`--version` read it. No behaviour change — just makes Hades installable rather than
  clone-only.
- [x] **Reproducible dependencies — lockfile.** Keep `requirements.txt` as the loose spec but add a
  pinned `requirements.lock` (exact versions, generated with `pip freeze`/`pip-compile`) and make CI
  install from the lock. Protects the daily autonomous session from a silent break when an upstream
  dependency releases a new version.
- [x] **Coverage measurement + CI gate.** Add `pytest-cov`, emit a coverage report in CI, and enforce
  a minimum threshold (`--cov-fail-under`) set to roughly the current level, to ratchet upward over
  time. Stops a regenerated/edited module from silently losing its tested paths.
- [x] **Lint + format + type-check in CI (`ruff` + `mypy`).** Add `ruff` (lint + format) and `mypy`
  with config in `pyproject.toml`, run both in the CI job, and fix the initial violations in the same
  pass. Verifies the ~92% of functions that already carry return-type annotations. Introduce as
  non-blocking first if the initial violation count is large, then flip to blocking.
- [x] **Self-scanning security CI (supply-chain + SAST + secrets).** A vulnerability scanner should
  scan itself: add `pip-audit` (dependency CVEs), `bandit` (SAST on Hades' own code, with a tuned
  config — it is a security tool, so `subprocess`/`requests` findings need allowlisting not blanket
  suppression), `gitleaks` (secret scanning) and a `.github/dependabot.yml`. Consider a CodeQL
  workflow. High-signal, high-credibility, low effort.
- [x] **Split the monolithic test file.** `tests/test_modules.py` is ~12k lines / 900+ tests in one
  file. Break it into a package mirroring the source layout (`tests/vulns/`, `tests/web/`,
  `tests/recon/`, `tests/output/`, `tests/cve/`, …), moving tests verbatim. Pure reorg — the whole
  suite stays green, no assertions change. Do it in one commit (or a small series) so history stays
  clean. *(Shipped 2026-12-07 as a **flat** themed layout — `tests/test_{vulns,web,recon,output,
  engine,intel,framework}.py` + shared `conftest.py` fixtures and `_support.py` helpers — rather than
  nested sub-packages, because a flat `tests/` keeps the shared-helper import story trivial under
  pytest's prepend import mode. Surfaced and fixed a latent bug: two duplicate class names
  (`TestDomXss`, `_FakePage`) that the single file silently shadowed; un-shadowing grew the suite
  954 → 965, all green.)*
- [x] **CI OS matrix — verify the cross-platform claim.** The README promises Windows/macOS/Linux but
  CI only runs `ubuntu-latest`. Add `windows-latest` and `macos-latest` to the test matrix (can be a
  reduced Python-version set to save minutes) so the claim is actually tested. *(Shipped 2026-12-08:
  Linux keeps the full 3.10–3.12 range with the coverage gate + artifact; Windows and macOS run
  3.12 with the plain suite to prove OS portability without the full matrix of minutes.)*
- [x] **Exercise the optional extras in CI.** `playwright` and `sslyze` code paths are never run in CI
  (the suite mocks HTTP). Add a dedicated job that installs the extras (`playwright install chromium`
  + `sslyze`), runs `check_imports` and the tests that touch those paths, so DOM-XSS/screenshot and
  TLS-audit modules can't rot unnoticed. *(Shipped 2026-12-08: new `extras` job installs `.[full]` +
  real Chromium, so the playwright-gated tests that `importorskip` today actually run.)*
- [x] **Build + smoke-test the Docker image in CI.** `docker/Dockerfile` is never built in CI. Add a
  job that runs `docker build` and a `hades --help` (or `--version`) smoke run on each PR so the
  container stays valid. *(Shipped 2026-12-08: `docker` job builds with Buildx + gha cache and runs
  `--version`/`--help` smoke commands through the entrypoint.)*
- [x] **`SECURITY.md` — responsible-disclosure policy.** For an offensive/red-team tool this is
  expected: how to report a vulnerability in Hades itself, supported versions, contact. Short file.
- [x] **Slim the README.** 765 lines / ~48 KB is too long to land a first-time reader. Trim to a tight
  overview (what it is, install, quick start, one screenshot, safety/authorised-use note) and move the
  deep per-flag/per-module content into `docs/`. Content moves, nothing is deleted. *(Shipped 2026-12-09:
  README trimmed 767 → 205 lines; the full Features/Report-badge content moved to `docs/FEATURES.md`,
  install + every flag + profiles + external tools + example output to `docs/USAGE.md`, and the module
  catalogue + red-team profiles + cross-referenced integrations to `docs/MODULES.md`, with a
  Documentation table in the README linking all three. Nothing deleted.)*
- [x] **Release process — tags + GitHub Releases.** Once packaging lands, cut SemVer git tags and
  GitHub Releases from the `CHANGELOG.md` entries, so there are versioned, citable releases rather than
  a moving `main`. *(Shipped 2026-12-10: `.github/workflows/release.yml` turns a pushed `vX.Y.Z` tag into
  a GitHub Release — it verifies the tag against the single-sourced `_version.py`, runs the quality gate,
  builds the sdist + wheel, and publishes release notes extracted from the matching `CHANGELOG.md`
  section via the new, unit-tested `tools/extract_changelog.py` (never re-typed). `docs/RELEASING.md`
  documents the flow; the `[Unreleased]` changelog was cut to `[1.0.0]`. The first `v1.0.0` tag is a
  one-command manual step — `git tag v1.0.0 && git push origin v1.0.0` — deliberately left for a
  maintainer to push, since that publishes a public release.)*
- [x] **Community health files.** Add `CONTRIBUTING.md` (how to run tests / the quality gate),
  issue + PR templates under `.github/`, and `CODE_OF_CONDUCT.md`. Low effort, rounds out the repo.

Several of these are inspired by ARTEX (an autonomous pentest platform) but reimagined
natively for Hades' Python CLI architecture — no code is copied.

> **Fresh backlog (added 2026-12-04, force-de-proposition).** The earlier ARTEX-inspired tracks are
> all shipped; these are the next high-value, in-scope gaps (verified absent in the codebase on
> 2026-12-04), kept detection-first with any active step gated behind `--exploit`.

- [x] **Track-1 — Session-token quality analysis** (`scanner/web/session_analysis.py`): sample several
  `Set-Cookie` session identifiers (repeated logins / fresh sessions) and flag low Shannon entropy,
  sequential/predictable values or a non-random structure (WSTG-SESS-01, CWE-330/384). Detection-only,
  no brute force — just measures what the server hands out. LOW→MEDIUM by predictability.
  *(Shipped 2026-12-07: samples 6 fresh anonymous responses with the anon cookie jar cleared between
  each, strips the constant prefix/suffix to isolate the varying portion, and flags sequential/
  timestamp counters, <64-bit effective entropy, and non-rotating ids (CWE-384 fixation). Entropy is
  the keyspace rate with a Shannon-skew floor; 10 unit tests. In the active web profile, skipped in
  safe mode.)*
- [x] **Track-1 — WebSocket discovery + CSWSH indicator** (`scanner/web/websocket_detect.py`): find
  `ws://`/`wss://` endpoints referenced in crawled HTML/JS, open the handshake with a foreign `Origin`
  and flag the server accepting it without validation (cross-site WebSocket hijacking indicator,
  CWE-346). Detection-only; never sends application messages. *(Shipped 2026-12-08: two stages —
  passive discovery (bare URLs + `new WebSocket(...)` constructors, relative paths resolved against
  the page scheme) always runs; the CSWSH handshake probe (handshake only, verified via a recomputed
  `Sec-WebSocket-Accept`, never a frame) is gated out of safe mode. 11 tests.)*
- [x] **Track-1 — Username / account enumeration indicator** (`scanner/vulns/user_enum.py`): compare
  login and password-reset responses for a known-absent vs a plausible account (status, body length,
  timing) and flag a reliable differential that discloses valid usernames (WSTG-IDNT-04, CWE-204).
  Detection-only, tiny request budget, safe-mode skipped. *(Shipped 2026-12-08: random non-existent
  control vs common candidates (admin/administrator/test), differential must reproduce + the two
  controls must agree first, submitted identity stripped before length comparison so a username echo
  can't false-positive; never submits a real password. 7 tests.)*
- [x] **Track-2 — HTTP request-smuggling *indicator*** (`scanner/vulns/smuggle_detect.py`): a
  conservative, detection-first CL.TE / TE.CL timing probe (reframed from "attack framework" to a
  verification check) that flags a desync *signal* only; the active confirmation that actually splits a
  request stays behind `--exploit` and authorised-use banners. No queue poisoning is ever performed.
  *(Shipped 2026-12-09: timing-only CL.TE and TE.CL probes sent on an isolated `Connection: close`
  socket that is closed immediately — nothing is ever smuggled onto a reusable connection. A desync is
  flagged (HIGH, CWE-444) only when the hang reproduces across every attempt and a well-formed baseline
  stays fast, so a slow/unresponsive target can't false-positive; probes are gated out of safe mode and
  skipped when a proxy is configured. Request-splitting confirmation is deliberately NOT implemented —
  that would make Hades an attack framework; `--exploit` only runs a stricter timing-only round (more
  reps + a fast control between them) to upgrade the indicator to `verified`. 15 tests.)*
- [x] **Track-3 — `dns_check` taxonomy + CAA/DNSSEC severity tuning**: give `dns_check` a
  `FINDING_TAXONOMY` entry (it currently has none, so its findings carry no CWE/OWASP tag) and let the
  per-finding CWE vary (email-spoofing vs CWE-200 info-disclosure for AXFR). Pure accuracy win.
  *(Shipped 2026-12-05: module default CWE-290/A05/T1590 for the email-spoofing findings; `_finding`
  now takes `cwe`/`owasp`/`mitre` overrides and the AXFR finding sets CWE-200 / T1590.002. The
  optional CAA/DNSSEC per-severity re-tuning is a small follow-up left for a later pass.)*

- [x] **Retest / diff loop** (`--retest`): persist each scan's findings to
  `reports/history/<host>.json`; on re-run, compare against the last scan and label every
  finding `new` / `still-present` / `fixed`. Surface a diff panel in console + HTML report.
- [x] **Scope / deny rules** (`--scope`, `--deny`): allowlist/denylist of hosts and path
  prefixes enforced in `engine.py` before any request leaves. Out-of-scope requests are
  blocked and logged. Accept a scope file (`--scope-file`).
- [x] **Findings verification status**: add a `verified: bool` + `verification` note to
  `Finding`, tied to the request/response in `raw["evidence"]`. Render a `✓ verified` badge
  in HTML and a column in console. Active-injection findings set it from their proof.
- [x] **Coverage ledger**: track which modules ran vs skipped vs errored per target, and
  which discovered endpoints/params were actually probed. Render a "Coverage" section in the
  HTML report (tested vs untested, DA-consistent).
- [x] **Noise governor**: extend the token-bucket limiter with adaptive pacing + jitter and a
  `--quiet`/`--aggressive` profile that tunes concurrency and delays. Back off on 429/503.
- [x] **SARIF export** (`report_sarif.py`): emit findings in SARIF 2.1.0 so results load into
  GitHub code scanning / CI dashboards.
- [x] **Scan resume / checkpoint**: persist engine progress so an interrupted scan can
  resume (`--resume`) instead of restarting from scratch. *(Shipped 2026-12-02 at **module
  granularity** — the safe, atomic boundary the earlier deferrals were waiting for: a module is
  either finished (its findings checkpointed) or not. No mid-module persistence touches the
  threaded loop; the pool still runs unchanged, only the pending set is filtered.)*

> **Fresh backlog (added 2026-12-10, force-de-proposition).** With the engineering-hardening sprint's
> last item (release process) shipped and `js_libs` landed, these are the next high-value, in-scope,
> detection-first gaps. Pick from these to keep the three-track rotation going.

- [x] **Track-1/3 — `js_libs` breadth.** Extend the retire.js-style detector to more widely-deployed
  libraries with clean CVE ranges (Vue 2 EOL, DOMPurify sanitiser-bypass ranges, Underscore, Select2,
  TinyMCE XSS, Axios SSRF <0.21.1, jQuery Validation, swfobject). Also read Bootstrap's version from a
  `<link rel=stylesheet>` CSS URL (not just the JS `<script>`). Keep the confident-version-only, low-FP
  stance and one CVE per range. *(Shipped 2026-12-11: all eight libraries added, each tied to a
  documented CVE range or a clean EOL framing; `<link rel=stylesheet/preload>` CSS URLs are now parsed
  and the CDN `@version` separator accepted across libraries; jQuery's `?ver=` matching tightened so a
  plug-in like `jquery.validate.min.js?ver=…` is never misattributed to jQuery. +20 tests.)*
- [x] **Track-1 — Component inventory / SBOM-lite export.** Collate the technologies + versions that
  `tech_stack`, `js_libs`, `cms_detect` and the CVE modules already detect into a single CycloneDX-style
  component list in the JSON report (and a short "Components" panel in HTML). Pure aggregation of
  existing findings — no new probing — but a big credibility + downstream-tooling win (feeds SCA/CI).
  *(Shipped 2026-12-11: new `scanner/output/components.py` builds a de-duplicated CycloneDX-lite
  inventory from tech_stack/js_libs/cms_detect + php2shell/java4shell, each component carrying type,
  category, source module(s), known CVE ids and a best-effort purl. Embedded in the JSON report
  (`components`, schema → 1.1.0) and a DA-consistent HTML Components panel. 13 tests.)*
- [x] **Track-3 — `cookie_analysis` hardening.** Flag a session cookie set `SameSite=None` without
  `Secure`, a `__Host-`/`__Secure-` prefixed cookie that violates its prefix contract (wrong `Path`/
  `Domain`/missing `Secure`), and overly-broad `Domain` scoping. Accuracy win on an existing passive
  module, with regression tests for each shape. *(Shipped 2026-12-11: the `SameSite=None`-without-
  `Secure` and prefix-contract checks were already present — added the missing broad-`Domain` scoping
  check (`_check_domain`, LOW, session-only, leading-dot normalised, `__Host-` left to the prefix
  check) and rounded out the regression tests for all three shapes. 8 tests.)*
- [x] **Track-1 — `Permissions-Policy` / `Referrer-Policy` posture** (if not already covered by
  `headers_check`): report a missing or over-permissive `Referrer-Policy` (leaks full URLs cross-origin)
  and a missing `Permissions-Policy` (no restriction on camera/mic/geolocation/FLoC). Passive, LOW/INFO.
  *(Shipped 2026-12-11: missing-header and over-permissive `Referrer-Policy` (`unsafe-url` /
  `no-referrer-when-downgrade` → MEDIUM) were already in `headers_check`. Added the one gap — a present
  `Permissions-Policy` that grants a sensitive feature (camera/mic/geolocation/payment/usb/…) to all
  origins via `*` is now flagged MEDIUM. 6 tests.)*
- [x] **Track-2 — gated active CSWSH confirmation** for `websocket_detect`: behind `--exploit`, after a
  foreign-`Origin` handshake is accepted, send a single benign application-level ping frame and confirm
  a response, upgrading the CSWSH indicator to `verified`. Detection stays handshake-only by default.
  *(Shipped 2026-12-12: after a cross-origin handshake is accepted, `--exploit` opens a raw socket,
  repeats the foreign-`Origin` handshake and sends a single RFC 6455 **ping control frame**; a matching
  **pong** upgrades the finding MEDIUM → HIGH with `active_confirmed`/verified. A ping carries no
  application data — only a liveness request — so the confirmation proves a live, usable cross-origin
  channel without transmitting an application text/binary message, keeping Hades detection/verification
  rather than an attack framework. Skipped behind a proxy (the raw socket would bypass it) and in safe
  mode. The default run stays handshake-only. 11 tests; suite 1084 → 1094 green.)*

> **Fresh backlog (added 2026-12-12, force-de-proposition).** The 2026-12-10 backlog is now fully
> shipped (the last item, gated active CSWSH, landed today) and a new `xmlrpc_detect` module was added.
> These are the next high-value, in-scope, detection-first gaps (verified absent on 2026-12-12), kept
> detection-first with any active step gated behind `--exploit`. Keep the three-track rotation going.

- [x] **Track-1 — `xmlrpc_detect` breadth.** Extend today's new module: confirm the `pingback.ping`
  SSRF vector detection-first by checking whether the endpoint *accepts* a benign callback-shaped
  pingback request (a `faultCode` for a bad URL vs a fetch attempt) **without** actually making it
  fetch an attacker host; add Ghost/Drupal/other non-WordPress XML-RPC fingerprints; and surface
  `wp.getUsersBlogs`/`metaWeblog.*` as an auth-surface note. Keep method-enumeration-only by default.
  *(Shipped 2026-12-13: discovery broadened to Drupal `/services/xmlrpc`, Ghost and generic `/RPC2`
  paths with engine-agnostic fingerprints, and the endpoint finding now labels the stack
  (wordpress/drupal/ghost/generic) from body+headers. Added a `--exploit`-gated pingback **liveness**
  confirmation: one ping with an unroutable `.invalid` source (RFC 6761, never resolves) — a
  pingback-family fault code proves the SSRF handler is live without the probe reaching any real host,
  and distinguishes a wired handler from a listed-but-unimplemented `-32601`. Added an
  authentication-surface note for `wp.*`/`metaWeblog.*`/`blogger.*`/`mt.*` credential methods (LOW +
  CWE-307 when `system.multicall` amplifies brute force, else INFO). 10 new tests; suite 1102 → 1112.)*
- [x] **Track-1 — `graphql_detect` hardening.** Add a batching/alias-amplification *indicator* (a
  single POST carrying a small array of aliased `__typename` queries — if all are answered in one
  response the endpoint allows query batching with no per-operation limit, a DoS multiplier) and flag a
  missing CSRF defence when the endpoint accepts `application/x-www-form-urlencoded` GET/POST queries.
  Detection-only, benign bounded payloads; never a deeply-nested or mutating query. *(Shipped
  2026-12-13: one bounded 5-operation JSON-array POST of aliased `__typename` queries — a reply that
  resolves ≥2 of them flags unbounded batching LOW/CWE-770 (DoS multiplier / per-request rate-limit
  bypass); and a form-encoded POST + `?query=` GET probe flags a missing CSRF defence MEDIUM/CWE-352
  when the endpoint resolves those CORS 'simple requests'. Both detection-only, `__typename` only. +4
  tests; suite 1112 → 1116.)*
- [x] **Track-3 — `xmlrpc_detect` false-positive hardening + `verified` discipline.** Calibrate the
  discovery fingerprint against a soft-404/catch-all baseline (a site that returns the banner text on
  every path must not false-positive) and add regression tests for a WAF/catch-all shape. *(Shipped
  2026-12-12 in the same session the module landed: after a conventional path matches, a random bogus
  control path is fetched; if it carries the same XML-RPC fingerprint the server answers every path
  alike, so the finding is suppressed as `catch_all`. 1 regression test.)*
- [x] **Track-2 — gated SSRF confirmation via XML-RPC pingback** (`--exploit` + an OOB host): reuse the
  existing `scanner/oob/` listener — issue a single `pingback.ping` whose source URL is a unique
  callback token and mark the SSRF `verified` only on a real inbound interaction. Detection stays
  method-enumeration-only by default; this upgrades confidence to proof on an authorised target.
  *(Shipped 2026-12-13: reuses `OOBConfirmer`/`oob_confirmation_enabled`. With `--exploit` + `--oob-host`,
  mints a unique callback URL, sends one pingback whose source is that URL, and upgrades the
  `pingback.ping` finding MEDIUM → HIGH / `verified` / `oob_confirmed` with the caller `source_ip`
  **only** on a genuine inbound hit — real proof the server fetches attacker-supplied URLs. No callback
  leaves it untouched; OOB proof takes precedence over the `.invalid` liveness check. +2 tests;
  suite 1116 → 1118.)*
- [x] **Track-1 — HTTP/2-specific posture** (`scanner/web/http2_check.py`): detect whether the target
  negotiates HTTP/2 (ALPN `h2`) and flag the absence of HTTP/2 as INFO plus any downgrade-only posture;
  a scaffold for a later h2-specific request-smuggling indicator. Passive/recon, INFO. *(Shipped
  2026-12-13: a read-only module opens one HTTP/2-capable connection and reports the negotiated
  version — HTTP/2 (ALPN h2) → INFO + a `smuggling_scaffold` marker for a later H2-downgrade smuggling
  indicator; HTTP/1.1-only → INFO downgrade-only posture, with a cleartext-`http://` note. Degrades
  gracefully to an INFO skip when the optional `h2` extra is absent, and honours the engagement scope.
  Wired into passive/full + taxonomy (CWE-16, A05). 7 tests; suite 1118 → 1125.)*

> **Fresh backlog (added 2026-12-13, force-de-proposition).** The 2026-12-12 backlog is now fully
> shipped (all four items landed today). These are the next high-value, in-scope, detection-first gaps
> (verified absent on 2026-12-13), keeping the three-track rotation and the detection-first / `--exploit`-
> gated discipline. Several build directly on today's work.

- [x] **Track-1 — HTTP/3 / QUIC advertisement posture** (extend `http2_check` or a sibling): parse the
  `Alt-Svc` response header for an advertised `h3`/`h3-29` service and report HTTP/3 availability as
  INFO. Purely passive (reads a header already fetched), no QUIC handshake. Rounds out the
  protocol-version picture next to today's HTTP/2 ALPN check. *(Shipped 2026-12-14: `http2_check` now
  parses the probe response's `Alt-Svc` header for any `h3`/`h3-29`/`h3-*` token and emits a second INFO
  finding "HTTP/3 Advertised (Alt-Svc h3)" when present; TCP `h2=` entries and `clear` are ignored and
  the id list is de-duplicated/order-preserving. When the optional `h2` extra is absent the module does
  one plain `engine.request` GET so the HTTP/3 read still works; no QUIC/UDP handshake is ever attempted.
  +5 tests, suite 1125 → 1130.)*
- [x] **Track-2 — HTTP/2-downgrade request-smuggling *indicator*** (`--exploit`, builds on today's
  `smuggling_scaffold`): when an HTTP/2 front-end is detected, send ONE benign, bounded probe that
  reveals whether the front-end forwards an ambiguous `Content-Length`/`Transfer-Encoding` to an
  HTTP/1.1 back-end (an H2.CL/H2.TE *precondition*), flagged as an indicator. It must NOT perform a real
  desync, split a victim request, or send a second smuggled request — detection/verification only, and
  skipped behind a proxy. Default run stays the passive posture.
  > *Note (2026-12-14): deliberately held for a dedicated session — it is the riskiest item in the
  > backlog and needs careful, correct design. `httpx` manages HTTP/2 framing and does not expose a
  > reliable way to emit an ambiguous `Content-Length`/`Transfer-Encoding` over h2 without a raw-socket
  > h2 client, so a rushed version would be both unsound and at risk of drifting toward an "attack
  > framework". When taken, it must be reframed strictly as a **precondition posture check** (does the
  > edge reject vs. forward a benign, well-formed framing hint to an h1 back-end?) with no desync — not
  > a splitting probe. Prefer this reframing; see the ethics note at the top of this file.*
  > *(Shipped 2026-12-22 in that reframed form: `scanner/web/h2_downgrade.py`, called by `http2_check`.
  > LOW, unverified indicator; the probe's body ends on the same byte under every interpretation. Checked
  > against local servers only, not yet against a real nginx/HAProxy/CDN front-end.)*
- [x] **Track-3 — `xmlrpc_detect` `system.multicall` functional confirmation** (`--exploit`): send one
  benign `system.multicall` batching two read-only calls (e.g. `demo.sayHello` / `system.listMethods`)
  and confirm the server returns a batched array response — proving the amplification vector is live —
  without ever batching a credential guess or a pingback. Upgrades the multicall finding's
  `verification`, mirroring today's pingback liveness check. Default stays enumeration-only. *(Shipped
  2026-12-14: batches two read-only `system.listMethods` calls — both guaranteed to succeed, so no inner
  fault muddies the result — and marks `multicall_live` only when the reply is a batched array (the
  advertised token appears ≥2× inside an `<array>`); a top-level fault leaves it enumeration-only. No
  credential or pingback is ever batched. +3 tests, suite 1133 → 1136.)*
- [x] **Track-3 — `graphql_detect` query-depth-limit indicator**: send one bounded, modestly-nested
  (`__typename`-only, depth ≈ 6) query and flag the *absence* of a depth/complexity limit (LOW) when it
  is answered rather than rejected — a DoS-hardening gap complementing today's batching indicator.
  Benign and bounded; never a deeply-nested or mutating query. *(Shipped 2026-12-14: sends ONE bounded
  ~depth-6 query nested through the introspection type system's `ofType` field — schema-agnostic and
  cheap (`ofType` resolves to null on non-wrapping types) — and flags a missing depth/complexity limit
  (LOW, CWE-770) only when the server resolves it rather than rejecting it with a depth/complexity error.
  Three-state helper keeps it low-FP: a rejection, introspection being disabled, or a non-JSON reply all
  flag nothing. +3 tests, suite 1130 → 1133.)*
- [x] **Track-2 — gated host-header cache-poisoning confirmation** (`--exploit`): `host_header` already
  flags unkeyed-input *indicators* and leaves active confirmation to `--exploit`. Add a verification
  that reflects a harmless unique marker via an unkeyed header, requests the page twice with a cache
  buster, and marks the finding `verified` only when the benign marker is observed served from cache —
  proving cache poisoning without storing any malicious payload. *(Shipped 2026-12-14: for a body
  reflection via an unkeyed forwarded header, `--exploit` sends a bogus `.invalid` marker in that header
  against a unique `?hades_cb=` cache-buster URL, then re-requests the same URL with no injected header;
  if the marker is still served it was cached → finding upgraded to HIGH "Web-Cache Poisoning Confirmed"
  with `cache_poisoning_confirmed`. No malicious payload is stored and only a throwaway URL variant is
  affected. +4 tests, suite 1136 → 1140.)*

> **Fresh backlog (added 2026-12-14, force-de-proposition).** The 2026-12-13 batch is now fully shipped
> except the HTTP/2-downgrade smuggling indicator (deliberately held — see its note above). These are
> the next high-value, in-scope, detection-first gaps (verified absent on 2026-12-14), keeping the
> three-track rotation and the detection-first / `--exploit`-gated discipline.

- [x] **Track-3 — `graphql_detect` alias-amplification depth tuning.** Complement today's depth-limit
  indicator with a bounded *field-aliasing* amplification check: send one small query repeating a single
  benign scalar (e.g. `__typename`) under ~10 aliases and flag the absence of an alias/complexity cap
  (LOW) when all are resolved — the other half of the GraphQL DoS surface. Bounded (≤10 aliases), benign,
  never nested or mutating; mirrors the batching/depth low-FP stance (flag only on a fully-resolved reply).
  *(Shipped 2026-12-15: sends ONE flat query repeating `__typename` under 10 distinct aliases and flags a
  missing alias/complexity cap (LOW, CWE-770) only when the reply resolves **all** 10 aliases — the
  three-state helper treats a rejection, a non-JSON reply or a partially-resolved reply as "nothing". It
  sidesteps the depth limit (never nested) and batching cap (one operation). +3 tests, suite 1140 → 1143.)*
- [x] **Track-1 — `security_headers` Permissions-Policy / COOP / COEP / CORP coverage.** Extend the
  response-header posture module to report a missing or overly-permissive `Permissions-Policy` and the
  cross-origin isolation trio (`Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`,
  `Cross-Origin-Resource-Policy`) as INFO/LOW hardening gaps. Purely passive (reads headers already
  fetched), one CWE-693 taxonomy tag, low-FP (only flag clearly-absent/`unsafe-none` values).
  *(Shipped 2026-12-15 in `headers_check`: Permissions-Policy absence/over-permissive and COOP/CORP
  absence were already covered and every finding already carries the module-default CWE-693 tag. This
  session closed the remaining gaps — COOP and COEP now flag an explicit `unsafe-none` (isolation
  disabled), and COEP, previously silent when absent, now reports a missing value as an INFO hardening
  note (enabling it has real compat cost, so INFO not LOW). CORP left absence-only to stay low-FP, since
  `cross-origin` is a legitimate choice for public assets. +4 tests, suite 1143 → 1147.)*
- [x] **Track-3 — `cors_check` reflected-origin + credentials confirmation.** Where `cors_check` sees a
  reflected `Access-Control-Allow-Origin`, add a bounded second probe with a distinct attacker-style
  `Origin` and flag MEDIUM→HIGH only when the reflection reproduces *and* `Access-Control-Allow-Credentials:
  true` is present (the exploitable shape), separating a true account-data-exposing misconfig from a benign
  wildcard. Detection-only, two requests, low-FP (requires reproduction). *(Shipped 2026-12-15: a single
  memoised confirmation probe with a distinct attacker origin reproduces any reflected-origin finding. The
  credentialed-reflection CRITICAL is now marked `verified`/`reproduced` (a server that reflects only the
  first probe is still flagged but un-verified), and a no-credentials reflection escalates MEDIUM → HIGH
  only when the distinct second origin reproduces the reflection WITH `Allow-Credentials: true`. +3 tests,
  suite 1147 → 1150.)*
- [x] **Track-1 — `dns_check` CAA/DNSSEC per-severity tuning** (the small follow-up deferred on
  2026-12-05): split the single DNS posture finding so a missing `CAA` record and an unsigned zone
  (no DNSSEC) each carry their own severity and CWE rather than sharing one, improving signal for an
  operator triaging DNS hardening. Pure accuracy win, no new probing. *(Shipped 2026-12-15: CAA and
  DNSSEC were already separate findings but both inherited the module's email-spoofing default CWE-290.
  Each now carries its own, accurate taxonomy — CAA → CWE-295 (certificate-issuance trust), DNSSEC →
  CWE-345 Insufficient Verification of Data Authenticity + ATT&CK T1557 (on-path/AiTM) — on both the
  present (INFO) and gap (LOW) variants. Severities kept LOW: both are genuinely defence-in-depth
  hygiene gaps, so the signal win is the distinct CWE, not inflated severity. +2 tests, 1150 → 1152.)*

> **Fresh backlog (added 2026-12-15, force-de-proposition).** The 2026-12-14 batch is fully shipped
> (only the HTTP/2-downgrade smuggling indicator remains, deliberately held — see its note above). Two
> in-scope `cors_check` follow-ups were implemented the same session and are recorded as shipped below;
> the remaining `[ ]` items are the next high-value, detection-first gaps (verified absent on
> 2026-12-15), keeping the three-track rotation and the detection-first / `--exploit`-gated discipline.

- [x] **Track-3 — `cors_check` cacheable-CORS (`Vary: Origin`) check.** Flag a dynamically-reflected
  `Access-Control-Allow-Origin` served without `Vary: Origin` (LOW): such a response can be stored by a
  shared/CDN cache keyed on the URL alone and replayed to a different origin, making the reflected-origin
  policy exploitable through the cache. Reads a header already fetched, no extra request. *(Shipped
  2026-12-15: `_vary_has_origin` (case-insensitive, comma-list tolerant) gates a LOW finding fired only
  when the origin was actually reflected. +3 tests.)*
- [x] **Track-3 — `cors_check` over-permissive preflight (OPTIONS).** Send one cross-origin preflight
  (`Access-Control-Request-Method: DELETE`) and flag a wildcard/state-changing `Access-Control-Allow-Methods`
  or wildcard `Access-Control-Allow-Headers` (LOW; MEDIUM when the preflight reflects the attacker origin
  with credentials) — a surface the GET probes never covered. *(Shipped 2026-12-15: one bounded OPTIONS,
  low-FP (flags only when the preflight is answered with CORS), detection-only. +3 tests, suite → 1158.)*
- [x] **Track-1 — `security_txt` field/expiry validation.** The module locates `/.well-known/security.txt`;
  extend it to parse the file and flag RFC 9116 hygiene gaps — a missing or past `Expires` field, no
  `Contact`, or a non-HTTPS `Canonical`/`Contact` URL — as INFO/LOW. Purely passive (parses the already-
  fetched file), low-FP (only flag clearly-absent or expired fields). *(Shipped 2026-12-16: the parse,
  Contact/Expires and file-transport-HTTPS checks were already present; this session closed the last
  gap — a plain-http web URI in the `Contact` or `Canonical` **field value** (RFC 9116 §2.5.2/§2.5.3)
  now raises a LOW, since a tamperable disclosure endpoint can redirect a report to an attacker.
  `mailto:`/`tel:` and `https://` URIs are not flagged. +3 tests, suite 1158 → 1161.)*
- [x] **Track-1 — `cache_audit` cross-check: cacheable authenticated response.** Where a response both
  sets a session cookie (per `cookie_analysis`) and carries a cacheable `Cache-Control` (e.g. `public`,
  or no `no-store`/`private`), flag the WSTG-ATHN-06 gap (LOW) — a shared cache could store a per-user
  page. Detection-only, reads headers already fetched; flag only when both conditions clearly hold.
  *(Shipped 2026-12-16: the shared-cache angle (session cookie + shared-cacheable → MEDIUM, CWE-525)
  was already covered, but `private`/`no-cache` were treated as safe. Those stop shared caches yet
  still let the **browser** store the authenticated body — recoverable via the Back button on a
  shared/kiosk machine. Added a LOW WSTG-ATHN-06 browser-cache finding for exactly that gap: a session
  cookie, not shared-cacheable, but missing `Cache-Control: no-store`. Passive, low-FP (only when a
  session cookie is set). +3 tests (one existing `private` test retargeted), suite 1161 → 1163.)*
- [x] **Track-3 — `graphql_detect` GET-based introspection reachability** (accuracy): today's checks POST
  JSON; also try a single bounded `?query={__schema...}` GET and, if introspection is answered over GET,
  note it (introspection reachable as a CORS simple request / cacheable). Benign, bounded, one request.
  *(Shipped 2026-12-16: when introspection is confirmed enabled over POST, one bounded GET
  `?query={__schema…}` (reusing the same types-only query) is sent; a schema returned over GET raises a
  LOW, CWE-200 — a GET is a CORS simple request (cross-origin readable where CORS is permissive, no
  preflight) and cacheable by browsers/CDNs. Fired only when introspection is already enabled, so one
  extra request and low-FP. +1 test, suite 1163 → 1164.)*

> **Fresh backlog (added 2026-12-16, force-de-proposition).** The 2026-12-15 batch is fully shipped
> (only the HTTP/2-downgrade smuggling indicator remains, deliberately held — see its note above). An
> audit this session found the header/CSP/CORS/cookie posture modules already very mature; the
> remaining gaps below are the next high-value, detection-first improvements verified absent on
> 2026-12-16, keeping the three-track rotation and the detection-first / `--exploit`-gated discipline.

- [x] **Track-3 — `cache_audit` observed-cached confirmation (`Age` / `X-Cache` / `CF-Cache-Status`).**
  When a sensitive (session-cookie) response is flagged cacheable, also read the response's own
  cache-status headers — `Age: <n>`, `X-Cache: HIT`, `CF-Cache-Status: HIT`, `X-Cache-Status: HIT`,
  `Fastly`/`Akamai` cache hints — and, when present, upgrade the finding from "cacheable" (policy
  allows storage) to "observed served from a shared cache" (`verified`, confidence high). Purely
  passive (reads headers already fetched), low-FP (only upgrades, never a new finding), and raises the
  credibility of the existing CWE-525 finding from a posture note to proof-of-caching. *(Shipped
  2026-12-16: `Age>0` (RFC 7234) or a `HIT` in `X-Cache`/`CF-Cache-Status`/`X-Cache-Status`/
  `X-Proxy-Cache`/`X-Drupal-Cache` retitles the finding "Observed Served From Shared Cache" and sets
  `raw.observed_cached`; absent → the plain cacheable MEDIUM. +3 tests, suite 1167 → 1170.)*
- [x] **Track-3 — `clickjacking` meta-tag CSP `frame-ancestors` is ineffective.** A CSP delivered via an
  HTML `<meta http-equiv="Content-Security-Policy">` tag cannot carry `frame-ancestors` (the directive
  is ignored in meta per spec), so a site whose *only* frame-ancestors lives in a meta tag has no
  clickjacking protection. The module already reads the body; parse a meta CSP, and when the HTTP
  header has no (effective) framing control but a meta CSP's `frame-ancestors` is the apparent defence,
  report the page framable with the meta-only policy called out. Detection-only, low-FP.
  *(Shipped 2026-12-17: `_meta_csp_frame_ancestors` parses the first `<meta http-equiv=
  Content-Security-Policy>` tag's `content`; when it carries a `frame-ancestors` that WOULD protect
  (`'none'` or a concrete allowlist) and no effective header XFO/CSP backs it up, the framable finding
  calls out the meta-only policy (`raw.meta_frame_ancestors_ineffective`, description, evidence,
  tailored recommendation). A header CSP takes precedence, and a permissive/absent meta policy is not
  flagged. +4 tests.)*
- [x] **Track-1 — `headers_check` technology/version banner disclosure.** Flag version-bearing response
  headers — `Server: Apache/2.4.49`, `X-Powered-By: PHP/7.4.3`, `X-AspNet-Version`,
  `X-AspNetMvc-Version`, `X-Generator`, `Via` with a product version — as an INFO/LOW information-leak
  (CWE-200): a precise version hands an attacker a CVE shortlist. Purely passive, low-FP (only flag a
  header whose value carries a version token, not a bare product name).
  *(Shipped 2026-12-17: Server/X-Powered-By/X-AspNet(Mvc)-Version/X-Generator were already flagged;
  this session added `Via` proxy/cache version-leak detection — `_via_version_leak` reports a
  `product/version` pseudonym (`varnish/6.0`) or comment (`(Apache/2.4.49)`) while ignoring the leading
  HTTP protocol version and bare pseudonyms (`1.1 vegur`) — and retagged the whole information-
  disclosure family from the module-default CWE-693 to the accurate CWE-200. +3 tests.)*

> **Fresh backlog (added 2026-12-17, force-de-proposition).** The 2026-12-16 batch is now fully shipped
> (clickjacking meta-CSP + headers_check version banners landed today, plus an HSTS-over-HTTP
> accuracy win). The sole remaining older `[ ]` is the HTTP/2-downgrade smuggling indicator
> (deliberately held — see its note above). An audit this session confirms the header/CSP/CORS/cookie
> posture surface is very mature; these are the next high-value, detection-first gaps verified absent
> on 2026-12-17, keeping the three-track rotation and the detection-first / `--exploit`-gated discipline.

- [x] **Track-1 — `cors_check` `Access-Control-Allow-Headers` reflection.** Some servers reflect the
  requested `Access-Control-Request-Headers` verbatim into `Access-Control-Allow-Headers` on a
  preflight. Where the preflight also reflects the attacker origin with credentials, a reflected
  `Allow-Headers` lets an attacker page send arbitrary custom headers (e.g. an auth header) on the
  credentialed cross-origin request. Extend `_check_preflight` to send a distinctive
  `Access-Control-Request-Headers: x-hades-probe` and flag the verbatim reflection (LOW; MEDIUM with a
  reflected credentialed origin). One extra bounded OPTIONS, detection-only, low-FP.
  *(Shipped 2026-12-17: the existing preflight now requests a made-up `x-hades-cors-probe` header; when
  the server echoes it back into `Access-Control-Allow-Headers` (not `*`), `_check_preflight` flags
  verbatim reflection as an over-permissive issue — reusing the same severity logic (LOW, MEDIUM when
  the origin is reflected with credentials). No extra request. +1 test.)*
- [x] **Track-1 — `headers_check` CSP `report-only` + enforcing split inconsistency.** When a site
  sends BOTH an enforcing `Content-Security-Policy` and a `Content-Security-Policy-Report-Only`, and
  the enforcing one is materially weaker than the report-only one (e.g. report-only forbids
  `unsafe-inline` but the enforcing policy allows it), note the gap (INFO/LOW) — a common sign the
  team tested a strong policy in report-only but shipped a weaker enforcing one. Purely passive, reads
  two headers already fetched, low-FP (only when both are present and the enforcing one is weaker).
  *(Shipped 2026-12-18: refactored the per-directive weakness logic out of `_check_csp` into a pure
  `_csp_weaknesses` helper, then added `_check_csp_report_only_split` — it diffs the two policies'
  weakness sets and flags every protection gap the enforcing policy has but the Report-Only policy has
  already closed. Severity caps at LOW (INFO when only LOW-level directives differ); nothing fires
  unless both headers are present and the enforcing one is strictly weaker on ≥1 directive. +4 tests,
  suite 1185 → 1189.)*
- [x] **Track-3 — `cookie_analysis` session-cookie `Max-Age`/`Expires` persistence.** A session/auth
  cookie served with a long-lived `Max-Age`/`Expires` (a persistent cookie rather than a browser-
  session cookie) stays on disk after the browser closes — a session-lifetime and shared-machine
  exposure (CWE-539). Flag a session-named cookie with an `Expires`/`Max-Age` far in the future as a
  LOW hardening note, honouring `__Host-`/`__Secure-` handling already present. Passive, low-FP.
  *(Shipped 2026-12-17: `_check_persistence` flags a session/auth cookie whose effective lifetime
  (`Max-Age`, else a parsed `Expires`, Max-Age taking precedence per RFC 6265) exceeds 1 day — LOW,
  CWE-539. A browser-session cookie (no Max-Age/Expires), a short-lived one (<1 day), and any
  non-session cookie are not flagged, keeping it low-FP. +5 tests.)*

> *Note (2026-12-17): the proposed "Track-1 — `http_methods` TRACE / XST indicator" was found already
> implemented (`_verify_trace` confirms XST by echo, MEDIUM) during this session's audit, so it is not
> listed as an open item.*

> **Fresh backlog (added 2026-12-18, force-de-proposition).** The CSP report-only/enforcing split (the
> last older `[ ]` bar the deliberately-held HTTP/2 smuggling item) shipped this session. An audit
> confirmed the header/CSP/CORS/cookie posture surface is very mature, so this session also rotated
> into two adjacent modules — `http_methods` (WebDAV) and `sri_check` (ineffective SRI) — both verified
> absent on 2026-12-18. The remaining `[ ]` items below are the next high-value, detection-first gaps,
> keeping the three-track rotation and the detection-first / `--exploit`-gated discipline.

- [x] **Track-1 — `http_methods` WebDAV surface detection.** The method audit covered
  PUT/TRACE/DELETE/CONNECT/PATCH but never WebDAV. Read the already-fetched OPTIONS response for an
  explicit `DAV:` compliance header (RFC 4918) and for WebDAV verbs (PROPFIND/MKCOL/COPY/MOVE/LOCK…) in
  `Allow`, and flag an exposed WebDAV surface — a markedly larger, frequently-unauthenticated attack
  surface. *(Shipped 2026-12-18: `_check_webdav` flags MEDIUM "WebDAV Enabled" on a `DAV` header
  (server-confirmed advertisement) and LOW "WebDAV Methods Advertised" on WebDAV verbs in `Allow` with
  no `DAV` header (weaker, often declarative). Purely passive — reads the OPTIONS response already
  fetched — and no WebDAV write is ever attempted (PUT upload stays behind its existing gates). +3
  tests, suite 1189 → 1192.)*
- [x] **Track-3 — `sri_check` ineffective-SRI (`integrity` without `crossorigin`).** A cross-origin
  `<script>`/`<link>` with an `integrity` attribute but no `crossorigin` is fetched in no-cors mode, so
  the browser gets an opaque response it cannot hash and the integrity check never applies — SRI that
  looks present but is non-functional. Flag it (INFO) separately from missing-SRI. *(Shipped 2026-12-18:
  `_collect` now returns a third list and distinguishes a bare `crossorigin` attribute (valid, effective)
  from an absent one by attribute presence, not truthiness; the INFO "Ineffective Subresource Integrity"
  finding reports the "looks protected but isn't" case. Passive, low-FP. +3 tests, suite 1192 → 1195.)*

- [x] **Track-1 — `cache_audit`/`headers_check` `Clear-Site-Data` on logout (absence note).** Many
  sensitive apps should emit `Clear-Site-Data: "cookies", "storage"` on their logout response so a
  shared-machine session is fully torn down. Where a logout-like endpoint is observed, note the absence
  as an INFO hardening gap. Passive; low-FP (only on an identified logout response). *(Shipped 2026-12-19
  in `cache_audit`: a word-boundary logout-URL matcher scans the crawl, then ONE bounded probe is sent
  **anonymously** (`request_anonymous`, so it can never terminate the scan's own session) and the whole
  redirect chain is scanned since a 302 logout often carries the directive on an earlier hop. Absence →
  INFO/CWE-613. +6 tests.)*
- [x] **Track-3 — `cookie_analysis` `SameSite=None` without `Secure` (browser-rejected).** A cookie with
  `SameSite=None` MUST also be `Secure` or modern browsers reject it outright — a "looks set but isn't"
  bug mirroring the `__Secure-`/`__Host-` prefix checks. Flag it (LOW) passively. *(Already present — found
  implemented in `cookie_analysis._check_samesite` during the 2026-12-19 audit ("Cookie SameSite=None
  Without Secure", with the browser-rejection note). Recorded for completeness; no new code needed.)*
- [x] **Track-1 — `http_methods` WebDAV `PROPFIND` liveness confirmation** (optional, active-gated). When
  a `DAV` header is seen, optionally send ONE bounded, read-only `PROPFIND` with `Depth: 0` against the
  target URL and upgrade the finding to `verified` only on a `207 Multi-Status` — never a write, never a
  recursive `Depth: infinity`. Gated out of safe/passive mode like the other active probes. *(Shipped
  2026-12-19: behind `--exploit`, a DAV-header advertisement is confirmed live with one read-only PROPFIND
  (Depth: 0, `resourcetype` only); a 207 Multi-Status upgrades the finding MEDIUM → HIGH/verified. Skipped
  in passive/safe mode and without `--exploit`; the LOW no-DAV-header case never triggers it. +5 tests.)*

> **Fresh backlog (added 2026-12-19, force-de-proposition).** With the 2026-12-18 batch fully shipped
> (Clear-Site-Data + WebDAV PROPFIND confirmation landed today; the `SameSite=None`-without-`Secure`
> proposal was found already implemented), the only older `[ ]` is the deliberately-held HTTP/2-downgrade
> smuggling indicator. An audit this session confirmed the header/CSP/CORS/cookie posture surface is very
> mature (HSTS preload, CSP base-uri/object-src/JSONP-bypass, CORS null-origin/preflight, subdomain
> takeover with DNS correlation are all already covered). These are the next high-value, detection-first
> gaps, keeping the three-track rotation and the detection-first / `--exploit`-gated discipline.
>
> A balanced ongoing option: the **test-coverage hardening** track (done again this session on
> `dir_listing`/`backup_files`/`subdomain_scan`) still has thinner modules worth lifting with offline
> tests — `scanner/web/sitemap.py` (77%), `scanner/recon/tech_stack.py` (70%) and `scanner/web/dir_scan.py`
> are good next targets. No scan-behaviour change, pure regression insurance for the daily session.

- [x] **Track-1 — `http_methods` WebDAV `PROPFIND` depth note.** Complement today's liveness confirmation:
  when the confirmed PROPFIND `207` response body enumerates child resources (multiple `<D:response>`
  entries), note that the WebDAV surface discloses a directory listing of the target path. Parse with a
  plain regex count only (no XML entity resolution → no XXE against the scanner), INFO/LOW, `--exploit`-
  gated like the confirmation itself. *(Shipped 2026-12-20: `_verify_webdav_propfind` now also returns a
  prefix-agnostic `<response>` count via a plain regex — no XML entity resolution, so no XXE against the
  scanner — and a confirmed 207 enumerating ≥2 resources (despite `Depth: 0`) raises a LOW "WebDAV
  Directory Listing Disclosed" finding. Gated exactly like the confirmation. +4 tests.)*
- [x] **Track-3 — `subdomain_scan` takeover-fingerprint breadth (verify strings first).** The service
  fingerprint set (14 services) can be broadened from the canonical EdOverflow *can-i-take-over-xyz*
  `fingerprints.json`, keeping the strict DNS-correlation + body-fingerprint discipline (never a fingerprint
  alone). **Do not hardcode fingerprint strings from memory** — fetch and verify each `service`/`fingerprint`/
  `cname` verbatim from the source first (it was network-blocked on 2026-12-19). Add only `vulnerable: true`
  entries that have both a concrete body fingerprint AND a CNAME suffix. *(Shipped 2026-12-20: fetched
  `fingerprints.json` verbatim and added four well-known services with distinctive fingerprints + CNAME
  suffixes — HatenaBlog, JetBrains YouTrack, Readme.io, Uberflip. Generic page-not-found / HTTP_STATUS /
  NXDOMAIN-only entries deliberately excluded to hold the low-FP line. +1 test.)*
- [x] **Track-1 — `headers_check` `Clear-Site-Data` misuse on a non-logout response.** The inverse of
  today's logout check: a `Clear-Site-Data: "*"` / `"cache"` header on a *normal* (non-logout) response can
  silently wipe a user's storage/cache on every visit (availability / UX foot-gun, and a CSRF-adjacent
  nuisance). Passive INFO note when the header appears on a 200 page that is not logout-like. *(Shipped
  2026-12-20: `_check_clear_site_data_misuse` flags a wiping directive (`*`/`cache`/`storage`/`cookies`) on
  a non-logout URL (reusing `cache_audit._is_logout_url` as the single source of truth). Passive INFO,
  low-FP. +5 tests.)*

> **Fresh backlog (added 2026-12-20, force-de-proposition).** With the 2026-12-19 batch fully shipped (the
> three proposed items all landed today) and another test-coverage hardening pass done (`tech_stack`,
> `sitemap`, `dir_scan` all lifted), the only older `[ ]` is the deliberately-held HTTP/2-downgrade
> smuggling indicator. These are the next high-value, detection-first gaps (verified absent on 2026-12-20),
> keeping the three-track rotation and the detection-first / `--exploit`-gated discipline.

- [x] **Track-3 — `security_headers`/`csp` Trusted-Types posture.** A CSP that enforces `require-trusted-types-for 'script'`
  (and `trusted-types` policies) is the modern DOM-XSS sink defence. `headers_check` parses CSP deeply but
  does not yet note the *absence* of Trusted Types on a site that otherwise ships a strong CSP. Passive
  INFO/LOW hardening note (CWE-79 defence-in-depth), low-FP (only when a CSP is present and strong but lacks
  the directive). *(Shipped 2026-12-21: `_csp_weaknesses` now emits a LOW "no Trusted Types enforcement"
  note, but ONLY when the policy already invests in strong script control — a nonce/hash or `'strict-dynamic'`
  script-src AND no MEDIUM-severity weakness so far — and lacks `require-trusted-types-for 'script'`. A weak
  or plain-`'self'` CSP is never nagged, keeping it low-FP. +4 tests.)*
- [x] **Track-1 — `cookie_analysis` cookie-count / header-bloat note.** A response that sets an unusually
  large number of cookies (or very large cookie values) is both a session-management smell and a potential
  request-header-size DoS vector against the app's own upstream. Passive INFO when a single response sets
  more than N cookies or a cookie exceeds ~4KB. Reads headers already fetched, low-FP. *(Shipped 2026-12-21:
  new `_check_cookie_bloat` emits one response-level INFO "Cookie Header Bloat" when a response sets > 15
  cookies or any cookie value exceeds ~4 KB, explaining the upstream header-size (nginx/Apache ~8 KB) DoS
  angle. +3 tests.)*
- [ ] **Track-3 — test-coverage hardening (ongoing).** Continue lifting the remaining thinner modules with
  offline tests (mock HTTP). Good next targets after today: `scanner/recon/` sibling modules and any
  `scanner/output/*` renderer below ~90%. Pure regression insurance, no scan-behaviour change. *(Proposed 2026-12-20.)*
  *(2026-12-22: lifted `favicon_hash` 81→96%, `waf_detect` 87→100% and `blacklist_check` 86→100%. Next thin modules worth a pass:
  `scanner/vulns/dom_xss.py` defensive branches, `scanner/web/subdomain_scan.py` 67%, `scanner/web/websocket_detect.py` 76%.)*
  *(2026-12-24: `subdomain_scan` and `websocket_detect` have since reached ~92%; lifted `dom_xss` 77→88% by covering the
  browser helpers' error/fallback paths. Next thin targets: `js_recon` 93%, remaining `dom_xss` verify()-loop branches.)*
  *(2026-12-24 session 3: covered the new GraphQL mining alongside shipping it — `js_endpoints` 91→93%, `js_recon`
  93→94%, `graphql_detect` 82→84% (parser string/fragment/directive edges, source-map/library handling, reporting
  truncation + best-effort paths). Next thin target: `graphql_detect`'s live-probe helpers and `dom_xss` verify()-loop.)*
  *(2026-12-30: took the two 0%-covered CVE parsers to 100% — `cve/cpe_parser` and `cve/cvelist_parser` (pure NVD
  CPE 2.0 / cvelistV5 record parsing, incl. the ON CONFLICT upsert against an in-memory db) — and lifted
  `js_sinks` 97→99% (redirect/code/handler edge branches). Next thin targets: `oob/tunnel` 26%, `cve/report` 55%,
  `cve/feed_downloader` 52%, and the still-open `graphql_detect` live-probe helpers / `dom_xss` verify()-loop.)*
  *(2026-12-31: a full CVE-subsystem coverage sweep — the whole `scanner/cve/` package plus `scanner/oob/tunnel` went
  from a 52–90% mix to **99%**. 100%: `oob/tunnel` (cloudflared/ngrok start + stop, all offline via a fake Popen),
  `cve/report` (`render_panel` + `to_finding` terse branches), `cve/feed_downloader` (KEV/EPSS download, `query_nvd`,
  the `_nvd_get` backoff, full/incremental `sync_full_nvd`, `build_full_nvd` windows/max-pages/pragma-guard),
  `cve/db` (`db_exists`/`db_age_days` incl. corrupt-file and naive-timestamp paths), `cve/version_matcher`
  (pre-release word ordering, every affected-range bound, `affected_range_str` variants), `cve/alias_matcher`
  (empty/unknown/whole-word fallback + bad-JSON load), `cve/epss_parser` (junk-line skips) and `cve/prioritizer`
  (full severity ladder). `cve/detector` 84→95% (header/X-Powered-By/banner tech collection, the db-unavailable and
  no-techs info paths, the on-demand NVD-fetch flow, the `run_cve_vulnerability_full` alias). Residual detector
  lines are deep defensive branches (ingest-failure logging, regex-no-match guards, refs-JSON `ValueError`). Next
  thin targets: the still-open `dom_xss` verify()-loop and any `scanner/output/*` renderer below ~90%.)*
  *(2027-01-01: lifted the OOB subsystem and three recon modules — `oob/oob_detect` 80→100% and `oob/oob_confirm`
  85→100% (safe-mode/no-injector/listener-bind-failure/tunnel-reach branches, the invalid-port/-wait fallbacks,
  the unknown-payload-class guard, the duplicate-label callback dedup, and mint-while-disabled), `oob/listener`
  83→98% (`primary_ip` success+OSError fallback, `external_base`, the context-manager and stop-error-swallow
  paths), plus `recon/wayback` 83→100%, `recon/git_dumper` 88→98% (index-parser edges + request-error guard) and
  `recon/cloud_buckets` 88→100% (GCS/Azure provider branches, www-prefix label, source-blob error tolerance,
  referenced-bucket override, no-candidates + probe-exception). Offline, no scan-behaviour change. Next thin
  targets: the still-open `dom_xss` verify()-loop, `ai/llm_recon` (73%) and `offensive/engage` (69%).)*
  *(2027-01-02: cleared the three named targets and two core plumbing modules — `offensive/engage` 69→100%
  (LFI/SSRF/cmd exploit-proof routines, detection-only branch, active orchestration skip/error paths, both
  render panels), `ai/llm_recon` 73→100% (local-LLM-server detect + free-inference proof, vector-DB active
  loot + auth-wall break, AI-UI/manifest/MCP/chat-discovery error+filter branches, prompt-injection
  fingerprint + PII paths, every parser, run() loot-failure/safe-mode, full render_panel), `vulns/dom_xss`
  89→100% (verify() form-field fall-through + dedup, stored-reload path + its error guard, per-vector and
  outer browser-pass exception handlers, candidates() crawl-read failure), `browser` 75→99% (launch_context
  identity containment: token add/strip per host, scope block, scope-proxy chaining + cleanup, cookie/UA
  tolerance, self-healing install — one residual line needs a live Chromium) and `exploit` 71→100% (sqlmap
  path fallback, launch-error guard, interactive/non-interactive offer flow). Offline, no scan-behaviour
  change. Next thin targets: `tls/hephaestus_tls` (68%), `intel/skills_library` (56%) and the large
  `db/db_security` (58%) active-exploitation paths.)*

> **Fresh backlog (added 2026-12-22, force-de-proposition).** The lab-found robustness/accuracy bugs are
> all shipped and the backlog's only older open item is the ongoing coverage pass. These are the next
> high-value, detection-first gaps a credible scanner is expected to cover (standard Burp/nuclei territory),
> each low-FP and decomposable into commits. Detection-only by default; nothing active.

- [x] **Track-1 — JavaScript source-map & build-artifact exposure.** *(Shipped 2026-12-23 as
  `scanner/web/sourcemap_exposure.py` + a shared `scanner/source_maps.py`. Maps are found the way a browser
  resolves them — the `SourceMap` header, the `//# sourceMappingURL=` comment, an inline `data:` URI, and,
  outside passive/safe mode, a guessed `<script>.map` — and only counted when they parse as a version-3 map
  (plain + indexed). LOW when a map embeds the site's **own** code (`sourcesContent`), INFO when it only names
  files or belongs to a public library like Bootstrap whose map is copied everywhere; build-machine paths are
  surfaced. CWE-540. Secret-mining stays in `secrets_scan`, which now reads the recovered source. 40 tests.)*
- [x] **Track-3 — CSP allowlist-bypass gadget check.** *(Shipped 2026-12-23 inside a `scanner/csp.py`
  rewrite that reads a policy the way browsers enforce it — several policies all apply, a repeated directive
  keeps its first value, `script-src-elem`/`-attr` and the `default-src` fallback are honoured, and hosts/
  schemes/`'unsafe-inline'` are ignored next to `'strict-dynamic'`. The bypass list now carries the gadget
  *paths* per host (Google CSP-Evaluator style), so an allowlisted origin limited to a harmless path
  (`https://www.google.com/recaptcha/`) is no longer flagged. CWE-693.)*

> **Fresh backlog (added 2026-12-23, force-de-proposition).** Today's work closed the two open 2026-12-22
> items and audited the whole client-side-source surface (one shared download of the site's scripts now feeds
> `js_recon`, `js_libs`, `secrets_scan`, `sourcemap_exposure`, `llm_recon`, `db_security`, `cloud_buckets` and
> `websocket_detect`). Next, detection-first gaps a credible scanner is still missing:

- [x] **Track-1 — `.map` → endpoint & route mining.** *(Shipped 2026-12-24.)* `sourcemap_exposure` recovers the original source; feed
  that recovered code (not just the minified bundle) into `js_recon`'s endpoint/route regex so API paths hidden
  by minification are surfaced. Pure win on data Hades already downloads; no new requests. Keep the existing
  redaction and low-FP guards.
- [x] **Track-3 — SRI + CSP cross-check.** *(Shipped 2026-12-24.)* When a page carries a strict CSP with a host allowlist but loads a
  third-party `<script>` from that host without `integrity`, note that the allowlist trust is unverified
  (a compromised CDN build still runs). Passive, reads the two signals `sri_check` and `headers_check` already
  gather; low-FP (only when both conditions hold). Defence-in-depth INFO/LOW, CWE-353.

> **Fresh backlog (added 2026-12-24 session 2, force-de-proposition).** Hades now reads the full request shape
> (method, path, params, body fields) the site's own code uses. Natural next detection-first gaps:

- [x] **Track-1 — GraphQL operations from JavaScript.** *(Shipped 2026-12-24.)* `js_endpoints` now parses
  `gql`/`graphql` tagged templates and `{query, variables}` request bodies into `GraphQLOperation` records
  (operation kind, name, root resolver fields, and variables — declared `$vars` unioned with the keys the client
  sends, bound to the same object literal so siblings don't bleed). Cached on the engine via `get_graphql_ops()`.
  `graphql_detect` reports them as one INFO finding, ordered mutations-first, calling mutations out as the
  mass-assignment / object-level-authorization surface (CWE-915). Reported only; never sent. 23 tests.
- [x] **Track-3 — route-param / API cross-check.** *(Shipped 2026-12-24.)* `js_recon` now pairs a client-side
  route (`/admin/users/:id`) with the API call behind it (`GET /api/users/{id}`) by shared resource noun and
  parameter tail — prefixes (`/api`, `/admin`, `/v1`) ignored, bare generic segments guarded against — and reports
  each screen beside its request as one INFO finding (CWE-639 / A01) so a tester probes authorization on both
  together. Passive; reads only the endpoints already mined from JavaScript. +6 tests.

> **Fresh backlog (added 2026-12-24 session 3, force-de-proposition).** The client-side request surface is now
> read deeply (REST + GraphQL operations, variables, routes, mass-assignment candidates). Next detection-first
> gaps a credible scanner is expected to cover, each low-FP and decomposable into commits:

- [x] **Track-1 — GraphQL introspection cross-referenced with client operations.** *(Shipped 2026-12-25.)* When
  `graphql_detect` pulls a live schema (introspection enabled) AND `js_recon` has mined client mutations, it now lists
  the schema mutations the client never calls — the back-office / privileged operations an attacker targets first.
  The introspection probe was enriched to also pull `mutationType` field names (same single POST, no new request);
  `_uncalled_mutations_finding` joins that server set against the mutation resolver fields the client actually calls.
  INFO, CWE-862, A01. +2 tests.
- [x] **Track-3 — client-side open-redirect sink mining.** *(Shipped 2026-12-25.)* New pure module `scanner/js_sinks.py`
  (`find_open_redirect_sinks`) flags a navigation sink (`location.assign`/`replace`, a `location(.href)` assignment or
  `window.open`) fed an attacker-influenced URL (`location.hash`/`search`/`href`, `URLSearchParams` over the location,
  `document.referrer`, `window.name`), directly or through one variable hop, with no visible allowlist/scheme/origin
  guard. `js_recon` reports it over first-party code only (DOM open-redirect, LOW, CWE-601). Detection-only; never
  navigates. Offline-tested.
- [x] **Track-1 — postMessage origin-check audit.** *(Shipped 2026-12-25.)* `scanner/js_sinks.py`
  (`find_unsafe_message_handlers`) finds `window` `"message"` handlers (addEventListener / onmessage; inline, arrow,
  destructured or a resolvable named function) that read `event.data` but never check `event.origin`. `js_recon`
  reports them LOW, CWE-346, A05. Read statically from first-party scripts; low-FP (an origin reference suppresses).

> **Fresh backlog (added 2026-12-25, force-de-proposition).** The 2026-12-24 session-3 batch is now fully shipped
> (GraphQL mutation cross-check, DOM open-redirect and postMessage audits all landed today via the new
> `scanner/js_sinks.py`). The client-side source surface is now read deeply (REST + GraphQL ops, routes,
> mass-assignment, open-redirect & postMessage sinks). Next detection-first gaps a credible scanner is still
> missing, each low-FP and decomposable into commits (detection-only by default; nothing active):

- [x] **Track-3 — DOM-XSS sink mining in `js_sinks` (static companion to the browser pass).** *(Shipped
  2026-12-25.)* `find_dom_xss_sinks` flags an attacker-influenced source (`location.hash`/`search`/`href`,
  `document.referrer`/`URL`, `window.name`, `URLSearchParams`) reaching an HTML-execution sink
  (`innerHTML`/`outerHTML`, `insertAdjacentHTML`, `document.write`/`writeln`, jQuery `.html(…)`), directly or
  through one variable hop, with no visible sanitiser (`DOMPurify`/`textContent`/escape…) between. `js_recon`
  reports it MEDIUM, CWE-79, A03 — a static lead complementing the Playwright-driven `dom_xss` (reachable cases).
  `eval`/`Function` were deliberately left out (CWE-95, too common to flag without more context). Low-FP.
- [x] **Track-1 — client-side storage of secrets/tokens (`localStorage`/`sessionStorage`).** *(Shipped
  2026-12-25.)* `find_sensitive_storage_writes` flags the site's own code writing an auth token / JWT / API key
  into `localStorage`/`sessionStorage` (`setItem`, index or property assignment) — recoverable by any XSS and
  persisted on shared machines. `js_recon` reports it LOW, CWE-922, A02. Read from first-party scripts; low-FP
  (only a security-sensitive key name; UI preferences like `theme` are ignored, `getItem` reads are not writes).
  Complements `secrets_scan` (hard-coded values) with the *storage* angle.
- [x] **Track-3 — `js_sinks` open-redirect: `history.pushState`/`replaceState` + `<a href>` assignment sinks.**
  Broaden the open-redirect sink set to `history.pushState/replaceState` (3rd arg URL) and a dynamically-set
  anchor `href`/`formaction` fed a tainted URL, with the same guard/one-hop discipline. Accuracy/coverage win on
  the module shipped today. *(Shipped 2026-12-26: `_REDIRECT_SINK_RE` gained a `pushstate` branch — the URL is
  read as the 3rd argument via `_arguments` — and an `anchorobj`/`anchorattr` branch for `<el>.href`/`.formAction`/
  `.formaction` assignment. A bare `location.href =` is still claimed by the location sink (`assign` listed first,
  plus a `_LOCATIONISH` exclusion) so it is never double-reported as a generic anchor href. Same source-taint +
  one-hop + visible-guard discipline; `js_recon`'s finding text now names the new sinks. +12 tests, suite
  1996 → 2008.)*
- [ ] **Track-3 — test-coverage hardening (ongoing).** Keep lifting thinner modules with offline tests (mock HTTP).
  Good next targets: `scanner/web/graphql_detect.py` live-probe helpers, `scanner/js_endpoints.py` edge branches,
  and any `scanner/output/*` renderer below ~90%. Pure regression insurance, no scan-behaviour change.
  *(2026-12-26: lifted `graphql_detect` 84 → 100% (the live-probe helpers — parse guards, transport-error
  branches, the depth/alias three-state None branches, schema/client mutation helpers and `_candidates`) and
  `js_recon` 92 → 99% (redact, source-collection error tolerance, and the dedup/evidence-truncation branches of
  every sink scan). The two residual `js_recon` lines are defensive dedup `continue`s unreachable because the
  upstream `js_sinks` finders already dedup more finely. Also lifted four `scanner/output/*` renderers by
  covering their write-failure (return-None, never-raise) paths and edge rows: `report_json`, `report_csv` and
  `report_sarif` → 100%, `report_md` → 98% (its one residual line is an unreachable "verified without
  confidence" branch, since every `Finding` auto-sets a confidence). Next thin targets: `scanner/js_endpoints.py`
  edge branches and `scanner/output/history.py`/`checkpoint.py`/`attack_path.py` (~92–94%).)*
  *(2026-12-27: lifted all three named `scanner/output/*` renderers to 100% — `history.py` 92→100% (fp fallback,
  `_first_seen_map` skip, load/save I/O errors, non-dict `raw` guard), `checkpoint.py` 93→100% (restore skip of a
  corrupt entry, `_flush`/`clear` OSError swallow) and `attack_path.py` 94→100% (INFO-step keep, poc/path command
  fallbacks, `engage` roll-up exclusion, the console render). `js_recon` also reached 100% after the dedup
  cleanup. The only remaining thin target is `scanner/js_endpoints.py` (98%): a handful of deep parser defensive
  branches and the two result-cap overflow logs — low value, left for a future pass to keep tests non-brittle.)*

> **Fresh backlog (added 2026-12-26, force-de-proposition).** With the 2026-12-25 client-side source→sink batch
> fully shipped (open-redirect `pushState`/anchor breadth landed today), the only standing open items are the
> ongoing coverage passes. These are the next high-value, in-scope, detection-first gaps a credible scanner is
> expected to cover (verified absent on 2026-12-26), each low-FP and decomposable into commits. Detection-only by
> default; any active step stays gated behind `--exploit`.

- [x] **Track-1 — `js_sinks` DOM-XSS sink breadth: `eval`/`Function`/`setTimeout`-string + `jQuery` HTML helpers.**
  The static DOM-XSS pass covers `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`.html()`. Extend
  it — carefully, to stay low-FP — to the code-execution sinks fed a *tainted URL source*: `eval(...)`,
  `new Function(...)`, `setTimeout`/`setInterval` called with a **string** first argument, and the jQuery
  DOM-insertion helpers (`.append`/`.prepend`/`.before`/`.after`/`.replaceWith`) when fed a tainted source with no
  sanitiser. Keep eval/Function as a *separate* CWE-95 code-injection finding (distinct from CWE-79) and keep the
  same source-taint + one-hop + visible-guard discipline so an ordinary `setTimeout(fn, 100)` is never flagged.
  *(Shipped 2026-12-27: the jQuery insertion helpers joined `_XSS_SINK_RE` as CWE-79 HTML sinks, but gated on a
  jQuery-style receiver (`$(…)`/`jQuery(…)`/`$ident`, optionally through a method chain) so a native
  `el.append(string)` — which inserts text, not HTML — is never flagged. The code-execution sinks became a new
  `find_code_injection_sinks` finder + a separate CWE-95 `js_recon` finding: `eval`, `new Function` (its body is
  the last argument), and `setTimeout`/`setInterval` only when the first argument is a *string* (an inline
  function/arrow callback is skipped). The code-injection guard is deliberately narrow — only an explicit
  allowlist/validator or a switch to `JSON.parse`, since string-munging like `.replace('#','')` does not
  neutralise `eval`. Same taint + one-hop discipline. +27 tests, suite 2046 → 2072.)*
- [x] **Track-1 — `js_sinks` DOM clobbering / `document.domain` write.** Flag a write to `document.domain` (relaxes
  same-origin, a CSWSH/credential-sharing enabler, CWE-346/-1385) read statically from first-party code. Passive,
  INFO/LOW, low-FP (only on an explicit `document.domain = …` assignment). *(Shipped 2026-12-27:
  `find_document_domain_writes` flags only an explicit `document.domain = …` assignment — never a read or an
  `===` comparison — and `js_recon` reports it LOW, CWE-1385, A05, explaining the sibling-subdomain scripting
  risk. +7 tests.)*
- [x] **Track-3 — client-side sink reporting: dedup `continue` reachability.** The `_scan_postmessage` and
  `_scan_client_storage` dedup `continue`s in `js_recon` are currently unreachable (the upstream `js_sinks`
  finders dedup on the same granularity), leaving two defensive lines untested. Either drive them with a crafted
  multi-label case if one exists, or simplify the redundant per-scan dedup to the finder's own dedup — a tiny
  accuracy/clarity cleanup with no behaviour change. Low priority. *(Shipped 2026-12-27: removed the redundant
  per-scan dedup from `_scan_postmessage`, `_scan_client_storage` and `_scan_document_domain` (same granularity
  as their finders, unique labels → dead `continue`s). The coarser-key scans keep their meaningful dedup, now
  covered by tests; `js_recon` reaches 100% coverage.)*

> **Fresh backlog (added 2026-12-24, force-de-proposition).**

- [x] **Track-3 — per-page CSP.** The crawl keeps bodies only, so `sri_check` applies the home page's header to every
  page. Keep the security headers of crawled pages and report pages whose policy is weaker than the home page's.
  *(Shipped 2026-12-24: `CrawlResult.csp`, read by `sri_check` and by a new LOW finding of `headers_check`.)*
- [x] **Track-3 — JSON request bodies.** *(Shipped 2026-12-24.)* `js_endpoints` now reads the body fields of every
  request the site's code makes — object literals (incl. nested `a.b` / `items[].id`), `JSON.stringify`,
  `URLSearchParams`, `FormData.append`, `"a="+e+"&b="` query strings, and a body written in a variable just above
  the call — checked on real esbuild/Babel bundles. `js_recon` lists the requests whose body sets a role, an amount
  or an owner (mass-assignment candidates, CWE-915), and coverage reports how many data-changing requests were read
  but never sent.
- [x] **Track-3 — CSP path case.** `parse_policies` lowercased source paths; browsers compare them with case, so
  `matching_source` could call a differently-cased path allowed. *(Shipped 2026-12-24.)*

> **Fresh backlog (added 2026-12-22).** An audit of the engine found trust bugs (scope, session, proxy) that
> mattered more than new detections; they are fixed. What that audit left open:

- [x] **Track-3 — SPF lookup limit.** `dns_check` should count DNS-querying SPF mechanisms recursively and
  flag a record above the limit of 10 (RFC 7208 §4.6.4), which receivers treat as a permanent error.
- [x] **Track-3 — popups in the browser filter.** `scanner/browser.py` filters the pages Hades opens, but not
  a popup the site opens by itself. It never carries the token, but it can leave the scope.
- [x] **Track-3 — hung modules at exit.** An abandoned module's thread is still joined by the interpreter at
  exit, so a truly hung one can delay the end of the process after the reports are written.
- [x] **Track-3 — mypy to zero.** Fix the remaining type errors, then make the CI step blocking.
- [x] **Track-3 — module errors seen on a local lab.** A full scan of a throwaway localhost site made
  `crlf_detect` and `lfi_detect` stop with "For absolute URLs, path must be empty or begin with '/'". One bad
  URL must not end a whole module. *(Fixed 2026-12-22: the cause was `httpx.InvalidURL`, which is NOT an
  `httpx.HTTPError`, so the `except httpx.HTTPError` in the shared injector plumbing and in `crlf_detect` let
  it propagate out of `pool.map`/`future.result()`. Added a shared `REQUEST_ERRORS` tuple
  (`HTTPError`+`InvalidURL`+`CookieConflict`) used by `_common.get`/`timed_get`/`_form_inject` and
  `crlf_detect`, so one bad probe URL is skipped, not the module. +2 regression tests.)*
- [x] **Track-3 — accuracy review from the same lab.** On the hardened copy of the site, `cms_detect` reported
  WordPress although it was absent (the site answers 200 to every path). On the flawed copy, `sqli_detect`
  reported nothing on a page built to be vulnerable. Find out why for each, and add regression tests.
  *(Fixed 2026-12-22. **cms_detect:** path probes only checked for a `<400` status, so on a catch-all server
  `/wp-login.php` etc. "existed" → phantom WordPress; each path probe now requires a CMS-specific marker in
  the body. **sqli_detect:** the error-based signatures missed PostgreSQL `syntax error at or near`, MSSQL
  `incorrect syntax near` / `conversion failed`, SQLite `unrecognized token`, modern-PHP `mysqli_sql_exception`
  and JDBC `java.sql.SQL*Exception`, so a vulnerable page on those back-ends slipped through; added those
  signatures (baseline+control guards keep them low-FP). +7 regression tests.)*

> **Fresh backlog (added 2026-12-28, force-de-proposition).** This session shipped two standard injection
> classes that were genuinely absent — `xpath_detect` (CWE-643) and `ldap_detect` (CWE-90) — broadening the
> Track-1 injection coverage toward WSTG parity (SQLi, NoSQLi, XSS, cmd, SSTI, XPath, LDAP, CRLF, SSI are now
> all present). The two coverage-hardening `[ ]` items above remain the only older open items. Next
> high-value, in-scope, detection-first gaps (verified absent on 2026-12-28), keeping the three-track rotation
> and the detection-first / `--exploit`-gated discipline:

- [ ] **Track-3 — `ldap_detect` boolean/true-false confirmation (gated or low-FP).** Today's LDAP module is
  error-based (verified) + a wildcard-divergence *indicator* (unverified). A dedicated follow-up could add a
  directory-aware true/false filter-injection split (e.g. a reproduced `)(objectClass=*` vs `)(objectClass=nonexistent`
  divergence) to upgrade the indicator to a verified boolean-blind finding on authorised targets — careful design
  needed to stay low-FP against plain-text search, so held for its own session like the HTTP/2 smuggling item.
- [x] **Track-1 — XPath/LDAP injection through POST login forms.** The new modules (like `sqli_detect`) test URL
  query parameters only, yet directory/XML-backed authentication is the classic sink. Extend them to the crawl's
  state-changing forms via the shared `input_points`/`iter_injectors` plumbing, with the CSRF-token refresh and
  per-endpoint naming already in `_common`. Keep the baseline/control/reproduce guards; never submit a real
  credential beyond the probe value. *(Shipped 2026-12-29: both modules now run over `iter_injectors` instead of
  URL params only, so they probe the crawl's state-changing forms too. The shared `Injector` grew an `orig`
  field carrying each point's benign baseline value — a URL param's current query value, or a form field's
  crawl-time default — so the boolean/wildcard stages build their TRUE/FALSE pair around a value the backend
  treats normally through forms as well. Form submits reuse `_form_inject`'s CSRF/framework-token refresh and
  the probe value never exceeds the metacharacter payload; a form finding carries no clickable GET proof URL.
  Every error/boolean/wildcard false-positive guard is unchanged. +5 tests.)*
- [x] **Track-1 — Server-Side Template Injection breadth (client-side CSTI).** `ssti_detect` covers server-side
  engines; a reflected `{{7*7}}`→`49` (AngularJS) / `${7*7}` evaluation that executes in the *browser*
  (client-side template injection, CWE-1336) is a distinct, standard sink an HTTP scanner can flag by reflection.
  Detection-only, bounded arithmetic marker, low-FP (require the computed value, never the literal).
  *(Shipped 2026-12-29 as a new browser-verified module `scanner/vulns/csti_detect.py`. A pure httpx reflection
  pre-filter picks the reflected URL params; headless Chromium then injects a prime-product arithmetic marker in
  `{{…}}`/`${…}` client-side template syntaxes and confirms the **rendered DOM** carries the computed product while
  the literal expression does not — two independent products must both compute, with a benign-baseline guard — so
  "require the computed value, never the literal" is enforced the only sound way, in the browser. Structured like
  `dom_xss`: pure testable core + thin driver that swallows every browser error; safe-mode- and
  browser-availability-gated. Registered in the full profile, CWE-1336/A03. 14 offline tests + a real-Chromium
  end-to-end check against an inline mustache evaluator. Suite 2128 → 2142, 76 → 77 modules.)*

> **Fresh backlog (added 2026-12-29, force-de-proposition).** Both concrete Track-1 items from 2026-12-28 are
> shipped (XPath/LDAP-through-forms, client-side CSTI); the LDAP boolean-blind item above stays held for its own
> session and the two ongoing Track-3 coverage passes remain. These are the next high-value, in-scope,
> detection-first gaps (verified absent on 2026-12-29), keeping the three-track rotation and the detection-first /
> `--exploit`-gated discipline:

- [x] **Track-1 — CSTI breadth: Angular (2+) and Vue double-brace siblings + `[innerHTML]` / `v-html` static
  companion.** `csti_detect` confirms `{{…}}`/`${…}` interpolation in the browser; a static `js_sinks`-style
  companion could flag a first-party `[innerHTML]="…userdata…"` (Angular) or `v-html="…"` (Vue) binding fed an
  attacker-influenced source with no sanitiser, the framework-template analogue of the DOM-XSS sink pass. Read
  statically from the site's own templates/scripts, LOW, CWE-79/-1336, low-FP (only an explicit tainted source).
  *(Shipped 2026-12-30 as `find_framework_html_sinks` in `scanner/js_sinks.py`, reported by `js_recon`. Flags an
  Angular `[innerHTML]`/`bind-innerHTML` or Vue `v-html` binding whose bound expression explicitly references a
  tainted source — a URL member, `document.referrer`/`window.name`, or a router query/param accessor
  (`$route.query`, `queryParamMap`, …) — with no visible sanitiser (DOMPurify/`.sanitize()`/`| sanitize`). Low-FP:
  a plain component field, text interpolation or a guarded value is never flagged. An Angular
  `DomSanitizer.bypassSecurityTrust…` call is recorded on a `bypass` flag (it disables Angular's built-in HTML
  sanitiser; the `DomSanitizer` class name is deliberately not read as a guard), and the lead notes Vue's `v-html`
  never sanitises. LOW, CWE-79 / secondary CWE-1336, A03. 20 new tests; suite 2142 → 2166. The double-brace
  "breadth" angle is already covered end-to-end by the browser-driven `csti_detect`, so this ships the static
  `[innerHTML]`/`v-html` companion the item describes.)*
- [x] **Track-3 — `csti_detect` reflected-parameter breadth (headers / path segments).** The first cut tests
  reflected *query* parameters only. A reflected `Referer`/custom header or a path segment that lands in a
  framework-compiled region is the same sink; extend the reflection pre-filter and the browser driver to those
  input classes, keeping the two-product + baseline guard. Accuracy/coverage win on the module shipped today.
  *(Shipped 2026-12-30: a small `CstiTarget`/`place` abstraction maps each input — query param, path segment, or
  `Referer`/`X-Forwarded-Host` header — to a (navigation URL, extra headers) pair, and both the reflection
  pre-filter (`_reflects_target`) and the browser driver (`_verify_target`, `_render` passing `Referer` through
  goto's dedicated arg and other headers via `set_extra_http_headers`) now run over all three. The two-product +
  benign-baseline guard is untouched; findings name the input class and carry a replay hint for headers. Legacy
  `_reflects`/`_verify_param` and `(url, param)`-tuple candidates keep working via thin wrappers. +8 tests; suite
  2166 → 2174.)*
- [ ] **Track-1 — Mass-assignment / HTTP Parameter Pollution *verification* for the client-mined candidates.**
  `js_recon` already lists request bodies that set a `role`/`amount`/`owner` (mass-assignment candidates, CWE-915)
  and `hpp_detect` flags pollution surfaces. A detection-first follow-up could, behind `--exploit` on authorised
  targets, add the flagged field to a benign request and report only a *verified* privilege/field reflection
  divergence (never a state change) — upgrading the current indicator to proof. Careful low-FP design; held for
  its own session like the other active-verification items.

### Track 1 — New detection modules (detection-first, no flag needed)

- [x] **XXE detection** (`scanner/vulns/xxe_detect.py`): probe XML-accepting endpoints for external-
  entity processing. In-band first (entity expansion reflected / error signatures); blind via the
  existing OOB listener. Evidence + `verified` from the proof. Wire into the `full` vuln profile.
- [x] **NoSQL injection detection** (`scanner/vulns/nosqli_detect.py`): operator-injection payloads
  (`$ne`, `$gt`, `$regex`, auth-bypass `[$ne]=`) against JSON and form params; confirm by response
  divergence like the boolean SQLi logic. Detection-only; set `verified` on a confirmed split.
- [x] **GraphQL recon** (`scanner/web/graphql_detect.py`): find `/graphql`-style endpoints, test
  whether **introspection** is enabled, and flag verbose errors / suggestion leaks and missing depth
  limiting. INFO→MEDIUM depending on exposure; evidence from the introspection response.
- [x] **Host-header injection / cache-poisoning indicators** (`scanner/web/host_header.py`): detect
  reflected/absolute-URL Host handling and unkeyed inputs that hint at web-cache poisoning. Report as
  an indicator (detection), with the active cache-poisoning confirmation left behind `--exploit`.
- [x] **Insecure-deserialization indicators** (`scanner/vulns/deser_detect.py`): spot serialized
  blobs in params/cookies (Java `rO0`, PHP `O:`, .NET viewstate, Python pickle) and flag them with
  the matching risk; detection/heuristic only — no gadget execution.
- [x] **CSRF token-absence detection** (`scanner/web/csrf_detect.py`): read crawl-discovered forms and
  flag every state-changing (POST) form with no recognisable anti-CSRF synchroniser token
  (Django/Rails/Laravel/ASP.NET/WordPress/Magento/Drupal names + generic csrf/xsrf/forgery match).
  Detection-only — never submits a form. LOW indicator by default (SameSite=Lax default mitigates),
  MEDIUM when a session cookie is served SameSite=None; login forms noted as login-CSRF exposed.
- [x] **Prototype-pollution indicators** (`scanner/web/proto_pollution.py`): probe URL params with
  `__proto__[hades]=x` and `constructor[prototype][hades]=x` and flag when the injected marker is
  reflected back as a bare object field (server-side object-merge indicator). Detection/heuristic
  only — never attempts gadget execution. *(Shipped as a server-side indicator keyed on bare-key
  reflection; client-library version fingerprinting can be a later add-on.)*

### Track 2 — New active capabilities (gated behind `--exploit`, verified)

- [x] **OOB confirmation for SSRF & XXE**: when `--exploit` + an OOB host are set, send a callback
  payload through the existing `scanner/oob/` listener and mark the finding `verified` only on a real
  interaction. Detection stays in-band by default; this just upgrades confidence to proof.
- [x] **Gated active IDOR confirmation**: with `--exploit`, re-request a neighbouring object id with
  and without the session and confirm cross-object access by response diffing; write proof to `loot/`.
  Default run stays detection-only (current behaviour).
- [x] **Exploit-chain surfacing in `engage`**: group confirmed findings into a short, ordered
  kill-chain (recon → entry → impact) using existing data; copy-paste commands only, authorised-use
  banner, no new offensive tooling.

### Track 3 — Improve existing modules (accuracy / coverage / hardening)

- [x] **False-positive hardening pass** on the active injection modules: calibrate against the
  soft-404 / WAF-block baselines already in `evidence.py`, and add regression tests for known
  false-positive shapes (WAF 403 that echoes payloads, error pages that always contain "SQL").
- [x] **Broaden payload sets** for `xss_detect` (more contexts: SVG, event handlers, template
  literals) and `lfi_detect` (wrappers, Windows paths), each with tests — keep the `verified` proof
  logic intact.
- [x] **Raise unit-test coverage** on `scanner/vulns/*` and `scanner/output/*` toward parity with the
  newer modules (every new behaviour mocked, no live traffic). *(Ongoing: dedicated pass done
  2026-11-25 — SSTI/open_redirect regressions + a JSON-report contract suite. Keep topping up as
  modules change.)*
- [x] **Broaden SSRF payloads** (`ssrf_detect`): add more cloud-metadata providers (Azure IMDS,
  DigitalOcean, Oracle OCI, Alibaba) and link-local bypass encodings of `169.254.169.254` (decimal,
  octal, hex, mixed, and the IPv6-mapped `[::ffff:a9fe:a9fe]`) so an allowlist that only blocks the
  dotted-quad string is still caught. Keep the reflection-strip + benign-baseline guards intact.

## Backlog (unordered ideas)

- [x] JSON schema + `--schema` dump for the JSON report (stable contract for downstream tools).
- [x] `--diff-only` flag to report just the delta vs the previous scan.
- [x] Per-finding "false-positive" suppression file (`.hadesignore`).
- [x] Markdown report exporter for quick GitHub/issue pasting.
- [x] JWT algorithm-confusion check (RS256→HS256): when the server's RSA public key is retrievable
  (JWKS/`/.well-known`), try verifying/forging with HS256 using the public key as the HMAC secret —
  detection by default, active forge behind `--exploit`. *(Shipped detection-first: flags the risk
  when an asymmetric token's public key is retrievable; `--exploit` mints the forged HS256 token
  locally as a copy-paste PoC — it is never auto-replayed, keeping Hades a detection/verification
  scanner rather than an attack framework.)*
- [x] `security.txt` / `.well-known` posture check (RFC 9116): report presence/absence and parse
  contact/expiry — a quick credibility + recon win.
- [x] Config file support (`hades.toml`) for default flags per project.
- [x] More unit tests: raise coverage on `scanner/vulns/*` and `scanner/output/*`. *(Ongoing; a
  dedicated pass on 2026-12-04 lifted `dom_xss` 41% → 76% with an offline fake-Playwright harness.
  A further pass on 2026-12-05 took `logger` 57% → 100%, `console` 59% → 97%, `_common` 80% → 100%,
  `bruteforce` 78% → 100%, plus `email_exposure` 0% → 100% and `cms_detect` 35% → 94%.
  Keep topping up the thinner modules — `auth_bypass` 82%, `dom_xss` browser-gated helpers.)*
- [x] **CRLF / HTTP response-splitting indicators** (`scanner/vulns/crlf_detect.py`): inject an
  encoded `%0d%0a` sentinel header into reflected parameters and detect it surfacing in a response
  header (CWE-113). Detection-only; a clear, self-contained Track-1 module.
- [x] **Verbose error / stack-trace disclosure** (`scanner/web/error_disclosure.py`): detect framework
  stack traces / debug pages in responses (Python traceback, Java stack, .NET yellow-screen, PHP
  warnings) — path/version/SQL leakage (CWE-209). Passive, signature + baseline.
- [x] **Secrets exposure scanner** (`scanner/web/secrets_scan.py`): tight regexes for cloud keys
  (AWS/GCP/Azure), tokens (Stripe/Slack/GitHub) and PEM private keys in HTML/JS/headers — broader than
  `llm_recon` (AI-only). Entropy + context guards to stay low-FP.
- [x] **Subresource Integrity (SRI) missing** (`scanner/web/sri_check.py`): third-party `<script>`/
  `<link>` without an `integrity` attribute (CWE-353). Passive.
- [x] **HTTP Parameter Pollution (HPP)**: probe how the app resolves `?x=1&x=2` (first/last/concat).
- [x] **Cache-deception / `Cache-Control` audit** (`scanner/web/cache_audit.py`): flag authenticated/
  dynamic responses served cacheable (missing `Cache-Control: no-store`/`private`), and a path-confusion
  cache-deception indicator (`/account/foo.css` still returns the account page). Passive + 1 safe probe.
- [x] **`secrets_scan` breadth**: add more provider shapes (GCP API key `AIza` context-gated to avoid
  llm_recon overlap, JWT-in-storage, Facebook/Shopify/Datadog tokens) and an optional `.map`/sourcemap
  fetch that un-minifies bundles before scanning. Keep the entropy/placeholder guards. *(Shipped:
  Shopify / Google OAuth (GOCSPX-, ya29.) / Mailchimp / Postman / Telegram added; AIza stays owned by
  llm_recon, and Facebook/Datadog were dropped as too shape-ambiguous to add without false positives —
  reframed as distinctive-prefix providers. Sourcemap pass shipped, gated to active mode.)*
- [x] **Mixed-content / insecure-resource audit** (`scanner/web/mixed_content.py`): on an HTTPS page,
  flag `http://` scripts/iframes/forms and form `action`s posting over cleartext (CWE-319) — a quick,
  high-signal passive posture check.
- [x] **HTTP method / CORS write-method breadth**: confirm whether `PUT`/`DELETE`/`PATCH` are actually
  accepted (not just listed by `OPTIONS`) with safe, non-mutating probes — reduce `http_methods` FPs.
  *(PUT was already round-trip-verified; DELETE/PATCH now probed against a non-existent path and
  downgraded to declarative-only on a 405/501.)*
- [x] CI workflow (GitHub Actions): run `pytest` + `check_imports` on every push/PR.
- [x] `--fail-on <severity>` CI gate: exit non-zero when a finding at/above the given severity is
  present (and honours `.hadesignore`), so Hades can gate a pipeline the way `nuclei -severity` does.
  Detection-only; just an exit-code contract on top of the existing scan.
- [x] CSV export of findings (`report_csv.py`) for spreadsheet triage / import into a tracker —
  one row per finding (severity, module, title, CWE, OWASP, verified, url). Pure renderer, no new scan.
- [x] `.well-known` posture breadth: alongside `security.txt`, report on `change-password`
  (RFC 8615), `mta-sts.txt` and an exposed `openid-configuration` — detection/recon, INFO→LOW
  (plus MEDIUM/verified for an OIDC `alg:none`).
- [x] Per-finding first-seen / last-seen timestamps in the history store, surfaced in the retest
  panel ("new as of <date>", "open for N days") to show how long an issue has been outstanding.

---

## Done

<!-- Append finished items here, newest first: `- YYYY-MM-DD — <what shipped>` -->

- 2027-01-02 — **Track-3: test-coverage hardening — five modules to (near-)100%, suite 2316 → 2384.**
  Lifted the three thin targets the 2027-01-01 note flagged plus two core plumbing modules, all offline with
  no scan-behaviour change: `offensive/engage` 69→100%, `ai/llm_recon` 73→100%, `vulns/dom_xss` 89→100%,
  `browser` 75→99% (one residual line needs a live Chromium, which can't start under the coverage harness)
  and `exploit` 71→100%. The engage/llm_recon/dom_xss tests exercise the active exploit-proof routines and
  browser-verified sink loops that were previously untested; the new `tests/test_browser.py` pins down the
  scan-identity containment the browser pass relies on (Bearer token kept on first-party hosts only,
  out-of-scope blocking, scope-proxy cleanup). +68 tests.
- 2027-01-01 — **Track-1: `deser_detect` now recognises Node.js node-serialize and .NET BinaryFormatter blobs.**
  Two standard serialization formats the insecure-deserialization indicator missed: the node-serialize/funcster
  RCE shape via the distinctive `_$$ND_FUNC$$_` function marker (plaintext and base64-wrapped — the literal token
  is never benign, so near-zero FP), and .NET `BinaryFormatter` via its SerializationHeaderRecord base64 magic
  (`00 01 00 00 00 FF FF FF FF`), distinct from the existing name-based ViewState check. Removed the now-unused
  `_b64_magic` helper (decode once per value). +4 tests; suite 2313 → 2316.
- 2027-01-01 — **Track-3: `wayback` sensitive-artifact matcher broadened.** The archive-history "interesting
  paths" matcher missed standard high-signal artifacts a pentester mines from the Wayback Machine:
  log/yaml/ini/conf configs, key/cert material (`.pem`/`.key`/`.crt`/`.p12`/`.pfx`), leftover archives
  (`.tgz`/`.rar`/`.7z`/`.war`/`.jar`), DB files (`.sqlite`/`.db`), VCS/SSH dirs (`.svn`/`.ssh`), htpasswd/htaccess,
  and API/tooling surfaces (swagger/openapi/actuator/jenkins/phpmyadmin/adminer/credentials/passwd/id_rsa/dump).
  Extensions dot-anchored and words boundary-bounded to stay low-FP (`?key=1`, `logo.png` not flagged). +31 tests.
- 2027-01-01 — **Track-3: FINDING_TAXONOMY entries for `robots_txt`/`sitemap`/`cms_detect`/`favicon_hash`.** These
  recon & fingerprinting modules emitted findings with no CWE/OWASP/MITRE tag (the same gap fixed earlier for
  `dns_check`). Added information-exposure module defaults (CWE-200 / A05:2021 Security Misconfiguration):
  robots.txt/sitemap advertise paths (T1083 File and Directory Discovery), CMS/favicon fingerprinting discloses
  the software stack (T1592.002). None of the modules sets a CWE of its own, so the default applies to every
  finding. +5 regression tests.
- 2027-01-01 — **Track-3: test-coverage hardening — OOB subsystem + three recon modules.** `oob/oob_detect`
  80→100%, `oob/oob_confirm` 85→100%, `oob/listener` 83→98%, `recon/wayback` 83→100%, `recon/git_dumper` 88→98%,
  `recon/cloud_buckets` 88→100%. Offline, no scan-behaviour change; suite 2239 → 2277.
- 2026-12-30 — **Track-3: `csti_detect` now verifies CSTI through path segments and reflected headers,**
  not just query parameters. A `CstiTarget`/`place` abstraction feeds the reflection pre-filter and the browser
  driver a (navigation URL, extra headers) pair for each input class (query, path segment,
  `Referer`/`X-Forwarded-Host`), keeping the two-product + benign-baseline guard. Findings name the input class
  and give a replay hint for headers. +8 tests; suite 2166 → 2174.
- 2026-12-30 — **Track-1: static Angular `[innerHTML]` / Vue `v-html` template-binding sink detector.** New
  `find_framework_html_sinks` in `scanner/js_sinks.py` (reported by `js_recon`) reads the site's own templates/
  scripts and flags a framework raw-HTML binding whose expression references an explicit attacker-influenced
  source (URL member, `document.referrer`/`window.name`, router query/param) with no visible sanitiser — the
  framework-template analogue of the static DOM-XSS sink pass. Low-FP (plain fields/text interpolation/guarded
  values ignored); an Angular `bypassSecurityTrust…` call is recorded as disabling the built-in sanitiser. LOW,
  CWE-79 / CWE-1336, A03. 20 tests; suite 2142 → 2166.
- 2026-12-29 — **Track-1: client-side template injection — new browser-verified `csti_detect` (CWE-1336).**
  `ssti_detect` catches server-side evaluation; this catches a reflected `{{7*7}}` that a client-side framework
  (AngularJS/Vue) computes to `49` only in the browser, where an HTTP-only scanner is blind. httpx reflection
  pre-filter → headless-Chromium render → confirm the computed product (two independent primes) is in the rendered
  DOM while the literal is not. Detection-only, safe-mode/browser gated, errors swallowed. 76 → 77 modules,
  suite 2128 → 2142.
- 2026-12-29 — **Track-1: `xpath_detect` + `ldap_detect` now probe POST/GET forms, not just URL params.**
  Both injection modules were refactored onto the shared `iter_injectors`/`Injector` plumbing so an XML- or
  directory-backed login (the classic XPath/LDAP sink) is actually tested. Added `Injector.orig` (the point's
  benign baseline value) so the boolean-blind and wildcard-divergence stages work through forms; CSRF/framework
  tokens refresh before each submit, the probe value never exceeds the metacharacter payload, and all
  false-positive guards are unchanged. Suite 2125 → 2128.
- 2026-12-28 — **Track-1: two new injection detection modules — `xpath_detect` (CWE-643) and `ldap_detect`
  (CWE-90) — suite 2096 → 2125, 74 → 76 modules.** Two standard WSTG injection classes a credible scanner is
  expected to cover were absent (only referenced in the intel playbooks). Both reuse `sqli_detect`'s
  false-positive discipline — error-free baseline + benign-control guard, WAF-block rejection, page-stability
  check, reproduce-before-trust. **`xpath_detect`** (WSTG-INPV-10): error-based detection against libxml2/PHP,
  .NET, Java/JAXP, Saxon and MSXML XPath-engine signatures, plus boolean-based blind (`' or '1'='1` vs `'1'='2`);
  HIGH, verified. **`ldap_detect`** (WSTG-INPV-06): error-based detection against Java/JNDI, PHP/libldap,
  OpenLDAP, generic and .NET DirectoryServices signatures (HIGH, verified), plus a conservative reproduced
  wildcard-divergence *indicator* (a bare `*` whose response differs from a non-matching control) reported
  MEDIUM/unverified — deliberately an indicator, not proof, since a plain-text search can also treat `*`
  specially. Both detection-only, skipped in safe mode, wired into the `full`/vulns profile, the taxonomy
  (A03/T1190), the catalogue and the nuclei + ModSecurity-logging maps. 29 tests, both modules at 100% coverage.
- 2026-12-27 — **Test-coverage hardening, output renderers (Track-3, ongoing) — suite 2082 → 2096.** Lifted the
  three remaining sub-95% output modules to 100%: `history.py` (fp fallback, `_first_seen_map` skip, load/save
  I/O-error branches, non-dict `raw` guard), `checkpoint.py` (corrupt-entry restore skip, `_flush`/`clear` OSError
  swallow) and `attack_path.py` (INFO-step keep, poc/path command fallbacks, `engage` roll-up exclusion, console
  render). No scan-behaviour change.
- 2026-12-27 — **`js_sinks` client-side sink breadth: jQuery helpers (CWE-79), code injection (CWE-95),
  `document.domain` (CWE-1385) + a dedup cleanup — suite 2046 → 2082.** The static DOM-XSS pass now flags the
  jQuery DOM-insertion helpers (`append`/`prepend`/`before`/`after`/`replaceWith`), gated on a jQuery-style
  receiver so native `Element.append` (text, not HTML) is not a false positive. A new `find_code_injection_sinks`
  finder + a separate CWE-95 `js_recon` finding cover `eval`, `new Function` (body = last arg) and string-form
  `setTimeout`/`setInterval` (inline function/arrow callbacks skipped), with a narrow allowlist/`JSON.parse`-only
  guard. `find_document_domain_writes` flags an explicit `document.domain = …` assignment (LOW, CWE-1385) as a
  same-origin relaxation. Finally, removed the unreachable per-scan dedup from the snippet-granularity sink
  reports, taking `js_recon` to 100% coverage. +36 tests total.
- 2026-12-26 — **Test-coverage hardening, output renderers (Track-3, ongoing) — suite 2041 → 2046.** Covered the
  write-failure (return-None, never-raise) paths of `report_json`/`report_csv`/`report_sarif`/`report_md` and the
  per-finding CVSS + retest rows in the Markdown report: `report_json`, `report_csv`, `report_sarif` → 100%,
  `report_md` → 98%. +5 tests, offline, no scan-behaviour change.
- 2026-12-26 — **Test-coverage hardening (Track-3, ongoing) — suite 2008 → 2041.** Lifted the two modules the
  2026-12-25 note flagged, offline, no scan-behaviour change: `graphql_detect` 84 → 100% (direct tests for the
  live-probe helpers — `_as_json`/`_as_json_any` parse guards, `_is_graphql` error-hint/raw-text paths, the
  transport-error branches of every POST/GET probe, the depth/alias three-state None branches, the schema/client
  mutation helpers and `_candidates` crawl inclusion + error tolerance) and `js_recon` 92 → 99% (`_redact`,
  source-collection error tolerance, `run()` empty short-circuit, `_path_signature` empty-segment skip, secret
  dedup, and the same-(sink,source) dedup + evidence-truncation paths of the open-redirect/DOM-XSS/postMessage/
  storage/guarded-field scans). +33 tests.
- 2026-12-26 — **`js_sinks` open-redirect breadth: `history.pushState`/`replaceState` + anchor href — suite
  1996 → 2008.** The DOM open-redirect detector now also flags a `history.pushState`/`replaceState` whose URL
  (3rd argument) is attacker-influenced, and a dynamically-set anchor `href`/`formAction` fed a tainted URL (an
  open-redirect gadget once the link is clicked). Same discipline as the existing sinks — the URL must trace to an
  attacker-controlled source directly or through one variable hop, and a visible allowlist/scheme guard suppresses
  the finding. A bare `location.href =` stays claimed by the location sink (never double-reported as a generic
  anchor). `js_recon`'s finding text names the new sinks. +12 tests.
- 2026-12-25 — **Sensitive tokens in Web Storage — suite 1987 → 1996.** `scanner/js_sinks`
  `find_sensitive_storage_writes` flags the site's own code writing a credential/session key (token, jwt,
  access_token, apikey, session…) into `localStorage`/`sessionStorage` via `setItem`, index or property
  assignment. `js_recon` reports it LOW, CWE-922, A02 (Web Storage is XSS-readable; localStorage persists). Only
  the key name is read, never the value; UI preferences (`theme`/`locale`) and `getItem` reads are not flagged.
  Complements `secrets_scan`'s hard-coded-value angle with the storage one. +9 tests.

- 2026-12-25 — **Static DOM-XSS sink mining — suite 1973 → 1987.** `scanner/js_sinks.find_dom_xss_sinks` adds a
  third source→sink detector: an attacker-influenced URL (`location.hash`/`search`/`href`, `document.referrer`,
  `window.name`, `URLSearchParams`) reaching an HTML-execution sink (`innerHTML`/`outerHTML`,
  `insertAdjacentHTML`, `document.write`, jQuery `.html()`), directly or one hop away, with no visible sanitiser
  between. `js_recon` reports it MEDIUM, CWE-79, A03 — a static companion to the Playwright `dom_xss` pass that
  catches a sink on any first-party script, reachable or not. `eval`/`Function` left out (CWE-95). +14 tests.

- 2026-12-25 — **Client-side source→sink analysis: DOM open-redirect, postMessage origin check, GraphQL
  mutation cross-check — suite 1938 → 1973.** New engine-agnostic `scanner/js_sinks.py` statically reads the
  target's own JavaScript for two browser-only bugs an HTTP scanner is blind to: a DOM **open redirect**
  (a navigation sink fed `location.hash`/`search`/`href`, `URLSearchParams`, `document.referrer` or `window.name`
  with no guard — LOW, CWE-601) and a **postMessage** handler acting on `event.data` without checking
  `event.origin` (LOW, CWE-346). Both wired into `js_recon` over first-party code only (libraries excluded),
  low-FP (a visible guard suppresses), reported with the sink/source and a trimmed snippet. `graphql_detect` now
  cross-references the live introspection schema's mutations against the ones the client calls and lists the
  **uncalled (privileged / back-office) mutations** as broken-function-level-authorization leads (INFO, CWE-862) —
  the introspection probe was enriched to pull `mutationType` fields in the same POST, so no new request. All
  detection-only; nothing is executed or navigated. +35 tests across `test_js_sinks`, `test_recon`, `test_web`.

- 2026-12-24 — **GraphQL operations mined from the client, route↔API cross-check, GraphQL mass-assignment — suite
  1904 → 1938.** `js_endpoints` parses `gql`/`graphql` tagged templates and `{query, variables}` request bodies into
  `GraphQLOperation` records (kind, name, root resolvers, variables), cached via `engine.get_graphql_ops()`.
  `graphql_detect` reports them as an INFO finding, mutations first, flagging mutations as the mass-assignment /
  object-level-authorization surface (CWE-915). `js_recon` now (a) pairs each client-side route with the API call that
  loads its data by shared resource + param tail (CWE-639 / A01), and (b) runs GraphQL mutation variables through the
  same guarded-field matcher as REST bodies. All detection-only; nothing is sent. +35 tests, coverage lifted on the
  three touched modules.
- 2026-12-24 — **Request bodies, endpoint-aware input testing, dom_xss error paths — suite 1853 → 1904.**
  `js_endpoints` now extracts the body fields each request sends (object literals incl. nested keys,
  `JSON.stringify`/`URLSearchParams`/`FormData`, `"a="+e` query strings, and a body held in a variable above the
  call), verified on real esbuild/Babel bundles. `js_recon` reports requests whose body sets a role/amount/owner
  (mass-assignment candidates, CWE-915) and coverage says how many data-changing requests were read but not sent.
  The shared injector set now tests each input name on every endpoint that takes it (path ids normalised, spread
  bounded) and names findings by endpoint (`id in /product`), so the same name on two pages no longer collides.
  `dom_xss` browser-helper error/fallback branches covered (77→88%).

- 2026-12-24 — **Single-page applications, stable retests, browser-accurate headers — suite 1692 → 1849.**
  `scanner/js_endpoints.py` rebuilds the requests written in the site's code (checked on real esbuild and
  Babel + terser bundles); `js_recon` reports the unlinked ones and the injection modules test their GET parameters
  through one shared `param_urls`. Finding identity ignores counts (`scanner/identity.py`). `headers_check` reads
  `<meta>` policies and the effective referrer policy, `sri_check` reports CSP-trusted scripts without integrity;
  source matching and referrer rules were compared with Chromium. Hostile-text tests for the HTML report.

- 2026-12-23 — **Client-side-source audit + source maps — suite 1511 → 1686.** The crawler keeps HTML only, so
  every module that scanned "the source" for a bundled secret was reading the wrong thing. A new
  `scanner/scripts.py` downloads the site's own scripts once (header/base/modulepreload aware, catch-all shell
  rejected) and `js_recon`, `js_libs` (banner reading), `secrets_scan`, `llm_recon`, `db_security`,
  `cloud_buckets` and `websocket_detect` now read it. New `scanner/web/sourcemap_exposure.py` +
  `scanner/source_maps.py` report source maps served in production (LOW when they embed the site's own code).
  CSP analysis (`scanner/csp.py`) and clickjacking were rewritten to match what browsers actually enforce
  (multi-policy, first-directive-wins, `strict-dynamic`, `frame-ancestors` overriding `X-Frame-Options`),
  verified against Chromium. `subdomain_scan` now reports CNAMEs that dangle at a name that no longer exists.
  A `tests/test_docs.py` keeps the module catalogue and the advertised count honest (was "57 modules" for 74).

- 2026-12-22 — **Lab-found robustness & accuracy bugs fixed.** (1) A malformed probe URL raised
  `httpx.InvalidURL` (outside the `HTTPError` tree) and ended `crlf_detect`/`lfi_detect` mid-scan — now
  caught via a shared `REQUEST_ERRORS` tuple in the injector plumbing, so one bad URL is skipped not the
  module. (2) `cms_detect` reported a phantom WordPress on catch-all (always-200) sites because path probes
  only checked status — they now require a CMS-specific body marker. (3) `sqli_detect` missed error-based
  injection on PostgreSQL/MSSQL/SQLite/modern-PHP/JDBC — added their canonical error signatures. +9 tests;
  suite 1496 → 1505.
- 2026-12-22 — **Scoped browser, hung modules and types — suite 1461 → 1496.** Popups, WebSockets, shared and
  service workers can no longer leave the scope during a browser pass (`scanner/scope_proxy.py`); a hung module
  no longer blocks the ones queued behind it nor the end of the process (`scanner/module_pool.py`); mypy went
  from 109 errors to 0 and is now blocking in CI.
- 2026-12-22 — **Trust and accuracy audit — suite 1305 → 1453, now provably offline.** Scope enforced on
  redirects, in the browser and on raw ports, with canonical matching and fail-closed input; operator session
  confined to the target (`scanner/request_guard.py`); `--proxy` usable with Burp/ZAP; one shared
  registrable-domain helper (`scanner/domains.py`) so no module targets someone else's sites; crawler, `ssl_check`
  and `dns_check` accuracy fixes. 12 tests that reached for the network were fixed and a fixture now forbids it.
- 2026-12-22 — **Track-3: `dns_check` — SPF 10-lookup limit**, includes followed (RFC 7208 §4.6.4).
- 2026-12-22 — **Track-2: `http2_check` — H2.TE front-end posture check** (`--exploit`, benign, unverified LOW).
- 2026-12-21 — **Test-coverage hardening pass (Track-3, ongoing) — suite 1272 → 1305 green.** Lifted the
  three thinnest recon modules with offline-only tests (no scan-behaviour change): `basic_info` 0% → 100%
  (it had **no tests at all** — now covers IP resolution/dedupe + DNS-failure, the `ping`/TTL probe and
  parse, the TTL→OS map, full run() metadata, the no-DNS short-circuit, and both exception paths),
  `whois_lookup` 25% → 97% (registrable-domain reduction incl. multi-part ccTLDs and hosting-platform
  skips, date normalisation, the lib-missing/platform/bare-IP skips, a full record with the <30-day
  expiry warning, the far-out no-warning case, and the query-error path — remaining lines are the
  unimportable optional-dep branch) and `port_scan` 70% → 100% (`_resolve` success/failure, `_probe_port`
  open-with-banner / open-no-banner / closed / socket-error, and `_is_accept_all` both ways).
- 2026-12-21 — **Track-3: `headers_check`/CSP — Trusted Types posture note.** `_csp_weaknesses` now emits a
  LOW "no Trusted Types enforcement" hardening note when a CSP already invests in strong script control (a
  nonce/hash or `'strict-dynamic'` script-src with no MEDIUM weakness) but omits `require-trusted-types-for
  'script'` — the modern DOM-XSS sink defence (CWE-79). Low-FP: never fires on a weak or plain-`'self'`
  policy. +4 tests.
- 2026-12-21 — **Track-1: `cookie_analysis` — cookie-count / header-bloat note.** New `_check_cookie_bloat`
  emits one response-level INFO "Cookie Header Bloat" when a response sets more than 15 cookies or any
  cookie value exceeds ~4 KB, flagging both the session-management smell and the upstream request-header-size
  DoS angle (nginx/Apache ~8 KB limit). Reads only headers already fetched. +3 tests.
- 2026-12-20 — **Test-coverage hardening pass (Track-3, ongoing) — suite 1236 → 1268 green.** Lifted the
  three thinnest modules flagged in the 2026-12-19 note with offline-only tests (no scan-behaviour change):
  `tech_stack` 70% → 95% (every fingerprint pass — headers, extra headers, meta, scripts, cookies, link
  tags, JS vars, HTML comments, URL patterns — plus run() integration and the request-failure path),
  `sitemap` 77% → 100% (sitemap-index follow one level deep, robots.txt-declared sitemaps, the `_fetch`
  content-type/`<loc>` gate, `_to_path` normaliser, and both HTTPError branches) and `dir_scan` 80% → 100%
  (accessible-200 MEDIUM, individual 403/500 below the blanket threshold, non-trivial vs trivial redirect
  classification, redirect-all baseline suppression, wildcard length-match soft-404 suppression, `_probe`
  HTTPError, safe-mode serial loop + cap, `_is_trivial_redirect` branches, wordlist loading). +35 tests.
- 2026-12-20 — **Track-1: `http_methods` — WebDAV `PROPFIND` directory-listing disclosure note.** When the
  `--exploit`-gated PROPFIND (`Depth: 0`) returns a 207 Multi-Status enumerating multiple `<response>`
  elements, the server discloses a directory listing of the target path despite the Depth:0 scope — flagged
  LOW "WebDAV Directory Listing Disclosed". The `<response>` count uses a plain, prefix-agnostic regex with
  no XML entity resolution (no XXE against the scanner). Gated like the confirmation. +4 tests (1232 → 1236).
- 2026-12-20 — **Track-3: `subdomain_scan` — takeover fingerprint breadth from the canonical source.** Added
  HatenaBlog, JetBrains YouTrack, Readme.io and Uberflip from EdOverflow's can-i-take-over-xyz
  `fingerprints.json` (fetched + verified verbatim). Each `vulnerable:true` entry has BOTH a distinctive body
  fingerprint AND a CNAME suffix, so the fingerprint-AND-DNS-correlation discipline holds; generic / status-
  only fingerprints were excluded. +1 test.
- 2026-12-20 — **Track-1: `headers_check` — `Clear-Site-Data` misuse on a non-logout response.** A wiping
  directive (`*`/`cache`/`storage`/`cookies`) on an ordinary (non-logout) page silently destroys the
  visitor's cache/storage/cookies on every visit — the inverse of cache_audit's logout-absence check.
  Passive INFO, low-FP (fires only with a recognised wiping directive on a non-logout URL, reusing
  `cache_audit._is_logout_url`). +5 tests (1236 → 1241).
- 2026-12-19 — **Test-coverage hardening pass (Track-3, ongoing) — suite 1195 → 1226 green.** Lifted three
  thinner detection modules with offline-only tests (no scan-behaviour change): `dir_listing` 64% → 96%
  (candidate building, entry-parse fallback, IIS marker, non-200 / network-error guards), `backup_files`
  67% → 98% (the `_confirm` HTML/asset/text/binary classifier, `_candidates` host+common+crawled-editor/
  vim-swap backups, blanket-403 good-hardening branch, catch-all digest+length suppression, empty/non-200/
  error guards) and `subdomain_scan`'s takeover FP-guard discipline unit-tested directly (`_correlates`
  CNAME+IP-range + no-correlation guard, `_detect_takeover` requires BOTH fingerprint AND DNS, a GitHub
  Pages takeover proven via IP-range correlation, and the `_fetch_body` https→http fallback). +20 tests.
- 2026-12-19 — **Track-1: `http_methods` — gated WebDAV `PROPFIND` liveness confirmation.** Behind
  `--exploit`, when the OPTIONS response carries a `DAV` compliance header, Hades sends ONE read-only
  PROPFIND (`Depth: 0`, `resourcetype` only) and upgrades the WebDAV finding MEDIUM → HIGH/verified only on
  a `207 Multi-Status` — proving the surface is live, not merely advertised. Never a write, never a
  recursive `Depth: infinity`; skipped in passive/safe mode and without `--exploit`, and the LOW
  no-DAV-header case never triggers it. +5 tests (1221 → 1226).
- 2026-12-19 — **Track-1: `cache_audit` — logout endpoint missing `Clear-Site-Data`.** A passive, low-FP
  INFO hardening note (CWE-613) raised when a logout-like endpoint (word-boundary URL match against the
  crawl) responds without a `Clear-Site-Data` header. `Clear-Site-Data: "cookies", "storage"` on logout
  fully tears down the origin's client-side state on a shared/kiosk machine. The one bounded probe is sent
  **anonymously** so it can never terminate the scan's own session, and the whole redirect chain is scanned
  (a 302 logout often sets the directive on an earlier hop). +6 tests (1195 → 1206).

- 2026-12-18 — **Track-3: `sri_check` — ineffective SRI (`integrity` without `crossorigin`).** A
  cross-origin resource with `integrity` but no `crossorigin` has non-functional SRI (no-cors fetch →
  opaque response the browser cannot hash). Added an INFO "Ineffective Subresource Integrity" finding,
  distinguishing a bare `crossorigin` attribute (effective) from an absent one by attribute presence.
  Passive, low-FP. +3 tests (1192 → 1195).
- 2026-12-18 — **Track-1: `http_methods` — WebDAV surface detection.** Flags an exposed WebDAV surface
  from the already-fetched OPTIONS response: MEDIUM on an explicit `DAV` compliance header, LOW on
  WebDAV verbs advertised in `Allow` with no `DAV` header. Purely passive; no WebDAV write attempted.
  +3 tests (1189 → 1192).
- 2026-12-18 — **Track-1: `headers_check` — CSP enforcing-weaker-than-Report-Only split.** Extracted
  the per-directive weakness logic into a pure `_csp_weaknesses` helper and added
  `_check_csp_report_only_split`, which flags (INFO/LOW) every protection gap an enforcing CSP has but
  the Report-Only policy served alongside it has already closed — catching the common "tested strong in
  report-only, shipped weaker enforcing" mistake. Passive, low-FP. +4 tests (1185 → 1189).
- 2026-12-17 — **Track-1: `cors_check` — verbatim `Access-Control-Allow-Headers` reflection.** The
  preflight now requests a made-up `x-hades-cors-probe` header; a server that echoes it back into
  `Access-Control-Allow-Headers` (rather than `*` or a real allowlist entry) is reflecting requested
  headers verbatim, letting an attacker page send arbitrary custom headers cross-origin — flagged as an
  over-permissive issue (LOW, MEDIUM when the origin is reflected with credentials). No extra request. +1 test.
- 2026-12-17 — **Track-3: `cookie_analysis` — persistent session cookie (CWE-539).** A session/auth
  cookie persisted to disk with a long lifetime (Max-Age/parsed Expires > 1 day) rather than being a
  browser-session cookie is now flagged LOW — it survives a browser restart and is recoverable on a
  shared/kiosk machine, widening the session-theft window. Browser-session, short-lived (<1 day) and
  non-session cookies are not flagged. +5 tests.
- 2026-12-17 — **Track-3: `headers_check` — HSTS served over HTTP is ignored.** An HSTS header present
  on a plain-HTTP response is silently ignored by browsers (RFC 6797 §8.1) — a "looks protected but
  isn't" misconfiguration. The HTTP-target branch now flags a *present* HSTS header LOW
  (`raw.hsts_over_http`) with a call-out that it only takes effect over HTTPS, while an absent header
  stays the INFO "not applicable" note. +2 tests.
- 2026-12-17 — **Track-1: `headers_check` — `Via` proxy version leak + CWE-200 disclosure tag.** Added
  version-gated `Via` proxy/cache fingerprint detection (`varnish/6.0` pseudonym or `(Apache/2.4.49)`
  comment → LOW), ignoring the leading HTTP protocol version and bare pseudonyms (`1.1 vegur`), and
  retagged the whole information-disclosure family (Server/X-Powered-By/X-AspNet*/X-Generator/Via) from
  the module-default CWE-693 to the accurate CWE-200 (Exposure of Sensitive Information). +3 tests.
- 2026-12-17 — **Track-3: `clickjacking` — ineffective meta-tag CSP `frame-ancestors`.** A CSP
  `frame-ancestors` directive delivered through an HTML `<meta http-equiv="Content-Security-Policy">`
  tag is ignored by browsers (not supported in a meta policy), so a site whose only framing control
  lives in a meta tag has no clickjacking protection. The module now parses a meta CSP and, when a
  would-be-protective (`'none'`/concrete-allowlist) meta `frame-ancestors` is the apparent defence
  with no effective header XFO/CSP, reports the page framable with the meta-only policy called out
  (`raw.meta_frame_ancestors_ineffective`, description, evidence, tailored recommendation). Low-FP: a
  header CSP takes precedence and a permissive/absent meta policy is not flagged. +4 tests.
- 2026-12-16 — **Track-3: `cache_audit` — observed-cached confirmation.** A cacheable session-cookie
  response whose own headers show a cache hit (`Age>0`, `X-Cache`/`CF-Cache-Status`/`X-Cache-Status`/
  `X-Proxy-Cache`/`X-Drupal-Cache` = HIT) is upgraded from "cacheable by policy" to "Observed Served
  From Shared Cache" — proof-of-caching, not just a posture note. Passive, low-FP. +3 tests.
- 2026-12-16 — **Track-3: `clickjacking` — ineffective X-Frame-Options detection (force-de-proposition).**
  `X-Frame-Options: ALLOW-FROM` (obsolete, ignored by modern browsers) and any malformed value provide
  no framing protection; the framable finding now calls out the present-but-ignored header explicitly
  (description, evidence, `raw.xfo_ineffective`) instead of reporting it as "absent", and the
  recommendation warns against relying on ALLOW-FROM. +3 tests.
- 2026-12-16 — **Track-3: `graphql_detect` — introspection reachable over GET.** When introspection is
  enabled, one bounded GET `?query={__schema…}` now flags a LOW (CWE-200) if the schema is returned over
  GET — a CORS simple request (no preflight, cross-origin readable where CORS is permissive) and
  cacheable by browsers/CDNs. Fired only when introspection is already enabled. +1 test.
- 2026-12-16 — **Track-1: `cache_audit` — browser-cache weakness cross-check (WSTG-ATHN-06).** A
  session-cookie response that shared caches won't store (`private`/`no-cache`) but that still lacks
  `Cache-Control: no-store` now raises a LOW — the browser caches the authenticated page, recoverable
  via the Back button on a shared machine. Complements the existing shared-cache MEDIUM. +3 tests.
- 2026-12-16 — **Track-1: `security_txt` — non-HTTPS Contact/Canonical URL check.** A plain-http web
  URI in the `Contact` or `Canonical` field value now raises a LOW (RFC 9116 §2.5.2/§2.5.3) — a
  tamperable disclosure endpoint can redirect a report to an attacker; `mailto:`/`tel:` and `https://`
  are not flagged. Closes the last gap in the field/expiry-validation task. +3 tests.
- 2026-12-15 — **Track-3: `cors_check` — over-permissive preflight (OPTIONS) detection.** One bounded
  cross-origin preflight flags a wildcard/state-changing `Allow-Methods` or wildcard `Allow-Headers`
  (LOW, or MEDIUM when reflected with credentials) — a surface the GET probes never covered. +3 tests.
- 2026-12-15 — **Track-3: `cors_check` — cacheable-CORS (`Vary: Origin`) check.** Flags a reflected
  ACAO served without `Vary: Origin` (LOW) — replayable via a shared/CDN cache to another origin. +3 tests.
- 2026-12-15 — **Track-1: `dns_check` — CAA/DNSSEC distinct taxonomy.** CAA now carries CWE-295
  (certificate-issuance trust) and DNSSEC CWE-345 + ATT&CK T1557 (DNS-answer authenticity / AiTM),
  instead of both inheriting the module's email-spoofing CWE-290. +2 tests.
- 2026-12-15 — **Track-3: `cors_check` — reflected-origin reproduction confirmation.** A distinct
  second attacker-origin probe reproduces a reflected ACAO: credentialed reflections are marked
  `verified`, and a no-credentials reflection escalates MEDIUM → HIGH only when reproduced with
  `Allow-Credentials: true`. Low-FP (two requests, requires reproduction). +3 tests.
- 2026-12-15 — **Track-1: `headers_check` — COOP/COEP isolation-gap tuning.** COOP and COEP now flag an
  explicit `unsafe-none`, and COEP absence is surfaced as an INFO hardening note. (Permissions-Policy and
  the trio's absence + CWE-693 tag were already present.) +4 tests.
- 2026-12-15 — **Track-3: `graphql_detect` — alias-amplification cap indicator.** Flags a missing
  alias/complexity cap (LOW, CWE-770) when a single flat query repeating `__typename` under 10 aliases is
  fully resolved — the field-aliasing half of the GraphQL DoS surface. Benign, bounded, low-FP. +3 tests.
- 2026-12-14 — **Track-2: `host_header` — gated web-cache-poisoning confirmation.** Under `--exploit`,
  a body reflection via an unkeyed forwarded header is confirmed by caching a benign `.invalid` marker on
  a `?hades_cb=` cache-buster URL and seeing it served back on a header-less re-request → upgraded to HIGH
  "Web-Cache Poisoning Confirmed"; no malicious payload is stored. +4 tests (1136 → 1140).

- 2026-12-14 — **Track-3/2: `xmlrpc_detect` — gated `system.multicall` confirmation.** Under `--exploit`,
  batches two benign read-only `system.listMethods` calls and upgrades the multicall finding's
  `verification` to live only when a batched array comes back; never batches a credential or pingback,
  and a top-level fault stays enumeration-only. +3 tests (1133 → 1136).

- 2026-12-14 — **Track-3: `graphql_detect` — missing query-depth-limit indicator.** Sends one bounded
  ~depth-6 nested query (introspection `ofType` chain, schema-agnostic and cheap) and flags a missing
  depth/complexity limit (LOW, CWE-770) only when it is resolved rather than rejected; a rejection or
  disabled introspection flags nothing. +3 tests (1130 → 1133).

- 2026-12-14 — **Track-1: `http2_check` — HTTP/3 posture via `Alt-Svc`.** Extended the protocol-version
  module to read the `Alt-Svc` response header and report advertised HTTP/3 (`h3`/`h3-29`/`h3-*`) as an
  INFO finding, passively and with no QUIC handshake; falls back to one plain GET when the `h2` extra is
  absent so the HTTP/3 read still runs. +5 tests (1125 → 1130).

- 2026-12-13 — **Track-1: `http2_check` — passive HTTP/2 posture.** New read-only module reporting
  whether the target negotiates HTTP/2 (ALPN h2) or is HTTP/1.1-only, with a `smuggling_scaffold`
  marker as groundwork for a later H2-downgrade request-smuggling indicator. Graceful skip without the
  optional `h2` extra. 7 tests; 1118 → 1125.
- 2026-12-13 — **Track-2: gated OOB SSRF proof via XML-RPC pingback.** With `--exploit` + `--oob-host`,
  `xmlrpc_detect` issues one `pingback.ping` whose source is a unique Hades callback URL and upgrades the
  finding MEDIUM → HIGH / verified / `oob_confirmed` only on a real inbound hit (reusing `scanner/oob`).
  +2 tests; 1116 → 1118.
- 2026-12-13 — **Track-1: `graphql_detect` hardening.** Added a query-batching amplification indicator
  (one bounded aliased JSON-array POST → LOW/CWE-770 when answered in full) and a missing-CSRF-defence
  indicator (endpoint resolves a form-encoded POST or `?query=` GET → MEDIUM/CWE-352). Detection-only,
  benign `__typename` payloads. +4 tests; 1112 → 1116.
- 2026-12-13 — **Track-1: `xmlrpc_detect` breadth.** Broadened discovery beyond WordPress (Drupal
  `/services/xmlrpc`, Ghost and generic `/RPC2` paths + engine-agnostic fingerprints) and labelled the
  detected stack in the endpoint finding. Added a `--exploit`-gated, detection-first pingback liveness
  confirmation (one ping to an unroutable `.invalid` source — a pingback-family fault proves the SSRF
  handler is live without reaching any real host) and an auth-surface note for `wp.*`/`metaWeblog.*`
  credential methods (LOW/CWE-307 under multicall amplification, else INFO). 10 tests; 1102 → 1112.
- 2026-12-12 — **Track-1 (force-de-proposition): new `xmlrpc_detect` module + Track-3 FP hardening.**
  A standard, previously-uncovered surface: an exposed XML-RPC endpoint (WordPress `/xmlrpc.php` and
  other conventional mounts). Two detection-first stages — a single GET discovers the endpoint by its
  fingerprint (the WordPress "accepts POST requests only" banner or a `methodResponse` shape), then,
  outside safe mode, one benign read-only `system.listMethods` POST enumerates the advertised methods
  and flags the two classic abuse vectors **by name only, never by exercising them**: `pingback.ping`
  (SSRF / reflective-DDoS, CWE-918, MEDIUM) and `system.multicall` (brute-force amplification past
  login rate-limiting, CWE-307, MEDIUM). The method list is parsed with a plain regex (no XML entity
  resolution → the scanner can't be XXE'd), and a catch-all/WAF that echoes the fingerprint on a random
  bogus path is suppressed to avoid a false positive. Hades never sends a pingback, issues a multicall
  or submits a credential — method-enumeration only, keeping it a detection tool. Wired into the `full`
  profile (`_WEB_ACTIVE`, module 87 → 88), taxonomy (default CWE-749) and nuclei map. 8 tests;
  suite 1094 → 1102 green.

- 2026-12-12 — **Track-2: gated active CSWSH confirmation (`websocket_detect`).** The CSWSH check gains
  a third, `--exploit`-gated stage that goes one proof deeper than the handshake. After a cross-origin
  handshake is accepted, Hades opens a raw socket, repeats the foreign-`Origin` handshake and sends a
  single RFC 6455 **ping control frame**; a matching **pong** confirms a *live, usable* cross-origin
  WebSocket channel and upgrades the finding MEDIUM → HIGH (`active_confirmed: true`, verified, title
  "CSWSH Confirmed"). A ping carries no application data — it only asks the peer to pong — so the
  confirmation never transmits an application (text/binary) message, keeping Hades a detection/
  verification scanner rather than an attack framework. The step is skipped behind a proxy (the raw
  socket would bypass it) and in safe mode; the default (no `--exploit`) run stays handshake-only. New
  pure helpers (`_build_ping_frame`, `_parse_pong`, `_ws_target`, `_build_handshake`) and a single raw-
  socket I/O seam (`_active_cswsh_confirm`). 11 tests; suite 1084 → 1094 green.

- 2026-12-11 — **Track-1: `headers_check` over-permissive Permissions-Policy.** A present
  Permissions-Policy that grants a powerful, privacy-sensitive feature (camera, microphone,
  geolocation, payment, usb, display-capture, midi, bluetooth, serial, hid, motion sensors) to every
  origin via `*` — either a bare `feature=*` or a `*` token inside the `(…)` allowlist — is now flagged
  MEDIUM, since any embedded third-party iframe can then use that capability on the page's behalf.
  Non-sensitive features and locked-down `()`/`(self)` allowlists are left alone. (Missing-header and
  over-permissive `Referrer-Policy` posture were already covered.) 6 tests; suite 1078 → 1084 green.

- 2026-12-11 — **Track-3: `cookie_analysis` broad-Domain hardening.** A session/auth cookie served
  with an explicit `Domain` attribute is shared with that domain and every sub-domain (RFC 6265), so a
  compromised or attacker-registered sub-domain receives the session cookie. `cookie_analysis` now
  flags this as a LOW hardening indicator (`_check_domain`): host-only cookies are the safe default, a
  leading dot is normalised, a two-label registrable apex is noted, `__Host-` cookies stay with the
  prefix check and non-session cookies are ignored to keep it low-FP. The `SameSite=None`-without-
  `Secure` and `__Host-`/`__Secure-` prefix-violation checks (already present) gained explicit
  regression tests. 8 tests; suite 1071 → 1078 green.

- 2026-12-11 — **Track-1: component inventory / SBOM-lite export.** New `scanner/output/components.py`
  performs pure aggregation of the technologies + versions Hades already detects (`tech_stack`,
  `js_libs`, `cms_detect`, and the version-based `php2shell`/`java4shell` CVE modules) into a single,
  de-duplicated CycloneDX-lite component list — no new requests. Each component carries its CycloneDX
  type (library/framework/application), category, detecting source module(s), the known CVE ids
  surfaced by `js_libs`, and a best-effort `purl` for recognised packages; components dedupe on
  (type, name, version) with sources/CVEs merged and a version-less entry dropped when a versioned one
  exists. Embedded in the JSON report under `components` (schema bumped 1.0.0 → 1.1.0, additive) and
  rendered as a DA-consistent **Components** panel in the HTML report (CVE pills linked to NVD, purl
  under each name). 13 tests; suite 1059 → 1071 green.

- 2026-12-11 — **Track-1/3: `js_libs` breadth.** The retire.js-style vulnerable-JS-library detector
  now reads versions from `<link rel=stylesheet/preload>` CSS URLs as well as `<script>` src (so a
  Bootstrap version that only appears in the stylesheet is caught), accepts the CDN `@version`
  separator (jsdelivr/unpkg) across libraries, and tracks eight more widely-deployed libraries against
  documented CVE ranges: jQuery Validation (<1.19.5 ReDoS, CVE-2021-43306/CVE-2022-31147), Vue 2.x
  (end-of-life 2023-12-31, LOW), DOMPurify (<2.5.0 and >=3.0.0 <3.1.3 mXSS bypass,
  CVE-2024-45801/47875), Underscore (>=1.3.2 <1.12.1 `_.template` code injection, CVE-2021-23358),
  Select2 (<4.0.8 XSS, CVE-2016-10744), TinyMCE (<5.10.7 and >=6.0.0 <6.3.1 mXSS, CVE-2022-23494),
  Axios (<0.21.1 SSRF CVE-2020-28168; <0.28.0 and 1.x <1.6.0 CSRF-token leak CVE-2023-45857) and
  SWFObject (embeds EOL Adobe Flash, LOW). jQuery's `?ver=` matching was tightened so a plug-in such as
  `jquery.validate.min.js?ver=…` is never misattributed to jQuery itself. Kept the confident-version-
  only, low-FP stance. +20 tests; suite 1039 → 1059 green.

- 2026-12-10 — **Engineering-hardening sprint: versioned-release process (tags + GitHub Releases).**
  Hades is now cut into versioned, citable releases instead of a moving `main`. New
  `.github/workflows/release.yml` fires on a pushed `vX.Y.Z` SemVer tag (and offers a `workflow_dispatch`
  dry run): it verifies the tag against the single-sourced `_version.py` and **refuses** a mismatch, runs
  the quality gate (`check_imports` + `pytest`) so a broken tree is never released, builds the sdist +
  wheel, and publishes a GitHub Release whose notes are the matching `CHANGELOG.md` section. Notes are
  single-sourced through a new pure, unit-tested `tools/extract_changelog.py` (handles `v`/bracket forms,
  stops at the next heading and at the trailing Keep-a-Changelog link-ref block). `docs/RELEASING.md`
  documents the full flow and `CONTRIBUTING.md` links it; the `[Unreleased]` changelog was cut to a dated
  `[1.0.0]` section with compare/release link refs. 10 tests; suite 1015 → 1025 green. The first `v1.0.0`
  tag push (which publishes a public release) is deliberately left as a one-command maintainer step.

- 2026-12-09 — **Track-2: HTTP request-smuggling (desync) indicator (`smuggle_detect`).** New
  detection-first vuln module (CWE-444 / A05, MITRE T1190). Times a well-formed request against two
  deliberately-ambiguous CL/TE payloads (CL.TE and TE.CL) on an isolated, immediately-closed socket; a
  reproducible hang while the baseline stays fast flags a desync (HIGH). Timing-only — never splits a
  request or poisons a queue. Gated out of safe mode, skipped behind a proxy; wired into the `full`
  vuln profile, taxonomy and tool map. `--exploit` adds a stricter timing-only confirmation round that
  upgrades the indicator to `verified`. 15 tests; suite 997 → 1012 green.
- 2026-12-09 — **README slimmed (hardening sprint).** Trimmed the README 767 → 205 lines by moving the
  deep content into `docs/`: `docs/FEATURES.md` (full feature set + report-badge guide), `docs/USAGE.md`
  (install, every flag, scan profiles, external-tool integrations, example output) and `docs/MODULES.md`
  (module catalogue + red-team profiles + cross-referenced integrations). README now opens with the
  overview, quick start, one screenshot and a Documentation table; nothing was deleted.
- 2026-12-08 — **Track-1: username/account-enumeration oracle detector (`user_enum`).** New
  detection-first vuln module (CWE-204 / A07, WSTG-IDNT-04). Discovers login and password-reset forms
  in the crawl and, outside safe mode on a capped budget, submits benign invalid credentials — a random
  non-existent identity (control) vs common candidates (admin/administrator/test) — and flags an
  enumeration oracle only when a candidate's response differs reliably from the control (status or
  length) AND reproduces on a second submission AND the two controls agreed first. The submitted
  identity is stripped from the body before comparison, so a page that merely echoes the username can't
  false-positive; the login probe always carries a random throwaway password (no account is ever
  authenticated) and reset probes send no password at all. Wired into the vuln profile, taxonomy and
  RedTeam map (module count 84 → 85); 7 tests; suite 988 → 995 green.

- 2026-12-08 — **Track-1: WebSocket discovery + CSWSH indicator (`websocket_detect`).** New
  detection-first web module (CWE-346 / A05 / T1590→T1190). Stage 1 (passive, always): parses crawled
  HTML/JS for `ws://`/`wss://` references and `new WebSocket(...)` constructors (relative paths
  resolved against the page's scheme, deduped) and reports the endpoints as attack surface. Stage 2
  (active, safe-mode-gated): sends the handshake *only* with a deliberately foreign `Origin` and flags
  a cross-site WebSocket hijacking indicator (MEDIUM, verified) when the server completes the upgrade
  (101 + a recomputed, matching `Sec-WebSocket-Accept`) instead of rejecting it; a rejected handshake
  is INFO "origin appears validated". Hades never sends a WebSocket frame — it stops at the handshake,
  keeping it a detection tool, not an attack framework. Wired into the web-active profile, taxonomy
  and nuclei map (module count 83 → 84); 11 tests; suite 977 → 988 green.

- 2026-12-08 — **Engineering-hardening sprint: CI OS matrix + optional-extras job + Docker smoke.** Three
  CI items cleared. (1) The `test` job gained `windows-latest` and `macos-latest` (Python 3.12) alongside
  the Linux 3.10–3.12 range so the README's cross-platform claim is actually tested; Linux still owns the
  coverage gate + artifact. (2) New `extras` job installs `.[full]` (playwright + sslyze) and a real
  Chromium, so the DOM-XSS/screenshot and TLS-audit paths — which the mocked suite `importorskip`s and
  normally skips — now run in CI. (3) New `docker` job builds `docker/Dockerfile` with Buildx + gha layer
  cache and smoke-tests `--version`/`--help` through the entrypoint, so the container can't silently rot.
  No scan behaviour change.

- 2026-12-07 — **Track-1: session-identifier quality analysis (`session_analysis`).** New
  detection-only module sampling several fresh anonymous responses and flagging predictable/sequential
  session ids, low-entropy ids (<64 effective bits) and non-rotating ids (session-fixation
  pre-condition). WSTG-SESS-01, CWE-330/384, A07:2021. Active web profile, safe-mode skipped, 10 tests.
- 2026-12-07 — **Engineering-hardening sprint, item 8: split the monolithic test file.** Broke the
  ~12k-line `tests/test_modules.py` into area-themed modules (`test_vulns`, `test_web`, `test_recon`,
  `test_output`, `test_engine`, `test_intel`, `test_framework`) with shared fixtures in `conftest.py`
  and shared helpers (mock transports, fakes, fixture constants) in `_support.py`. Tests moved
  verbatim; ruff/mypy/coverage gates all stay green. Un-shadowed two duplicate class names the single
  file dropped (`TestDomXss` → `TestDomXssVectors`, `_FakePage` → `_FakePageEval`): suite 954 → 965.
- 2026-12-06 — **Engineering-hardening sprint, items 6–7: SECURITY.md + community health files.** Added a
  responsible-disclosure policy (`SECURITY.md`: private GitHub advisory reporting, supported versions,
  triage SLAs, scope separating flaws in Hades from its target findings) and the community health set:
  `CONTRIBUTING.md` (setup, the full quality-gate commands, coding standards, detection-first ethics,
  commit conventions), a Contributor Covenant 2.1 `CODE_OF_CONDUCT.md`, structured issue forms
  (bug + feature/new-module, each with an authorised-use/ethics checkbox, security reports routed to a
  private advisory) and a PR template mirroring the gate + ethics checklist.
- 2026-12-06 — **Engineering-hardening sprint, item 5: self-scanning security CI.** Hades now scans
  itself. A new CI `security` job runs pip-audit (dependency CVEs on the lock — currently clean), bandit
  (SAST) and gitleaks (secret scanning); a weekly CodeQL (security-and-quality) workflow analyses the
  Python source; and `.github/dependabot.yml` keeps pip/actions/docker deps current. The `[tool.bandit]`
  config is *tuned, not suppressed*: each skipped test is documented as intrinsic to an offensive scanner
  (verify=False, subprocess for nmap/gobuster, the DB module's SQL payloads, XXE XML parsing, best-effort
  probe loops), so a genuine regression still fails. Also hardened 9 non-security hashes with
  `usedforsecurity=False` (clearing bandit B324 honestly). No scan behaviour change.
- 2026-12-06 — **Engineering-hardening sprint, item 4: lint + format + type-check (ruff + mypy).** Added
  ruff (lint + format) and mypy config to `pyproject.toml` and a CI `lint` job. `ruff check` is clean and
  BLOCKING (rule set E/F/W/I/UP/B; 585 safe autofixes + a handful of manual fixes — removed dead locals,
  `zip(strict=)`, `raise ... from`, a modernised help string). `ruff format --check` (135 files pending a
  deliberate one-time format pass) and `mypy` (~87 initial findings) run non-blocking; flip to blocking as
  each backlog clears. No scan behaviour change; suite stays 954 green.
- 2026-12-06 — **Engineering-hardening sprint, item 3: coverage measurement + CI gate.** Added
  `pytest-cov` and coverage config in `pyproject.toml` ([tool.coverage.*], measuring `scanner`/`config`/
  `main`). The matrix CI job now reports coverage (term-missing + XML artifact) and enforces
  `--cov-fail-under=78` — current total ≈ 80%, measured stable with and without the optional extras. The
  floor is a ratchet (raise as coverage climbs, never lower). Stops a regenerated/edited module from
  silently shedding its tested paths.
- 2026-12-06 — **Engineering-hardening sprint, item 2: reproducible dependency lock.** `requirements.txt`
  stays the loose human-facing spec; a new `requirements.lock` pins the exact fully-resolved core + pytest
  dependency tree (frozen from a clean Python 3.13 venv) for deterministic installs. CI gained a `locked`
  job that installs from the lock and runs the gate against those exact versions (verified green locally),
  protecting the daily autonomous session from a silent upstream break while the loose matrix still flags
  upstream breaks early. Also fixed a latent test bug: the dom_xss fake-playwright e2e test now
  `importorskip`s instead of hard-failing in a core-only (no optional extras) environment.
- 2026-12-06 — **Engineering-hardening sprint, item 1: packaging. Suite 948 → 954 green.** Hades is now
  installable rather than clone-only: a `pyproject.toml` (setuptools, flat layout) declares the project
  metadata, mirrors the core `requirements.txt` deps, exposes optional extras (`browser`/`tls`/`full`/
  `dev`) and a `[project.scripts]` `hades = "main:cli"` console entry point, so `pip install .` puts a
  `hades` command on the PATH (verified in a clean venv). The version is single-sourced in a new
  top-level `_version.py`, re-exported by the root package, derived dynamically by pyproject, and read
  by `main.py` (banner tagline + setup user-agent) and a new `--version`/`-V` flag. No scan behaviour
  change. 6 tests.
- 2026-12-05 — **Coverage-hardening + one new detector; suite 848 → 948 green.** Balanced session across
  Track-1 (new module) and Track-3 (accuracy + coverage): (1) **Track-1** — new `crossdomain_policy`
  module (CWE-942): parses `/crossdomain.xml` and `/clientaccesspolicy.xml` and flags overly-permissive
  Flash/Silverlight rules (`allow-access-from domain="*"`, `permitted-cross-domain-policies="all"`,
  wildcard request-headers, Silverlight `<domain uri="*"/>`) with a safe regex parser (no XML entity
  resolution → no XXE against the scanner). Restrictive policies are INFO context. Wired into the
  passive profile + taxonomy + nuclei map (82 modules). 11 tests. (2) **Track-3** — `dns_check` now
  carries a framework taxonomy (CWE-290 email-spoofing default, CWE-200 override for AXFR). (3) Big
  unit-test pass: `logger` 57→100%, `console` 59→97%, `_common` 80→100%, `bruteforce` 78→100%,
  `email_exposure` 0→100%, `cms_detect` 35→94%.
- 2026-12-04 — **Balanced session across all three tracks; suite 848 → 863 green.** Force-de-proposition
  pass: the ARTEX-inspired backlog was fully shipped, so new high-value gaps were added to "Next up"
  (session-token entropy, WebSocket/CSWSH, user-enumeration, a detection-first request-smuggling
  indicator, dns_check taxonomy).
  - **Track-3 (headers_check) — CSP allowlist-bypass analysis.** A CSP can forbid `'unsafe-inline'`
    and still be trivially defeated when its `script-src` allowlists a host that serves JSONP endpoints
    or a copy of AngularJS (the Google *CSP Evaluator* bypass). headers_check now normalises each host
    source and flags known-bypassable origins (MEDIUM), honouring `'strict-dynamic'` (which makes
    modern browsers ignore the host allowlist) so a nonce/strict-dynamic policy is not false-flagged.
    5 tests.
  - **Track-1 (dns_check) — CAA + DNSSEC posture.** CAA (RFC 8659) restricts which CAs may issue certs;
    its absence (LOW) lets any public CA issue one. DNSSEC presence is inferred from a published
    DNSKEY; an unsigned zone (LOW) leaves DNS answers forgeable. Detection/recon only. 6 tests.
  - **Track-1 (dns_check) — DNS zone transfer (AXFR).** Enumerates the domain's NS records and asks
    each (resolved to an IP) for a full AXFR; a success is HIGH (CWE-200 — the entire zone, every
    internal host/sub-domain, dumped in one query) with a capped record-name sample, a refusal is INFO.
    Read-only recon against the target's own domain. 3 tests.
  - **Track-3 (tests) — dom_xss coverage 41% → 76%.** An offline duck-typed fake Playwright page/context
    models a vulnerable sink so the fragment/param/field vectors, candidate selection, token-fire
    detection, payload templating and the `verify()` orchestration are exercised without a real
    browser. 18 tests.

- 2026-12-03 (later) — **Track-1: Server-Side Includes (SSI) injection detector
  (`scanner/vulns/ssi_detect.py`, CWE-97 / A03, WSTG-INPV-08) — force de proposition, an unlisted gap.
  Suite 841 → 848 green.** Smuggles benign, read-only SSI directives through each injectable
  input — `<!--#echo var="DATE_GMT" -->` and `<!--#printenv -->` — and confirms **by evaluation**: a
  finding is raised only when (1) the directive's distinctive output appears (a `DD-Mon-YYYY` token /
  ≥2 CGI env-var assignments), (2) the literal directive is **consumed** (not echoed, so a reflecting
  page never false-positives) and (3) a benign-value baseline for the same input lacked the signature
  (so a page naturally showing a date / env info can't trigger it). Never injects the dangerous
  `#exec` / `#include` directives — detection-only, HIGH + verified. Wired into the full profile,
  taxonomy and nuclei map. Also probes `DATE_LOCAL` for servers that populate only the local date.
  7 tests.

- 2026-12-03 (later) — **Track-2: exploit-chain surfacing in `engage`. Suite 838 → 841 green.** The
  engagement now prints a short, ordered kill-chain — **reconnaissance → initial access/entry →
  impact** — built purely by reorganising findings the scan already produced. `build_kill_chain()` is a
  pure classifier (impact = proven engage footholds `rce`/`file_read`/`ssrf_read`; entry = confirmed
  injection/access modules; recon = the rest), with empty phases omitted, duplicate commands collapsed
  and each step carrying an **existing** copy-paste command (`exploit_cmd` → `poc` → a `curl` on the
  proof URL) — no new offensive tooling, nothing sent. `render_kill_chain()` draws a DA-consistent
  panel with an authorised-use banner, shown only when the engage profile ran and the chain reached
  entry/impact (a pure-recon chain is left to the main report, and the report-wide ATT&CK attack path
  in `scanner/output/attack_path.py` is untouched). 3 tests.

- 2026-12-03 — **Track-2: gated active IDOR confirmation (`--exploit` + a session). Suite 834 → 838
  green.** A default run still stops at the heuristic "possible IDOR" indicator. When `--exploit` and
  an established session are both present (and never in safe mode), an enumeration hit is actively
  confirmed: `idor_detect` re-requests the very same neighbour object id **without** the scan session
  (`request_anonymous`) and, when the anonymous client is denied or served something different (login
  wall / 401 / 403 / catch-all) while the session reads it, upgrades the finding to **verified** (HIGH,
  confidence high, `active_confirmed`) with a "Confirmed IDOR" title and writes the full request/
  response differential to `loot/<host>_<ts>/idor_<host>_<a>_to_<b>.txt`. A publicly-readable object
  (anonymous reads the same object) is deliberately left as the unverified indicator — never fabricated
  into a confirmation. Detection-only by default; this re-reads objects, never modifies them. Reuses
  the existing `loot/` + `_save_evidence` convention and the `request_anonymous` channel already used
  by the BOLA check. 4 tests (confirmed/verified+loot, public-not-upgraded, gate-off-without-exploit,
  gate matrix across exploit/session/safe-mode).

- 2026-12-02 (later) — **Track-1: prototype-pollution indicator module** (`scanner/web/proto_pollution.py`,
  CWE-1321 / A03). Injects a benign nested key via `?__proto__[marker]=value` and the
  `constructor[prototype][marker]` variant and flags the endpoint only when the marker is reflected
  back as a BARE object field (`"marker":"value"` / `marker=value`), never the literal bracketed query
  echo — so a server that merely echoes the query cannot false-positive. Proves the app parsed the
  nested key into a real property (the prototype-pollution precondition). MEDIUM, verified,
  detection-only, skipped in safe mode; wired into the full profile, taxonomy and RedTeam map. 4 tests.
  Suite 830 → 834 green.

- 2026-12-02 (later) — **Track-3: broadened `ssrf_detect` coverage. Suite 825 → 830 green.** Added
  DigitalOcean, Oracle OCI, Alibaba Cloud and Azure IMDS metadata signatures, and four alternative
  encodings of `169.254.169.254` (decimal `2852039166`, hex `0xA9FEA9FE`, octal `0251.0376.0251.0376`,
  IPv6-mapped `[::ffff:169.254.169.254]`) so an allowlist that only blocks the literal dotted quad is
  still caught. Content-only signatures ⇒ no new false positives; guards unchanged. 5 tests.

- 2026-12-02 (later) — **Track-2: out-of-band (OAST) confirmation for SSRF & XXE — upgrades an
  in-band suspicion to hard proof, fully gated. Suite 814 → 825 green.**
  - **oob_confirm** (`scanner/oob/oob_confirm.py`) — a shared helper (`OOBConfirmer` +
    `oob_confirmation_enabled`) that is a safe no-op unless BOTH `--exploit` and a reachable
    `--oob-host`/`HADES_OOB_HOST` are set, and never fires in safe mode. It mints single-use callback
    tokens on the existing `OOBListener`, waits one shared grace period, and reports a genuine inbound
    HTTP hit as proof. Does **not** auto-start a public tunnel (that stays the `oob_scan` profile's
    job) so the behaviour is predictable. 5 tests.
  - **ssrf_detect** — gated OOB pass injects a unique callback URL into every input; on a real
    callback it upgrades the matching in-band finding (MEDIUM → HIGH, `verified`, `oob_confirmed`) or
    adds a blind-SSRF HIGH finding for inputs that reflect nothing. Default run stays in-band. 3 tests.
  - **xxe_detect** — gated OOB pass POSTs an external-entity doc pointing at a unique callback URL to
    each endpoint; a real callback upgrades the in-band finding or adds a blind-XXE HIGH finding. 3 tests.
  - Never fabricates a result (proof = a real token-correlated callback from the target), documented in
    the README with the authorised-use example command.

- 2026-12-02 — **Scan resume / checkpoint (`--resume`) — the last open item in "In progress / Next
  up", shipped at module granularity so it never touches the threaded scan loop. Suite 802 → 814 green.**
  - **checkpoint** (`scanner/output/checkpoint.py`) — persists each completed module's findings to
    `reports/checkpoints/<host>.json`, keyed by a `signature(profile, module-set)` so a resume can
    never splice one scan's progress into a different scan shape. Findings serialise/restore in full
    (severity back to the `Severity` enum, taxonomy + raw evidence preserved). Atomic temp-file
    replace per module, so a crash mid-write can't leave a truncated checkpoint. Local, detection-only.
  - **engine wiring** — with `--resume`, `run_scan()` reloads the finished modules' findings, runs
    only the pending ones (errored/timed-out modules stay pending and are retried), writes the
    checkpoint as each module finishes, and clears it on a clean, complete run. The thread pool is
    unchanged; only the submitted set is filtered and the progress bar pre-advanced for cached modules.
  - **CLI** — `--resume` flag (also settable via `hades.toml`, `resume = true`).
  - 12 new tests: round-trip fidelity, signature order-independence + profile sensitivity,
    record/reload, signature-mismatch isolation, run-scoped restore, clear, corrupt-file tolerance,
    and three engine-integration cases (resume runs only pending, no-resume writes nothing, errored
    module stays uncheckpointed).
- 2026-12-01 — **Two new detection modules + a secrets-coverage pass, balanced across the tracks;
  each with tests + docs; suite 773 → 801 green.**
  - **hpp_detect** (`scanner/web/hpp_detect.py`, CWE-235 / A03, Track-1) — HTTP Parameter Pollution.
    Sends one request per parameter carrying two random sentinel values under the same key and infers
    how the back-end resolves the duplicate from which sentinel is reflected: first/last-wins (INFO),
    comma-concatenation (ASP.NET) or both-exposed (LOW indicator — the shapes that let a second copy of
    a parameter slip past a front-end filter). Detection-only, never sends an attack payload, safe-mode
    skipped, param-capped. 9 tests.
  - **cache_audit** (`scanner/web/cache_audit.py`, CWE-525 / A05, Track-1) — passive: flags a response
    that sets a session cookie yet is storable by a shared cache (`public` / positive `max-age` / no
    directives) — a CDN/proxy could serve one user's authenticated page to another. Plus a gated active
    check (non-passive, non-safe-mode): one benign path-confusion `.css` probe that flags web-cache
    deception when the origin returns the same dynamic page under a static-looking suffix (CSS
    content-type and soft-404 bodies are guarded out). 9 tests.
  - **secrets_scan breadth** (Track-3) — six new distinctive-prefix providers (Shopify, Google OAuth
    `GOCSPX-`/`ya29.`, Mailchimp, Postman, Telegram); Google `AIza` AI keys stay with `llm_recon` (no
    double-report, guard test added). New gated sourcemap pass: in an active profile, fetch sibling
    `.js.map` files (capped) and scan their un-minified `sourcesContent`, where a minified secret is
    often readable again. Entropy/placeholder guards intact. 10 tests.

- 2026-11-30 — **Four new detection modules shipped (all Track-1, detection-first), each with tests +
  docs; suite 733 → 773 green.** Plus a Track-3 taxonomy contract test and a README/count refresh.
  - **crlf_detect** (`scanner/vulns/crlf_detect.py`, CWE-113 / A03) — CRLF injection / HTTP
    response-splitting. Smuggles a unique sentinel header through each URL parameter (raw CR/LF
    percent-encoded on the wire) and confirms a split *only* when the sentinel comes back as a parsed
    response header or Set-Cookie — never from a body reflection, so no FP from an echoing page. HIGH,
    verified, detection-only (never weaponised), skipped in safe mode. 6 tests.
  - **error_disclosure** (`scanner/web/error_disclosure.py`, CWE-209 / A05) — passive detection of
    framework stack traces / debug pages in crawled HTML: Python tracebacks, the Werkzeug/Flask
    debugger (HIGH, RCE-capable), .NET YSOD, Java/servlet traces, PHP warnings, Rails, Node/Express and
    DB-driver error banners. Each signature needs ≥2 co-occurring markers so a styled generic error
    page never fires. Never triggers an error. 11 tests.
  - **sri_check** (`scanner/web/sri_check.py`, CWE-353 / A08) — passive: cross-origin `<script>`
    (MEDIUM) and `<link rel=stylesheet/preload>` (LOW) loaded with no `integrity` attribute (CDN
    supply-chain / Magecart). Same-origin / relative / inline / data: skipped; a resource with
    integrity is treated as protected; identical CDN URLs across pages dedupe. 9 tests.
  - **secrets_scan** (`scanner/web/secrets_scan.py`, CWE-798/312 / A05) — passive hunt for general
    cloud/SaaS secrets llm_recon doesn't cover (AWS, GitHub/GitLab, Slack, Stripe, Twilio, SendGrid,
    Mailgun, npm, PyPI, DigitalOcean, Square, Azure conn strings, PEM private keys) + a guarded generic
    rule. Shannon-entropy floor + placeholder filter drop fakes (AWS docs key, `your_api_key_here`);
    AI keys/JWTs left to llm_recon/jwt_attacks; every value redacted. 12 tests.
  - **Track-3 quality**: a FINDING_TAXONOMY well-formedness contract (CWE/OWASP/MITRE shapes) + a
    no-duplicate-module-per-profile guard, so a typo'd tag or an accidental dup fails CI.

- 2026-11-29 (late) — **PHP2Shell CVE-2026-109618 detector** (`scanner/vulns/php2shell_detect.py`,
  CWE-416 / A06, version-based). PHP2Shell = unauthenticated RCE in PHP's Zend request handling
  (CVE-2026-109618 "RCE via OOM corruption" + sibling CVE-2026-109619), CVSS 9.2 Critical, on CISA KEV,
  exploited in the wild. PHP commonly exposes its version over HTTP (default expose_php →
  `X-Powered-By: PHP/x.y.z`, `Server` header, or `PHP Version` in an error/phpinfo page), so detection
  is version-based: extract + parse the version and compare against the per-branch fixes (8.2.35 /
  8.3.36 / 8.4.27 / 8.5.12). Vulnerable or an older affected branch → HIGH (EOL → LOW); patched/
  unlisted/PHPSESSID-only/absent → INFO. Passive — never sends the triggering oversized request.
  24 tests. Suite 709 → 733.

- 2026-11-29 (late) — **Java4Shell CVE-2026-114938 detector** (`scanner/vulns/java4shell_detect.py`,
  CWE-787 / A06, version-based). CVE-2026-114938 is a HotSpot JVM AVX-512 Base64 out-of-bounds write —
  not a Log4Shell library RCE, and per the CrowdStrike advisory it is not remotely fingerprintable by
  banners/paths. So the module assesses it strictly by the Java runtime version *when it leaks over
  HTTP* (Tomcat `X-Powered-By` `Java/17.0.x`, `Server` header, JDK build strings in error/stack-trace
  and crawled pages), parses it (incl. legacy `1.8.0_x`) and compares against the exact affected
  windows (17.0.6–17.0.21, ≤21.0.13, ≤25.0.5, ≤27.0.1; Java 8/11 not affected). A match is HIGH
  "potentially vulnerable" with the AVX-512 hardware-gate and JVM-restart caveats; patched/unlisted/
  unparsed/absent cases are INFO and honest about the HTTP limitation. Detection/passive. 26 tests
  (full version→verdict matrix + HTTP sources + guards). Suite 683 → 709.

- 2026-11-29 (late) — **Hardened + expanded the two new modules, many more tests** (660 → 683).
  **debug_endpoints**: added Actuator httpexchanges/httptrace (session-cookie/Authorization leak),
  configprops, loggers and Jolokia (JMX→RCE), plus Symfony Web Profiler and Go pprof/expvar; tightened
  the phpinfo() signature (no longer fires on a bare "PHP Version" string) via a new predicate option;
  heap-dump detection also accepts a `.hprof` content-disposition. 18 new tests incl. FP guards
  (phpinfo changelog, WAF block page, `.hprof`). **openapi_discovery**: more spec locations and a
  Springfox `/swagger-resources` follow; a security summary (declared schemes + operations with no
  effective authentication, honouring global/per-operation `security` and the `security: []` opt-out);
  Swagger 2.0 base = host+basePath. 8 new tests (swagger2 unauth, secured-vs-open, resources follow,
  YAML spec, endpoint-list cap).

- 2026-11-29 (late) — **Two new detection modules** (new attack-surface coverage), each with tests:
  **debug_endpoints** (`scanner/web/debug_endpoints.py`, CWE-215 / A05) — detects exposed
  debug/management/monitoring surfaces by content signature (never status alone, with a homepage/
  soft-404 guard): Spring Boot Actuator (env/beans/mappings/threaddump/health + heapdump via HEAD so
  it is never downloaded), phpinfo(), Werkzeug/Flask interactive debugger and Django DEBUG=True (via a
  benign 404 probe), Laravel Telescope/Debugbar, Rails /rails/info/routes, Apache mod_status and a
  Prometheus /metrics endpoint; severities scaled by impact (heapdump/Werkzeug CRITICAL). 8 tests.
  **openapi_discovery** (`scanner/web/openapi_discovery.py`, CWE-200 / A05) — finds and parses exposed
  OpenAPI/Swagger specs at the conventional locations, enumerates every declared operation (and counts
  state-changing / admin-looking routes) as an attack-surface aid; LOW (public specs are often
  intentional), with a Swagger-UI INFO fallback. 5 tests. Suite 647 → 660.

- 2026-11-29 (late) — **Injection false-positive hardening + tests** (second pass, after real-world FP
  reports on the injection detectors). Suite 638 → 647.
  - **SQLi**: error-based now also requires a benign control value NOT to trigger the DBMS error
    (defeats endpoints that return a generic DB/500 page for any odd input); time-based re-confirms the
    SLEEP delay on a second run (defeats one-off network jitter).
  - **Command injection**: time-based re-confirms the delay too.
  - **XSS**: properly-encoded reflections are now **INFO** (a reflection point), not **LOW** alerts —
    the single biggest XSS noise source; and reflections in JSON/CSV/data API responses are no longer
    flagged as HTML XSS (a browser renders them as data).
  - **SSTI**: a hit must be confirmed by a **second, independent arithmetic expression** evaluating in
    the same syntax — a coincidental magic-product match or an echo artefact no longer registers.
  - **LFI**: added win.ini and base64-PHP baseline false-positive tests.
  - New regression tests across all of the above (generic-error page, non-reproducing jitter, JSON-API
    reflection, encoded-is-INFO, SSTI second-expression, LFI static signatures, WAF block page).

- 2026-11-29 (evening) — **Vulnerability-module quality pass** (`scanner/vulns/*`): a focused sweep
  over every detection module to cut false positives and make findings clearer/more actionable. One
  atomic commit per module, suite kept green throughout (573 → 617). Highlights:
  - Dynamic-page false positives killed on the length-divergence detectors: `sqli_detect`
    (boolean-blind) and `nosqli_detect` (operator split) now gate on a page-stability probe and require
    the split to reproduce across two rounds.
  - Baseline guards added to the content-signature detectors so pre-existing page text can't
    false-positive: `command_injection`, `lfi_detect`, `ssrf_detect`, and a benign-DTD baseline for
    `xxe_detect`'s error-based stage.
  - Heuristics tightened: `deser_detect` pickle now needs the trailing STOP opcode; `auth_bypass` no
    longer flags a login/WAF page as a 403 bypass; `default_creds` no longer fires on a homepage
    name-drop or a soft-404 router; `bruteforce` requires the winning attempt to differ from a stable
    bad-login baseline; `jwt_attacks` skips well-known example tokens and labels each token's source.
  - Explanations improved: context-specific XSS remediation; concrete impact + hardened recommendations
    on SQLi/cmd-injection/SSTI/LFI/SSRF/open-redirect; IDOR/BOLA gained the remediation it lacked.

- 2026-11-29 — http_methods accuracy pass (Track 3, reduce false positives). The `Allow` header is
  declarative, so reporting DELETE/PATCH straight from it over-reports. DELETE and PATCH are now probed
  against a NEW random, non-existent path (safe — nothing exists there to delete or alter) and, only
  when the server answers 405/501, the finding is downgraded to "advertised but rejected on test"
  (DELETE LOW, PATCH INFO) instead of a false MEDIUM. The probe only ever downgrades, never upgrades,
  and runs only when active testing is permitted (skipped in passive/safe mode). 4 tests.

- 2026-11-29 — Mixed-content / insecure-resource audit (`scanner/web/mixed_content.py`, Track 1,
  passive, CWE-319 / A02). Parses the HTML already fetched during the crawl and flags absolute
  `http://` references from HTTPS pages — forms posting over cleartext (HIGH), active mixed content
  (script/stylesheet/iframe/object/embed, MEDIUM) and passive media (img/audio/video, LOW).
  Protocol-relative (`//host`) and relative URLs are treated as safe (they inherit the page scheme);
  HTTP pages are skipped (no secure context to downgrade); evidence caps the URL list per finding.
  Wired into the web-passive profile, taxonomy and RedTeam-tool map; 8 tests. Suite 589 → 597 green.

- 2026-11-29 — CSRF token-absence detection (`scanner/web/csrf_detect.py`, Track 1, detection-only,
  CWE-352 / A01). A new web-active module (added force-de-proposition — CSRF was an unlisted gap in a
  scanner that already covered most of the OWASP Top 10). It reads the forms Hades already discovered
  during the crawl and flags every state-changing (POST) form whose field set carries no recognisable
  anti-CSRF synchroniser token, matching the names used by Django / Rails / Laravel / ASP.NET /
  WordPress / Magento / Drupal plus a generic `csrf`/`xsrf`/`forgery` substring. Never submits or
  replays a form. Reported as an **indicator** (LOW) because a modern browser's `SameSite=Lax` default
  already blocks the cross-site top-level POST most CSRF relies on; upgraded to MEDIUM only when a
  session cookie is served explicitly `SameSite=None` (the classic exploitable shape restored). Login
  forms are noted as *login-CSRF* exposed. Wired into the taxonomy, skill map
  (`performing-csrf-attack-simulation`) and RedTeam-tool map; 17 tests. Suite 573 → 589 green.

- 2026-11-28 — Four self-contained backlog items shipped, balanced across the three tracks, each
  with tests + docs; suite 553 → 573 green:
  **Finding age / first-seen tracking** (Track 3, improve existing) — the `--retest` history store
  now records each finding's `first_seen` / `last_seen`, carried forward across runs by fingerprint.
  The console and HTML retest panels show the *longest-standing open issues* ("open 12d since
  2026-11-16") and the JSON report carries `first_seen` / `days_open` — a direct read on how long an
  issue has gone unremediated. 5 tests.
  **JSON report schema** (`--schema`, tooling) — a hand-written JSON Schema draft-2020-12
  (`scanner/output/report_schema.py`) is the published contract for `reports/*.json`; `hades --schema`
  dumps it to stdout (clean, pipeable). A test validates a real report against it (full `jsonschema`
  when available, plus a dependency-free structural check) so schema and report can't drift. 4 tests.
  **JWT algorithm-confusion (RS256→HS256)** (Track 1/2) — `jwt_attacks` now flags the confusion risk
  when an asymmetric token's RSA public key is retrievable (JWKS / OpenID discovery); detection-only
  (MEDIUM, CWE-347) by default, and with `--exploit` it mints the forged HS256 token locally as a
  copy-paste PoC (never auto-replayed). 4 tests.
  **Project config** (`hades.toml`, `--config`, UX) — default flags per project under a `[hades]`
  TOML table, fed under argparse so an explicit CLI flag always wins; stdlib `tomllib` on 3.11+ with a
  `tomli` fallback on 3.10. 8 tests.

- 2026-11-27 — Three self-contained backlog items shipped (balanced: one CI contract, one output
  renderer, one new detection module), each with tests + docs; suite 534 → 553 green. The top
  "Next up" item (scan resume/checkpoint) was intentionally skipped again — it touches the threaded
  scan loop and mid-scan persistence, and the project note defers it to avoid a half-done checkpoint
  on `main`; these three were safe, high-value and independent.
  **`--fail-on <severity>`** (`scanner/output/gate.py`) — a CI exit-code gate: `run_scan` now returns
  a process exit code and exits `3` when any finding is at/above the chosen severity (honouring
  `.hadesignore`, decided on the full posture not the `--diff-only` view), so Hades can block a
  pipeline like `nuclei -severity`. Unknown/absent severity is fail-open. Threaded through
  `main()`/`cli()`; 6 tests.
  **CSV export** (`scanner/output/report_csv.py`) — every scan also writes `reports/*.csv`: one row
  per finding (id, severity, confidence, verified, module, title, CWE, OWASP, MITRE, CVSS, retest,
  url), most-severe first, stdlib-`csv` quoting, for spreadsheet / tracker triage; shown in the
  reports panel; 5 tests.
  **`wellknown`** (`scanner/web/wellknown.py`) — a Track-1 detection module in the passive profile
  probing three `.well-known` resources: change-password (RFC 8615, INFO), mta-sts.txt (RFC 8461 —
  INFO on `enforce`, LOW when not enforcing TLS) and openid-configuration (INFO recon; MEDIUM +
  verified + CWE-347 when the IdP advertises the `none` id_token signing algorithm). Silent when
  nothing is present. OWASP A05, mapped to nuclei; 8 tests.

- 2026-11-26 — Four backlog items shipped (balanced across a new detection module and output/UX
  tooling), each with tests + docs; suite 507 → 534 green:
  **security_txt** (`scanner/web/security_txt.py`) — a Track-1, detection-only RFC 9116 posture
  check. Fetches `/.well-known/security.txt` (falls back to the legacy `/security.txt`), parses the
  fields and reports absence (INFO), legacy-only location (LOW), missing mandatory Contact (MEDIUM),
  missing/malformed/past/too-distant Expires (LOW→MEDIUM) and non-HTTPS delivery (LOW); an HTML error
  page is never mistaken for a served file. Wired into the passive profile + taxonomy (OWASP A05, no
  misleading CWE) and the tool map; 9 tests.
  **Markdown report exporter** (`scanner/output/report_md.py`) — every scan now also writes
  `reports/*.md`: score/grade header, a severity-count table, one section per actionable finding
  (CWE/OWASP/MITRE/CVSS, evidence, `curl` PoC, fix) with info findings folded into a collapsed block.
  Pastes straight into a GitHub/GitLab issue or client email; path shown in the reports panel; 7 tests.
  **`.hadesignore` false-positive suppression** (`scanner/output/suppress.py`, `--ignore-file`) —
  record triaged FPs by `module:`/`id:`/`fingerprint:`/`title:` glob (bare line = id or fingerprint);
  matches are dropped *before* scoring and reporting so accepted FPs don't skew the score or reappear;
  10 tests.
  **`--diff-only`** — with `--retest`, render only findings new since the last scan (retest panel
  still reports fixed/still-present); score stays the full-posture score and the history snapshot
  records the full run. Selection extracted to pure helpers (`select_new_findings`,
  `_diff_only_applicable`); 3 tests.

- 2026-11-25 — Two new Track-1 detection modules (detection-first, no flag), each with unit tests and
  wired into the `full` profile + taxonomy (CWE/OWASP/MITRE):
  **host_header** (`scanner/web/host_header.py`, CWE-644) injects a unique sentinel host via the Host
  header and common `X-Forwarded-*` headers and reports *reflection* (body → LOW cache-poisoning
  candidate; redirect `Location` → MEDIUM) as an indicator — active poisoning stays behind `--exploit`;
  **deser_detect** (`scanner/vulns/deser_detect.py`, CWE-502) recognises serialized blobs (Java,
  PHP, Python pickle, Ruby Marshal, .NET ViewState) in params/cookies/form fields, heuristic only,
  evidence shows only the format + a short prefix (never the full value). Suite now 507 green.

- 2026-11-25 — Coverage-breadth pass on exposure modules, each with tests:
  **default_creds** catalog grew by ~18 management interfaces (Zabbix, Cacti, Nagios, Netdata,
  Prometheus, SonarQube, Harbor, Keycloak, MinIO, Mongo Express, Solr, Couchbase, phpPgAdmin, Jupyter,
  Airflow, WebLogic, Webmin, pfSense, Splunk) — still advisory-only;
  **sensitive_files** added high-impact targets with content signatures (terraform.tfstate,
  .kube/config, VS Code/Sublime/Atom SFTP creds, Spring application.properties/.yml, phpMyAdmin
  config.inc.php, phpunit.xml, wp-config.php.old, .env.test, .git/logs/HEAD);
  **backup_files** added .war/.tar.xz/.xz/.sqlite3/.db extensions, the XZ magic byte, and source-as-text
  (.txt/.inc) suffixes.
- 2026-11-25 — Hardening pass across existing (non-new) modules, each with tests:
  **headers_check** now flags a Report-Only CSP (looks present, enforces nothing), scheme-wide
  `script-src`, `style-src 'unsafe-inline'` and a missing `form-action`;
  **cookie_analysis** flags `__Host-`/`__Secure-` cookie-prefix requirement violations (browser
  silently rejects the cookie);
  **clickjacking** no longer treats a scheme-wide/wildcard `frame-ancestors` (e.g. `https:`) as
  protection (fixed false-negative);
  **cors_check** probes suffix/prefix substring-match origin bypasses (`host.evil.example`, `nothost`);
  **ssl_check** flags MD5/SHA-1 cert signatures and sub-2048-bit RSA/DSA keys;
  **jwt_attacks** gains a larger weak-secret wordlist and flags sensitive claims leaked in the
  (unencrypted) payload;
  **waf_detect** recognises ~20 more WAF/CDN fingerprints (headers + cookies);
  **redirect_chain** flags credentials/tokens carried in a redirect URL (Medium cross-domain, Low
  same-domain);
  **dns_check** fixes a `www.`-stripping bug (`lstrip` mangled hosts like `web.x.com`) and grades
  policy strength — SPF `+all` (any sender) High / `?all` Low, DMARC `p=none` (not enforcing) Medium.
- 2026-11-25 — Test-coverage pass on `scanner/output/*`: a JSON-report contract suite
  (`TestReportJsonContract`) locking the top-level shape (score/grade/target), severity counts, the
  `coverage` object passthrough, and the `verified`/`verification` proof fields — a stable contract for
  downstream tooling. Suite now 466 tests.
- 2026-11-25 — SSTI hardening + breadth: baseline guard (require the distinctive product a*b to be
  ABSENT for a benign value before flagging, so a real order-id number can't false-positive) and two
  new template syntaxes — bare-brace `{a*b}` (Smarty/Velocity) and `{=a*b=}` (Mako/Cheetah).
- 2026-11-25 — Open-redirect breadth: each parameter is now probed with scheme-relative (`//host`),
  missing-slash (`https:/host`), no-slash (`https:host`), backslash (`/\host`) and userinfo
  (`trusted@host`) payloads against a unique sentinel host, catching allowlists that block `https://`
  but still follow `//host`.
- 2026-11-25 — False-positive hardening: new `evidence.is_block_page()` centralises WAF/CDN block-page
  detection (one canonical sign list). Boolean-based SQLi and the NoSQL operator split now reject a
  fake "divergence" when a WAF blocks one payload but not the other; `xss_detect` delegates to the same
  helper instead of its own copy. Regression tests added for both WAF-faked-divergence shapes.
- 2026-11-25 — Broadened payload sets. `xss_detect` gains a JS template-literal context (fixes a latent
  false positive where `;x();` is inert inside backticks; proven via `${…}`/backtick breakout) plus
  alternate breakouts per context (SVG slash-tag, event-handler attribute injection). `lfi_detect`
  gains double-URL-encoded and `\/` traversal, encoded-backslash/absolute Windows win.ini paths, and
  more `php://filter` targets (`read=` syntax, config.php/wp-config.php). Proof-by-content/breakout
  kept intact; 5 new tests.
- 2026-11-25 — GraphQL recon (`scanner/web/graphql_detect.py`): probes conventional GraphQL paths
  (and graphql-looking crawl URLs), confirms a real engine via a `__typename` query or GraphQL-shaped
  error, then reports an exposed endpoint (INFO), enabled schema introspection (MEDIUM, verified) and
  "Did you mean" field suggestions (LOW). Read-only recon (benign minimal queries only); in the active
  web profile, CWE-200 / A05:2021, mapped to the GraphQL playbooks + nuclei; 4 mocked tests.
- 2026-11-25 — NoSQL injection detection (`scanner/vulns/nosqli_detect.py`): MongoDB-style operator
  injection on URL parameters via two techniques — error-based (NoSQL driver error signatures the
  payload introduced, absent in baseline) and an operator boolean split (`param[$ne]=garbage`
  match-all vs `param[$eq]=garbage` match-none; divergence proves the value is parsed as a query
  operator, so a parser that ignores the bracket key yields no false positive). HIGH / verified,
  CWE-943 / A03:2021, mapped to the NoSQL playbook + nuclei; 6 mocked tests.
- 2026-11-25 — XXE detection (`scanner/vulns/xxe_detect.py`): probes XML-accepting endpoints (form
  actions, parametrised URLs, API/SOAP paths, site root) with three in-band techniques — external-entity
  file disclosure (`/etc/passwd`, `win.ini`) → HIGH/verified, a benign custom-entity expansion canary
  → MEDIUM/verified, and conservative XML parser-error signatures → MEDIUM indicator. Reflection is
  stripped before matching. Wired into the `full` profile, tagged CWE-611 / A05:2021, mapped to the
  XXE playbook + nuclei; 7 mocked tests.
- 2026-11-24 — CI workflow (`.github/workflows/ci.yml`): runs `tools/check_imports.py` + the full
  `pytest` suite on every push/PR to main across Python 3.10–3.12, enforcing the "never break main"
  rule in GitHub itself.
- 2026-11-24 — SARIF export (`scanner/output/report_sarif.py`): every scan now also writes a
  SARIF 2.1.0 report (`reports/*.sarif`) with one rule per finding type (CWE/OWASP tags +
  CVSS-derived `security-severity`), results located at the target, and stable fingerprints — ready
  for GitHub code scanning / CI dashboards.
- 2026-11-24 — Noise governor: the rate limiter now adds configurable timing jitter and adapts to
  the target — a 429/503 throttles it (growing penalty, Retry-After honoured) and each success decays
  the penalty back. New `--quiet` / `--aggressive` profiles tune lanes, delay and jitter.
- 2026-11-24 — Coverage ledger: every scan now builds a coverage model (`scanner/output/coverage.py`)
  recording modules run / skipped / errored / timed-out / not-run plus the crawl-discovered surface
  (pages, parametrised URLs, forms, parameters) and which input-probing modules exercised it. Rendered
  as a Coverage section in the console and HTML report and a `coverage` object in the JSON report.
- 2026-11-24 — Findings verification status: `Finding` now carries `verified: bool` +
  `verification` note (kept in sync with `raw`). Rendered as a green ✓ marker in the console, a
  badge + evidence-box note in the HTML report, and `verified`/`verification` fields in JSON. The
  active-injection modules (sqli, xss, command injection, ssti, LFI, open redirect, in-band SSRF)
  set it from their proof, so proven findings are visibly distinct from heuristic ones.
- 2026-11-23 — Scope / deny rules (`--scope`, `--deny`, `--scope-file`): allow/deny host and
  path-prefix patterns (with `*.` subdomain wildcards) enforced in the engine before any request
  leaves; out-of-scope requests are blocked and counted, deny takes precedence.
- 2026-11-23 — Retest / diff loop (`--retest`): per-target history store with finding
  fingerprinting; findings labelled new / still-present / fixed with a diff panel in the
  console and HTML report, retest status in the JSON report, and score delta vs the last run.
- 2026-11-23 — Fixed a red `main`: the offline skills-library fallback now accepts a shared
  module keyword, so common modules get an offensive playbook without the full external library.
- 2026-11-22 — Added this roadmap/backlog to drive the daily autonomous work session.
