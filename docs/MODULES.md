# Hades — Module Catalogue

> The full list of scan modules and red-team profiles. For a quick overview see the
> [README](../README.md); feature detail is in [`docs/FEATURES.md`](FEATURES.md) and usage/flags in
> [`docs/USAGE.md`](USAGE.md).

Each finding is enriched with CWE / OWASP / MITRE ATT&CK / CVSS, a PoC, a matched playbook and the
relevant RedTeam tools. Full plain-language explanations live in
[`docs/Hades_Modules_Guide.pdf`](Hades_Modules_Guide.pdf).

## Reconnaissance (11)

`basic_info` &middot; `whois_lookup` &middot; `dns_check` (SPF/DKIM/DMARC/CAA/DNSSEC + AXFR zone-transfer) &middot; `ssl_check` &middot;
`port_scan` &middot; `waf_detect` &middot; `tech_stack` &middot; `js_recon` (leaked secrets + unlinked
endpoints and routes) &middot; `cloud_buckets` (S3/GCS/Azure) &middot; `git_dumper` (exposed `.git`) &middot;
`wayback` (archive URL mining)

## Website & Misconfiguration (41)

`headers_check` &middot; `robots_txt` &middot; `sitemap` &middot; `cms_detect` &middot; `admin_panel`
&middot; `dir_scan` &middot; `subdomain_scan` (+ takeover) &middot; `broken_links` &middot;
`http_methods` &middot; `backup_files` &middot; `sensitive_files` &middot; `cookie_analysis` &middot;
`redirect_chain` &middot; `security_txt` (RFC 9116 disclosure posture) &middot; `wellknown`
(change-password / MTA-STS / OpenID Connect posture) &middot; `email_exposure`
&middot; `favicon_hash` &middot; `cors_check` &middot; `crossdomain_policy` (over-permissive Flash / Silverlight policy files) &middot; `clickjacking` &middot; `dir_listing` &middot;
`blacklist_check` &middot; `screenshot` &middot; `graphql_detect` (introspection, query-batching amplification, missing query-depth limit, missing CSRF defence, field suggestions) &middot;
`host_header` (injection / cache-poisoning indicators, with `--exploit`-gated web-cache-poisoning confirmation via a benign cache-buster marker) &middot;
`csrf_detect` (missing anti-CSRF token on state-changing forms) &middot;
`mixed_content` (cleartext http:// resources on HTTPS pages) &middot;
`cache_audit` (sensitive responses served cacheable + web-cache deception) &middot;
`hpp_detect` (HTTP Parameter Pollution &mdash; duplicate-param resolution) &middot;
`proto_pollution` (server-side prototype-pollution indicator) &middot;
`session_analysis` (session-identifier randomness and rotation) &middot;
`debug_endpoints` (exposed Actuator / phpinfo / debug consoles) &middot;
`openapi_discovery` (exposed OpenAPI/Swagger API spec) &middot;
`error_disclosure` (framework stack traces / debug pages) &middot;
`sri_check` (third-party scripts/styles missing Subresource Integrity, even when a CSP allows them) &middot;
`js_libs` (known-vulnerable JS libraries by version, retire.js-style &mdash; jQuery/jQuery&nbsp;UI/jQuery&nbsp;Validation/AngularJS/Vue&nbsp;2/Bootstrap&nbsp;[JS&nbsp;&amp;&nbsp;CSS]/Lodash/Underscore/Moment/Handlebars/DOMPurify/Select2/TinyMCE/Axios/SWFObject) &middot;
`sourcemap_exposure` (source maps served in production that give away the original front-end code &mdash; CWE-540) &middot;
`secrets_scan` (exposed cloud/SaaS credentials &amp; private keys) &middot;
`websocket_detect` (WebSocket endpoint discovery + cross-site WebSocket hijacking / CSWSH indicator, active confirmation gated behind `--exploit`) &middot;
`xmlrpc_detect` (exposed XML-RPC endpoint across WordPress/Drupal/Ghost/generic stacks + high-risk pingback.ping / system.multicall methods and credential-method auth surface, with `--exploit`-gated pingback liveness confirmation, OOB SSRF proof, and system.multicall batched-array confirmation) &middot;
`http2_check` (passive protocol-version posture &mdash; ALPN HTTP/2 vs HTTP/1.1-only + HTTP/3 availability read from the `Alt-Svc` header, plus a benign H2.TE front-end posture check behind `--exploit`; no QUIC handshake)

## Vulnerability Detection (25)

`sqli_detect` &middot; `nosqli_detect` &middot; `xss_detect` &middot; `command_injection` &middot;
`ssti_detect` (server-side template injection) &middot;
`csti_detect` (client-side template injection &mdash; browser-verified, CWE-1336) &middot;
`xpath_detect` (XPath/XQuery injection &mdash; error- and boolean-based, CWE-643) &middot;
`ldap_detect` (LDAP injection &mdash; error-based + wildcard-divergence indicator, CWE-90) &middot;
`lfi_detect` &middot; `open_redirect` &middot;
`crlf_detect` (CRLF injection / HTTP response-splitting) &middot;
`smuggle_detect` (HTTP request-smuggling CL.TE/TE.CL desync indicator &mdash; timing-only, CWE-444) &middot;
`ssi_detect` (Server-Side Includes injection &mdash; CWE-97) &middot; `ssrf_detect` &middot;
`xxe_detect` &middot; `deser_detect` (insecure-deserialization indicators) &middot; `jwt_attacks`
&middot; `auth_bypass` &middot; `idor_detect` (IDOR / BOLA &mdash; access control) &middot;
`bruteforce` (opt-in) &middot; `cve_mapping` &middot;
`java4shell_detect` (CVE-2026-114938 &mdash; version-based) &middot;
`php2shell_detect` (CVE-2026-109618 &mdash; version-based) &middot; `default_creds` &middot;
`user_enum` (username/account-enumeration oracle on login &amp; password-reset forms &mdash; CWE-204)

## Red-team profiles

- **`db_scan`** — DB port/banner fingerprint, unauthenticated access with live extraction, SQL/NoSQL
  injection, secret-file and connection-string hunting, exposed admin GUIs, DB Exposure Score + Attack Path.
- **`ai_scan`** — AI SDK fingerprinting, exposed AI keys, unauthenticated local LLM servers, exposed AI
  UIs, prompt-injection surface (OWASP LLM Top 10 + MITRE ATLAS).
- **`engage`** — active exploitation: RCE proof, arbitrary file read, SSRF to cloud metadata, with evidence files.
- **`oob_scan`** — out-of-band detection of blind SSRF / RCE / stored XSS via a self-hosted callback listener.
- **`cve_scan`** (menu option 8) — CVE Vulnerability Intelligence: stack fingerprint → CPE → CVE matching
  against a local KEV/EPSS/NVD database, ranked by the Hades CVE Priority Score (CVSS + EPSS + CISA KEV).
  `tools/build_vulndb.py` bulk-loads the full NVD corpus (~270k CVEs) for offline matching.
- **`tls_scan`** (menu option 9, `scanner/tls/hephaestus_tls.py`) — offensive TLS/SSL audit via SSLyze:
  legacy protocols, weak/anon/NULL ciphers, no forward secrecy, certificate trust/expiry/hostname/weak
  signature, TLS compression, insecure renegotiation, Heartbleed / ROBOT / CCS injection.

---

## Cross-Referenced Integrations

Hades cross-references two open-source knowledge bases:
**[Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)**
(expert playbooks) and **[RedTeam-Tools](https://github.com/A-poc/RedTeam-Tools)** (tool catalogue + PDF).

Cloning them gives the full local experience; a plain clone degrades gracefully:

| Capability | Both repos cloned | Plain clone (fallback) |
|------------|-------------------|------------------------|
| Scan, profiles, framework mapping, attack path | yes | yes |
| RedTeam tool references (per finding) | yes | yes (names are built in) |
| Playbook references | full local skill text + `file://` links | bundled index, links to GitHub |
| RedTeam-Tools reference PDF | offline build | README fetched from GitHub |

All credit for those catalogues goes to their authors ([@mukul975](https://github.com/mukul975),
[@A-poc](https://github.com/A-poc)); Hades only references and links to them.
