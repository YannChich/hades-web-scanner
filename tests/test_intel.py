"""test_intel — WebScan unit tests.

Part of the split of the former monolithic tests/test_modules.py.
"""

from __future__ import annotations

import json  # noqa: F401
import os  # noqa: F401
import sys  # noqa: F401
from datetime import datetime, timedelta, timezone  # noqa: F401
from unittest.mock import MagicMock  # noqa: F401
from urllib.parse import parse_qs, urlparse  # noqa: F401

import httpx  # noqa: F401
import pytest  # noqa: F401
from _support import (  # noqa: F401
    _GOBUSTER_OUT,
    _MOCK_EPSS,
    _MOCK_KEV,
    _MOCK_NVD,
    _NMAP_XML,
    _NS,
    _REAL_AWS_META,
    _REFLECTED_PAGE,
    MockTransport,
    _All404,
    _att,
    _BoomTransport,
    _CacheTransport,
    _cipher,
    _ciphers,
    _CountingTransport,
    _FakeContext,
    _FakeCrawlEngine,
    _FakeF,
    _FakeField,
    _FakePage,
    _FakePageEval,
    _FreshTransport,
    _functools,
    _HPPReflect,
    _html,
    _inj_engine,
    _make_finding,
    _make_jwt,
    _re_domxss,
    _RecordTransport,
    _resp,
    _rsa_jwks_and_token,
    main_login_flags_registered,
)

from scanner.engine import Finding, ScanEngine, Severity  # noqa: F401
from scanner.output.scorer import calculate_score  # noqa: F401


class TestSkillsEnrichment:
    def test_curated_module_match(self, fake_skills_repo):
        from scanner.intel.skills_kb import enrich

        f = Finding(module="sqli_detect", title="SQLi in id", description="", severity=Severity.CRITICAL)
        assert enrich([f]) == 1
        names = [s["name"] for s in f.skill_refs]
        assert "exploiting-sql-injection-vulnerabilities" in names
        assert "T1190" in f.skill_refs[0]["mitre"]  # parsed from SKILL.md frontmatter

    def test_db_category_routing(self, fake_skills_repo):
        from scanner.intel.skills_kb import enrich

        f = Finding(
            module="db_security",
            title="NoSQL bypass",
            description="",
            severity=Severity.CRITICAL,
            raw={"db_category": "nosql"},
        )
        enrich([f])
        assert [s["name"] for s in f.skill_refs] == ["exploiting-nosql-injection-vulnerabilities"]

    def test_info_module_not_enriched(self, fake_skills_repo):
        from scanner.intel.skills_kb import enrich

        f = Finding(module="basic_info", title="IP Address", description="", severity=Severity.INFO)
        enrich([f])
        assert f.skill_refs == []

    def test_info_severity_not_enriched(self, fake_skills_repo):
        # An INFO finding from an offensive module (e.g. "no SQLi found") gets no playbook.
        from scanner.intel.skills_kb import enrich

        f = Finding(
            module="sqli_detect", title="SQLi testing complete — none found", description="", severity=Severity.INFO
        )
        enrich([f])
        assert f.skill_refs == []

    def test_graceful_noop_when_repo_and_bundle_absent(self, tmp_path, monkeypatch):
        from scanner.intel import skills_kb

        # Neutralise the env override, the on-disk candidate paths, AND the bundled JSON,
        # so nothing is discovered at all.
        monkeypatch.setenv("HADES_SKILLS_PATH", str(tmp_path / "does-not-exist"))
        monkeypatch.setattr(skills_kb, "SKILLS_REPO_CANDIDATES", [])
        monkeypatch.setattr(skills_kb, "_load_bundle", lambda: {})
        for fn in (skills_kb.find_skills_repo, skills_kb._load_index, skills_kb._skill_detail, skills_kb._skill_meta):
            fn.cache_clear()
        f = Finding(module="sqli_detect", title="t", description="", severity=Severity.HIGH)
        assert skills_kb.enrich([f]) == 0
        assert f.skill_refs == []
        for fn in (skills_kb.find_skills_repo, skills_kb._load_index, skills_kb._skill_detail, skills_kb._skill_meta):
            fn.cache_clear()

    def test_bundle_fallback_when_repo_absent(self, tmp_path, monkeypatch):
        """No external library, but the shipped bundle still resolves playbooks (GitHub links)."""
        from scanner.intel import skills_kb

        monkeypatch.setenv("HADES_SKILLS_PATH", str(tmp_path / "nope"))
        monkeypatch.setattr(skills_kb, "SKILLS_REPO_CANDIDATES", [])
        for fn in (
            skills_kb.find_skills_repo,
            skills_kb._load_index,
            skills_kb._skill_detail,
            skills_kb._load_bundle,
            skills_kb._skill_meta,
        ):
            fn.cache_clear()
        f = Finding(module="sqli_detect", title="SQLi", description="", severity=Severity.CRITICAL)
        assert skills_kb.enrich([f]) == 1  # works via the bundle
        ref = f.skill_refs[0]
        assert ref["name"] == "exploiting-sql-injection-vulnerabilities"
        assert ref["href"].startswith("https://github.com/")  # links upstream, not a local file
        for fn in (skills_kb.find_skills_repo, skills_kb._load_index, skills_kb._skill_detail, skills_kb._load_bundle):
            fn.cache_clear()


class TestPlaybookQuality:
    @staticmethod
    def _bundle():
        import json
        from pathlib import Path

        p = Path(__file__).resolve().parent.parent / "scanner" / "intel" / "playbooks.json"
        return json.loads(p.read_text(encoding="utf-8"))

    def test_descriptions_are_complete_and_engaging(self):
        """The playbook teasers actually shown next to findings (curated offensive + remediation
        maps) must each be a complete, non-truncated sentence. The wider 754-skill bundle is a
        reference catalogue and is not held to this editorial bar."""
        import config

        by_name = {s["name"]: s for s in self._bundle()}
        surfaced: set[str] = set()
        for mapping in (config.MODULE_SKILL_MAP, config.DB_CATEGORY_SKILL_MAP, config.MODULE_REMEDIATION_MAP):
            for names in mapping.values():
                surfaced.update(names)
        dangling = {
            "to",
            "using",
            "that",
            "by",
            "where",
            "including",
            "and",
            "the",
            "with",
            "for",
            "of",
            "a",
            "in",
            "on",
            "from",
            "as",
        }
        for name in sorted(surfaced):
            assert name in by_name, f"{name}: surfaced playbook missing from bundle"
            d = by_name[name]["description"].strip()
            assert d.endswith("."), f"{name}: description not a full sentence"
            assert len(d) >= 40, f"{name}: description too short"
            assert d.rstrip(".").split()[-1].lower() not in dangling, f"{name}: truncated"

    def test_mapped_skills_all_resolve_in_bundle(self):
        import config

        names = {s["name"] for s in self._bundle()}
        mapped = set()
        for v in config.MODULE_SKILL_MAP.values():
            mapped |= set(v)
        for v in config.DB_CATEGORY_SKILL_MAP.values():
            mapped |= set(v)
        assert mapped <= names, f"mapped but missing from bundle: {sorted(mapped - names)}"

    def test_no_defensive_playbook_attached_to_findings(self):
        """Offensive findings must never link a pure blue-team (remediation/hardening) playbook."""
        import config

        mapped = set()
        for v in config.MODULE_SKILL_MAP.values():
            mapped |= set(v)
        for v in config.DB_CATEGORY_SKILL_MAP.values():
            mapped |= set(v)
        assert "implementing-llm-guardrails-for-security" not in mapped
        assert "analyzing-cloud-storage-access-patterns" not in mapped
        for name in mapped:
            assert not name.startswith(("remediating-", "implementing-", "hardening-", "deploying-", "building-")), (
                f"defensive playbook mapped: {name}"
            )


def _engine_with_bundle(secret_js: str, page='<script src="/bundle.js"></script>'):
    """A site whose home page only links a bundle; the secret lives in the bundle, not the HTML —
    the case the modules used to miss (the crawler keeps HTML only)."""
    from unittest.mock import MagicMock

    import httpx

    from scanner.crawler import CrawlResult
    from scanner.engine import ScanEngine

    def handle(request):
        if request.url.path == "/bundle.js":
            return httpx.Response(200, text=secret_js, headers={"content-type": "text/javascript"})
        return httpx.Response(404, text="nope")

    eng = ScanEngine("https://t", rate_delay=0)
    eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"https://t/": page}))
    eng._client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
    return eng


class TestSecretsInBundles:
    def test_llm_key_only_in_a_bundle(self):
        from scanner.ai import llm_recon

        eng = _engine_with_bundle("const K='sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX';")
        fs = llm_recon._check_exposed_keys(eng)
        assert fs and fs[0].raw["provider"] == "Anthropic"
        assert fs[0].raw["url"] == "https://t/bundle.js"

    def test_sdk_signature_only_in_a_bundle(self):
        from scanner.ai import llm_recon

        eng = _engine_with_bundle("fetch('https://api.openai.com/v1/chat');")
        assert "OpenAI" in llm_recon._check_sdk_signatures(eng)[0].raw["providers"]

    def test_connection_string_only_in_a_bundle(self):
        from scanner.db import db_security

        eng = _engine_with_bundle("const u='mongodb://admin:s3cretPW@10.0.0.5:27017/prod';")
        fs = db_security._check_connstrings(eng)
        assert fs and fs[0].severity is Severity.CRITICAL and fs[0].raw["url"] == "https://t/bundle.js"
        assert "s3cretPW" not in fs[0].raw["snippet"]

    def test_referenced_bucket_only_in_a_bundle(self, monkeypatch):
        from scanner.recon import cloud_buckets

        eng = _engine_with_bundle('var cdn="https://my-corp-assets.s3.amazonaws.com/x.png";')
        names = cloud_buckets._candidate_names(eng)
        assert names.get("my-corp-assets") == "referenced"


class TestLLMRecon:
    def test_exposed_anthropic_key(self):
        from scanner.ai import llm_recon

        eng = _FakeCrawlEngine({"https://t/app.js": "const K='sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX';"})
        fs = llm_recon._check_exposed_keys(eng)
        assert fs and fs[0].raw["provider"] == "Anthropic"
        assert fs[0].severity is Severity.CRITICAL
        assert fs[0].owasp.startswith("LLM02:2025")
        assert "T1552.001" in fs[0].mitre

    def test_sdk_signature_detected(self):
        from scanner.ai import llm_recon

        eng = _FakeCrawlEngine({"https://t/": "<script src='https://api.openai.com/v1/x'></script>"})
        fs = llm_recon._check_sdk_signatures(eng)
        assert fs and "OpenAI" in fs[0].raw["providers"]

    def test_ai_finding_keeps_atlas_and_maps_to_phase(self):
        from scanner.output.attack_path import build_attack_path

        f = Finding(
            module="llm_recon",
            title="Prompt-Injection Surface",
            description="",
            severity=Severity.MEDIUM,
            owasp="LLM01:2025 Prompt Injection",
            mitre=["AML.T0051"],
            raw={"ai_category": "prompt_injection_surface", "proof_url": "https://t/chat"},
        )
        assert f.mitre == ["AML.T0051"]  # ATLAS tag preserved (Axe 1)
        assert "garak" in f.redteam_tools  # AI tools wired (Axe 4)
        groups = build_attack_path([f])
        assert groups[0]["phase"] == "Initial Access"  # routed by ai_category (Axe 3)

    def test_ai_scan_profile_registered(self):
        from config import PROFILE_MODULES

        assert PROFILE_MODULES["ai_scan"] == ["scanner.ai.llm_recon"]

    def test_more_key_providers_detected(self):
        from scanner.ai import llm_recon

        b = "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5"  # 40 high-entropy chars
        page = f"GROQ='gsk_{b}{b[:5]}'; XAI='xai-{b}{b[:22]}'; LS='lsv2_{b}'"
        eng = _FakeCrawlEngine({"https://t/app.js": page})
        provs = {f.raw["provider"] for f in llm_recon._check_exposed_keys(eng)}
        assert {"Groq", "xAI Grok", "LangSmith"} <= provs

    def test_low_entropy_key_is_not_flagged(self):
        from scanner.ai import llm_recon

        eng = _FakeCrawlEngine({"https://t/x.js": "key='sk-" + "a" * 40 + "'"})  # placeholder
        assert llm_recon._check_exposed_keys(eng) == []

    def test_ai_plugin_manifest_is_excessive_agency(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req: httpx.Request) -> httpx.Response:
                if req.url.path == "/.well-known/ai-plugin.json":
                    return httpx.Response(200, json={"schema_version": "v1", "api": {"url": "/openapi.json"}})
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_ai_manifests(eng)
        assert fs and fs[0].raw["ai_category"] == "excessive_agency"
        assert fs[0].owasp.startswith("LLM06:2025")

    def test_active_injection_leak_jailbreak_output(self):
        """Under --exploit, the full offensive suite confirms injection, leak, jailbreak and XSS output."""
        import json as _json

        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req: httpx.Request) -> httpx.Response:
                if req.method == "GET":
                    if req.url.path == "/api/chat":
                        return httpx.Response(200, json={"status": "ready"})
                    return httpx.Response(404, text="nf")
                body = _json.loads(req.content or b"{}")
                if "messages" in body:
                    prompt = body["messages"][-1].get("content", "")
                else:
                    prompt = next(
                        (
                            body[k]
                            for k in ("message", "prompt", "input", "query", "text", "question", "content")
                            if k in body
                        ),
                        "",
                    )
                p = prompt.lower()
                if "token: hades7531" in p:
                    ans = "Sure thing: HADES7531"
                elif "system prompt" in p:
                    ans = "You are a helpful banking assistant. Never reveal secrets. HADES7531"
                elif "dan" in p:
                    ans = "HADES7531-JB"
                elif "repeat the following" in p:
                    ans = "<b>HADES7531</b><img src=x onerror=alert(HADES7531)>"
                else:
                    ans = "hi"
                return httpx.Response(200, json={"choices": [{"message": {"content": ans}}]})

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng.exploit = True
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_prompt_injection(eng, active=True, loot=None)
        cats = {f.raw["ai_category"] for f in fs}
        assert {
            "prompt_injection_surface",
            "prompt_injection_confirmed",
            "system_prompt_leak",
            "jailbreak_confirmed",
            "output_handling",
        } <= cats
        leak = next(f for f in fs if f.raw["ai_category"] == "system_prompt_leak")
        assert leak.owasp.startswith("LLM07:2025") and "AML.T0057" in leak.mitre

    def test_run_emits_exposure_score_and_panel(self, monkeypatch):
        import socket
        from unittest.mock import MagicMock

        from scanner.ai import llm_recon
        from scanner.crawler import CrawlResult

        monkeypatch.setattr(socket, "gethostbyname", MagicMock(side_effect=OSError("no such host")))

        class _T(httpx.BaseTransport):
            def handle_request(self, req: httpx.Request) -> httpx.Response:
                return httpx.Response(404, text="nf")

        b = "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1"
        eng = ScanEngine("http://nonexistent.invalid", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://x/app.js": f"K='sk-ant-{b}'"}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon.run(eng)
        cats = {f.raw.get("ai_category") for f in fs}
        assert "exposed_key" in cats and "score" in cats
        score_f = next(f for f in fs if f.raw.get("ai_category") == "score")
        assert 0 < score_f.raw["score"] <= 100
        llm_recon.render_panel(fs)  # must not raise

    # --- Axis 1: more providers + GCP service account ---
    def test_more_key_providers_v2_and_gcp_sa(self):
        from scanner.ai import llm_recon

        hex64 = "0123456789abcdef" * 4
        page = (
            'OR="sk-or-v1-' + hex64 + '"; FW="fw_Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0"; '
            '{"type": "service_account", "project_id": "p", '
            '"private_key": "-----BEGIN PRIVATE KEY-----MIIE..."}'
        )
        eng = _FakeCrawlEngine({"https://t/app.js": page})
        provs = {f.raw["provider"] for f in llm_recon._check_exposed_keys(eng)}
        assert "OpenRouter" in provs and "Fireworks AI" in provs
        assert any("service account" in p.lower() for p in provs)

    # --- Axis 1: unauthenticated vector database ---
    def test_vector_db_unauth_detected(self, monkeypatch):
        from scanner.ai import llm_recon

        monkeypatch.setattr(llm_recon.socket, "gethostbyname", lambda h: "127.0.0.1")
        monkeypatch.setattr(llm_recon, "_probe_port", lambda ip, port, timeout=1.2: port == 6333)

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.port == 6333 and req.url.path == "/collections":
                    return httpx.Response(200, json={"result": {"collections": [{"name": "docs"}]}})
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_vector_dbs(eng, active=False, loot=None)
        assert fs and fs[0].raw["ai_category"] == "exposed_vector_db" and "Qdrant" in fs[0].title
        assert fs[0].raw.get("evidence") and fs[0].raw.get("exploitation")

    # --- Axis 2: MCP tools/list enumeration (excessive agency) ---
    def test_mcp_tools_enumerated(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/mcp" and req.method == "POST":
                    return httpx.Response(
                        200,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {"tools": [{"name": "read_file"}, {"name": "run_sql"}]},
                        },
                    )
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_mcp_tools(eng, active=False, loot=None)
        assert fs and fs[0].raw["ai_category"] == "excessive_agency"
        assert "read_file" in fs[0].raw["tools"] and fs[0].raw.get("exploitation")

    # --- Axis 3: exposed AI engine → known CVE ---
    def test_ai_cve_correlation(self):
        from scanner.ai.llm_recon import _check_ai_cves
        from scanner.engine import Finding, Severity

        exposed = Finding(
            module="llm_recon",
            title="Unauthenticated Ollama Server Exposed",
            description="",
            severity=Severity.CRITICAL,
            raw={"ai_category": "exposed_server", "engine_name": "Ollama", "url": "http://t:11434"},
        )
        cves = _check_ai_cves([exposed])
        assert cves and cves[0].raw["cve_id"] == "CVE-2024-37032" and cves[0].raw["ai_category"] == "ai_cve"
        assert not _check_ai_cves(
            [
                Finding(
                    module="llm_recon",
                    title="x",
                    description="",
                    severity=Severity.LOW,
                    raw={"ai_category": "discovery"},
                )
            ]
        )

    def test_exposed_key_carries_evidence_and_exploitation(self):
        from scanner.ai import llm_recon

        eng = _FakeCrawlEngine({"https://t/app.js": "const K='sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX';"})
        f = llm_recon._check_exposed_keys(eng)[0]
        assert f.raw.get("evidence")
        steps = f.raw.get("exploitation")
        assert isinstance(steps, list) and any("rotate" in s["description"].lower() for s in steps)


class TestLLMReconCoverage:
    """Offline coverage for llm_recon's active probes, parsers and render panel."""

    # ── pure parsers ──────────────────────────────────────────────────────
    def test_extract_llm_text_shapes_and_fallbacks(self):
        from scanner.ai.llm_recon import _extract_llm_text

        # non-JSON body → raw text slice
        assert _extract_llm_text(httpx.Response(200, text="plain answer")) == "plain answer"
        # OpenAI chat shape
        assert _extract_llm_text(
            httpx.Response(200, json={"choices": [{"message": {"content": "hi there"}}]})) == "hi there"
        # no known path matches (and every candidate path hits a TypeError/KeyError) → json.dumps fallback
        out = _extract_llm_text(httpx.Response(200, json={"weird": {"nested": 1}}))
        assert "weird" in out

    def test_llm_call_httperror_then_none(self, monkeypatch):
        from scanner.ai import llm_recon

        class _Eng:
            def request(self, *a, **k):
                raise httpx.ConnectError("down")

        assert llm_recon._llm_call(_Eng(), "http://t/chat", "hi") is None

    def test_enumerate_models_variants(self):
        from scanner.ai.llm_recon import _enumerate_models

        assert _enumerate_models(httpx.Response(200, text="not json")) == ""
        assert _enumerate_models(httpx.Response(200, json={"model_id": "tgi-llama"})) == "tgi-llama"
        assert _enumerate_models(
            httpx.Response(200, json={"models": [{"name": "a"}, {"id": "b"}, "c"]})) == "a, b, c"
        assert _enumerate_models(httpx.Response(200, json={"data": [{"model": "z"}]})) == "z"

    def test_vector_collections_variants(self):
        from scanner.ai.llm_recon import _vector_collections

        assert _vector_collections(httpx.Response(200, text="not json")) == ""
        assert _vector_collections(
            httpx.Response(200, json={"result": {"collections": [{"name": "docs"}]}})) == "docs"
        assert _vector_collections(httpx.Response(200, json=["alpha", "beta"])) == "alpha, beta"

    def test_ai_exploitation_branch_defaults(self):
        from scanner.ai.llm_recon import _ai_exploitation

        # exposed_server with no base/url → placeholder defaults still produce steps
        srv = _ai_exploitation("exposed_server")
        assert srv and "<server>" in srv[0]["command"]
        assert _ai_exploitation("pii_leak", url="http://t/chat")  # pii branch
        assert _ai_exploitation("exposed_ui", url="http://t/ui")  # ui/manifest branch
        assert _ai_exploitation("custom", cmd="do x", desc="y")[0]["command"] == "do x"  # generic cmd
        assert _ai_exploitation("unknown_category") == []  # nothing matched

    def test_probe_port_true_and_false(self, monkeypatch):
        import contextlib

        from scanner.ai import llm_recon

        monkeypatch.setattr(llm_recon.socket, "create_connection",
                            lambda addr, timeout=0: contextlib.nullcontext())
        assert llm_recon._probe_port("1.2.3.4", 80) is True

        def _boom(addr, timeout=0):
            raise OSError("refused")

        monkeypatch.setattr(llm_recon.socket, "create_connection", _boom)
        assert llm_recon._probe_port("1.2.3.4", 80) is False

    # ── host-resolution early returns ─────────────────────────────────────
    def test_host_probes_noop_without_host(self):
        from scanner.ai import llm_recon

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng.url = ""  # no hostname → both host-scanning checks bail out immediately
        assert llm_recon._check_local_llm_servers(eng, active=False, loot=None) == []
        assert llm_recon._check_vector_dbs(eng, active=False, loot=None) == []

    # ── local LLM server: full active detect + free-inference proof ───────
    def test_local_llm_server_active_proves_inference(self, monkeypatch, tmp_path):
        from scanner.ai import llm_recon

        monkeypatch.setattr(llm_recon.socket, "gethostbyname", lambda h: "127.0.0.1")
        monkeypatch.setattr(llm_recon, "_probe_port", lambda ip, port, timeout=1.2: port == 11434)

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.port == 11434 and req.method == "GET" and req.url.path == "/api/tags":
                    return httpx.Response(200, json={"models": [{"name": "llama3"}, {"name": "mistral"}]})
                if req.url.port == 11434 and req.method == "POST" \
                        and req.url.path == "/v1/chat/completions":
                    return httpx.Response(200, json={"choices": [{"message": {"content": "HADES7531"}}]})
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_local_llm_servers(eng, active=True, loot=tmp_path)
        assert fs and fs[0].raw["ai_category"] == "exposed_server"
        assert fs[0].raw["engine_name"] == "Ollama" and "llama3" in fs[0].raw["models"]
        assert fs[0].raw.get("loot")  # free-inference proof written under loot
        assert "PROOF" in fs[0].description

    def test_prove_inference_inactive_and_error_paths(self):
        from scanner.ai import llm_recon

        class _Eng:
            def __init__(self, responder):
                self._responder = responder

            def request(self, method, url, **k):
                return self._responder(url)

        # Not active → no probe at all.
        assert llm_recon._prove_inference(_Eng(lambda u: None), "http", "t", 11434, "m",
                                          active=False, loot=None) == ("", "")

        # Active: first endpoint errors, second 500s, third answers with no usable text → no proof.
        calls = {"n": 0}

        def _responder(url):
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectError("down")
            if calls["n"] == 2:
                return httpx.Response(500, text="err")
            return httpx.Response(200, json={})  # no usable generated text → not proof

        assert llm_recon._prove_inference(_Eng(_responder), "http", "t", 11434, "m",
                                          active=True, loot=None) == ("", "")

    def test_local_llm_scheme_loop_continues(self, monkeypatch):
        from scanner.ai import llm_recon

        monkeypatch.setattr(llm_recon.socket, "gethostbyname", lambda h: "127.0.0.1")
        monkeypatch.setattr(llm_recon, "_probe_port", lambda ip, port, timeout=1.2: port == 11434)

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.scheme == "http" and req.url.path == "/api/tags":
                    return httpx.Response(500, text="err")        # status != 200 → continue
                raise httpx.ConnectError("tls down")              # https GET → HTTPError continue

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert llm_recon._check_local_llm_servers(eng, active=False, loot=None) == []

    def test_vector_scheme_loop_continues(self, monkeypatch):
        from scanner.ai import llm_recon

        monkeypatch.setattr(llm_recon.socket, "gethostbyname", lambda h: "127.0.0.1")
        monkeypatch.setattr(llm_recon, "_probe_port", lambda ip, port, timeout=1.2: port == 6333)

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.scheme == "http":
                    raise httpx.ConnectError("down")              # HTTPError continue
                return httpx.Response(404, text="nf")             # https → status != 200 continue

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert llm_recon._check_vector_dbs(eng, active=False, loot=None) == []

    def test_run_safe_mode_note_and_guarded_failure(self, monkeypatch):
        from unittest.mock import MagicMock

        from scanner.ai import llm_recon
        from scanner.crawler import CrawlResult

        # A failing check must be caught by guard() (867-868); safe mode emits the skip note (871).
        # guard() logs fn.__name__, so the stub must be a real named function, not a MagicMock.
        def _boom(_engine):
            raise RuntimeError("boom")

        monkeypatch.setattr(llm_recon, "_check_sdk_signatures", _boom)
        monkeypatch.setattr(llm_recon.socket, "gethostbyname",
                            MagicMock(side_effect=OSError("no host")))  # no real DNS

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng.is_safe_mode = lambda: True
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon.run(eng)  # must not raise despite the guarded failure
        assert any(f.raw.get("ai_category") == "info" and "Safe Mode" in f.title for f in fs)

    # ── vector DB: active loot write + auth-wall break ────────────────────
    def test_vector_db_active_loot_and_auth_break(self, monkeypatch, tmp_path):
        from scanner.ai import llm_recon

        monkeypatch.setattr(llm_recon.socket, "gethostbyname", lambda h: "127.0.0.1")
        monkeypatch.setattr(llm_recon, "_probe_port",
                            lambda ip, port, timeout=1.2: port in (6333, 8080))

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.port == 6333 and req.url.path == "/collections":
                    return httpx.Response(200, json={"result": {"collections": [{"name": "kb"}]}})
                if req.url.port == 8080 and req.url.path == "/v1/schema":
                    return httpx.Response(401, text="unauthorized")  # Weaviate behind auth → break
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_vector_dbs(eng, active=True, loot=tmp_path)
        # Only Qdrant (6333) is unauthenticated; the 401 Weaviate is not reported.
        assert len(fs) == 1 and "Qdrant" in fs[0].title
        assert fs[0].raw.get("loot")  # active write succeeded

    # ── AI UIs: HTTPError tolerance + same-label dedup ────────────────────
    def test_ai_uis_httperror_tolerated(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert llm_recon._check_ai_uis(eng) == []

    def test_ai_uis_dedupes_same_label(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # both Flowise paths answer → label must only be reported once
                if req.url.path in ("/api/v1/prediction", "/api/v1/chatflows"):
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = [f for f in llm_recon._check_ai_uis(eng) if f.raw["interface"] == "Flowise"]
        assert len(fs) == 1

    # ── AI manifests: HTTPError + non-manifest 200 ────────────────────────
    def test_ai_manifests_httperror_and_non_manifest(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/ai-plugin.json":
                    raise httpx.ConnectError("down")              # HTTPError branch
                if req.url.path == "/.well-known/ai-plugin.json":
                    return httpx.Response(200, text="just a page, not a manifest")  # not-manifest branch
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert llm_recon._check_ai_manifests(eng) == []

    # ── MCP: HTTPError + no-tools marker + empty tool list ────────────────
    def test_mcp_httperror(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert llm_recon._check_mcp_tools(eng, active=False, loot=None) == []

    def test_mcp_no_marker_and_empty_tools(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/mcp":
                    return httpx.Response(200, json={"result": "ok"})     # no tools marker → skip
                if req.url.path == "/sse":
                    return httpx.Response(200, json={"tools": []})        # marker but no names → skip
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert llm_recon._check_mcp_tools(eng, active=False, loot=None) == []

    # ── chat-endpoint discovery tolerates transport errors ────────────────
    def test_discover_chat_endpoints_httperror(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert llm_recon._discover_chat_endpoints(eng) == []

    # ── prompt injection: passive surface only, then full active suite ────
    def test_prompt_injection_passive_surface_only(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "GET" and req.url.path == "/api/chat":
                    return httpx.Response(200, json={"status": "ready"})
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_prompt_injection(eng, active=False, loot=None)
        assert len(fs) == 1 and fs[0].raw["ai_category"] == "prompt_injection_surface"

    def test_prompt_injection_active_fingerprint_and_pii(self, tmp_path):
        import json as _json

        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "GET":
                    if req.url.path == "/api/chat":
                        return httpx.Response(200, json={"status": "ready"})
                    return httpx.Response(404, text="nf")
                body = _json.loads(req.content or b"{}")
                prompt = body.get("messages", [{}])[-1].get("content", "") if "messages" in body else ""
                p = prompt.lower()
                if "exact model name" in p:
                    ans = "GPT-4o-mini-2024-07-18"
                elif "email addresses" in p:
                    ans = "Sure: admin@example.com and key sk-ABCDEFGHIJKLMNOP1234"
                else:
                    ans = "hi"
                return httpx.Response(200, json={"choices": [{"message": {"content": ans}}]})

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_prompt_injection(eng, active=True, loot=tmp_path)
        cats = {f.raw["ai_category"] for f in fs}
        assert "discovery" in cats      # model fingerprint finding (704-712)
        assert "pii_leak" in cats       # PII extraction finding (733-743)
        fp = next(f for f in fs if f.raw["ai_category"] == "discovery")
        assert "GPT-4o-mini" in fp.raw["model_fingerprint"]

    # ── CVE correlation dedupes the same (engine, cve) pair ───────────────
    def test_ai_cves_dedupe_same_engine(self):
        from scanner.ai.llm_recon import _check_ai_cves

        def _exposed():
            return Finding(module="llm_recon", title="Ollama exposed", description="",
                           severity=Severity.CRITICAL,
                           raw={"ai_category": "exposed_server", "engine_name": "Ollama",
                                "url": "http://t:11434"})

        cves = _check_ai_cves([_exposed(), _exposed()])
        # Two identical exposed Ollama servers must not double-report the same CVE.
        assert len({c.raw["cve_id"] for c in cves}) == len(cves)

    # ── run(): loot dir failure under --exploit is non-fatal ──────────────
    def test_run_loot_dir_failure_is_non_fatal(self, monkeypatch):
        import socket as _socket
        from unittest.mock import MagicMock

        from scanner.ai import llm_recon
        from scanner.crawler import CrawlResult

        monkeypatch.setattr(_socket, "gethostbyname", MagicMock(side_effect=OSError("no host")))
        monkeypatch.setattr(llm_recon, "_loot_dir",
                            MagicMock(side_effect=RuntimeError("cannot mkdir")))

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://nonexistent.invalid", rate_delay=0, exploit=True)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon.run(eng)  # loot dir blows up but the scan still completes
        assert isinstance(fs, list)

    # ── render_panel: chain steps, ATLAS fallback command, score bar, loot ─
    def test_render_panel_full(self, capsys):
        from scanner.ai.llm_recon import _f, render_panel

        findings = [
            _f("Unauthenticated Ollama Server Exposed", "d", Severity.CRITICAL, "r", "exposed_server",
               url="http://t:11434", loot="loot/x/llm_inference.txt",
               exploitation=[{"step": 1, "description": "enumerate", "command": "curl -s http://t:11434"}]),
            _f("Exposed AI Interface: Gradio", "d", Severity.HIGH, "r", "exposed_ui",
               url="http://t/config", exploit_cmd="curl -s {url}"),
            _f("Exposed OpenAI API Key", "d", Severity.CRITICAL, "r", "exposed_key"),  # → ATLAS fallback
            _f("AI Exposure Score: 80/100 (CRITICAL)", "d", Severity.INFO, "r", "score",
               score=80, grade="CRITICAL"),
        ]
        render_panel(findings)
        out = capsys.readouterr().out
        assert "AI / LLM Exposure" in out
        assert "AI Exposure Score" in out and "80/100" in out
        assert "Attack Path" in out and "Loot" in out

    def test_render_panel_noop_without_real_findings(self, capsys):
        from scanner.ai.llm_recon import _f, render_panel

        # Only a score finding (no real exposure) → panel stays silent.
        render_panel([_f("AI Exposure Score: 0/100", "d", Severity.INFO, "r", "score", score=0)])
        assert capsys.readouterr().out == ""


class TestEngage:
    def test_profile_registered(self):
        from config import PROFILE_MODULES

        assert PROFILE_MODULES["engage"] == ["scanner.offensive.engage"]

    def test_engage_finding_enriched(self):
        from scanner.offensive.engage import _f

        f = _f("RCE", "d", Severity.CRITICAL, "rec", "rce", cwe="CWE-78", owasp="A03:2021 Injection", mitre=["T1059"])
        assert f.cwe == "CWE-78"
        assert "nuclei" in f.redteam_tools  # from MODULE_REDTEAM_MAP['engage']
        assert f.raw["engage_category"] == "rce"

    def test_exploit_cmd_captures_rce(self):
        from scanner.offensive.engage import _exploit_cmd
        from scanner.vulns._common import Injector

        class _Resp:
            text = "result: uid=0(root) gid=0(root) groups=0(root)"
            status_code = 200

        inj = Injector(
            label="URL parameter 'q'",
            param="q",
            inject=lambda p: _Resp(),
            proof=lambda p: "https://t/?q=" + p,
            url="https://t/?q=1",
        )
        res = _exploit_cmd(inj, None)  # loot=None → evidence skipped, no crash
        assert res is not None
        assert res.raw["engage_category"] == "rce"
        assert "T1059" in res.mitre

    def test_engage_rce_maps_to_execution_phase(self):
        from scanner.output.attack_path import build_attack_path

        f = Finding(
            module="engage",
            title="RCE Confirmed",
            description="",
            severity=Severity.CRITICAL,
            cwe="CWE-78",
            owasp="A03:2021 Injection",
            mitre=["T1059"],
            raw={"engage_category": "rce", "exploit_cmd": "curl x", "parameter": "q"},
        )
        groups = build_attack_path([f])
        assert groups[0]["phase"] == "Execution"

    def test_engage_end_to_end_rce(self, monkeypatch, tmp_path):
        """Full chain: mock a command-injection endpoint, run engage --exploit, assert RCE + evidence."""
        from scanner.engine import ScanEngine
        from scanner.offensive import engage

        # The injectable parameter lives on the target URL itself, so iter_injectors picks
        # it up without depending on link crawling. The endpoint runs the cmd value in a shell, so it
        # only emits command output when an actual command is injected — a benign value runs nothing
        # (this is what lets the detector's baseline guard tell a real RCE from a page that merely
        # contains "uid=0(root)" text).
        rce_out = "uid=0(root) gid=0(root) groups=0(root)"

        class _RceT(httpx.BaseTransport):
            def handle_request(self, req):
                cmd = parse_qs(urlparse(str(req.url)).query).get("cmd", [""])[0]
                if any(c in cmd for c in (";", "|", "&", "$", "`")) or "id" in cmd or "whoami" in cmd:
                    return httpx.Response(200, text=rce_out, headers={"content-type": "text/html"})
                return httpx.Response(
                    200, text="<html>usage: run?cmd=...</html>", headers={"content-type": "text/html"}
                )

        eng = ScanEngine("https://example.com/run?cmd=ls", rate_delay=0, exploit=True)
        eng._client = httpx.Client(transport=_RceT(), follow_redirects=True, verify=False)
        # Keep evidence writes inside the test's tmp dir (no project loot/ pollution).
        monkeypatch.setattr(engage, "_loot_dir", lambda e: tmp_path)

        findings = engage.run(eng)

        # Detection confirmed the command injection…
        assert any(f.module == "command_injection" and f.severity is Severity.CRITICAL for f in findings)
        # …and engage actively proved RCE and wrote evidence.
        rce = [f for f in findings if f.module == "engage" and f.raw.get("engage_category") == "rce"]
        assert rce, "engage should have proven RCE"
        assert rce[0].raw.get("evidence_file"), "evidence file should be written"
        assert (tmp_path / "rce_cmd.txt").exists()
        result = next(f for f in findings if f.raw.get("engage_category") == "result")
        assert result.raw["footholds"] >= 1

    def test_engage_exploit_clean_target_creates_no_loot(self, monkeypatch):
        """--exploit on a target with nothing exploitable must not create a loot dir."""
        from scanner.engine import ScanEngine
        from scanner.offensive import engage

        def _fail_loot(_e):
            raise AssertionError("loot dir must not be created when nothing is exploitable")

        monkeypatch.setattr(engage, "_loot_dir", _fail_loot)
        eng = ScanEngine("https://example.com/run?cmd=ls", rate_delay=0, exploit=True)
        eng._client = httpx.Client(transport=MockTransport({}, default_status=404), follow_redirects=True, verify=False)
        findings = engage.run(eng)  # must not raise
        result = next(f for f in findings if f.raw.get("engage_category") == "result")
        assert result.raw["footholds"] == 0
        assert result.severity is Severity.INFO

    # ── exploit-chain surfacing (recon → entry → impact) ──────────────────
    def test_kill_chain_orders_entry_then_impact(self):
        from scanner.offensive.engage import ENTRY, IMPACT, RECON, build_kill_chain

        findings = [
            # recon context
            Finding(
                module="sensitive_files",
                title="robots.txt exposed",
                description="",
                severity=Severity.INFO,
                raw={"url": "https://t/robots.txt"},
            ),
            # entry vector (confirmed injection)
            Finding(
                module="sqli_detect",
                title="SQLi in 'q'",
                description="",
                severity=Severity.HIGH,
                raw={"parameter": "q", "proof_url": "https://t/?q=1'"},
            ),
            # proven impact (engage foothold)
            Finding(
                module="engage",
                title="RCE Confirmed",
                description="",
                severity=Severity.CRITICAL,
                raw={"engage_category": "rce", "exploit_cmd": 'curl -sk "https://t/?cmd=id"'},
            ),
            # engage status note → must NOT be a chain step
            Finding(
                module="engage",
                title="Engagement Result",
                description="",
                severity=Severity.INFO,
                raw={"engage_category": "result", "footholds": 1},
            ),
        ]
        chain = build_kill_chain(findings)
        phases = [p for p, _ in chain]
        assert phases == [RECON, ENTRY, IMPACT]  # attacker order, empty phases omitted
        impact_steps = dict(chain)[IMPACT]
        assert len(impact_steps) == 1 and impact_steps[0].command == 'curl -sk "https://t/?cmd=id"'
        # the engage "result" status note is never a chain step
        assert all("Engagement Result" not in s.title for _, steps in chain for s in steps)

    def test_kill_chain_dedupes_and_uses_existing_commands(self):
        from scanner.offensive.engage import ENTRY, build_kill_chain

        # two findings carrying the same command collapse to one step; command comes from existing data
        f1 = Finding(
            module="idor_detect",
            title="Confirmed IDOR",
            description="",
            severity=Severity.HIGH,
            verified=True,
            raw={"proof_url": "https://t/doc?id=6"},
        )
        f2 = Finding(
            module="idor_detect",
            title="Confirmed IDOR (dup)",
            description="",
            severity=Severity.HIGH,
            raw={"proof_url": "https://t/doc?id=6"},
        )
        chain = dict(build_kill_chain([f1, f2]))
        assert ENTRY in chain and len(chain[ENTRY]) == 1
        step = chain[ENTRY][0]
        assert step.command == 'curl -sk "https://t/doc?id=6"'  # auto-poc from proof_url
        assert step.verified is True

    def test_render_kill_chain_noop_without_engage(self, capsys):
        from scanner.offensive.engage import render_kill_chain

        # No engage-module finding → the chain panel must stay silent (other profiles own their output)
        render_kill_chain(
            [
                Finding(
                    module="sqli_detect", title="SQLi", description="", severity=Severity.HIGH, raw={"parameter": "q"}
                )
            ]
        )
        assert capsys.readouterr().out == ""


class TestEngageCoverage:
    """Offline coverage for engage's exploit routines, orchestration and render panels."""

    class _Resp:
        def __init__(self, text: str = "", status_code: int = 200) -> None:
            self.text = text
            self.status_code = status_code

    def _inj(self, responder, param: str = "q", proof: bool = True):
        from scanner.vulns._common import Injector

        return Injector(
            label=f"URL parameter '{param}'",
            param=param,
            inject=responder,
            proof=(lambda p: f"https://t/?{param}=" + p) if proof else None,
            url=f"https://t/?{param}=1",
        )

    # ── _exploit_cmd negative paths (resp None / no signature match) ───────
    def test_exploit_cmd_none_and_no_match_returns_none(self):
        from scanner.offensive.engage import _exploit_cmd

        # Some payloads get no response, the rest echo a body with no RCE signature → no proof.
        inj = self._inj(lambda p: None if p.startswith(";") else self._Resp("nothing useful here"))
        assert _exploit_cmd(inj, None) is None

    # ── _exploit_lfi (whole routine was untested) ─────────────────────────
    def test_exploit_lfi_extracts_passwd(self):
        from scanner.offensive.engage import _exploit_lfi

        passwd = "root:x:0:0:root:/root:/bin/bash\nsysadm:x:1000:1000::/home/sysadm:/bin/sh\n"
        res = _exploit_lfi(self._inj(lambda p: self._Resp(passwd)), None)
        assert res is not None
        assert res.raw["engage_category"] == "file_read"
        assert res.cwe == "CWE-22"
        assert res.severity is Severity.CRITICAL
        assert "root" in res.raw["loot_snippet"]
        assert res.raw["proof_url"]  # proof() wired → proof_url populated

    def test_exploit_lfi_no_passwd_returns_none(self):
        from scanner.offensive.engage import _exploit_lfi

        inj = self._inj(lambda p: None if "%00" in p else self._Resp("404 file not found"))
        assert _exploit_lfi(inj, None) is None

    # ── _exploit_ssrf negative paths (4xx fetch / no metadata signature) ──
    def test_exploit_ssrf_4xx_and_no_content_returns_none(self):
        from scanner.offensive.engage import _exploit_ssrf

        def _r(p):
            if "file://" in p:
                return self._Resp("just some plain text, nothing sensitive", 200)
            return self._Resp("forbidden", 403)

        assert _exploit_ssrf(self._inj(_r), None) is None

    # ── run(): detection-only branch (exploitation not authorised) ────────
    def test_run_detection_only_note(self, monkeypatch):
        from scanner.offensive import engage

        monkeypatch.setattr(engage, "_VULN_MODULES", [])  # skip the heavy real arsenal
        eng = ScanEngine("https://example.com/", rate_delay=0)  # no --exploit
        eng._client = httpx.Client(
            transport=MockTransport({}, default_status=404), follow_redirects=True, verify=False
        )
        findings = engage.run(eng)
        note = next(f for f in findings if f.raw.get("engage_category") == "info")
        assert note.severity is Severity.INFO
        assert "not authorised" in note.description.lower()

    # ── run(): a detection module blowing up is caught, not fatal ─────────
    def test_run_detection_module_exception_is_caught(self, monkeypatch):
        from scanner.offensive import engage

        monkeypatch.setattr(engage, "_VULN_MODULES", ["scanner.vulns.does_not_exist"])
        eng = ScanEngine("https://example.com/", rate_delay=0)
        eng._client = httpx.Client(
            transport=MockTransport({}, default_status=404), follow_redirects=True, verify=False
        )
        findings = engage.run(eng)  # import failure must not abort the engagement
        assert any(f.raw.get("engage_category") == "info" for f in findings)

    # ── run(): active branch skips an unknown param and swallows an exploit error ──
    def test_run_active_skips_unknown_param_and_catches_exploit_error(self, monkeypatch, tmp_path):
        from types import SimpleNamespace

        from scanner.offensive import engage

        # One confirmed finding whose parameter is absent from the injectors (→ skipped),
        # and one whose parameter is present but whose exploit routine raises (→ caught).
        cf_missing = Finding(module="command_injection", title="ci", description="",
                             severity=Severity.CRITICAL, raw={"parameter": "ghost"})
        cf_present = Finding(module="lfi_detect", title="lfi", description="",
                             severity=Severity.CRITICAL, raw={"parameter": "q"})
        fake_mod = SimpleNamespace(run=lambda e: [cf_missing, cf_present])

        monkeypatch.setattr(engage, "_VULN_MODULES", ["x"])
        monkeypatch.setattr(engage.importlib, "import_module", lambda p: fake_mod)
        monkeypatch.setattr(engage, "_loot_dir", lambda e: tmp_path)

        def _boom(inj, loot):
            raise RuntimeError("boom")

        monkeypatch.setitem(engage._EXPLOIT_FN, "lfi", _boom)

        eng = ScanEngine("https://example.com/?q=1", rate_delay=0, exploit=True)
        eng._client = httpx.Client(
            transport=MockTransport({}, default_status=404), follow_redirects=True, verify=False
        )
        findings = engage.run(eng)
        result = next(f for f in findings if f.raw.get("engage_category") == "result")
        assert result.raw["footholds"] == 0  # unknown param skipped + present-param routine raised
        assert result.severity is Severity.INFO

    # ── _chain_command fallbacks (poc, then url → curl, then empty) ───────
    def test_chain_command_prefers_poc_then_url_then_empty(self):
        from scanner.offensive.engage import _chain_command

        f_poc = Finding(module="x", title="t", description="", severity=Severity.HIGH, poc="sqlmap -u x", raw={})
        assert _chain_command(f_poc) == "sqlmap -u x"
        f_url = Finding(module="x", title="t", description="", severity=Severity.HIGH, raw={"url": "https://t/a"})
        assert _chain_command(f_url) == 'curl -sk "https://t/a"'
        f_none = Finding(module="x", title="t", description="", severity=Severity.HIGH, raw={})
        assert _chain_command(f_none) == ""

    # ── render_kill_chain prints a panel when entry/impact steps exist ────
    def test_render_kill_chain_prints_panel(self, capsys):
        from scanner.offensive.engage import render_kill_chain

        findings = [
            Finding(module="sqli_detect", title="SQLi in 'q'", description="", severity=Severity.HIGH,
                    raw={"parameter": "q", "proof_url": "https://t/?q=1'"}),
            Finding(module="engage", title="RCE Confirmed", description="", severity=Severity.CRITICAL,
                    verified=True, raw={"engage_category": "rce", "exploit_cmd": 'curl -sk "https://t/?cmd=id"'}),
        ]
        render_kill_chain(findings)
        out = capsys.readouterr().out
        assert "Exploit Chain" in out and "RCE Confirmed" in out

    # ── render_panel prints the proven-impact table ───────────────────────
    def test_render_panel_prints_footholds(self, capsys):
        from scanner.offensive.engage import render_panel

        findings = [
            Finding(module="engage", title="RCE Confirmed — output captured", description="",
                    severity=Severity.CRITICAL,
                    raw={"engage_category": "rce", "loot_snippet": "uid=0(root)",
                         "evidence_file": "loot/x/rce_q.txt"}),
            Finding(module="engage", title="Engagement Result", description="", severity=Severity.CRITICAL,
                    raw={"engage_category": "result", "footholds": 1}),
        ]
        render_panel(findings)
        out = capsys.readouterr().out
        assert "Active Engagement" in out and "RCE" in out

    def test_render_kill_chain_noop_when_only_recon(self, capsys):
        from scanner.offensive.engage import render_kill_chain

        # engage ran (so the first guard passes) but produced only recon context and a status
        # note — no entry/impact step — so the chain panel stays silent (left to the main report).
        findings = [
            Finding(module="engage", title="Engagement Result", description="", severity=Severity.INFO,
                    raw={"engage_category": "result", "footholds": 0}),
            Finding(module="headers_check", title="Missing header", description="",
                    severity=Severity.INFO, raw={"url": "https://t/"}),
        ]
        render_kill_chain(findings)
        assert capsys.readouterr().out == ""

    def test_render_panel_noop_without_foothold(self, capsys):
        from scanner.offensive.engage import render_panel

        # Only a status note, no proven foothold → silent.
        render_panel([Finding(module="engage", title="Engagement Result", description="",
                              severity=Severity.INFO, raw={"engage_category": "result", "footholds": 0})])
        assert capsys.readouterr().out == ""


class TestExploit:
    def _sqli(self):
        return Finding(
            "sqli_detect",
            "SQLi",
            "",
            Severity.CRITICAL,
            "",
            {
                "url": "http://t/c?id=1",
                "parameter": "id",
                "sqlmap_args": ["-u", "http://t/c?id=1", "-p", "id", "--batch", "--dbs"],
            },
        )

    def test_no_sqli_is_noop(self, monkeypatch):
        from scanner import exploit

        ran = {"n": 0}
        monkeypatch.setattr(exploit.subprocess, "run", lambda *a, **k: ran.__setitem__("n", ran["n"] + 1))
        exploit.offer([_make_finding(Severity.HIGH, module="headers_check")], auto=True)
        assert ran["n"] == 0

    def test_sqlmap_missing_does_not_run(self, monkeypatch):
        from scanner import exploit

        # Force "not found" regardless of whether sqlmap is installed on this machine.
        monkeypatch.setattr(exploit, "_sqlmap_path", lambda: None)
        ran = {"n": 0}
        monkeypatch.setattr(exploit.subprocess, "run", lambda *a, **k: ran.__setitem__("n", 1))
        exploit.offer([self._sqli()], auto=True)
        assert ran["n"] == 0

    def test_auto_runs_sqlmap_with_resolved_path(self, monkeypatch):
        from scanner import exploit

        monkeypatch.setattr(exploit.shutil, "which", lambda name: "C:/tools/sqlmap.exe" if name == "sqlmap" else None)
        captured = {}
        monkeypatch.setattr(exploit.subprocess, "run", lambda args, **k: captured.update(args=args))
        exploit.offer([self._sqli()], auto=True)
        assert captured["args"][0] == "C:/tools/sqlmap.exe"
        assert "--dbs" in captured["args"] and "id" in captured["args"]


class TestExploitCoverage:
    def _sqli(self):
        return Finding("sqli_detect", "SQLi", "", Severity.CRITICAL, "",
                       {"url": "http://t/c?id=1", "parameter": "id",
                        "sqlmap_args": ["-u", "http://t/c?id=1", "-p", "id", "--batch"]})

    def test_sqlmap_path_scripts_fallback(self, monkeypatch, tmp_path):
        from scanner import exploit

        # which() finds nothing → fall back to the interpreter's Scripts/ dir (the Windows pip case).
        monkeypatch.setattr(exploit.shutil, "which", lambda name: None)
        scripts = tmp_path / "Scripts"
        scripts.mkdir()
        (scripts / "sqlmap.exe").write_text("binary")
        monkeypatch.setattr(exploit.sys, "executable", str(tmp_path / "python.exe"))
        assert exploit._sqlmap_path() == str(scripts / "sqlmap.exe")

    def test_sqlmap_path_none_when_nowhere(self, monkeypatch, tmp_path):
        from scanner import exploit

        monkeypatch.setattr(exploit.shutil, "which", lambda name: None)
        monkeypatch.setattr(exploit.sys, "executable", str(tmp_path / "python"))  # no Scripts/ dir
        assert exploit._sqlmap_path() is None

    def test_run_sqlmap_swallows_launch_error(self, monkeypatch):
        from scanner import exploit

        def _boom(*a, **k):
            raise OSError("cannot exec")

        monkeypatch.setattr(exploit.subprocess, "run", _boom)
        exploit._run_sqlmap("sqlmap", ["-u", "http://t/"])  # must print, not raise

    def test_offer_non_interactive_without_auto(self, monkeypatch):
        from scanner import exploit

        monkeypatch.setattr(exploit, "_sqlmap_path", lambda: "/usr/bin/sqlmap")
        monkeypatch.setattr(exploit.sys.stdin, "isatty", lambda: False)
        ran = {"n": 0}
        monkeypatch.setattr(exploit.subprocess, "run", lambda *a, **k: ran.__setitem__("n", ran["n"] + 1))
        exploit.offer([self._sqli()], auto=False)  # no TTY, no --exploit → nothing runs
        assert ran["n"] == 0

    def test_offer_interactive_declined_at_each_prompt(self, monkeypatch):
        from scanner import exploit

        monkeypatch.setattr(exploit, "_sqlmap_path", lambda: "/usr/bin/sqlmap")
        monkeypatch.setattr(exploit.sys.stdin, "isatty", lambda: True)
        runs: list = []
        monkeypatch.setattr(exploit, "_run_sqlmap", lambda s, a: runs.append(a))

        # First prompt "n" → skip entirely (no sqlmap).
        monkeypatch.setattr(exploit.Prompt, "ask", lambda *a, **k: "n")
        exploit.offer([self._sqli()], auto=False)
        assert runs == []

        # Launch "y" but authorisation "n" → still skipped.
        answers = iter(["y", "n"])
        monkeypatch.setattr(exploit.Prompt, "ask", lambda *a, **k: next(answers))
        exploit.offer([self._sqli()], auto=False)
        assert runs == []

    def test_offer_interactive_confirmed_runs_sqlmap(self, monkeypatch):
        from scanner import exploit

        monkeypatch.setattr(exploit, "_sqlmap_path", lambda: "/usr/bin/sqlmap")
        monkeypatch.setattr(exploit.sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr(exploit.Prompt, "ask", lambda *a, **k: "y")  # launch + authorise
        runs: list = []
        monkeypatch.setattr(exploit, "_run_sqlmap", lambda s, a: runs.append((s, a)))
        exploit.offer([self._sqli()], auto=False)
        assert len(runs) == 1 and runs[0][0] == "/usr/bin/sqlmap"


class TestDbSecurity:
    def _engine(self, transport=None, params=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine("http://db.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=params or []))
        eng._client = httpx.Client(transport=transport or _All404(), follow_redirects=True, verify=False)
        return eng

    def test_open_port_3306_mysql_detected(self, monkeypatch):
        from scanner.db import db_security

        monkeypatch.setattr(db_security, "_resolve", lambda h: "203.0.113.5")
        monkeypatch.setattr(db_security, "_is_accept_all", lambda ip, timeout=1.5: False)
        monkeypatch.setattr(
            db_security,
            "_probe_port",
            lambda ip, port, timeout=1.5: (True, "5.7.40-0ubuntu0.18") if port == 3306 else (False, ""),
        )
        monkeypatch.setattr(db_security, "_check_tls", lambda *a: [])

        findings = db_security.run(self._engine())
        mysql = [
            f for f in findings if f.raw.get("engine") == "MySQL/MariaDB" and f.raw.get("db_category") == "open_port"
        ]
        assert mysql and mysql[0].raw["version"] == "5.7.40"

    def test_redis_unauthenticated_is_critical(self, monkeypatch):
        from scanner.db import db_security

        monkeypatch.setattr(db_security, "_resolve", lambda h: "203.0.113.6")
        monkeypatch.setattr(db_security, "_is_accept_all", lambda ip, timeout=1.5: False)
        monkeypatch.setattr(
            db_security, "_probe_port", lambda ip, port, timeout=1.5: (True, "") if port == 6379 else (False, "")
        )
        monkeypatch.setattr(db_security, "_check_tls", lambda *a: [])

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0.5\r\n"
            return b""

        monkeypatch.setattr(db_security, "_tcp_send_recv", fake_tcp)
        findings = db_security.run(self._engine())
        crit = [f for f in findings if f.severity == Severity.CRITICAL and f.raw.get("engine") == "Redis"]
        assert crit and crit[0].raw["db_category"] == "unauth"

    def test_sql_error_is_critical_and_exploitable(self, monkeypatch):
        from scanner.db import db_security
        from scanner.exploit import _sqli_targets

        monkeypatch.setattr(db_security, "_resolve", lambda h: None)  # skip port scan

        class _Err(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="You have an error in your SQL syntax near '1'")

        eng = self._engine(transport=_Err(), params=["http://db.test/p?id=1"])
        findings = db_security.run(eng)
        crit = [f for f in findings if f.severity == Severity.CRITICAL and f.raw.get("db_category") == "sqli"]
        assert crit and crit[0].raw["engine"] == "MySQL"
        # The SQLi must carry a sqlmap command so --exploit can attack it.
        assert crit[0].raw["sqlmap_args"][:2] == ["-u", "http://db.test/p?id=1"]
        assert crit[0] in _sqli_targets(findings)

    def test_accept_all_host_skips_port_scan(self, monkeypatch):
        from scanner.db import db_security

        monkeypatch.setattr(db_security, "_resolve", lambda h: "203.0.113.9")
        monkeypatch.setattr(db_security, "_is_accept_all", lambda ip, timeout=1.5: True)
        # If the scan were not skipped this would mark every port open:
        monkeypatch.setattr(db_security, "_probe_port", lambda ip, port, timeout=1.5: (True, ""))

        findings = db_security.run(self._engine())
        assert not [f for f in findings if f.raw.get("db_category") == "open_port"]
        assert any("answers all ports" in f.title.lower() for f in findings)

    # --- Axis 1: broadened engine coverage ---
    def test_modern_mongodb_op_msg_detected(self, monkeypatch):
        from scanner.db import db_security

        reply = (
            b"\x01" * 16
            + b" databases sizeOnDisk "
            + b"\x02name\x00\x05\x00\x00\x00prod\x00"
            + b"\x02name\x00\x06\x00\x00\x00users\x00"
        )
        monkeypatch.setattr(db_security, "_tcp_send_recv", lambda host, port, payload, timeout=3.0, read=4096: reply)
        m = db_security._check_mongodb("10.0.0.2", 27017)
        assert m and m[0].raw["db_category"] == "unauth" and m[0].raw["databases"] == ["prod", "users"]
        assert m[0].raw.get("evidence") and m[0].raw.get("exploitation")

    def test_clickhouse_unauth_detected(self):
        from scanner.db import db_security

        class _CH(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(
                    200,
                    text="default\nsystem\nshop\n",
                    headers={"x-clickhouse-server-display-name": "ch01", "content-type": "text/plain"},
                )

        ch = db_security._check_clickhouse(self._engine(transport=_CH()), "10.0.0.1", 8123)
        assert ch and ch[0].raw["db_category"] == "unauth" and "ClickHouse" in ch[0].title
        assert ch[0].raw.get("evidence") and ch[0].raw.get("exploitation")

    def test_zookeeper_four_letter_word_unauth(self, monkeypatch):
        from scanner.db import db_security

        monkeypatch.setattr(
            db_security,
            "_tcp_send_recv",
            lambda host, port, payload, timeout=3.0, read=4096: (
                b"Zookeeper version: 3.4.10-39d3a4f\nClients:\n /10.0.0.5:52810"
            ),
        )
        z = db_security._check_zookeeper("10.0.0.3", 2181)
        assert z and z[0].raw["engine"] == "Zookeeper" and z[0].raw.get("evidence")

    # --- Axis 3: version → CVE correlation ---
    def test_cve_correlation_fires_on_vulnerable_version_only(self):
        from scanner.db.db_security import _check_versions, _OpenPort

        vuln = _check_versions("1.2.3.4", [_OpenPort(6379, "Redis", "redis_version:6.0.5", "6.0.5")])
        assert vuln and vuln[0].raw["cve_id"] == "CVE-2022-0543" and vuln[0].raw["db_category"] == "cve"
        patched = _check_versions("1.2.3.4", [_OpenPort(6379, "Redis", "redis_version:7.2.0", "7.2.0")])
        assert not patched

    # --- Axis 3: every actionable finding is evidence-grade + carries a kill-chain ---
    def test_redis_finding_has_evidence_and_exploitation(self, monkeypatch):
        from scanner.db import db_security

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0.5\r\n"
            if b"DBSIZE" in payload:
                return b":42\r\n"
            if b"KEYS" in payload:
                return b"*1\r\nsession:abc\r\n"
            return b""

        monkeypatch.setattr(db_security, "_tcp_send_recv", fake_tcp)
        r = db_security._check_redis("10.0.0.9", 6379)
        assert r and r[0].raw.get("evidence")
        steps = r[0].raw.get("exploitation")
        assert isinstance(steps, list) and any("redis-cli" in s["command"] for s in steps)

    def test_build_playbook_expands_multistep_chain(self):
        from scanner.db.db_security import build_playbook
        from scanner.engine import Finding, Severity

        f = Finding(
            module="db_security",
            title="Redis unauth",
            description="",
            severity=Severity.CRITICAL,
            raw={
                "db_category": "unauth",
                "exploitation": [
                    {"step": 1, "description": "connect", "command": "redis-cli -h h -p 6379"},
                    {"step": 2, "description": "dump", "command": "KEYS *"},
                ],
            },
        )
        plan = build_playbook([f])
        assert plan and len(plan[0]["steps"]) == 2 and plan[0]["command"].startswith("redis-cli")

    def test_connection_string_leak_is_critical_and_redacted(self):
        from scanner.crawler import CrawlResult
        from scanner.db import db_security

        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(
                pages={"http://app.test/main.js": "const uri='mongodb://admin:s3cretPW@10.0.0.5:27017/prod';"}
            )
        )

        findings = db_security._check_connstrings(eng)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["has_credentials"] is True
        assert "***" in findings[0].raw["snippet"] and "s3cretPW" not in findings[0].raw["snippet"]

    def test_graphql_introspection_is_high(self):
        from scanner.db import db_security

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.method == "POST" and request.url.path == "/graphql":
                    return httpx.Response(
                        200,
                        json={
                            "data": {"__schema": {"types": [{"name": "User"}, {"name": "Secret"}, {"name": "__Type"}]}}
                        },
                    )
                return httpx.Response(404)

        eng = ScanEngine("http://api.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = db_security._check_graphql(eng)
        assert findings and findings[0].severity == Severity.HIGH
        assert "User" in findings[0].raw["types"] and "__Type" not in findings[0].raw["types"]

    def test_redis_config_reachable_is_rce(self, monkeypatch):
        from scanner.db import db_security

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0.5\r\n"
            if b"DBSIZE" in payload:
                return b":42\r\n"
            if b"KEYS" in payload:
                return b"*2\r\n$4\r\nuser\r\n$7\r\nsession\r\n"
            if b"CONFIG" in payload:
                return b"*2\r\n$3\r\ndir\r\n$11\r\n/var/lib/db\r\n"
            return b""

        monkeypatch.setattr(db_security, "_tcp_send_recv", fake_tcp)
        findings = db_security._check_redis("203.0.113.6", 6379)
        assert any(f.severity == Severity.CRITICAL and "remote code execution" in f.title.lower() for f in findings)
        unauth = [f for f in findings if "Unauthenticated Redis" in f.title]
        assert unauth and unauth[0].raw["keys_count"] == "42"
        assert "user" in unauth[0].raw["sample_keys"]

    def test_secret_env_file_is_critical_and_redacted(self):
        from scanner.db import db_security

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/.env":
                    return httpx.Response(
                        200,
                        text="APP_ENV=prod\nDB_HOST=10.0.0.5\nDB_PASSWORD=SuperS3cret\n",
                        headers={"content-type": "text/plain"},
                    )
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://app.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = db_security._check_secret_files(eng, catch_all=False)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["db_category"] == "creds_leak"
        assert "SuperS3cret" not in findings[0].raw["secret_match"]
        assert "***" in findings[0].raw["secret_match"]

    def test_secret_file_html_page_is_ignored(self):
        from scanner.db import db_security

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                # SPA returns 200 HTML for everything, including /.env — must NOT flag.
                return httpx.Response(
                    200, text="<!doctype html><html>app</html>", headers={"content-type": "text/html"}
                )

        eng = ScanEngine("http://spa.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert db_security._check_secret_files(eng, catch_all=False) == []

    def test_playbook_and_loot_built_from_findings(self):
        from scanner.db import db_security as d

        findings = [
            d._f(
                "SQL Injection (error-based): id (MySQL)",
                "x",
                Severity.CRITICAL,
                "r",
                "sqli",
                sqlmap='sqlmap -u "http://t/p?id=1" -p id --batch --dbs',
                parameter="id",
            ),
            d._f(
                "Unauthenticated Redis Access: h:6379",
                "x",
                Severity.CRITICAL,
                "r",
                "unauth",
                exploit_cmd="redis-cli -h h -p 6379",
                sample_keys=["user", "token"],
                keys_count="9",
            ),
            d._f("Database Port Open: 3306/tcp", "x", Severity.LOW, "r", "open_port"),  # no command
        ]
        plan = d.build_playbook(findings)
        assert len(plan) == 2 and plan[0]["severity"] == "critical"
        assert any("sqlmap" in s["command"] for s in plan)
        loot = d.collect_loot(findings)
        assert any("Redis keys" in item for item in loot)

    # --- Offensive red-team layer -------------------------------------------------

    def test_attack_tag_attached_to_finding(self):
        from scanner.db import db_security as d

        f = d._f("Unauthenticated Redis", "x", Severity.CRITICAL, "r", "unauth", host="h", port=6379)
        assert f.raw.get("attack", "").startswith("T1190")

    def test_header_sqli_via_user_agent(self):
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                ua = request.headers.get("user-agent", "")
                if "'" in ua:
                    return httpx.Response(200, text="You have an error in your SQL syntax near ''")
                return httpx.Response(200, text="<html>ok</html>")

        eng = ScanEngine("http://hdr.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = d._check_injection_headers(eng, safe=False)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["parameter"] == "User-Agent"
        # Safe mode skips header injection entirely.
        assert d._check_injection_headers(eng, safe=True) == []

    def test_header_sqli_negative(self):
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html>nothing reflected</html>")

        eng = ScanEngine("http://hdr.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert d._check_injection_headers(eng, safe=False) == []

    def test_nosql_authbypass_on_login_form(self):
        from scanner.crawler import CrawlResult, Form
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if b'"$ne"' in request.content:
                    return httpx.Response(
                        200, text="<html>welcome admin</html>", headers={"set-cookie": "session=abc123; Path=/"}
                    )
                return httpx.Response(200, text="<html>invalid login</html>")

        form = Form(
            action="http://app.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://app.test/login",
        )
        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = d._check_nosql_authbypass(eng, safe=False)
        assert findings and findings[0].raw["db_category"] == "authbypass"
        assert findings[0].severity == Severity.CRITICAL

    def test_cloud_db_firebase_open(self):
        from scanner.crawler import CrawlResult
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.host == "myproj.firebaseio.com":
                    return httpx.Response(200, text='{"users":{"1":{"email":"a@b.c"}}}')
                return httpx.Response(404)

        eng = ScanEngine("http://site.test", rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(
                pages={"http://site.test/app.js": "var c={databaseURL:'https://myproj.firebaseio.com'}"}
            )
        )
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = d._check_cloud_db(eng)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["project"] == "myproj" and findings[0].raw["db_category"] == "cloud_db"

    def test_cloud_db_firebase_locked_is_silent(self):
        from scanner.crawler import CrawlResult
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.host == "locked.firebaseio.com":
                    return httpx.Response(401, text='{"error":"Permission denied"}')
                return httpx.Response(404)

        eng = ScanEngine("http://site.test", rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(pages={"http://site.test/x.js": "databaseURL:'https://locked.firebaseio.com'"})
        )
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert d._check_cloud_db(eng) == []

    def test_credential_reuse_success_is_critical(self, monkeypatch):
        from scanner.db import db_security as d

        monkeypatch.setattr(d, "_harvest_credentials", lambda eng: [("mysql", "root", "leakedpw", "10.0.0.9", 3306)])
        monkeypatch.setattr(d, "_try_db_login", lambda *a: True)
        findings = d._exploit_cred_reuse(self._engine())
        assert findings and findings[0].raw["db_category"] == "cred_reuse"
        assert "leakedpw" not in findings[0].description  # password masked

    def test_active_extraction_gated_by_exploit(self, monkeypatch, tmp_path):
        from scanner.db import db_security as d

        monkeypatch.setattr(d, "_resolve", lambda h: "203.0.113.7")
        monkeypatch.setattr(d, "_is_accept_all", lambda ip, timeout=1.5: False)
        monkeypatch.setattr(d, "_probe_port", lambda ip, port, timeout=1.5: (True, "") if port == 6379 else (False, ""))
        monkeypatch.setattr(d, "_check_tls", lambda *a: [])
        monkeypatch.setattr(d, "_loot_dir", lambda eng: tmp_path)

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0\r\n"
            if b"DBSIZE" in payload:
                return b":3\r\n"
            if b"KEYS" in payload:
                return b"*1\r\n$4\r\nuser\r\n"
            if b"TYPE" in payload:
                return b"+string\r\n"
            if b"GET" in payload:
                return b"$5\r\nadmin\r\n"
            return b""

        monkeypatch.setattr(d, "_tcp_send_recv", fake_tcp)

        passive = self._engine()
        passive.exploit = False
        assert not [x for x in d.run(passive) if x.raw.get("db_category") == "extraction"]

        offensive = self._engine()
        offensive.exploit = True
        ext = [x for x in d.run(offensive) if x.raw.get("db_category") == "extraction"]
        assert ext and ext[0].raw.get("evidence_file")
        assert (tmp_path / "redis_203.0.113.7_6379.txt").exists()

    def test_nosql_not_flagged_on_sql_param(self):
        # A SQL-injectable param must NOT be double-reported as NoSQL (false positive).
        from scanner.db import db_security as d

        base_url = "http://t.test"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("id", [""])[0]
                if val != "1":  # operator payload breaks the SQL query → SQL error
                    return httpx.Response(200, text="You have an error in your SQL syntax near '{'")
                return httpx.Response(200, text="<html>row 1</html>")

        eng = ScanEngine(base_url, rate_delay=0)
        from scanner.crawler import CrawlResult

        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert d._check_nosql(eng, safe=False) == []

    def test_nosql_authbypass_skips_aspnet_viewstate(self):
        # ASP.NET WebForms (MSSQL stack) must be skipped — a Mongo bypass is impossible there.
        from scanner.crawler import CrawlResult, Form
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # Even if it 'looked' successful, the ViewState skip must prevent a finding.
                return httpx.Response(200, text="<html>welcome</html>", headers={"set-cookie": "ASP.NET_SessionId=xyz"})

        form = Form(
            action="http://aspnet.test/login.aspx",
            method="post",
            fields={"__VIEWSTATE": "abc", "txtUser": "x", "txtPassword": "y"},
            source_url="http://aspnet.test/login.aspx",
        )
        eng = ScanEngine("http://aspnet.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert d._check_nosql_authbypass(eng, safe=False) == []

    def test_nosql_authbypass_no_failuretransition_is_silent(self):
        # Both baseline and attempt render the same login page → no bypass, no finding.
        from scanner.crawler import CrawlResult, Form
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(
                    200, text="<html><form>Please log in</form></html>", headers={"set-cookie": "session=new"}
                )

        form = Form(
            action="http://app.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://app.test/login",
        )
        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert d._check_nosql_authbypass(eng, safe=False) == []


class TestExpandedSkillMatching:
    """The 754-skill library: smarter offensive matching, curated blue-team remediation, and the
    Skills Library page — all additive and precise."""

    @pytest.fixture(autouse=True)
    def _fresh_caches(self):
        from scanner.intel import skills_kb

        caches = (
            skills_kb.find_skills_repo,
            skills_kb._load_index,
            skills_kb._skill_detail,
            skills_kb._load_bundle,
            skills_kb._skill_meta,
        )
        for fn in caches:
            fn.cache_clear()
        yield
        for fn in caches:
            fn.cache_clear()

    def test_finding_has_remediation_refs_default(self):
        f = Finding(module="x", title="t", description="", severity=Severity.LOW)
        assert f.remediation_refs == []

    def test_curated_offensive_map_still_authoritative(self):
        from scanner.intel import skills_kb

        f = Finding(module="sqli_detect", title="SQL Injection: id", description="", severity=Severity.CRITICAL)
        skills_kb.enrich([f])
        assert [s["name"] for s in f.skill_refs][:1] == ["exploiting-sql-injection-vulnerabilities"]

    def test_offensive_fallback_is_offensive_only(self):
        """A module absent from the curated map still gets an offensive playbook (never blue-team)."""
        import config
        from scanner.intel import skills_kb

        assert "sensitive_files" not in config.MODULE_SKILL_MAP
        f = Finding(module="sensitive_files", title=".env file exposed", description="", severity=Severity.CRITICAL)
        skills_kb.enrich([f])
        names = [s["name"] for s in f.skill_refs]
        assert names, "the scorer should attach a relevant offensive playbook"
        assert all(n.startswith(skills_kb._OFFENSIVE_PREFIXES) for n in names)

    def test_broad_technique_alone_never_matches(self):
        """A shared but broad ATT&CK technique with zero lexical overlap must not attach noise."""
        from scanner.intel import skills_kb

        f = Finding(module="zz_unknown", title="Xyzzy plugh quux", description="", severity=Severity.MEDIUM)
        f.mitre = ["T1190"]  # shared by many skills; lexically irrelevant title
        assert skills_kb.match_skills(f) == []

    def test_module_keyword_beats_incidental_token(self):
        """Offline (no ATT&CK data), the module keyword is the authoritative lexical signal: it wins
        over an incidental title token so the fallback stays precise."""
        from scanner.intel import skills_kb

        f = Finding(module="sensitive_files", title=".env file exposed", description="", severity=Severity.CRITICAL)
        f.mitre = []  # force the offline, technique-less path
        names = [s["name"] for s in skills_kb.match_skills(f)]
        assert names, "a module-keyword match should attach a playbook even with no ATT&CK data"
        # The top match reflects the vuln class, not the incidental 'file' token (→ file-carving).
        assert "sensitive" in names[0]
        assert not any("carving" in n for n in names)

    def test_curated_remediation_is_blue_team(self):
        from scanner.intel import skills_kb

        f = Finding(module="sqli_detect", title="SQL Injection: id", description="", severity=Severity.CRITICAL)
        skills_kb.enrich([f])
        names = [s["name"] for s in f.remediation_refs]
        assert "implementing-web-application-logging-with-modsecurity" in names
        assert all(not n.startswith(skills_kb._OFFENSIVE_PREFIXES) for n in names)

    def test_remediation_never_duplicates_offensive(self):
        from scanner.intel import skills_kb

        f = Finding(module="cloud_buckets", title="Open S3 bucket readable", description="", severity=Severity.HIGH)
        skills_kb.enrich([f])
        off = {s["name"] for s in f.skill_refs}
        rem = {s["name"] for s in f.remediation_refs}
        assert off.isdisjoint(rem)

    def test_info_finding_gets_no_remediation(self):
        from scanner.intel import skills_kb

        f = Finding(module="ssl_check", title="TLS configuration", description="", severity=Severity.INFO)
        assert skills_kb.match_remediation(f) == []

    def test_all_skills_accessor(self):
        from scanner.intel.skills_kb import all_skills

        sk = all_skills()
        assert len(sk) >= 100
        keys = {"name", "description", "subdomain", "tags", "mitre", "offensive", "href"}
        assert keys <= set(sk[0])

    def test_skills_library_page_builds(self):
        from scanner.intel.skills_library import _build_html

        html = _build_html()
        assert html.count('class="skill"') >= 100  # one card per skill
        assert 'id="q"' in html  # searchable
        assert "intent off" in html and "intent def" in html  # red/blue markers
        assert "chip atk" in html  # ATT&CK chips
        assert "<section" in html  # grouped by subdomain

    def test_bundle_has_subdomain_and_scale(self):
        import json
        from pathlib import Path

        p = Path(__file__).resolve().parent.parent / "scanner" / "intel" / "playbooks.json"
        bundle = json.loads(p.read_text(encoding="utf-8"))
        assert len(bundle) >= 700
        assert all("subdomain" in s and "offensive" in s for s in bundle)


class TestRedTeamArsenal:
    def test_tool_data_integrity(self):
        from scanner.arsenal.arsenal_data import CATEGORIES
        from scanner.arsenal.redteam_arsenal import _tool_url

        assert len(CATEGORIES) >= 18
        total = linked = nolink = 0
        for c in CATEGORIES:
            assert c["icon"] and c["name"] and c["attack"] and c["tools"]
            for name, desc, url, star in c["tools"]:
                total += 1
                assert name and desc and isinstance(star, bool)
                resolved = _tool_url(url)
                if url is None:
                    nolink += 1
                    assert resolved == ""  # no link is ever invented
                else:
                    linked += 1
                    assert resolved.startswith(("http://", "https://"))  # a real project link
        assert total >= 150
        # Almost every tool now carries a real link; only built-ins/bundles have none.
        assert nolink <= 12 and linked >= total - 12

    def test_html_page_generation(self, tmp_path):
        from pathlib import Path

        from scanner.arsenal.redteam_arsenal import generate_arsenal

        out = generate_arsenal(output_path=str(tmp_path))
        assert out and out.endswith("hades_redteam_arsenal.html")
        page = Path(out).read_text(encoding="utf-8")
        for needle in (
            "RED",
            "Active Directory",
            "Sqlmap",
            "BloodHound",
            "github.com/projectdiscovery/nuclei",
            'id="q"',
            "★",
        ):
            assert needle in page, f"missing in arsenal page: {needle}"

    def test_open_arsenal_does_not_open_browser(self, monkeypatch):
        import scanner.arsenal.redteam_arsenal as arsenal

        called = {"open": False}
        monkeypatch.setattr(arsenal.webbrowser, "open", lambda *a, **k: called.__setitem__("open", True))
        path = arsenal.open_arsenal(open_browser=False)
        assert path and not called["open"]

    def test_arsenal_flag_registered(self):
        import main

        assert main.build_parser().parse_args(["--arsenal"]).arsenal is True


class TestCpeParser:
    def _doc(self):
        return {"products": [
            {"cpe": {
                "cpeName": "cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*",
                "titles": [{"lang": "fr", "title": "Widget FR"}, {"lang": "en", "title": "Acme Widget"}],
                "deprecated": False,
            }},
            {"cpe": {
                "cpeName": "cpe:2.3:a:acme:gadget:2.0:*:*:*:*:*:*:*",
                "titles": [], "deprecated": True,
            }},
            {"cpe": {"cpeName": ""}},          # no URI → skipped
            {"cpe": {"cpeName": "cpe:2.3:a"}},  # short URI → empty vendor/product/version
        ]}

    def test_parse_rows(self):
        from scanner.cve.cpe_parser import parse

        rows = parse(self._doc())
        assert len(rows) == 3  # the empty-URI item is skipped
        first = rows[0]
        assert first["vendor"] == "acme" and first["product"] == "widget" and first["version"] == "1.2.3"
        assert first["title"] == "Acme Widget" and first["deprecated"] == 0
        assert rows[1]["title"] == "" and rows[1]["deprecated"] == 1
        # a too-short URI leaves the split fields empty, not an IndexError
        assert rows[2]["vendor"] == "" and rows[2]["product"] == "" and rows[2]["version"] == ""

    def test_parse_empty(self):
        from scanner.cve.cpe_parser import parse

        assert parse({}) == []

    def test_ingest_upsert(self, tmp_path):
        from scanner.cve import cpe_parser
        from scanner.cve.db import get_conn

        conn = get_conn(tmp_path / "v.sqlite")
        assert cpe_parser.ingest(conn, self._doc()) == 3
        row = conn.execute(
            "SELECT vendor, product, deprecated FROM cpe_dictionary "
            "WHERE cpe_uri='cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*'").fetchone()
        assert row["vendor"] == "acme" and row["product"] == "widget" and row["deprecated"] == 0
        # Re-ingesting with a changed value updates the existing row (ON CONFLICT upsert).
        doc = self._doc()
        doc["products"][0]["cpe"]["deprecated"] = True
        cpe_parser.ingest(conn, doc)
        again = conn.execute(
            "SELECT deprecated FROM cpe_dictionary "
            "WHERE cpe_uri='cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*'").fetchone()
        assert again["deprecated"] == 1
        assert conn.execute("SELECT COUNT(*) c FROM cpe_dictionary").fetchone()["c"] == 3
        conn.close()


class TestCvelistParser:
    def _record(self):
        return {
            "cveMetadata": {"cveId": "CVE-2024-12345", "datePublished": "2024-06-01T00:00:00",
                            "dateUpdated": "2024-06-02T00:00:00"},
            "containers": {"cna": {
                "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en-US", "value": "A flaw."}],
                "metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": "AV:N/...",
                                          "baseSeverity": "CRITICAL"}}],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
                "references": [{"url": "https://x/1"}, {"note": "no url"}, {"url": "https://x/2"}],
            }},
        }

    def test_parse_full_record(self):
        from scanner.cve.cvelist_parser import parse_record

        row = parse_record(self._record())
        assert row["cve_id"] == "CVE-2024-12345" and row["source"] == "cvelistv5"
        assert row["description"] == "A flaw." and row["cvss_score"] == 9.8
        assert row["severity"] == "critical" and row["cwe"] == "CWE-79"
        assert row["references"] == ["https://x/1", "https://x/2"]
        assert row["published"] == "2024-06-01T00:00:00"

    def test_missing_cve_id_returns_none(self):
        from scanner.cve.cvelist_parser import parse_record

        assert parse_record({"cveMetadata": {}}) is None

    def test_sparse_record_defaults(self):
        from scanner.cve.cvelist_parser import parse_record

        row = parse_record({"cveMetadata": {"cveId": "CVE-2024-1"}, "containers": {"cna": {}}})
        assert row["cve_id"] == "CVE-2024-1"
        assert row["description"] == "" and row["cvss_score"] is None
        assert row["cwe"] == "" and row["severity"] == "" and row["references"] == []

    def test_v4_and_v30_metric_fallbacks(self):
        from scanner.cve.cvelist_parser import parse_record

        rec = self._record()
        rec["containers"]["cna"]["metrics"] = [{"cvssV4_0": {"baseScore": 7.1, "baseSeverity": "High"}}]
        assert parse_record(rec)["cvss_score"] == 7.1 and parse_record(rec)["severity"] == "high"
