"""Offline unit tests for scanner.js_sinks — pure static source→sink analysis, no engine, no network."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.js_sinks import (  # noqa: E402
    find_dom_xss_sinks,
    find_open_redirect_sinks,
    find_sensitive_storage_writes,
    find_unsafe_message_handlers,
)


def _storage(code):
    return [(w.store, w.key) for w in find_sensitive_storage_writes(code)]


def _redirect(code):
    return [(s.sink, s.source) for s in find_open_redirect_sinks(code)]


def _handlers(code):
    return [(h.registration, h.param) for h in find_unsafe_message_handlers(code)]


def _xss(code):
    return [(s.sink, s.source) for s in find_dom_xss_sinks(code)]


class TestOpenRedirect:
    def test_location_assign_from_hash(self):
        assert _redirect("location.assign(location.hash.slice(1))") == [("location.assign", "location.hash")]

    def test_location_replace_from_search(self):
        assert _redirect("window.location.replace(location.search)") == [("location.replace", "location.search")]

    def test_href_assignment_from_urlsearchparams(self):
        code = 'window.location.href = new URLSearchParams(location.search).get("next")'
        assert _redirect(code) == [("location.href=", "URLSearchParams")]

    def test_bare_location_assignment(self):
        assert _redirect("location = location.hash") == [("location=", "location.hash")]

    def test_window_open_from_referrer(self):
        assert _redirect("window.open(document.referrer)") == [("window.open", "document.referrer")]

    def test_one_variable_hop(self):
        # var u = <source>; … location.href = u;  — resolved one hop back.
        assert _redirect("var u = location.search; f(); location.href = u;") == \
            [("location.href=", "location.search")]

    def test_unwrapped_decode_and_slice(self):
        code = "const u = location.hash; window.location.assign(decodeURIComponent(u).slice(1))"
        assert _redirect(code) == [("location.assign", "location.hash")]

    def test_window_name_source(self):
        assert _redirect("location.href = window.name") == [("location.href=", "window.name")]

    # --- low-FP: these must NOT flag ---

    def test_static_target_not_flagged(self):
        assert _redirect('location.href = "/dashboard"') == []

    def test_startswith_guard_suppresses(self):
        assert _redirect('var u=location.hash; if(u.startsWith("/")) location.href=u;') == []

    def test_origin_check_suppresses(self):
        code = 'var u=location.hash; if(new URL(u).origin===location.origin){location.href=u;}'
        assert _redirect(code) == []

    def test_allowlist_includes_suppresses(self):
        code = 'var u=location.search; if(ALLOW.includes(u)) window.location.assign(u);'
        assert _redirect(code) == []

    def test_non_window_location_property_not_flagged(self):
        # A custom object's .location (e.g. a router) is not window navigation.
        assert _redirect("router.location = location.hash") == []

    def test_unknown_variable_not_a_source(self):
        # params is not a recognised URL source, so no taint is asserted.
        assert _redirect('var u = params.get("r"); location.href = u;') == []

    def test_dedup_identical_sinks(self):
        code = "location.href=location.hash;location.href=location.hash;"
        assert len(find_open_redirect_sinks(code)) == 1


class TestMessageHandlers:
    def test_inline_function_uses_data_without_origin(self):
        assert _handlers('window.addEventListener("message", function(e){ apply(e.data); })') == \
            [("addEventListener", "e")]

    def test_arrow_handler(self):
        assert _handlers('addEventListener("message", e => run(e.data))') == [("addEventListener", "e")]

    def test_destructured_data_only(self):
        assert _handlers('addEventListener("message", ({data}) => render(data))') == \
            [("addEventListener", "{data}")]

    def test_onmessage_assignment(self):
        assert _handlers('window.onmessage = function(ev){ exec(ev.data); }') == [("onmessage", "ev")]

    def test_named_handler_resolved(self):
        code = 'function onMsg(e){ apply(e.data); } window.addEventListener("message", onMsg)'
        assert _handlers(code) == [("addEventListener", "e")]

    def test_bracket_data_access(self):
        assert _handlers('addEventListener("message", function(e){ go(e["data"].url); })') == \
            [("addEventListener", "e")]

    # --- low-FP: these must NOT flag ---

    def test_origin_check_suppresses(self):
        code = 'window.addEventListener("message", function(e){ if(e.origin!=="https://x")return; apply(e.data); })'
        assert _handlers(code) == []

    def test_destructured_origin_present(self):
        code = 'addEventListener("message", ({data, origin}) => { if(origin!==o)return; render(data); })'
        assert _handlers(code) == []

    def test_named_handler_with_origin_check(self):
        code = 'const onMsg = e => { if(e.origin===T) apply(e.data); }; addEventListener("message", onMsg)'
        assert _handlers(code) == []

    def test_handler_that_ignores_data_not_flagged(self):
        assert _handlers('addEventListener("message", function(e){ count++; })') == []

    def test_unresolvable_named_handler_skipped(self):
        # The handler is a reference to something defined elsewhere (not in this source) → no guess.
        assert _handlers('addEventListener("message", this.handlers.msg)') == []

    def test_non_message_listener_ignored(self):
        assert _handlers('el.addEventListener("click", function(e){ use(e.data); })') == []

    def test_dedup_identical_handlers(self):
        code = 'addEventListener("message", function(e){use(e.data)});' * 2
        assert len(find_unsafe_message_handlers(code)) == 1


class TestDomXss:
    def test_innerhtml_from_hash(self):
        assert _xss("el.innerHTML = location.hash") == [("innerHTML=", "location.hash")]

    def test_outerhtml_one_hop(self):
        assert _xss("var h = location.search; node.outerHTML = h;") == [("outerHTML=", "location.search")]

    def test_insert_adjacent_html_uses_second_arg(self):
        assert _xss('e.insertAdjacentHTML("beforeend", location.hash)') == \
            [("insertAdjacentHTML", "location.hash")]

    def test_document_write(self):
        assert _xss("document.write(document.referrer)") == [("document.write", "document.referrer")]

    def test_jquery_html(self):
        assert _xss('$("#x").html(decodeURIComponent(location.hash))') == [(".html()", "location.hash")]

    # --- low-FP ---

    def test_dompurify_sanitizer_suppresses(self):
        assert _xss("el.innerHTML = DOMPurify.sanitize(location.hash)") == []

    def test_textcontent_safe_sink_not_matched(self):
        assert _xss("el.textContent = location.hash") == []

    def test_jquery_html_getter_not_flagged(self):
        assert _xss('var v = $("#x").html()') == []

    def test_static_markup_not_flagged(self):
        assert _xss('el.innerHTML = "<b>hello</b>"') == []

    def test_unknown_variable_not_tainted(self):
        assert _xss("el.innerHTML = data") == []

    def test_append_assignment_is_not_a_false_equality(self):
        # innerHTML comparison (==) must not be read as an assignment sink.
        assert _xss("if (el.innerHTML == location.hash) {}") == []

    def test_dedup_identical_sinks(self):
        code = "x.innerHTML=location.hash;x.innerHTML=location.hash;"
        assert len(find_dom_xss_sinks(code)) == 1


class TestSensitiveStorage:
    def test_setitem_token(self):
        assert _storage('localStorage.setItem("access_token", t)') == [("localStorage", "access_token")]

    def test_index_jwt(self):
        assert _storage('sessionStorage["jwt"] = v') == [("sessionStorage", "jwt")]

    def test_property_auth_token(self):
        assert _storage("localStorage.authToken = x") == [("localStorage", "authToken")]

    def test_apikey(self):
        assert _storage('localStorage.setItem("apiKey", k)') == [("localStorage", "apiKey")]

    # --- low-FP ---

    def test_ui_preference_not_flagged(self):
        assert _storage('localStorage.setItem("theme", "dark")') == []

    def test_getitem_read_not_flagged(self):
        assert _storage('var t = localStorage.getItem("token")') == []

    def test_dedup(self):
        assert len(find_sensitive_storage_writes(
            'localStorage.setItem("token",a);localStorage.token=b')) == 1
