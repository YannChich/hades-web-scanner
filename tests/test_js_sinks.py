"""Offline unit tests for scanner.js_sinks — pure static source→sink analysis, no engine, no network."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.js_sinks import (  # noqa: E402
    find_code_injection_sinks,
    find_document_domain_writes,
    find_dom_xss_sinks,
    find_framework_html_sinks,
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


def _code(code):
    return [(s.sink, s.source) for s in find_code_injection_sinks(code)]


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

    # --- history.pushState / replaceState (the URL is the 3rd argument) ---

    def test_history_pushstate_tainted_third_arg(self):
        code = 'var u = location.hash.slice(1); history.pushState({}, "", u);'
        assert _redirect(code) == [("history.pushState", "location.hash")]

    def test_history_replacestate_tainted(self):
        assert _redirect('history.replaceState(null, "", location.search)') == \
            [("history.replaceState", "location.search")]

    def test_window_history_pushstate_prefix(self):
        assert _redirect('window.history.pushState(s, "", document.referrer)') == \
            [("history.pushState", "document.referrer")]

    # --- dynamically-set anchor href / formAction ---

    def test_anchor_href_assignment_tainted(self):
        assert _redirect("a.href = location.hash.slice(1)") == [("anchor.href=", "location.hash")]

    def test_anchor_formaction_tainted(self):
        code = 'btn.formAction = new URLSearchParams(location.search).get("next")'
        assert _redirect(code) == [("anchor.formAction=", "URLSearchParams")]

    def test_anchor_lowercase_formaction_normalised(self):
        assert _redirect("el.formaction = document.referrer") == [("anchor.formAction=", "document.referrer")]

    def test_anchor_one_variable_hop(self):
        assert _redirect("var u = window.name; g(); link.href = u;") == [("anchor.href=", "window.name")]

    def test_bare_location_href_not_double_reported_as_anchor(self):
        # location.href= is claimed by the location sink, never also reported as a generic anchor href.
        assert _redirect("location.href = location.hash") == [("location.href=", "location.hash")]

    # --- low-FP: these must NOT flag ---

    def test_pushstate_static_url_not_flagged(self):
        assert _redirect('history.pushState({}, "", "/home")') == []

    def test_pushstate_guarded_suppresses(self):
        code = 'var u=location.hash; if(u.startsWith("/")) history.pushState({}, "", u);'
        assert _redirect(code) == []

    def test_anchor_href_static_not_flagged(self):
        assert _redirect('a.href = "/static/page"') == []

    def test_anchor_href_guarded_suppresses(self):
        code = 'var u=location.hash; if(u.startsWith("/")) a.href = u;'
        assert _redirect(code) == []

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

    def test_jquery_append_from_hash(self):
        assert _xss('$("#x").append(location.hash)') == [(".append()", "location.hash")]

    def test_jquery_prepend_one_hop(self):
        assert _xss("var h = location.search; $el.prepend(h)") == [(".prepend()", "location.search")]

    def test_jquery_replacewith_referrer(self):
        assert _xss('$("#x").replaceWith(document.referrer)') == [(".replaceWith()", "document.referrer")]

    def test_jquery_insertion_through_chain(self):
        assert _xss('$("#x").find(".y").after(location.hash)') == [(".after()", "location.hash")]

    def test_jquery_before_from_window_name(self):
        assert _xss('jQuery("#x").before(window.name)') == [(".before()", "window.name")]

    # --- low-FP ---

    def test_native_append_text_not_flagged(self):
        # Element.append(string) inserts text, not HTML — only the jQuery variant parses HTML.
        assert _xss("el.append(location.hash)") == []

    def test_jquery_append_sanitizer_suppresses(self):
        assert _xss('$("#x").append(DOMPurify.sanitize(location.hash))') == []

    def test_jquery_append_static_not_flagged(self):
        assert _xss('$("#x").append("<b>hi</b>")') == []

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


class TestCodeInjection:
    def test_eval_from_hash(self):
        assert _code("eval(location.hash)") == [("eval", "location.hash")]

    def test_eval_one_hop(self):
        assert _code("var code = location.search; eval(code)") == [("eval", "location.search")]

    def test_new_function_from_hash(self):
        assert _code("new Function(location.hash)") == [("new Function", "location.hash")]

    def test_new_function_body_is_last_arg(self):
        assert _code('new Function("a", "b", document.referrer)') == [("new Function", "document.referrer")]

    def test_settimeout_string_one_hop(self):
        assert _code("var s = location.hash; setTimeout(s, 100)") == [("setTimeout", "location.hash")]

    def test_settimeout_string_concat(self):
        assert _code('setTimeout("x=" + location.hash, 50)') == [("setTimeout", "location.hash")]

    def test_setinterval_string(self):
        assert _code("setInterval(location.search, 1000)") == [("setInterval", "location.search")]

    def test_window_eval_prefix(self):
        assert _code("window.eval(location.hash)") == [("eval", "location.hash")]

    # --- low-FP ---

    def test_settimeout_function_reference_not_flagged(self):
        assert _code("setTimeout(fn, 100)") == []

    def test_settimeout_arrow_callback_not_flagged(self):
        # An arrow callback that touches a source is still a real callback, not a string of code.
        assert _code("setTimeout(() => go(location.hash), 100)") == []

    def test_settimeout_function_expression_not_flagged(self):
        assert _code("setTimeout(function(){ go(location.hash); }, 100)") == []

    def test_eval_static_string_not_flagged(self):
        assert _code('eval("1 + 1")') == []

    def test_eval_unknown_variable_not_flagged(self):
        assert _code("eval(data)") == []

    def test_allowlist_guard_suppresses(self):
        assert _code("if (isValid(location.hash)) eval(location.hash)") == []

    def test_method_eval_not_flagged(self):
        # A member access like obj.eval(x) is not the global eval.
        assert _code("obj.eval(location.hash)") == []

    def test_dedup_identical_sinks(self):
        code = "eval(location.hash);eval(location.hash);"
        assert len(find_code_injection_sinks(code)) == 1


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


def _domain(code):
    return [w.value for w in find_document_domain_writes(code)]


class TestDocumentDomain:
    def test_explicit_write_flagged(self):
        assert _domain('document.domain = "example.com"') == ['"example.com"']

    def test_write_from_variable_flagged(self):
        assert _domain("document.domain = parentDomain;") == ["parentDomain"]

    def test_comparison_not_flagged(self):
        assert _domain('if (document.domain === "a.com") {}') == []

    def test_read_not_flagged(self):
        assert _domain("var d = document.domain;") == []

    def test_dedup_identical_writes(self):
        assert len(find_document_domain_writes('document.domain="x";document.domain="x";')) == 1


def _fw(code):
    return [(s.framework, s.sink, s.source, s.bypass) for s in find_framework_html_sinks(code)]


class TestFrameworkHtmlSink:
    # --- Vue v-html (never auto-sanitised) ---
    def test_vue_vhtml_from_route_query(self):
        assert _fw('<div v-html="$route.query.msg"></div>') == [("Vue", "v-html", "$route.query", False)]

    def test_vue_vhtml_from_location_hash(self):
        assert _fw('<div v-html="location.hash"></div>') == [("Vue", "v-html", "location.hash", False)]

    def test_vue_vhtml_from_window_name(self):
        assert _fw('<div v-html="window.name"></div>') == [("Vue", "v-html", "window.name", False)]

    def test_vue_vhtml_single_quoted(self):
        assert _fw("<div v-html='document.referrer'></div>") == \
            [("Vue", "v-html", "document.referrer", False)]

    # --- Angular [innerHTML] / bind-innerHTML ---
    def test_angular_innerhtml_from_location(self):
        assert _fw('<p [innerHTML]="location.search"></p>') == [("Angular", "[innerHTML]", "location.search", False)]

    def test_angular_bind_innerhtml_with_bypass(self):
        # bypassSecurityTrustHtml disables Angular's built-in sanitiser → bypass flag set.
        assert _fw('<p bind-innerHTML="san.bypassSecurityTrustHtml(location.search)"></p>') == \
            [("Angular", "[innerHTML]", "location.search", True)]

    def test_angular_innerhtml_whitespace_in_brackets(self):
        assert _fw('<p [ innerHTML ]="location.href"></p>') == [("Angular", "[innerHTML]", "location.href", False)]

    def test_angular_innerhtml_from_router_queryparammap(self):
        assert _fw('<div [innerHTML]="route.snapshot.queryParamMap.get(1)"></div>') == \
            [("Angular", "[innerHTML]", "route.queryParamMap", False)]

    def test_angular_bypass_not_suppressed_by_domsanitizer_name(self):
        # "DomSanitizer" contains "Sanitiz" but bypassSecurityTrust is NOT a sanitiser — must still flag.
        code = '<p [innerHTML]="this.sanitizer.bypassSecurityTrustHtml(route.queryParams.q)"></p>'
        assert _fw(code) == [("Angular", "[innerHTML]", "route.queryParams", True)]

    # --- low-FP: no explicit tainted source ---
    def test_component_field_not_flagged(self):
        assert _fw('<div v-html="userBio"></div>') == []

    def test_angular_static_field_not_flagged(self):
        assert _fw('<p [innerHTML]="article.body"></p>') == []

    # --- low-FP: visible sanitiser suppresses ---
    def test_dompurify_suppresses(self):
        assert _fw('<div v-html="DOMPurify.sanitize(location.hash)"></div>') == []

    def test_angular_sanitize_call_suppresses(self):
        assert _fw('<p [innerHTML]="sanitizer.sanitize(1, location.hash)"></p>') == []

    def test_vue_pipe_sanitize_suppresses(self):
        assert _fw('<div v-html="location.hash | sanitize"></div>') == []

    # --- plain text binding is not a raw-HTML sink ---
    def test_text_interpolation_not_flagged(self):
        assert _fw('<div>{{ location.hash }}</div>') == []

    def test_plain_title_attr_not_flagged(self):
        assert _fw('<div title="location.hash"></div>') == []

    # --- dedup ---
    def test_dedup_identical_bindings(self):
        code = '<div v-html="location.hash"></div>\n<div v-html="location.hash"></div>'
        assert len(find_framework_html_sinks(code)) == 1


class TestJsSinkEdgeCases:
    # open redirect
    def test_redirect_searchparams_get_source(self):
        assert _redirect("location.href = p.searchParams.get('n')") == \
            [("location.href=", "location.searchParams")]

    def test_redirect_untainted_value_not_flagged(self):
        assert _redirect('location.href = "/static/x"') == []

    def test_redirect_empty_argument_not_flagged(self):
        assert _redirect("location.assign()") == []

    # code injection
    def test_eval_without_arguments_not_flagged(self):
        assert _code("eval()") == []

    # framework HTML binding taint-source labels
    def test_framework_urlsearchparams_source(self):
        assert _fw('<div v-html="new URLSearchParams(location.search).get(1)"></div>') == \
            [("Vue", "v-html", "URLSearchParams", False)]

    def test_framework_searchparams_get_source(self):
        assert _fw('<div v-html="p.searchParams.get(1)"></div>') == \
            [("Vue", "v-html", "location.searchParams", False)]

    # postMessage handler resolved from a named definition
    def test_named_function_handler_flagged(self):
        code = 'window.addEventListener("message", handleMsg); function handleMsg(e){ use(e.data); }'
        assert _handlers(code) == [("addEventListener", "e")]

    def test_named_concise_arrow_handler_flagged(self):
        code = "const h = e => use(e.data); window.onmessage = h;"
        assert _handlers(code) == [("onmessage", "e")]

    def test_named_handler_with_origin_check_not_flagged(self):
        code = ('window.addEventListener("message", onMsg); '
                'function onMsg(e){ if (e.origin !== "https://x") return; use(e.data); }')
        assert _handlers(code) == []
