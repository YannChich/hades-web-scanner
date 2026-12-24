"""
console — Rich-formatted terminal output for WebScan.

Provides the ASCII banner, per-finding coloured lines, the findings table,
and the final summary panel with score, grade, and priority recommendations.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from scanner import evidence as ev
from scanner.severity import CONSOLE_STYLE as _SEVERITY_STYLE
from scanner.severity import SEVERITY_ORDER as _SEVERITY_ORDER
from scanner.severity import sort_by_severity

if TYPE_CHECKING:
    from scanner.engine import Finding

console = Console()

# ---------------------------------------------------------------------------
# Severity labels (fixed-width, terminal-only)
# ---------------------------------------------------------------------------

_SEVERITY_LABEL: dict[str, str] = {
    "critical": "CRITICAL",
    "high":     "HIGH    ",
    "medium":   "MEDIUM  ",
    "low":      "LOW     ",
    "info":     "INFO    ",
}

# Confidence in a finding being real (set on every Finding in __post_init__).
_CONF_LABEL: dict[str, tuple[str, str]] = {
    "high":   ("HIGH", "bold green"),
    "medium": ("MED",  "yellow"),
    "low":    ("LOW",  "dim white"),
}


def _confidence_cell(finding: Finding) -> Text:
    conf = (finding.raw or {}).get("confidence", "")
    label, style = _CONF_LABEL.get(conf, ((conf.upper()[:4] or "—"), "dim"))
    return Text(label, style=style)

# Findings from these modules get a clickable "verify" link in the table so the
# user can Ctrl+click to open the exact URL in a browser and confirm it manually.
_VERIFIABLE_MODULES: set[str] = {"dir_scan", "sensitive_files", "admin_panel",
                                 "dir_listing", "backup_files", "robots_txt",
                                 "sqli_detect", "xss_detect", "command_injection",
                                 "ssti_detect", "lfi_detect", "open_redirect", "ssrf_detect",
                                 "idor_detect"}


def _format_refs(finding: Finding) -> str:
    """Compact one-line framework reference: ID · CVSS · CWE · OWASP code · ATT&CK."""
    parts: list[str] = [finding.finding_id] if finding.finding_id else []
    if finding.cvss is not None:
        parts.append(f"CVSS {finding.cvss:g}")
    if finding.cwe:
        parts.append(finding.cwe)
    if finding.owasp:
        parts.append(finding.owasp.split(" ")[0])  # just the "A03:2021" code
    parts.extend(finding.mitre)
    return " · ".join(parts)


def _verify_url(finding: Finding, base_url: str) -> str | None:
    """Return the URL to verify for a verifiable finding, or None."""
    if finding.module not in _VERIFIABLE_MODULES:
        return None
    raw = finding.raw or {}
    # A proof URL (the exact injected request) takes priority over the plain URL.
    if raw.get("proof_url"):
        return str(raw["proof_url"])
    if raw.get("url"):
        return str(raw["url"])
    path = raw.get("path")
    if path:
        return base_url.rstrip("/") + "/" + str(path).lstrip("/")
    return None


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

_BANNER_ART = (
    "██   ██  █████  ██████  ███████ ███████\n"
    "██   ██ ██   ██ ██   ██ ██      ██     \n"
    "███████ ███████ ██   ██ █████   ███████\n"
    "██   ██ ██   ██ ██   ██ ██           ██\n"
    "██   ██ ██   ██ ██████  ███████ ███████"
)

_TAGLINE = "Web Security Scanner  ·  Kali-style recon & exploitation"
_LEGAL   = "[dim]For authorised testing only. Unauthorised scanning is illegal.[/dim]"


def print_banner() -> None:
    """Print the styled ASCII art HADES banner."""
    from rich import box
    from rich.align import Align

    banner_text = Text(_BANNER_ART, style="bold red")
    console.print(Panel(
        Align.center(banner_text),
        box=box.DOUBLE,
        border_style="bold red",
        title="[bold white]H A D E S[/bold white]",
        subtitle=f"[bold green]{_TAGLINE}[/bold green]",
        padding=(1, 6),
    ))
    console.print()
    console.print(Panel(_LEGAL, border_style="dim red", padding=(0, 2)))
    console.print()


# ---------------------------------------------------------------------------
# Single finding line
# ---------------------------------------------------------------------------

def print_finding(finding: Finding) -> None:
    """Print a single coloured finding line: [SEVERITY] module — title"""
    sev   = finding.severity.value
    style = _SEVERITY_STYLE.get(sev, "white")
    label = f"[{sev.upper():<8}]"
    line  = f"{label} {finding.module:<22} {finding.title}"
    console.print(line, style=style)


# ---------------------------------------------------------------------------
# Findings table (used after the scan completes)
# ---------------------------------------------------------------------------

def print_findings(findings: list[Finding], url: str) -> None:
    """Print the vulnerabilities table (CRITICAL…LOW). Informational/recon items (INFO) are shown
    separately by print_information() so problems are never mixed with context."""
    vulns = [f for f in findings if f.severity.value != "info"]
    infos = [f for f in findings if f.severity.value == "info"]

    console.print()
    console.print(Rule(f"[bold white]Vulnerabilities — {url}[/bold white]", style="dim"))
    console.print()

    if not vulns:
        console.print("[bold green]  ✓ No vulnerabilities found.[/bold green]")
        print_information(infos)
        return

    table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold bright_white",
        expand=True,
        padding=(0, 1),
    )
    table.add_column("Severity",    style="bold", width=10, no_wrap=True)
    table.add_column("Conf.",       width=5, no_wrap=True)
    table.add_column("Module",      style="dim",  width=18, no_wrap=True)
    table.add_column("Title",       style="bold white", ratio=2, no_wrap=False)
    table.add_column("Description", ratio=3, no_wrap=False)

    has_verifiable = False
    for f in vulns:
        sev   = f.severity.value
        style = _SEVERITY_STYLE.get(sev, "white")
        label = _SEVERITY_LABEL.get(sev, sev.upper())

        # Build the description, appending framework refs + a verify link.
        description = Text(f.description)
        refs = _format_refs(f)
        if refs:
            description.append(f"\n⟦ {refs} ⟧", style="dim")
        evidence = ev.as_list((f.raw or {}).get("evidence"))
        if evidence:
            description.append(f"\n⧉ evidence → {' · '.join(evidence[:2])}", style="dim green")
        if getattr(f, "verified", False) and getattr(f, "verification", ""):
            description.append(f"\n✓ verified → {f.verification}", style="bold green")
        exploitation = (f.raw or {}).get("exploitation")
        if isinstance(exploitation, list) and exploitation:
            description.append("\n⛓ exploit chain →", style="bold red")
            for s in exploitation:
                description.append(f"\n   {s.get('step')}. {s.get('description')}", style="red")
                description.append(f"\n      {s.get('command')}", style="dim red")
        skills = getattr(f, "skill_refs", None)
        if skills:
            names = ", ".join(s["name"] for s in skills[:2])
            description.append(f"\n📘 playbook → {names}", style="magenta")
        remediation = getattr(f, "remediation_refs", None)
        if remediation:
            fixes = ", ".join(s["name"] for s in remediation[:2])
            description.append(f"\n🛡 fix → {fixes}", style="green")
        tools = getattr(f, "redteam_tools", None)
        if tools:
            description.append(f"\n🛠 tools → {', '.join(tools)}", style="yellow")
        verify = _verify_url(f, url)
        if verify:
            has_verifiable = True
            description.append("\n🔗 verify → ", style="bold cyan")
            description.append(verify, style=f"link {verify} underline cyan")

        # Verified marker — a green tick when Hades holds active proof for this finding.
        title_cell = Text(f.title, style="bold white")
        if getattr(f, "verified", False):
            title_cell.append("  ✓ verified", style="bold green")

        # Retest marker (only present when --retest tagged the findings).
        _status = (f.raw or {}).get("retest")
        if _status == "new":
            title_cell.append("  ● NEW", style="bold red")
        elif _status == "still-present":
            title_cell.append("  • still", style="yellow")

        table.add_row(
            Text(label, style=style),
            _confidence_cell(f),
            f.module,
            title_cell,
            description,
        )

    console.print(table)
    if has_verifiable:
        console.print(
            "\n[dim]See the [cyan]Verification Links[/cyan] table below to open or copy "
            "each URL and confirm the finding is real.[/dim]"
        )

    print_information(infos)


def print_information(infos: list[Finding]) -> None:
    """Show INFO findings (recon / context — not vulnerabilities) in a separate, calm section,
    visually distinct from the severity-ranked vulnerabilities table (no severity column, no red)."""
    if not infos:
        return

    console.print()
    console.print(Rule("[bold cyan]Information & Recon[/bold cyan]  "
                       "[dim](context — not vulnerabilities)[/dim]", style="dim cyan"))
    console.print()

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold bright_white",
                  expand=True, padding=(0, 1))
    table.add_column("", style="cyan", width=2, no_wrap=True)            # ℹ marker
    table.add_column("Module", style="dim", width=20, no_wrap=True)
    table.add_column("Detail", ratio=1, no_wrap=False)

    for f in infos:
        detail = Text(f.title, style="white")
        if f.description and f.description.strip() and f.description.strip() != f.title.strip():
            detail.append(f"  —  {f.description}", style="dim")
        table.add_row("ℹ", f.module, detail)

    console.print(table)
    console.print(f"[dim]  {len(infos)} informational item(s) — context only, not scored.[/dim]")


# ---------------------------------------------------------------------------
# Verification links table (grouped list of all checkable URLs)
# ---------------------------------------------------------------------------

def print_verification_links(findings: list[Finding], url: str) -> None:
    """
    Print a grouped table of every verifiable URL (dir_scan + sensitive_files),
    sorted by severity. URLs are shown in full so they can be copy-pasted, and are
    also emitted as terminal hyperlinks for terminals that support Ctrl+click.
    """
    rows: list[tuple[Finding, str]] = []
    for f in findings:
        verify = _verify_url(f, url)
        if verify:
            rows.append((f, verify))

    if not rows:
        return

    rows.sort(key=lambda r: _SEVERITY_ORDER.index(r[0].severity.value))

    console.print()
    console.print(Rule("[bold white]Verification Links[/bold white]", style="dim"))
    console.print()

    table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold bright_white",
        expand=True,
        padding=(0, 1),
    )
    table.add_column("#",      style="dim", width=3, justify="right", no_wrap=True)
    table.add_column("Sev",    width=9,  no_wrap=True)
    table.add_column("Module", style="dim", width=16, no_wrap=True)
    table.add_column("HTTP",   width=5,  justify="right", no_wrap=True)
    table.add_column("URL (Ctrl+click or copy-paste)", ratio=1, overflow="fold")

    for i, (f, verify) in enumerate(rows, 1):
        sev    = f.severity.value
        style  = _SEVERITY_STYLE.get(sev, "white")
        status = str(f.raw.get("status_code", "")) if f.raw else ""
        url_text = Text(verify, style=f"link {verify} underline cyan")
        table.add_row(str(i), Text(sev.upper(), style=style), f.module, status, url_text)

    console.print(table)
    console.print(
        f"\n[dim]{len(rows)} link(s). Ctrl+click to open (Windows Terminal / iTerm2), or "
        "copy-paste a URL into your browser to verify the finding manually.[/dim]"
    )


# ---------------------------------------------------------------------------
# Recommended playbooks (skills-library enrichment)
# ---------------------------------------------------------------------------

def print_playbooks(findings: list[Finding]) -> None:
    """Print the unique expert playbooks matched across all findings, if any."""
    from scanner.intel.skills_kb import distinct_skills  # avoid import at module load

    skills = distinct_skills(findings)
    if not skills:
        return

    console.print()
    console.print(Rule("[bold magenta]Recommended Playbooks[/bold magenta]", style="dim magenta"))
    console.print("[dim]  Matched from the cybersecurity skills library — open the path for the full procedure.[/dim]\n")

    table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold bright_white",
                  expand=True, padding=(0, 1))
    table.add_column("Playbook", style="bold magenta", width=42, no_wrap=True)
    table.add_column("ATT&CK", style="cyan", width=14, no_wrap=True)
    table.add_column("What it does", ratio=1)

    for s in skills:
        mitre = " ".join(s.get("mitre", [])[:2])
        desc = (s.get("description") or "").strip()
        table.add_row(s["name"], mitre, desc)

    console.print(table)
    console.print(f"\n[dim]{len(skills)} playbook(s) available under the skills library.[/dim]")


# ---------------------------------------------------------------------------
# Retest / diff panel (--retest)
# ---------------------------------------------------------------------------

def print_retest_diff(diff: dict, score: int, grade: str) -> None:
    """Render the change since the target's previous scan: new / still-present / fixed.

    ``diff`` is the dict returned by ``scanner.output.history.diff``. On a baseline run (no prior
    scan) it prints a short note instead. No-op if ``diff`` is falsy.
    """
    if not diff:
        return

    console.print()
    console.print(Rule("[bold white]Retest · change since last scan[/bold white]", style="dim"))
    console.print()

    if diff.get("baseline"):
        console.print(Panel(
            "[dim]No previous scan on record for this target — this run is the [bold]baseline[/bold].\n"
            "Re-run with [bold cyan]--retest[/bold cyan] later to see what changed "
            "(new / still-present / fixed).[/dim]",
            border_style="dim", padding=(1, 2)))
        console.print()
        return

    new   = diff.get("new", [])
    still = diff.get("still_present", [])
    fixed = diff.get("fixed", [])

    # Headline: counts + score delta vs the previous run.
    prev_score = diff.get("previous_score")
    delta_txt = ""
    if isinstance(prev_score, (int, float)):
        d = score - int(prev_score)
        arrow = "▲" if d > 0 else ("▼" if d < 0 else "=")
        colour = "green" if d > 0 else ("red" if d < 0 else "dim")
        delta_txt = (f"   [dim]score[/dim] {int(prev_score)} → {score}  "
                     f"[{colour}]{arrow} {d:+d}[/{colour}]")

    console.print(
        f"[bold red]{len(new)} new[/bold red]   ·   "
        f"[yellow]{len(still)} still-present[/yellow]   ·   "
        f"[green]{len(fixed)} fixed[/green]{delta_txt}")
    prev_date = (diff.get("previous_date") or "")[:19].replace("T", " ")
    if prev_date:
        console.print(f"[dim]Compared against the scan from {prev_date} UTC.[/dim]")
    console.print()

    def _add_rows(table: Table, rows: list, status_label: str, style: str) -> None:
        for item in rows:
            if isinstance(item, dict):               # fixed → prior snapshot entry
                sev, module, title, fid = (item.get("severity", ""), item.get("module", ""),
                                           item.get("title", ""), item.get("id", ""))
            else:                                    # new / still → live Finding
                sev, module, title, fid = (item.severity.value, item.module, item.title,
                                           item.finding_id)
            table.add_row(
                Text(status_label, style=style),
                Text(sev.upper(), style=_SEVERITY_STYLE.get(sev, "white")),
                fid, module, title)

    if new or fixed:
        table = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold bright_white",
                      expand=True, padding=(0, 1))
        table.add_column("Status", width=14, no_wrap=True)
        table.add_column("Sev",    width=9,  no_wrap=True)
        table.add_column("ID",     style="dim", width=12, no_wrap=True)
        table.add_column("Module", style="dim", width=18, no_wrap=True)
        table.add_column("Title",  ratio=1)
        # Regressions first (new), then resolved (fixed), each most-severe first.
        _add_rows(table, sort_by_severity(new), "● NEW", "bold red")
        _add_rows(table, sorted(fixed, key=lambda e: _SEVERITY_ORDER.index(e.get("severity", "info"))),
                  "✓ FIXED", "green")
        console.print(table)
    else:
        console.print("[green]✓ No new issues since the last scan.[/green]"
                      if not still else
                      "[dim]No change in the issue set since the last scan.[/dim]")

    # Longest-standing open issues: how long each still-present finding has been outstanding
    # (from its first_seen date), so the oldest unresolved problems are visible at a glance.
    aged = [f for f in still
            if isinstance((f.raw or {}).get("days_open"), int) and (f.raw or {})["days_open"] > 0]
    if aged:
        aged.sort(key=lambda f: f.raw.get("days_open", 0), reverse=True)
        console.print()
        console.print("[dim]Longest-standing open issues:[/dim]")
        for f in aged[:3]:
            days = f.raw.get("days_open", 0)
            since = (f.raw.get("first_seen") or "")[:10]
            sev = f.severity.value
            console.print(
                f"  [{_SEVERITY_STYLE.get(sev, 'white')}]{sev.upper():8}[/]"
                f" [yellow]open {days}d[/yellow] [dim](since {since})[/dim]  {f.title}")
    console.print()


# ---------------------------------------------------------------------------
# Summary panel
# ---------------------------------------------------------------------------

def print_coverage(coverage: dict | None) -> None:
    """A compact coverage line: what this scan tested vs skipped/errored/untested, and the surface.

    Mirrors the HTML report's Coverage section so the terminal is equally honest about scope. No-op
    when no ledger is supplied."""
    if not coverage:
        return
    c = coverage.get("counts", {})
    s = coverage.get("surface", {})

    console.print()
    console.print(Rule("[bold white]Coverage[/bold white]", style="dim"))
    console.print()
    parts = [
        f"[green]{c.get('ran', 0)} ran[/green]",
        f"[yellow]{c.get('skipped', 0)} skipped[/yellow]",
        f"[red]{c.get('errored', 0)} errored[/red]",
        f"[yellow]{c.get('timed_out', 0)} timed out[/yellow]",
        f"[dim]{c.get('not_run', 0)} not run[/dim]",
    ]
    console.print("  Modules: " + "  ·  ".join(parts))

    if s.get("crawled"):
        probed = s.get("probed_by", [])
        probe_txt = (f"probed by [cyan]{', '.join(probed)}[/cyan]" if probed
                     else "[red]no input-probing module ran[/red]")
        console.print(
            f"  Surface: [bold]{s.get('pages', 0)}[/bold] page(s) · "
            f"[bold]{s.get('parametrised_urls', 0)}[/bold] parametrised URL(s) · "
            f"[bold]{s.get('script_urls', 0)}[/bold] more from JavaScript · "
            f"[bold]{s.get('forms', 0)}[/bold] form(s) · "
            f"[bold]{s.get('params', 0)}[/bold] parameter(s) — {probe_txt}"
        )
        if (unsent := s.get("unsent_requests", 0)):
            console.print(f"  [yellow]Not tested:[/yellow] {unsent} request(s) that change data, read in the "
                          "site's JavaScript and never sent (listed by js_recon when no page links to them)")

    attention = [r for r in coverage.get("module_rows", []) if r.get("status") != "ran"]
    for r in attention:
        colour = {"errored": "red", "timed_out": "yellow", "skipped": "dim"}.get(r["status"], "white")
        label = {"errored": "errored", "timed_out": "timed out", "skipped": "skipped"}.get(
            r["status"], r["status"])
        console.print(f"    [{colour}]• {r['name']:<24} {label}[/{colour}]")
    console.print()


def print_summary(findings: list[Finding], score: int) -> None:
    """
    Print the final summary: severity counts, score/grade panel,
    top 3 critical findings, and 3 priority recommendations.
    """
    from scanner.output.scorer import calculate_score  # avoid circular at module level

    _, grade = calculate_score(findings)

    # --- Severity counts ---
    counts: dict[str, int] = {s: 0 for s in _SEVERITY_ORDER}
    for f in findings:
        counts[f.severity.value] += 1

    counts_table = Table(box=box.SIMPLE, show_header=True, header_style="bold bright_white",
                         padding=(0, 2))
    counts_table.add_column("Severity", style="bold")
    counts_table.add_column("Count",    justify="right")

    for sev in _SEVERITY_ORDER:
        style = _SEVERITY_STYLE[sev]
        # INFO findings are purely informational and do not affect the score.
        label = "INFO  (not scored)" if sev == "info" else sev.upper()
        counts_table.add_row(
            Text(label, style=style),
            str(counts[sev]),
        )
    counts_table.add_row(Text("TOTAL", style="bold white"), str(len(findings)))

    scored_count = sum(counts[s] for s in _SEVERITY_ORDER if s != "info")

    # --- Score / grade box ---
    grade_colour = {
        "A": "bold green", "B": "bold cyan",
        "C": "bold yellow", "D": "bold orange3", "F": "bold red",
    }.get(grade, "bold white")

    score_panel = Panel(
        Text(f"{score}/100\nGrade: {grade}", style=grade_colour, justify="center"),
        title="[bold white]Security Score[/bold white]",
        subtitle=f"[dim]{scored_count} scored · {counts['info']} info excluded[/dim]",
        border_style=grade_colour,
        padding=(1, 4),
    )

    console.print()
    console.print(Rule("[bold white]Scan Summary[/bold white]", style="dim"))
    console.print()
    console.print(Columns([counts_table, score_panel], equal=False, expand=False))
    console.print(
        "[dim]Score reflects actionable findings only — INFO items are context, "
        "not problems, and never lower the grade.[/dim]"
    )
    console.print()

    # --- Top 3 critical findings ---
    critical_findings = [
        f for f in findings
        if f.severity.value in ("critical", "high")
    ][:3]

    if critical_findings:
        console.print(Rule("[bold red]Top Critical Findings[/bold red]", style="dim red"))
        console.print()
        top_table = Table(box=box.SIMPLE_HEAD, show_header=True,
                          header_style="bold bright_white", expand=True, padding=(0, 1))
        top_table.add_column("#",       width=3,  no_wrap=True)
        top_table.add_column("Severity", width=10, no_wrap=True)
        top_table.add_column("Module",   width=20, no_wrap=True)
        top_table.add_column("Title",    ratio=1)

        for i, f in enumerate(critical_findings, 1):
            sev   = f.severity.value
            style = _SEVERITY_STYLE.get(sev, "white")
            top_table.add_row(
                str(i),
                Text(sev.upper(), style=style),
                f.module,
                f.title,
            )
        console.print(top_table)
        console.print()

    # --- 3 priority recommendations ---
    # Collect unique recommendations from Critical/High findings first, then Medium
    recs: list[str] = []
    seen_recs: set[str] = set()
    priority_order = sorted(
        findings,
        key=lambda f: _SEVERITY_ORDER.index(f.severity.value),
    )
    for f in priority_order:
        rec = (f.recommendation or "").strip()
        if rec and rec not in seen_recs:
            seen_recs.add(rec)
            recs.append(f"[bold]{f.module}:[/bold] {rec}")
        if len(recs) == 3:
            break

    if recs:
        console.print(Rule("[bold yellow]Priority Recommendations[/bold yellow]", style="dim yellow"))
        console.print()
        for i, rec in enumerate(recs, 1):
            console.print(f"  [bold yellow]{i}.[/bold yellow] {rec}")
        console.print()


# ---------------------------------------------------------------------------
# Saved-report locations (printed at the very end of a scan)
# ---------------------------------------------------------------------------

def print_report_paths(html_path: str | None, json_path: str | None,
                       log_path: str = "", sarif_path: str | None = None,
                       md_path: str | None = None, csv_path: str | None = None) -> None:
    """Show where the HTML/JSON/SARIF/Markdown/CSV reports and the log file were written."""
    import os

    rows: list[str] = []
    if html_path:
        rows.append(f"[bold]HTML report[/bold]  [cyan]{os.path.abspath(html_path)}[/cyan]  "
                    "[dim](opens in your browser)[/dim]")
    if json_path:
        rows.append(f"[bold]JSON report[/bold]  [cyan]{os.path.abspath(json_path)}[/cyan]")
    if sarif_path:
        rows.append(f"[bold]SARIF      [/bold]  [cyan]{os.path.abspath(sarif_path)}[/cyan]  "
                    "[dim](GitHub code scanning / CI)[/dim]")
    if md_path:
        rows.append(f"[bold]Markdown   [/bold]  [cyan]{os.path.abspath(md_path)}[/cyan]  "
                    "[dim](paste into an issue / ticket)[/dim]")
    if csv_path:
        rows.append(f"[bold]CSV        [/bold]  [cyan]{os.path.abspath(csv_path)}[/cyan]  "
                    "[dim](spreadsheet / tracker triage)[/dim]")
    if log_path:
        rows.append(f"[bold]Scan log   [/bold]  [dim]{os.path.abspath(log_path)}[/dim]")
    if not rows:
        return

    console.print()
    console.print(Panel("\n".join(rows), title="[bold green]📁  Reports saved[/bold green]",
                        border_style="green", padding=(1, 2)))
