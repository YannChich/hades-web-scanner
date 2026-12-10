# Contributing to Hades

Thanks for your interest in improving Hades. This guide covers how to set up, test and
submit changes.

> **Ethics first.** Hades is a detection-first scanner for **authorised** security testing.
> Contributions must keep that stance: detection is the default, any genuinely offensive
> action stays gated behind the explicit `--exploit` flag with an authorised-use banner, and
> no contribution may add malware, self-propagating code, backdoors, or anything designed to
> conceal an intrusion. PRs that cross that line will be declined.

## Setup

```bash
git clone https://github.com/YannChich/hades-web-scanner.git
cd hades-web-scanner
python -m pip install -r requirements.txt       # loose spec; or: pip install -r requirements.lock
# optional extras: pip install -e ".[dev,browser,tls]"
```

Hades targets **Python 3.10+**.

## The quality gate (run before every push)

CI enforces these; run them locally first so nothing red reaches `main`:

```bash
python tools/check_imports.py          # every module imports cleanly
pytest -q                              # full suite must pass
pytest -q --cov --cov-fail-under=78    # coverage gate (as CI runs it)
ruff check .                           # lint (blocking in CI)
ruff format .                          # format (optional locally)
mypy scanner main.py config.py         # type-check (non-blocking for now)
bandit -c pyproject.toml -r scanner main.py config.py   # SAST
```

- **Never leave `main` broken.** If a change can't pass the gate, it isn't ready.
- **Add tests for new behaviour.** All HTTP is mocked — tests never touch a live target.

## Coding standards

- Python 3.10+ with type hints and docstrings.
- Go through the scan **engine** rather than making ad-hoc requests; use `httpx`, `rich`
  for output and `loguru` for logging.
- New detection modules are **detection-first**: report an indicator by default; put any
  active confirmation behind `--exploit`.
- Tag findings with the shared taxonomy (CWE / OWASP / MITRE) where applicable.
- Keep the dark Kali / red-team aesthetic consistent.

## Commits & pull requests

- Use conventional-commit messages: `feat(scope): …`, `fix(scope): …`, `test(scope): …`,
  `docs(scope): …`, `refactor(scope): …`, `ci(scope): …`.
- Keep commits atomic — one coherent change each, leaving the tree working.
- Open a PR against `main`; fill in the PR template and confirm the quality gate passes.

## Reporting bugs & vulnerabilities

- Functional bugs: open an issue using the bug-report template.
- Security issues **in Hades itself**: follow [SECURITY.md](SECURITY.md) — report privately,
  not in a public issue.

## Releasing

Maintainers cut versioned releases (SemVer git tags + GitHub Releases) following
[docs/RELEASING.md](docs/RELEASING.md): bump `_version.py`, cut the `CHANGELOG.md` section, then
push a `vX.Y.Z` tag — the release workflow builds and publishes the rest.
