## Summary

<!-- What does this PR change, and why? -->

## Type of change

- [ ] New detection module (Track 1 — detection-first)
- [ ] Active capability (Track 2 — gated behind `--exploit`)
- [ ] Improvement to an existing module (Track 3)
- [ ] Engineering / tooling / CI / docs
- [ ] Bug fix

## Quality gate

- [ ] `python tools/check_imports.py` passes
- [ ] `pytest -q` passes (full suite green)
- [ ] `ruff check .` passes
- [ ] Added/updated tests for new behaviour (HTTP mocked — no live traffic)
- [ ] Updated docs / `docs/ROADMAP.md` / `CHANGELOG.md` as relevant

## Ethics & scope

- [ ] Detection-first: any genuinely offensive action is gated behind `--exploit` with an authorised-use banner
- [ ] No malware, self-propagation, backdoors, or intrusion-concealment code
- [ ] Changes are intended for use against authorised targets only

## Notes for reviewers

<!-- Anything specific to look at, trade-offs, follow-ups. -->
