# Releasing Hades

Hades uses [Semantic Versioning](https://semver.org/) (`MAJOR.MINOR.PATCH`) and
[Keep a Changelog](https://keepachangelog.com/). The version lives in exactly one place —
[`_version.py`](../_version.py) — and release notes are single-sourced from
[`CHANGELOG.md`](../CHANGELOG.md), so a release can never carry notes that drift from the
changelog.

A release is a **git tag** `vX.Y.Z` plus a **GitHub Release** built automatically from it by
[`.github/workflows/release.yml`](../.github/workflows/release.yml). This gives downstream users
and citations a fixed, versioned reference instead of a moving `main`.

## When to cut a release

Cut a release whenever `main` has accumulated a meaningful, green batch of changes worth pinning —
there is no fixed cadence. Pick the version bump by what changed since the last tag:

- **PATCH** (`1.0.0 → 1.0.1`) — bug fixes, false-positive hardening, test/CI/docs only.
- **MINOR** (`1.0.0 → 1.1.0`) — new detection modules or flags, backward-compatible.
- **MAJOR** (`1.0.0 → 2.0.0`) — a breaking change to the CLI or the JSON report contract.

## Steps

All of this happens on `main`, which must be green (`python tools/check_imports.py` and `pytest`).

1. **Bump the version.** Edit `_version.py` and set `__version__ = "X.Y.Z"`. Nothing else needs
   editing — `pyproject.toml`, `main.py` / `--version` and the banner all read from here.

2. **Cut the changelog section.** In `CHANGELOG.md`, rename the `## [Unreleased]` heading to
   `## [X.Y.Z] - YYYY-MM-DD` (today's date), and open a fresh empty `## [Unreleased]` above it.
   Everything under the new `[X.Y.Z]` heading becomes the release notes verbatim.

3. **Verify locally.** Confirm the tag you are about to push agrees with the version, and that the
   notes extract cleanly:

   ```bash
   python tools/extract_changelog.py --version-matches vX.Y.Z   # exits 0 on a match
   python tools/extract_changelog.py X.Y.Z                      # prints the release notes
   ```

4. **Commit + merge** the bump to `main` (`docs(release): cut vX.Y.Z` or similar).

5. **Tag and push:**

   ```bash
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

Pushing the tag triggers the **Release** workflow, which:

- verifies the tag matches `_version.py` (`--version-matches`) and **refuses** a mismatch;
- runs the quality gate (`check_imports` + `pytest`) so a broken tree is never released;
- extracts the `vX.Y.Z` CHANGELOG section as the release body;
- builds the sdist + wheel (`python -m build`); and
- publishes a GitHub Release named `Hades vX.Y.Z` with those notes and the build artifacts attached.

## Dry run

To validate the build for an existing tag **without publishing**, run the **Release** workflow
manually from the Actions tab (`workflow_dispatch`) and pass the tag (e.g. `v1.0.0`). It performs
every step except the final publish.

## If something goes wrong

- **Wrong tag / mismatched version:** delete the tag locally and remotely
  (`git tag -d vX.Y.Z && git push origin :refs/tags/vX.Y.Z`), fix `_version.py` or the changelog,
  and re-tag.
- A published GitHub Release can be edited or deleted from the repository's **Releases** page; the
  release notes can be regenerated with `tools/extract_changelog.py`.
