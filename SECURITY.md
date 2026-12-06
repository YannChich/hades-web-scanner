# Security Policy

Hades is an **offensive security tool**. It is intended solely for testing systems you
own or are explicitly authorised to assess. Misuse against systems without permission is
illegal and is not supported. See the Disclaimer in the [README](README.md#disclaimer).

This policy covers vulnerabilities **in Hades itself** — not vulnerabilities Hades reports
in a target you scanned.

## Supported versions

Hades ships from `main`. Security fixes are applied to the latest release and to `main`.

| Version        | Supported          |
| -------------- | ------------------ |
| `main` (latest)| :white_check_mark: |
| older tags     | :x:                |

## Reporting a vulnerability

Please report security issues **privately** — do not open a public issue for anything
exploitable.

- Preferred: use GitHub's **private vulnerability reporting** on this repository
  (the *Security* tab → *Report a vulnerability*), which opens a private advisory.
- Alternatively, open a GitHub issue that describes only that you found a security
  problem and asks for a private channel — **without** the exploit details.

When reporting, please include where practical:

- the affected module, file or command and the Hades version / commit;
- a clear description of the issue and its impact;
- reproduction steps or a minimal proof of concept;
- any suggested remediation.

## What to expect

- **Acknowledgement:** within about 5 business days.
- **Assessment & triage:** we aim to confirm or ask for more detail within about 10
  business days.
- **Fix:** handled by severity; we will keep you updated and credit you in the release
  notes / advisory unless you prefer to remain anonymous.

## Scope

In scope: code execution, path traversal, SSRF, injection, credential/secret leakage,
or any flaw in Hades that could harm the **operator** or an **authorised** target beyond
the intended scan (for example, a malformed scan target that triggers unsafe behaviour in
Hades on the operator's machine).

Out of scope: findings Hades legitimately reports about a scanned target; results from
running Hades against systems you are not authorised to test; and issues only reproducible
with heavily modified source.

Thank you for helping keep Hades and its users safe.
