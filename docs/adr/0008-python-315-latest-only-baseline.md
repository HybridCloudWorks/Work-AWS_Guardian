# ADR 0008 — Python 3.15 latest-only runtime baseline

**Status:** Accepted (supersedes ADR-0006)
**Date:** 2026-12-21

## Context

ADR-0006 standardized the project on Python 3.14. Python 3.15.0 final was released 2026-10-09, with 3.15.3 (2026-12-08) the current maintenance release, making 3.15 the latest stable line. The owner directed a latest-only runtime policy: support the newest stable Python exclusively and drop earlier 3.x floors rather than carrying dual-runtime compatibility.

## Decision

Baseline Python 3.15.x only, with no earlier 3.x runtime supported anywhere in the repository:

- `pyproject.toml` `requires-python = ">=3.15,<3.16"`.
- `ruff.toml` `target-version = "py315"`; the pinned `ruff`/`pytest` releases must remain 3.15-compatible (verified by CI running on 3.15).
- CI pins `python-version: "3.15"` and adds a guard step that fails any packaging, lint, workflow, or Terraform declaration reintroducing a `3.10`–`3.14` floor, `py31x` target, or `python3.1x` Lambda runtime identifier.
- Every Lambda `runtime` in the Terraform modules moves to `python3.15`.
- ADR-0006's 3.14 baseline is superseded; historical mentions of 3.14 remain only inside ADR/review records that document superseded baselines.

## Consequences

- **Positive:** one runtime everywhere; the guard makes regression to an older floor a CI failure (CCG-REQ-045, ACC-18).
- **Caveat:** the managed `python3.15` Lambda runtime identifier must be confirmed available in the sandbox region during the gate-0.2 capability capture before any deploy; module defaults already carry `python3.15` and that confirmation is the remaining live check. If the identifier is absent, use a container image runtime and record the divergence here.
- The 3.14-specific `importlib`/`sys.modules` quirk noted in ADR-0006 may not apply on 3.15; the gate-0.2 preflight test that covers it keeps running and will surface any 3.15-specific behavior.
