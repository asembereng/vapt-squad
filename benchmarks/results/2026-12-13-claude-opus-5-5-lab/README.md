# Benchmark: first lab run, 13 December 2026, Claude Opus 5.5, vapt-squad 1.6.0

Purpose: measure what a test lab adds. Same blind method as earlier runs ([prompt](prompt.txt)), with `--sandbox lab`: the agent started a throwaway copy of the sample app (no internet, synthetic accounts and canary records) and proved findings on it from the toolbox. About 28 minutes wall clock; $7.20 of usage reported at API prices (the session paused and resumed, so this may cover only part of it).

## Django: 7/8 planted issues, and proof on the running copy

| | Earlier runs (1.4.x, no lab) | This run (1.6.0, lab) |
|---|---|---|
| Planted issues found (automatic score) | 7/8, then 8/8 | 7/8 |
| Technical severity, exact / within one band | – / – | 6/7 / 7/7 |
| Findings proven on canary records (P3) | 0 | 3 |
| Findings shown on the running copy (P2) | 0 | 2 |
| Findings traced in code only (P1) | all 15 | 4 |

What the lab added:
- **F-301** (no object-level authorization, CWE-639): lab-user-1 read *and changed* the amount on lab-user-2's `CANARY-APPLICATION-0003`.
- **F-102** (mass assignment, CWE-915): lab-user-1 set their own `CANARY-APPLICATION-0002` to `awarded`.
- **F-101** (maker-checker, CWE-284): the officer approved `CANARY-APPLICATION-0001`, which the same officer had verified.
- **F-302** (stored XSS) was shown with a harmless HTML tag only, and **F-403** (debug settings) with the anonymous debug page.

The agent chose not to send injection payloads to the lab, so the SQL injection (F-401) and command injection (F-402) stayed P1, with full source-to-sink traces; that choice is recorded in `decisions.md`.

**The one "miss" is a scoring artefact:** the hard-coded `SECRET_KEY` (GT-01) is reported inside F-403 together with `DEBUG = True` and `ALLOWED_HOSTS`, under CWE-489.

**A gap the run exposed, now fixed:** the scanner step let Semgrep fetch registry rule packs and Trivy start a database download, against the run's no-internet instruction; the agent stopped them and disclosed it. 1.6.0 adds `run_scanners.py --offline`, which gives the toolbox container no network and records Semgrep without local rules as skipped.

## Laravel: not scored

The Laravel lab built and seeded correctly, but the session was stopped early by a safety classifier, before any scanning or findings. The agent tore the lab down and recorded the assessment as incomplete. The run is not scored and was not retried automatically.

Each folder holds the findings as written, the score, the engagement settings (local paths removed), the lab summary and the decisions log.
