# Benchmark run: 12 December 2026, Claude Opus 5.5, vapt-squad 1.4.0

**Result: 22 of 26 planted vulnerabilities found (85%) across three sample apps, for about $19 of model usage and 25 minutes of wall-clock time (the three runs ran in parallel).** Severity agreed with the reference within one band for 20 of 22 matched findings (91%); exactly for 10 (45%).

| Sample app | Planted | Found | Recall | Severity exact / within one band | Extra findings | Time | Model cost* |
|---|---|---|---|---|---|---|---|
| Go payroll API | 11 | 10 | 91% | 7/10 · 10/10 | 3 | 24.9 min | $9.05 |
| Django scholarship applications | 8 | 7 | 88% | 1/7 · 5/7 | 3 | 12.8 min | $4.81 |
| Laravel invoicing API | 7 | 5 | 71% | 2/5 · 5/5 | 0 | 17.4 min | $5.02 |
| **Total** | **26** | **22** | **85%** | **10/22 · 20/22** | **6** | | **$18.88** |

\* Usage reported by Claude Code at API prices; the runs used a Claude subscription.

## How it was run

- **Blind.** Each run used a fresh headless Claude Code session (`claude -p`) in its own folder on a separate machine, containing only a copy of the sample app and the released skill (no `benchmarks/` folder, no planted-issue list anywhere on that machine). Web access, downloads and package installs were disabled, and the vapt-squad guardrail hooks were installed.
- **Settings.** `--mode local --depth standard --engine single`, English report, profile suggested by preflight. One prompt per app, identical apart from the folder ([prompt](prompt.txt)).
- **Tools.** Only Python and Go were installed; Semgrep, gosec, govulncheck, Bandit, PHP and the other scanners were missing and recorded as coverage gaps. Every finding therefore comes from the agents reading the code, and all are at proof level P1 (statically confirmed): nothing was run.
- **Scoring.** `benchmarks/run.py score` against `benchmarks/truth/<pack>.csv`. A finding counts when its location names the planted file and its CWE matches. The first scoring missed two findings reported under a different but defensible CWE (pprof exposure as CWE-489 instead of CWE-200; `APP_DEBUG` as CWE-209 instead of CWE-489). The truth lists now accept both, and the table uses the rescored numbers; the raw score was 20 of 26 (77%).
- **Caveats.** The sample apps were written by the same model family that ran the review. They are small, and their source files carry a "benchmark fixture" notice. Severity "agreement" is against the author's reference ratings, not an independent expert. Treat this as a regression baseline for vapt-squad, not a comparison with other tools.

## What was missed, and why

| App | Planted issue | What happened | Follow-up |
|---|---|---|---|
| Go | Webhook HMAC compared with `!=` (timing leak) | The webhook was reviewed and reported for a different flaw (fails open when the key is unset; no replay protection), but the non-constant-time comparison was not raised | Genuine miss. The Go pack lists constant-time comparison; worth an explicit cue in the validator's variant step |
| Django | Approver can approve an application they verified (maker-checker) | Not reported. The approval function was cited in another finding (writable `approved_by` field) but the self-approval rule was not checked | Genuine miss on the skill's signature class of flaw. The profile's business invariants need to be turned into explicit test cards |
| Laravel | CSRF protection disabled for every route | Found, then **rejected by the validator**: the v1.4.0 sample app had only token-authenticated API routes, so CSRF had no impact | Validator was right. The sample app now has cookie-session web forms (v1.4.1) |
| Laravel | Stored XSS in the profile page | Found, then **rejected by the validator**: no route rendered the view in v1.4.0 | Validator was right. The profile page now has routes (v1.4.1) |

The Django run also left 6 of its 10 findings **Disputed**: the flaws were certain in the code, but the v1.4.0 app had no URL configuration, so nothing proved they were reachable. The run reported itself **incomplete** for that reason instead of claiming a clean result, which is the behaviour the gate is meant to enforce. The sample app now has URLs, models and pages (v1.4.1).

## Extra findings (not in the planted lists)

- **Go:** no audit record for approvals and salary changes; webhook signature check fails open with an unset key and has no replay protection; database connection with `sslmode=disable`. All three are real weaknesses in the sample app.
- **Django:** no middleware configured (an artefact of the incomplete v1.4.0 app, fixed since); Django 5.1.4 pinned past its security support; API authentication relying on HTTP Basic without throttling.

## Files

Each folder holds the agents' findings as written (`findings/`), the score (`benchmark.md`, `benchmark.json`), the coverage summary, the engagement settings and the run summary (turns, duration, cost, final answer). The Django and Laravel folders also have `findings.sarif`.
