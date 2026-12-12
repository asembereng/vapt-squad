# Benchmark rerun: 12 December 2026, Claude Opus 5.5, vapt-squad 1.4.1

The [first run](../2026-12-12-claude-opus-5-5/README.md) missed four planted issues in Django and Laravel. vapt-squad 1.4.1 added the business-logic agent (A01) at standard depth, a core checklist row for business rules, and routes in the two sample apps. This rerun checks whether those fixes close the gaps. Same method: blind, unattended, one fresh `claude -p` session per app, no web, no planted-issue list on the machine, guardrail hooks on ([prompt](prompt.txt)).

| Sample app | Planted | Found (1.4.0 → 1.4.1) | Severity exact / within one band | Extra findings | Time | Model cost* |
|---|---|---|---|---|---|---|
| Django scholarship applications | 8 | 7 → **8** | 3/8 · 6/8 | 5 | 24.9 min | $7.87 |
| Laravel invoicing API | 7 | 5 → **7** | 3/7 · 6/7 | 0 | ~34 min (wall clock) | $5.29 |

\* Usage reported by Claude Code at API prices; the runs used a Claude subscription.

**What changed:**
- **The Django self-approval flaw was found** (F-101, raised by A01, the business-logic agent that now joins at standard depth): `approve()` does not refuse an officer who is the applicant or the verifier. This was the most important miss of the first run.
- **Laravel's CSRF and XSS issues were found** now that the sample app routes to them.

**What the run taught us about the sample apps (not counted as misses):**
- The Laravel CSRF finding stayed **Disputed**: in Laravel 11 the CSRF middleware is registered in `bootstrap/app.php`, which the sample app did not include, so the validator could not prove the weakened class was in use. That is a correct call; the sample app now has `bootstrap/app.php`.
- The Laravel stored XSS was rated **Info**: the profile page showed users only their own bio, so the script could run only in the attacker's own browser. Under the severity "floor" rule that has no consequence to rate, and the validator was right. The sample app now has a team page where colleagues view each other's profiles.
- Severity agreement stays the weakest measure (6 of 15 exact, 12 of 15 within one band). Part of that is the reference ratings themselves, which did not account for the preconditions the agents found; part is real variation. It is the next thing to work on.

**Extra findings in Django** (not in the planted list): Django 5.1.4 past security support; no audit record for approvals, edits or exports; no limit on applications per applicant; no login throttling on the admin; no password validators. Two other candidates were raised and rejected by the validator.

Each folder holds the findings as written, the score, the coverage summary, the engagement settings and the run summary.
