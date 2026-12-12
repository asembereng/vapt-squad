# Finding format

One file per finding: `assessment/findings/F-###.md`. The header between `---` lines is read by the scripts, so keep the keys and the `key: value` form exactly. Lists use `[a, b]`. The body is free text under the headings below. Write findings in English; reports are translated later.

```markdown
---
id: F-301
title: Verifier can approve their own submission through the bulk-approve endpoint
status: Draft            # Draft | Validated | Disputed | Rejected | Accepted-Risk | Fixed
reporter: A03
validators: [A04, A13]
component: workflow/approve (POST /api/v1/submissions/bulk-approve)
category: OWASP A01 Broken Access Control; API5 BFLA
cwe: CWE-285
nature: vulnerability    # vulnerability | exploitation
confidence: confirmed    # confirmed | probable | suspected
proof_level: P2          # P0..P4, see "Proof levels"
proof_blocked: ""        # optional: the external constraint that stopped the proof (never a security control)
cvss_vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N
cvss_score: 7.1
impact: MI4              # MI0..MI4, defined in the profile
priority: Critical       # Critical-Silent | Critical | High | Medium | Low | Info
detected: no             # would existing monitoring detect exploitation? yes | no | partial
effort: S                # S (< 1 day) | M (1–5 days) | L (> 5 days)
owner: Backend lead
window: 0-7              # 0-7 | 0-30 | 30-90 | 90+ | next-release
standards: [ASVS 4.0.3 V4.1.3, ASVS V4.2.1, ISO 27001 A.5.15]
stack: django
location: [workflow/views.py:142#bulk_approve]   # code findings: path:line, path:start-end, optional #symbol; checked against the target
checks: [code-exists=PASS, attacker-controls-input=PASS, reachable-in-production=PASS, no-effective-mitigation=PASS, not-hypothetical-misuse=PASS, reproducible=PASS, real-consequence=PASS, severity-justified=PASS, not-duplicate=PASS, claims-match-evidence=PASS]
attack: []               # optional ATT&CK override; otherwise derived from the CWE crosswalk
prior: none              # prior finding id if this is a repeat, else none
fix_status: none         # set by fix_review.py: none | proposed | reviewed-pass | reviewed-fail | merged
---

## Summary
One paragraph a non-technical manager can understand: what is wrong, who could do it, what would happen.

## Impact
Technical impact, then business or mission impact in the profile's terms. Say whether this is a vulnerability or evidence of exploitation, and why.

## Evidence and reproduction
Preconditions (role, data, configuration). Exact numbered steps. Evidence references (`evidence/F-301/...`) with hashes from SHA256SUMS. Root cause in code with file and line, if known.

## Recommendation
**Fix:** the specific change for this stack (setting, code, policy), with a short snippet where it helps.
**Short-term workaround:** what reduces risk until the fix ships.
**Verification:** the exact retest that proves the fix (what must now fail or succeed).

## Validation
Validator notes: who reproduced it, how, result. Any dissent and how it was resolved.
```

French headings (`Résumé`, `Impact`, `Preuves et reproduction`, `Recommandation`, `Validation`) are also accepted by the scripts, but write findings in English when possible.

A JSON Schema of the exported finding is in `schemas/finding.schema.json`; `export_findings.py` validates against it.

## Rules the validator script enforces

- All header keys present; enumerated values valid.
- `priority` is consistent with severity.md: at least the higher of the CVSS band and the MI band; `Critical-Silent` only with `impact: MI4` and `detected: no`. Lowering by one band is accepted only with an extra header line `priority_override: <reason>` and a row in `decisions.md` naming the finding id.
- At least one validator, never the reporter.
- High, Critical and Critical-Silent: A13 among validators once status is Validated. Under `strict`, every Validated finding.
- `nature: exploitation`: A08 and A13 among validators.
- The four body headings present and non-empty.
- No apparent secrets (private keys, cloud keys, tokens, passwords) anywhere in the file.
- **Every `location` must exist.** Paths are resolved against the local targets: a missing file, a line beyond the end of the file, or a `#symbol` not found within 15 lines of the cited line is an error. Endpoints and URLs are skipped. This catches invented locations, a known failure of AI reviewers.
- **Validator checklist.** `checks` lists the ten rules as `rule=PASS|FAIL|UNKNOWN|N/A`. Validated, Accepted-Risk and Fixed findings need all ten, each PASS or N/A (give the reason for N/A in the Validation section, naming the rule). Any FAIL requires status Rejected. UNKNOWN is allowed only in Draft or Disputed.

| Check | PASS means |
|---|---|
| `code-exists` | every cited file, line and symbol exists in the target as quoted |
| `attacker-controls-input` | the untrusted entry point is cited (N/A for intrinsic flaws: hard-coded secret, broken algorithm, configuration) |
| `reachable-in-production` | the path is live in the deployed configuration, not test, mock or debug-only code |
| `no-effective-mitigation` | controls on the path were checked and do not stop it |
| `not-hypothetical-misuse` | the flaw is in this code, not in an imagined misuse by a caller |
| `reproducible` | the steps reproduce it; races count if an attacker can automate retries |
| `real-consequence` | someone ends up able to read, change or deny something they should not (see severity.md, "The floor") |
| `severity-justified` | each band above Low rests on a fact cited in the evidence |
| `not-duplicate` | not a restatement of another finding at the same location and control |
| `claims-match-evidence` | title, impact and severity claim no more than was observed |

- **Proof levels.** Validated, Accepted-Risk and Fixed findings need a `proof_level` (except evidence of exploitation, which has its own forensic standard). P0 cannot be Validated; `confidence: confirmed` needs P1 or higher; P0 means `suspected`.

| Level | Meaning | Typical evidence |
|---|---|---|
| P0 | Suspected: a scanner hit or pattern, not yet traced | tool output |
| P1 | Statically confirmed: path from untrusted input to the flaw cited at `file:line`, no effective control on it | `location` with the entry point and the sink |
| P2 | Behaviour observed on a local or lab target: a difference, an error, a bypassed check, without impact data | request and response, redacted |
| P3 | Impact demonstrated with minimal data: one test record, a canary value, the tester's own data | the proof, and what was not touched |
| P4 | Chain demonstrated: an end-to-end scenario from the profile | each step with its evidence |

The level measures how well the finding is proven, not how severe it is: a P4 finding can be Low and a P1 finding Critical. Severity follows `severity.md`. `proof_blocked` records an external constraint (environment down, data or account unavailable, out-of-band channel not allowed) on a real finding; a security control that held is a negative result, not a blocked finding.
- **Test credentials.** A finding containing the value of a test-account credential is rejected; write `$username`, `$password`, `$totp`, `$token`.
- **Wording (warnings).** Hedged titles ("potential", "possible", "could"), impact-led titles ("full compromise", "leads to"), and hedging in a Validated finding's Summary or Impact.
