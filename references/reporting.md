# Reporting and recommendations

The reports are what the client pays for. They must be readable by a decision-maker, precise enough for an engineer to act on without calling us, and careful enough to stand up in front of an auditor, regulator or court.

## Contents
1. Deliverables
2. Executive report
3. Technical report
4. Writing recommendations
5. Roadmap and compliance map
6. Language and tone
7. Branding and formats

## 1. Deliverables (`assessment/final/`)

| File | Made by | Audience |
|---|---|---|
| `exec.<lang>.md/.docx` | A00 narrative + `render_report.py` | Management, board, regulator |
| `technical.<lang>.md/.docx` | A00 narrative + `render_report.py` | Engineering, security team, auditors |
| `register.csv` / `register.xlsx` | `build_register.py` | Project managers, remediation tracking |
| `retest-plan.<lang>.md` | `render_report.py` | Whoever retests |
| `evidence-manifest.txt` | `hash_manifest.py` | Auditors |

`render_report.py` fills these placeholders in the narrative files:

| Placeholder | Content |
|---|---|
| `{{ENGAGEMENT}}` | Client, target, dates, profile, depth, engine, models, languages |
| `{{STATS}}` | Counts by priority and status |
| `{{HEATMAP}}` | Priority × mission-impact table |
| `{{TOP_FINDINGS}}` | The five highest-priority findings, one line each |
| `{{FINDINGS_TABLE}}` | Every finding: ID, title, priority, impact, status, owner, window |
| `{{FINDINGS_DETAIL}}` | Full text of each finding, highest priority first |
| `{{ROADMAP}}` | Findings grouped by remediation window |
| `{{COMPLIANCE_MAP}}` | Standards referenced by findings, with the failing findings for each control |
| `{{COVERAGE}}` | Coverage matrix summary and every gap with its reason |
| `{{PRIOR}}` | Comparison with prior findings, if any |

A00 writes everything else.

## 2. Executive report (4–8 pages)

1. **Opinion** in the first paragraph: Ready / Conditional / Not ready, with the conditions (severity.md § 5).
2. **What we assessed and how**: scope, what was not in scope, depth, dates, engine and independence (one paragraph).
3. **Key risks in business terms**: the top three to five, each as *what could happen → to whom → how likely → what to do*. No jargon; a CFO or permanent secretary should understand every sentence.
4. **Risk overview**: `{{STATS}}`, `{{HEATMAP}}`.
5. **What is working well**: controls that held up under testing, with evidence. Credible reports acknowledge strengths.
6. **Roadmap summary**: quick wins (this week), before go-live, 30 days, 90 days.
7. **Limits**: what was not tested and why, the parity statement, and for exploitation claims exactly what the evidence does and does not show.

## 3. Technical report

1. Engagement details (`{{ENGAGEMENT}}`), methodology and standards, rules of engagement summary.
2. Architecture and threat model summary (diagrams from `threat-model/`).
3. Findings table (`{{FINDINGS_TABLE}}`), then each finding in full (`{{FINDINGS_DETAIL}}`).
4. Attack chains and scenario outcomes from Phase 5.
5. Tested and passed: controls verified, with evidence references.
6. Coverage and gaps (`{{COVERAGE}}`).
7. Compliance map (`{{COMPLIANCE_MAP}}`).
8. Prior findings comparison (`{{PRIOR}}`).
9. Dissent log and decisions that changed scope or ratings.
10. Appendix: tools and versions, models and engine, evidence manifest reference.

## 4. Writing recommendations

A recommendation is good when an engineer who has never spoken to us can fix the issue and prove it is fixed. Every finding's recommendation has:

1. **Fix**, specific to the detected stack, using the patterns in `references/stacks/<stack>.md`. Name the file, setting, class or policy; include a short snippet where it removes ambiguity. Fix the root cause, not the symptom (enforce authorization in the service layer, not by hiding a button).
2. **Short-term workaround**: something the client can do this week (a WAF rule, a feature flag, disabling an endpoint, a monitoring alert, a manual control) with its limits stated.
3. **Verification**: the exact retest: the request that must now return 403, the log entry that must now appear, the scan that must now be clean.
4. **Effort** (S/M/L), **owner** (role, not a person's name unless the client gave it) and **window** (from severity.md § 4, tightened by the profile).
5. Where several findings share a root cause, say so and give one systemic fix (e.g. a central permission decorator) in addition to the per-finding fixes.

Avoid: "implement proper validation", "follow best practices", "consider using encryption". These are not recommendations.

**Weak:** "Implement proper access control on the approval endpoint."
**Strong:** "In `workflow/views.py::BulkApproveView`, check `request.user != submission.verified_by` for every submission before approving, inside the same transaction, and raise `PermissionDenied` otherwise. Add the constraint at database level too: `CHECK (approved_by_id <> verified_by_id)` on `workflow_submission`. Workaround: disable bulk approval in the role configuration until the fix ships. Verify: as user U1, verify submission S1, then call `POST /api/v1/submissions/bulk-approve` with `[S1]` as U1 → expect 403 and a `workflow.denied` audit event."

## 5. Roadmap and compliance map

- The roadmap groups findings by window and, inside each window, puts quick wins first (high priority, effort S). Shared root causes appear once, as a work package.
- The compliance map lists each standard control referenced by any finding (ASVS, API Top 10, MASVS, CIS, ISO 27001 Annex A, PCI DSS, NIST CSF, as the profile requires) with the failing findings. It is evidence for the client's own audits; do not claim full compliance with a standard from a VAPT alone, because the assessment does not cover every control.

## 6. Language and tone

- **Titles name the defect and where it lives, never the consequence.** "Payroll approval does not refuse the preparer (POST /api/payroll/approve)", not "Full payroll compromise". Keep the endpoint, parameter or handler in the title; impact belongs in priority and the Impact section. `validate_findings.py` warns on hedged or impact-led titles.
- **No hedging.** "Potential", "possible", "theoretical", "could": a finding that needs a hedge is not settled. Settle it (test it, trace it) or drop it to a doubt ticket.
- **Claim only what was observed.** What you infer from an observation (what a value points to, what would follow) is not evidence. If the observation is narrower than the claim, make the narrower claim. Overstating a finding is a reporting failure of the same order as missing one.
- **Test credentials never appear in findings.** Write `$username`, `$password`, `$totp` in steps and captured requests; tokens or data obtained *during* testing are evidence and stay (redacted per the rules of engagement).
- Plain, factual, calm. No hype, no blame, no named individuals at fault.
- Distinguish clearly: *observed*, *reproduced*, *inferred*, *not tested*.
- Every claim about past events states the evidence and its limits.
- In French reports use `i18n-fr.md`. Write natively; do not keep English sentence structure.

## 7. Branding and formats

`--brand`:
- `neutral` (default): black and grey.
- `noir-gold`: near-black (#0D0D0D) and white with a gold accent, clean sans-serif (Avenir, falling back to Arial).
- `client`: colours from `assessment/final/brand.json`.
- any brand file: `--brand path/to/brand.json` with `primary`, `accent`, `font`, `fallback` and `by` (the "Prepared by" name). See `assets/brands/README.md`.

Every report carries a classification line on every page.

Every document carries a classification line ("CONFIDENTIAL – Client name – Restricted distribution"), version, date and the list of people it may be shared with.

Formats: Markdown always. Word through `python-docx` when installed (pandoc as fallback). PDF from the Word file when LibreOffice is available; otherwise say that PDF needs a manual export.
