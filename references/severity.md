# Severity model

Two independent scales, combined into one priority.

## 1. Technical severity: CVSS v4.0

Record the full vector (`CVSS:4.0/AV:.../...`) and the base score. Use the FIRST CVSS 4.0 specification; `validate_findings.py` recomputes the score when the `cvss` Python package is installed.

| Band | Score |
|---|---|
| Critical | 9.0–10.0 |
| High | 7.0–8.9 |
| Medium | 4.0–6.9 |
| Low | 0.1–3.9 |
| None | 0.0 |

CVSS rates the technical flaw in isolation. It does not know that this system pays salaries or counts votes. That is what the second scale is for.

## 2. Mission Impact (MI)

What the flaw would mean for the client's mission, judged against the profile's worst outcomes. Each profile file defines MI4–MI1 concretely for its sector; the generic meanings are:

| Level | Generic meaning |
|---|---|
| **MI4 — Integrity of core outcome** | Can change, fabricate, suppress or misattribute the system's core output (money moved, result declared, record of entitlement, identity issued, clinical record) or defeat the trail that would detect it. |
| **MI3 — Availability of core service or public trust** | Can stop or materially delay the core service at a critical time, publish false or premature information, expose sensitive data at scale, or leave a false allegation unrefutable. |
| **MI2 — Control and confidentiality** | Breaks segregation of duties, exposes limited personal or confidential data, or weakens auditability without changing outcomes. |
| **MI1 — Hygiene** | Weakens defence in depth; no direct path to the outcomes above. |
| **MI0 — Informational** | Observation or good practice. |

## 3. Priority

**Priority = the higher of the CVSS band and the MI band.**

| MI | MI band |
|---|---|
| MI4 | Critical |
| MI3 | High |
| MI2 | Medium |
| MI1 | Low |
| MI0 | Info |

Overrides:
- An MI4 finding that a realistic adversary from the profile could exploit is **Critical whatever its CVSS score**.
- An MI4 finding that existing controls would **not detect** is labelled **Critical – Silent** and listed first in every report.
- Priority may be lowered by one band only with a written justification in `decisions.md`, accepted by A13 (for example, exploitation needs an already-privileged role and a compensating control is verified). The original priority stays visible.

## 4. Remediation windows (default)

| Priority | Fix by | Retest |
|---|---|---|
| Critical / Critical – Silent | Before go-live, or within 7 days if live | Mandatory |
| High | 30 days | Mandatory |
| Medium | 90 days | Recommended |
| Low | Next planned release | Optional |
| Info | At discretion | — |

Profiles may tighten these (e.g. `gov-critical` and `fintech` require High fixed before go-live).

## 5. Release opinion

- **Ready**: no open Critical or High; no open MI4 of any priority; every Medium has an owner and date.
- **Conditional**: no open Critical or MI4; open Highs have verified compensating controls, named owners and dates accepted by the client.
- **Not ready**: any open Critical, Critical – Silent or MI4; or a mandatory coverage item from the profile left as a Gap on a critical path.

State the opinion with its conditions; never only the label.
