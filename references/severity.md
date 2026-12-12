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

### Scoring the vector consistently

Two reviewers looking at the same flaw should write the same vector. The benchmark runs showed that disagreements come mostly from three metrics, so score them from the code, not from impressions:

| Metric | Rule |
|---|---|
| **PR** (privileges required) | The lowest role that can reach the vulnerable code, read from the route, decorator, middleware or permission check that guards it. An endpoint behind `permission_required("...change...")` or an officer role is `PR:H`; any logged-in user is `PR:L`; no login is `PR:N`. Not "who would normally use it". |
| **AT** (attack requirements) | `AT:P` only when success depends on conditions the attacker does not control: a network position (person in the middle), winning a race, a non-default configuration, the victim's state, or source access (for a hard-coded secret). Otherwise `AT:N`. |
| **AV** | `AV:N` for anything reachable through the application's network interface. For a client that skips TLS verification, the attacker needs a position on the network path: `AV:A` (or `AV:N` with `AT:P` when that path crosses the internet), stated in the finding. |
| **VC / VI / VA** | What the demonstrated or traced flaw gives, not the worst case of its class. SQL injection: `VC:H` when other users' data is readable; add `VI:H` only if the driver and database allow writes from that statement (stacked queries, an `UPDATE` sink, a writable account); `VA:H` only if it can drop or lock data. Command injection and code upload that executes: `H/H/H`. An IDOR that only reads: `VC` only. |
| **SC / SI / SA** | Systems or users beyond the vulnerable component. Stored XSS: impacts on the *victim's* session go here (`SC`, `SI`), `VC/VI/VA:N`; `H` when the victim is a privileged role whose session can approve, pay or administer. |
| **UI** | `UI:P` when the victim must just view a page; `UI:A` when they must click or submit something. |

**Consistency check.** Findings with the same CWE in one engagement should have comparable vectors; when they differ, the finding says why (different role, different data). `validate_findings.py` warns when two findings with the same CWE differ by more than two points.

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

## 3a. Reasoning before rating

CVSS and MI give the bands. Before writing them, the reporter answers four questions in the finding's Impact section, and A13 checks the answers:

1. **What does the attacker end up holding?** Separately: what can they now *read*, *change* or *deny* that they could not before. Name the actual data or capability, not the category it belongs to and not the worst thing that category might contain elsewhere.
2. **What did it take?** Privilege needed (none, ordinary account, administrator), victim interaction, timing or configuration conditions, and anything assumed rather than shown. Every precondition lowers severity.
3. **How far does it reach?** Only what was demonstrated or traced in code. "Serious if combined with F-xxx" is not this finding's impact; record the chain as its own finding if it was completed.
4. **What is it worth here?** Judge against the profile's mission and assets, not a generic table. The same leaked file name is trivial in a photo gallery and serious in an election results system.

Rules that follow from the answers:
- **The floor.** If nobody ends up holding anything they should not (the data reached only someone already entitled to it, the effect landed only on the tester's own account), there is no consequence to rate. It is not a Low finding: record it as `Info` hardening advice, or reject it (`real-consequence=FAIL`).
- **The burden rises with the band.** Each step above Low must rest on a specific fact in the evidence. If you cannot point to it, use the band below. When two bands are both arguable, choose the lower one and say why; reports in which everything is urgent bury the findings that are.
- **The rationale must not refute the finding.** If the Impact text contains the reason the attack does not matter ("only the user's own data", "requires an account that already has this access"), close or downgrade it.
- **No substituted criteria.** If the test criterion you set proved unreachable and you demonstrated something easier, the finding is the easier thing, rated as such.
- **State you created yourself.** If the tester created a precondition the application would not normally have (an account with a special role, a setting only an administrator can change), record it under Preconditions and rate the finding at what an attacker who cannot create that state could achieve.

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
