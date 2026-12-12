# Profile: gov-critical

Government systems whose failure or manipulation could cause public harm, unrest or loss of rights: elections and results transmission, national identity and civil registration, border and immigration, social registries, justice and police records, emergency services. Add `--annex elections` for electoral systems.

## Worst outcomes (attack-tree roots)
1. An official record or result is changed, fabricated or suppressed without detection.
2. The service is unavailable at its critical moment (election night, registration deadline, payment day).
3. False information is published that looks official, or a false allegation of manipulation cannot be refuted.
4. Personal data of citizens is exposed at scale, or a person's protected choice or status is revealed.

## Mission impact
| Level | Meaning in this sector |
|---|---|
| MI4 | Can alter, fabricate, suppress or misattribute an official record or result, or defeat the evidence trail that would detect it |
| MI3 | Can stop or delay the service at its critical time; publish false or premature official information; mass exposure of citizen data; leave an allegation unrefutable |
| MI2 | Breaks segregation of duties or statutory roles; limited personal-data exposure; weakens auditability |
| MI1 | Defence-in-depth weakness with no direct path to the above |

## Business invariants (what must never happen)
- A record changes without an authorised, attributable, logged action by the role the law assigns.
- One person completes an action the law or procedure assigns to two.
- A figure or status reaches the public or an unauthorised role before the competent authority releases it.
- The digital system blocks or overrides the legally authoritative (often paper) process.
- Official outputs cannot be reconciled back to their source documents.
- Data allows a protected choice (e.g. a vote) or status to be linked to a person.

## Adversaries
Corrupt field official; corrupt supervisor or approver; coerced or malicious administrator; developer or vendor insider with retained access; stolen device or credential; partisan hacktivist; ransomware group; well-resourced state actor; disinformation operator who needs no breach.

## Default standards and legal touchpoints
ASVS 4.0.3 / 5.0 **Level 3** on critical paths (L2 elsewhere), OWASP API Top 10, MASVS for field apps, CIS benchmarks, ISO 27001 Annex A, NIST CSF 2.0; the national law that establishes the process (e.g. an Elections Act, Civil Registration Act), the national data-protection law, and any international good-practice guidance relevant to the system (ask the user for the applicable texts; never assume their content).

## Tighter remediation windows
High must be fixed before go-live, as well as Critical.

## Mandatory coverage
- [ ] Legal/procedural chain mapped to system workflow, hop by hop, with the role the law assigns at each step
- [ ] Two-person rule cannot be bypassed (same user, one person with two accounts, admin creating accounts, role change mid-workflow)
- [ ] Field/remote submissions bound to the right location, device and officer, enforced server-side
- [ ] Replay, duplicate and concurrent submissions handled and recorded
- [ ] Server-set timestamps; device clock manipulation has no effect
- [ ] Corrections create new versions; originals preserved; post-approval changes need defined authority
- [ ] Independent recomputation of every aggregate from source records
- [ ] Sample reconciliation of stored records to source documents (paper forms, scans)
- [ ] No path for direct database or admin edits that bypass workflow and audit trail, or such edits are detected
- [ ] Audit trail tamper-evident even against database superusers (external anchoring or equivalent)
- [ ] Embargo: nothing released before the competent authority acts
- [ ] Manual/paper fallback works when the system fails
- [ ] Public portal integrity and verifiability (defacement, cache poisoning, look-alike domains)
- [ ] Builder/vendor access after delivery reviewed and removed or controlled

## Scenarios (Phase 5)
1. Corrupt field official alters their own submission after it was attested.
2. Corrupt official submits or overwrites for another location.
3. Stolen device used to submit forged records before revocation; time to detect and revoke.
4. Two colluding approvers, or one person with two accounts, push an altered record through.
5. Rogue administrator changes aggregates or the audit trail and covers tracks.
6. Phished operator: credential or session theft leads to critical actions.
7. Malicious update pushed through CI/CD or device management.
8. Denial of service timed to the critical moment; manual fallback measured.
9. Fake official portal or message; time for the authority to detect and disprove.
10. A false allegation about one area: can the authority prove integrity from source document to published figure within hours?
