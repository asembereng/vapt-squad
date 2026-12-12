# Profile: ngo-donor

Systems for UN agencies, development banks, NGOs and donor programmes: grant and donor management, scholarship systems, beneficiary registration and cash transfers, M&E platforms, data-collection tools (KoBo, ODK, SurveyCTO), project portals.

## Worst outcomes
1. Funds or entitlements go to ineligible, duplicate or fictitious beneficiaries or grantees.
2. Beneficiary data (often vulnerable people: refugees, survivors, minors) is exposed.
3. Reported results are falsified, misleading donors.
4. The organisation's reputation or donor compliance is damaged.

## Mission impact
| Level | Meaning |
|---|---|
| MI4 | Can create, alter or redirect grants, disbursements, entitlements or beneficiary eligibility, or falsify reported results without detection |
| MI3 | Exposure of vulnerable-beneficiary data; outage during a disbursement or reporting deadline |
| MI2 | Weak segregation in grant approval; limited data exposure |
| MI1 | Hygiene |

## Business invariants
- Grant and disbursement approvals follow the delegation-of-authority matrix; no self-approval.
- Beneficiary deduplication works across programmes and identifiers.
- Beneficiary data is minimised and protected according to the donor's data-protection policy (e.g. UN personal data principles, UNHCR, World Bank, EU requirements).
- Reported indicators trace back to source records.

## Default standards
ASVS Level 2, OWASP API Top 10, MASVS for field data-collection apps, ISO 27001, the donor's data-protection and information-security requirements, GDPR where EU donors or data are involved.

## Mandatory coverage
- [ ] Delegation-of-authority matrix enforced for grants and disbursements
- [ ] Beneficiary deduplication and eligibility checks cannot be bypassed
- [ ] Protection of vulnerable-group data (access, export, minimisation, retention)
- [ ] Field data-collection: device storage, sync, form tampering
- [ ] Indicator and report integrity back to source records
- [ ] Bulk export and reporting endpoints restricted and logged

## Scenarios
1. Programme officer approves their own grant amendment.
2. Duplicate beneficiaries enrolled under different IDs receive double payments.
3. Exported beneficiary list leaks through a shared link.
4. Indicator figures edited after reporting without trace.
