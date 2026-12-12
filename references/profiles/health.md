# Profile: health

Health insurance and claims (e.g. openIMIS), health information systems (DHIS2), electronic health records, laboratory and pharmacy systems, FHIR/HL7 integrations, telemedicine.

## Worst outcomes
1. Clinical or claims data is altered, causing wrong care or fraudulent payment.
2. Patient data is exposed, especially sensitive conditions.
3. Services are unavailable when care or claims depend on them.
4. Fraudulent claims or enrolments are approved.

## Mission impact
| Level | Meaning |
|---|---|
| MI4 | Can alter clinical records, prescriptions, results or claims decisions, create fraudulent claims or beneficiaries, or defeat the audit trail |
| MI3 | Mass exposure of health data; outage affecting care or claims; false public health statistics |
| MI2 | Limited exposure; weakened role separation between clinical, claims and admin users |
| MI1 | Hygiene |

## Business invariants
- Only the treating or authorised role can read or change a patient's record; access is logged and reviewable ("break-glass" is logged and alerted).
- Claims are adjudicated against valid enrolment, policy and tariff; approvers cannot approve their own claims.
- Integration messages (FHIR/HL7, DHIS2 sync) are authenticated, validated and traceable.
- Aggregated statistics can be traced to facility-level records.

## Adversaries
Fraudulent provider or claims officer; curious or malicious staff browsing records; insider selling data; ransomware group (frequent in health); compromised integration partner.

## Default standards
ASVS Level 2 (Level 3 for clinical and claims-decision paths), OWASP API Top 10, MASVS for community-health apps, HL7 FHIR security guidance (SMART on FHIR/OAuth scopes), ISO 27001/27799, national health-data and data-protection laws (HIPAA/GDPR-equivalent principles where local law is silent).

## Mandatory coverage
- [ ] Patient-level access control and access logging, including break-glass
- [ ] Claims workflow: eligibility, tariff, duplicate claims, self-approval
- [ ] FHIR/HL7/DHIS2 interfaces: authentication, scopes, input validation, replay
- [ ] Sensitive-data classification (HIV, mental health, reproductive health) and extra protection
- [ ] Offline/mobile data collection security and sync conflict handling
- [ ] Ransomware resilience: immutable backups, restore time

## Scenarios
1. Provider submits duplicate or inflated claims that pass adjudication.
2. Staff member browses records of a public figure without detection.
3. Forged FHIR message alters a lab result.
4. Ransomware encrypts the claims database during a payment cycle.
