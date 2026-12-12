# Profile: gov-finance

Public financial management and human-resource systems: payroll, HRMIS, pensions, IFMIS, revenue and tax administration, procurement, grants to the public sector, civil-service verification.

## Worst outcomes
1. Money is paid to the wrong person, a ghost employee or a fraudulent supplier, or an amount is altered.
2. Revenue is under-assessed, a liability is erased, or a tax/penalty record is changed.
3. Payroll or payments cannot run on time.
4. Salary, tax or identity data of staff and citizens is exposed.

## Mission impact
| Level | Meaning |
|---|---|
| MI4 | Can create, change or redirect a payment, payee, bank account, salary component, assessment or liability without the required approvals, or hide it from the audit trail |
| MI3 | Can stop or delay a payroll or payment run; mass exposure of salary, tax or bank data |
| MI2 | Breaks segregation of duties (maker-checker) without moving money; limited data exposure |
| MI1 | Hygiene |

## Business invariants
- Maker and checker are different people for every financial or master-data change (payee, bank account, grade, allowance, rate).
- Bank details change only through a verified process and trigger notification.
- Every payment line reconciles to an approved source (establishment, contract, assessment).
- Totals in the system equal totals sent to the bank/treasury file, and the file cannot be altered between generation and transmission.
- Back-dated or retroactive changes are flagged and approved.

## Adversaries
Payroll officer creating ghost employees; HR officer altering grades; IT administrator with database access; colluding maker-checker pair; external fraudster with phished credentials; vendor insider; ransomware group.

## Default standards
ASVS Level 2 (Level 3 for payment and master-data paths), OWASP API Top 10, ISO 27001 Annex A, COSO/INTOSAI internal-control principles (segregation of duties, authorisation, reconciliation), national public-finance and data-protection laws.

## Tighter remediation windows
High on payment or master-data paths fixed before the next payroll or payment run.

## Mandatory coverage
- [ ] Maker-checker enforced server-side on payee, bank account, salary and rate changes
- [ ] Bank-file / payment-file integrity from generation to transmission (hash, signing, protected location)
- [ ] Payroll/payment totals recomputed independently and reconciled to the transmitted file
- [ ] Ghost-employee and duplicate-payee detection (same bank account, ID, phone across records)
- [ ] Retroactive and back-dated changes flagged and approved
- [ ] Bulk import and integration endpoints (HR, banks, treasury) authenticated and validated
- [ ] Direct database changes to financial tables detected
- [ ] Period close: closed periods cannot be altered

## Scenarios
1. Payroll officer adds a ghost employee and pays them for three months.
2. Insider changes a supplier's bank account just before a payment run.
3. One person acts as maker and checker through a second account.
4. Payment file altered after approval, before upload to the bank.
5. Ransomware on payroll day; time to restore and pay.
