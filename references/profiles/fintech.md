# Profile: fintech

Payments, remittance and money transfer, e-money and wallets, banking channels, lending, FX, card processing, switches, mobile money integrations.

## Worst outcomes
1. Money is created, moved, duplicated or redirected without authorisation.
2. Ledger balances no longer reconcile to settlement or bank statements.
3. Customer accounts are taken over at scale.
4. Card, bank or identity (KYC) data is exposed.
5. AML/sanctions controls are bypassed.

## Mission impact
| Level | Meaning |
|---|---|
| MI4 | Can create, alter, duplicate or redirect funds or ledger entries, bypass limits or sanctions screening, or defeat reconciliation |
| MI3 | Account takeover at scale; outage of payment processing; exposure of card, bank or KYC data |
| MI2 | Limited data exposure; weakened maker-checker on back-office operations; audit gaps without fund movement |
| MI1 | Hygiene |

## Business invariants
- The ledger is double-entry and append-only; every movement balances and has an authorised source.
- Transactions are idempotent: retries and replays never move money twice.
- Amounts, currencies, FX rates and fees are computed server-side, with correct rounding.
- Limits, velocity rules, sanctions and AML screening cannot be bypassed by any channel (web, app, API, back office, partner).
- Customer funds reconcile daily to safeguarding / settlement accounts.
- Back-office adjustments need maker-checker and are reported.

## Adversaries
Account-takeover fraudster; money-mule network; malicious customer abusing races and rounding; corrupt agent or partner; back-office insider; compromised partner API; organised crime; ransomware group.

## Default standards
PCI DSS 4.0 (if card data is in scope), ASVS Level 3 on money paths, OWASP API Top 10, MASVS L2 for mobile apps, SWIFT CSCF (where relevant), ISO 27001, the regulator's operational-resilience and safeguarding rules (e.g. FCA, BCEAO, the central bank), AML/CFT regulations.

## Tighter remediation windows
High on money paths fixed before go-live; Critical within 72 hours if live.

## Mandatory coverage
- [ ] Idempotency and replay protection on every money-moving endpoint
- [ ] Race conditions (concurrent withdrawals, double spend, parallel FX quotes)
- [ ] Server-side amount, fee, FX and rounding computation; negative, zero, huge and fractional amounts
- [ ] Limits, velocity, sanctions and AML screening applied on every channel including partner APIs and back office
- [ ] Ledger integrity: double-entry, append-only, independent recomputation of balances
- [ ] Reconciliation to settlement/safeguarding accounts
- [ ] Account takeover defences: MFA/step-up for payees and limits, device binding, SIM-swap considerations
- [ ] Webhook and callback authenticity (payment gateways, mobile money)
- [ ] KYC document storage and access
- [ ] Back-office maker-checker and adjustment reporting

## Scenarios
1. Concurrent requests double-pay a transfer.
2. Attacker manipulates FX rate or fee in the client request.
3. Forged payment-provider callback marks an unpaid transaction as paid.
4. Account takeover via password reset or SIM swap, then payee change and transfer.
5. Back-office insider makes an unapproved balance adjustment.
6. Sanctions screening bypassed through a partner channel.
