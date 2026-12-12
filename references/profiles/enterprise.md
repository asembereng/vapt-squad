# Profile: enterprise

Business systems for private companies and parastatals: ERP (Odoo, Dynamics 365, SAP), CRM, document management, intranets and collaboration (Microsoft 365, SharePoint, Teams), line-of-business apps, ports and logistics systems.

## Worst outcomes
1. Financial, inventory or operational data is altered, enabling fraud.
2. The business stops (ransomware, outage of the ERP).
3. Confidential business or employee data is exposed.
4. Tenant-wide compromise of the collaboration platform (e.g. Entra ID global admin).

## Mission impact
| Level | Meaning |
|---|---|
| MI4 | Can alter financial postings, payments, stock or contracts without approval, gain tenant-wide or ERP super-admin control, or defeat audit trails |
| MI3 | Business-stopping outage; mass exposure of confidential, HR or customer data |
| MI2 | Segregation-of-duties weaknesses; limited exposure |
| MI1 | Hygiene |

## Business invariants
- ERP access rights follow job roles; incompatible duties (create vendor + pay vendor; adjust stock + approve) are separated.
- Posted accounting entries are not edited, only reversed.
- Administrative access to the tenant and ERP is limited, protected by phishing-resistant MFA and monitored.
- External sharing of documents is controlled.

## Default standards
ASVS Level 2, OWASP API Top 10, CIS benchmarks (OS, database, Microsoft 365), Microsoft Secure Score / Entra ID recommendations, ISO 27001, ERP vendor security guides, national data-protection law.

## Mandatory coverage
- [ ] ERP role and record-rule review; segregation-of-duties conflicts
- [ ] Posted-entry immutability and period close
- [ ] Custom modules and integrations: authentication, injection, sudo/elevated access
- [ ] Tenant admin roles, MFA/Conditional Access, legacy authentication, guest access
- [ ] External sharing and data-loss settings in collaboration tools
- [ ] Backup and restore of ERP and tenant data

## Scenarios
1. Employee creates a vendor and approves payment to it.
2. Phished admin account leads to tenant-wide data access.
3. Custom ERP module exposes records through an unauthenticated route.
4. Ransomware stops the ERP at month end.
