# Profile: saas

Multi-tenant software sold as a service, including our own products (e.g. grant management, scholarship management, HR and payroll SaaS).

## Worst outcomes
1. One tenant reads or changes another tenant's data.
2. Platform-wide compromise through an admin, support or integration path.
3. Outage across all tenants.
4. Breach of customer personal data, with contractual and regulatory consequences for every tenant.

## Mission impact
| Level | Meaning |
|---|---|
| MI4 | Cross-tenant read or write, platform super-admin takeover, or alteration of tenants' business records without trace |
| MI3 | All-tenant outage; mass exposure of tenant data |
| MI2 | Weakness confined to one tenant's role separation; limited exposure |
| MI1 | Hygiene |

## Business invariants
- Tenant isolation is enforced on every query, file, cache key, background job, search index, export and webhook, server-side, from the authenticated identity.
- Support/impersonation access is time-limited, approved, logged and visible to the tenant.
- Tenant offboarding deletes or returns data as the contract says.
- Secrets and keys are per tenant where the design promises it.

## Default standards
ASVS Level 2 (Level 3 for tenant isolation and admin paths), OWASP API Top 10, OWASP SAMM for the development process, CIS benchmarks, SOC 2-style controls (access, change management, availability), ISO 27001, GDPR/data-protection obligations as processor.

## Mandatory coverage
- [ ] Cross-tenant tests with two tenants, two users each, on every endpoint, file URL, export and search
- [ ] Tenant context in background jobs, caches, queues and webhooks
- [ ] Support/impersonation controls and logging
- [ ] Tenant onboarding/offboarding and data deletion
- [ ] Rate limiting and noisy-neighbour protection
- [ ] Platform admin console isolation and MFA
- [ ] Customer-facing security features (SSO, audit log export) work as documented

## Scenarios
1. Changing an ID or subdomain gives access to another tenant's records.
2. Cached report from tenant A shown to tenant B.
3. Support account abused to access a tenant silently.
4. Malicious tenant uses imports or webhooks to reach internal services (SSRF).
