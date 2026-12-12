# Stack: Microsoft 365, Entra ID and Azure

Detected by Bicep/ARM/Terraform with `azurerm`, `azure-pipelines.yml`, SharePoint/SPFx projects, Power Platform solutions, `.onmicrosoft.com` tenants in scope. Tenant and subscription reviews are **hosted** work: they need `--mode hosted` and an `--auth-ref`, and a read-only role (Global Reader, Security Reader, Reader).

## Tools
Microsoft Secure Score and Entra recommendations (read-only export); ScoutSuite or Prowler (Azure); Maester or similar Entra test frameworks; Checkov/tfsec for IaC; Microsoft Defender for Cloud recommendations; PnP PowerShell (read-only) for SharePoint sharing settings.

## Mandatory coverage
- [ ] Privileged roles: number of Global Admins, use of PIM, break-glass accounts protected and monitored
- [ ] MFA / Conditional Access for all users, phishing-resistant MFA for admins; legacy authentication blocked
- [ ] Guest and external-sharing settings (tenant, SharePoint sites, Teams)
- [ ] App registrations and enterprise apps: secrets vs certificates, expiry, excessive Graph permissions, admin consent
- [ ] Service principals and managed identities with Owner/Contributor on subscriptions
- [ ] Azure RBAC: owners, custom roles, standing access
- [ ] Network exposure: public IPs, NSGs open to the internet (SSH/RDP/DB), storage accounts allowing public blob access, Key Vault firewall
- [ ] Key Vault access model (RBAC vs access policies), soft delete and purge protection
- [ ] Diagnostic and activity logs retained and sent to a SIEM; Defender plans enabled for critical resources
- [ ] Backup vault immutability and soft delete
- [ ] Power Platform: environments, DLP policies, connectors with stored credentials
- [ ] Email: SPF, DKIM, DMARC enforcement for tenant domains

## Common flaws and fixes
- **Too many Global Admins / standing access** → at most 2–4 permanent (including break-glass), others eligible via PIM with approval and MFA; alerts on break-glass sign-in.
- **Legacy authentication allowed** → Conditional Access policy "Block legacy authentication" for all users; verify in sign-in logs.
- **App registration with client secret and `Directory.ReadWrite.All`** → replace secret with certificate or managed identity; reduce to least-privilege Graph scopes; set expiry alerts.
- **Storage account public access** → `allowBlobPublicAccess: false`, private endpoints, SAS tokens short-lived and scoped.
- **NSG allows 22/3389 from Internet** → Azure Bastion or just-in-time access; remove the rule.
- **SharePoint "Anyone" links** → tenant default to "Specific people", expiry on external links, sensitivity labels on confidential sites.
