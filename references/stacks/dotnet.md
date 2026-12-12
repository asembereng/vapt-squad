# Stack: .NET / ASP.NET Core / Dynamics 365

Detected by `*.csproj`, `*.sln`, `Program.cs`, `appsettings.json`; Dynamics 365 / Power Platform solution folders.

## Tools
Semgrep (`p/csharp`); Roslyn analyzers / Security Code Scan; `dotnet list package --vulnerable --include-transitive`; gitleaks; Burp/ZAP.

## Mandatory coverage
- [ ] `[Authorize]` with policies on every controller/endpoint; no `[AllowAnonymous]` on sensitive actions; resource-based authorization for object access
- [ ] Model binding over-posting (bind DTOs, not entities)
- [ ] EF Core `FromSqlRaw`/`ExecuteSqlRaw` with interpolation
- [ ] Secrets in `appsettings*.json` vs Key Vault / user secrets
- [ ] Data Protection keys persisted and protected
- [ ] Deserialisation (`TypeNameHandling` in Newtonsoft.Json, BinaryFormatter)
- [ ] Antiforgery on cookie-authenticated forms
- [ ] Dynamics 365: security roles, business units, field-level security, plug-ins running as SYSTEM, custom APIs
- [ ] Integrations (Azure Functions, Logic Apps) authentication and managed identity

## Common fixes
- `services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());` so new endpoints are protected by default.
- Use `FromSql($"...")` (parameterised interpolation) instead of `FromSqlRaw` with concatenation.
- Never set `TypeNameHandling.All`; use `System.Text.Json`.
