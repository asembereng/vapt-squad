# Profile: generic

Use when no other profile fits. Ask the user one question to fill in the worst outcomes: "What is the worst thing that could happen with this system: money lost, wrong decisions, data exposed, or the service stopping?" Record the answer in `decisions.md` and use it to define MI4/MI3.

## Mission impact (default)
| Level | Meaning |
|---|---|
| MI4 | Can alter, fabricate or delete the system's core business records, or take full administrative control, without detection |
| MI3 | Service outage at a critical time; mass data exposure |
| MI2 | Limited data exposure; weakened role separation |
| MI1 | Hygiene |

## Default standards
ASVS Level 2, OWASP Top 10, OWASP API Top 10, CIS benchmarks for the platform, applicable data-protection law.

## Mandatory coverage
- [ ] Core business records: who can create, change and delete them, and is it logged
- [ ] Administrative functions isolated and protected by MFA

## Scenarios
1. Low-privilege user reaches an admin function.
2. Records of one user are read or changed by another.
3. Outage at the system's busiest time.
