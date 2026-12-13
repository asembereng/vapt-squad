# Benchmarks: sample apps with planted vulnerabilities

Every technology pack has a small, deliberately insecure sample app here, with the list of vulnerabilities planted in it. They let you measure what vapt-squad finds, per stack, per model and per engine, instead of trusting a feeling.

> **These apps are insecure on purpose.** They are training material. Never deploy them, never reuse their code, and run assessments against them on your own machine only. They are not included in the npm package, the `.skill` file or the installed skill.

| Pack | Sample app | Planted issues |
|---|---|---|
| `go` | Payroll API (net/http) | 11 |
| `rust` | Wallet API (Axum) | 12 |
| `java-spring` | Grants portal (Spring Boot) | 10 |
| `python-web` | Shop API (FastAPI) | 10 |
| `containers-iac` | Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions | 11 |
| `wordpress` | Donations plugin | 8 |
| `django` | Scholarship applications (DRF) | 8 |
| `odoo` | Payroll module | 7 |
| `laravel` | Invoicing API | 7 |
| `dotnet` | Clinic records API (ASP.NET Core) | 7 |
| `node` | Volunteer API (Express) | 9 |
| `flutter-android` | Field data collection app | 8 |
| `m365-azure` | Bicep, Terraform, Entra/Exchange exports, PowerShell | 8 |
| `generic-web` | Nginx, Redis, SSH, Grafana, backups | 7 |

Each app mixes classic injection flaws with the flaws scanners miss: maker-checker bypasses, missing ownership checks, unchecked arithmetic on money, race conditions, UI-only limits and dangerous platform settings.

## Run a benchmark

```bash
python benchmarks/run.py list
python benchmarks/run.py prepare go                 # copies the app outside the repo and prints the next commands
# run vapt-squad on the copy as usual (any engine, any model)
python benchmarks/run.py score go --workspace <workspace>
```

`score` reports recall (planted issues found), severity agreement (exact and within one band), the misses, and findings that match no planted issue. Those are not automatically false positives: the apps may contain real extra issues. Review them before counting.

A finding matches a planted issue when its location names the right file and its CWE is the same. A CWE from the same family also counts, but then each finding can be credited only once.

## Published results

| Date | vapt-squad | Model | Engine | Apps | Found | Details |
|---|---|---|---|---|---|---|
| 2026-12-12 | 1.4.0 | Claude Opus 5.5 | single | Go, Django, Laravel | 22/26 (85%) | [report](results/2026-12-12-claude-opus-5-5/README.md) |
| 2026-12-12 | 1.4.1 | Claude Opus 5.5 | single | Django, Laravel (rerun) | 15/15 (100%) | [report](results/2026-12-12-claude-opus-5-5-r2/README.md) |
| 2026-12-12 | 1.4.3 | Claude Opus 5.5 | single | Go (rerun, severity) | 9/11 scored, 11/11 on review | [report](results/2026-12-12-claude-opus-5-5-r3/README.md) |
| 2026-12-13 | 1.6.0 | Claude Opus 5.5 | single, lab | Django (first lab run; Laravel stopped early, not scored) | 7/8, with 3 proven on canary records (P3) | [report](results/2026-12-13-claude-opus-5-5-lab/README.md) |

All runs are listed in [`results/results.csv`](results/results.csv).

## Publishing results

Publish what you measured with its settings: date, vapt-squad version, pack, depth, engine, models, recall, severity agreement, time and cost. Do not publish a single headline number without the setup behind it.

## Adding or changing a sample app

- Keep the app small and realistic, with one planted issue per file and CWE family where possible, so scoring stays unambiguous.
- Use obviously fake secrets (`...-not-real-...`), never real token formats, so secret scanners and push protection are not triggered.
- Do not pin dependencies to versions with published vulnerabilities: plant supply-chain issues as unpinned or unreviewed sources instead.
- Add the row to `truth/<pack>.csv` (`id, cwe, location_hint, severity, cvss_vector, description`) and run `python benchmarks/run.py check`. `cwe` and `location_hint` may list alternatives separated by `|`.
- Give each planted issue a **reference CVSS 4.0 vector** that reflects the app as written: the lowest role that reaches the code, the conditions an attacker needs, and the real reach. `severity` must be the band of that vector (`check` verifies it when the `cvss` package is installed). Severity is then scored on the technical axis (the finding's CVSS band against the reference band), with the metrics that differ listed, because a finding's *priority* also carries the profile's mission impact and is not comparable across profiles. Packs without vectors are scored on priority.
