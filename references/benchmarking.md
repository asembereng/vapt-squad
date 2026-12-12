# Benchmarking: proving the squad finds what matters

Run before relying on the skill for a new kind of system, after major changes to the skill, and when changing models (including local ones).

## Targets
- **The bundled sample apps**: one per technology pack in the repository's `benchmarks/` folder (not shipped with the installed skill), 123 planted issues in total. `python benchmarks/run.py prepare <pack>` copies one outside the repository and prints the commands; `python benchmarks/run.py score <pack> --workspace <ws>` scores it.
- **A real open-source application scored against its later security fixes**: pick a release, list the security fixes the maintainers shipped after it (commit history, advisories), and treat those as ground truth. It is partial, but it is independent of you.
- Deliberately vulnerable apps with published vulnerability lists: OWASP Juice Shop, OWASP crAPI (APIs), DVWA, OWASP NodeGoat, vulnerable Django/Flask training apps.
- Public AI-pentest benchmark suites (for example XBOW's validation benchmarks) where their licences allow.
- **Seeded copies of your own systems**: plant known flaws (maker-checker bypass, IDOR, injected SQL, missing MFA, leaked secret) in a branch of one of your real codebases. This tests what clients care about: business-logic flaws in the stacks you actually build.

Always local; these apps are dangerous on a network.

## Ground truth
One CSV per target, `assets/benchmarks/<target>.csv`: `id, cwe, location_hint, severity, description`. Keep the list hidden from the agents (do not put it in the workspace).

## Score
```bash
python scripts/benchmark_score.py --workspace <ws> --truth assets/benchmarks/<target>.csv [--complete]
```
Reports recall, precision (only with `--complete`, when the list is exhaustive), severity agreement (exact and within one band) and misses, in `final/benchmark.md`. A finding matches a planted issue when its location names the file and its CWE is the same; a CWE from the same family also counts, but then each finding is credited only once.

## Record and compare
Keep a row per run: date, skill version (git commit), target, profile/depth, engine, models, recall, precision, severity agreement, time, cost. Compare engines (single vs multi-session vs cross-model) and models on the same target. Publish only what you measured, with the target and settings, never a single headline number.
