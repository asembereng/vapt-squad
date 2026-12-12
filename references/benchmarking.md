# Benchmarking: proving the squad finds what matters

Run before relying on the skill for a new kind of system, after major changes to the skill, and when changing models (including local ones).

## Targets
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
Reports recall, precision (only with `--complete`, when the list is exhaustive), severity agreement and misses, in `final/benchmark.md`.

## Record and compare
Keep a row per run: date, skill version (git commit), target, profile/depth, engine, models, recall, precision, time, cost. Compare engines (single vs multi-session vs cross-model) and models on the same target. Publish only what you measured, with the target and settings, never a single headline number.
