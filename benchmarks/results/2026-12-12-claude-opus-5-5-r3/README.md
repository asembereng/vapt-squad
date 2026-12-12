# Benchmark rerun: Go, 12 December 2026, Claude Opus 5.5, vapt-squad 1.4.3

Purpose: check severity after 1.4.3 added rules for scoring CVSS 4.0 vectors and reference vectors for the planted issues. The reference vectors were written **before** this run. Same blind method as before ([prompt](prompt.txt)); about 20 minutes, $5.92 of usage at API prices.

| | First run (1.4.0) | This run (1.4.3) |
|---|---|---|
| Planted issues found (automatic score) | 10/11 | 9/11 |
| Planted issues actually reported (manual review) | 10/11 | 11/11, one of them wrongly planted (below) |
| Technical severity, exact band | 9/10 | 7/9 |
| Technical severity, within one band | 10/10 | 9/9 |

**What the manual review found:**
- **Two "misses" are scoring artefacts.** The unpinned forked database driver (GT-11) was reported as F-1001 under CWE-494 (download of code without integrity check) instead of CWE-1357; both are fair, and the truth list now accepts CWE-494. The webhook's non-constant-time comparison (GT-07) is inside F-503 ("accepts an empty key, compares with != and …"), filed under CWE-345; it is left as a miss in the automatic score because the finding bundles three weaknesses.
- **One planted issue was wrong, and the validator caught it.** GT-05 claimed the int32 cast lets a salary adjustment bypass the approval limit. It does not: the limit is checked after the cast, so the stored value can never exceed it. The agent raised it (F-402) and the validator **rejected** it for that reason. The sample app now has the real bug (the limit is checked on the truncated value while the original amount is written), and the truth list describes it correctly.
- **Vectors right, scores wrong.** Three findings carry the same vector as the reference but a different score (F-502: 8.3 for a vector that scores 9.1; F-501: 8.4 for 8.6; F-1001: 5.6 for 7.4). The `cvss` package was not installed on the test machine, so `validate_findings.py` could not recompute the scores and the agents did the CVSS 4.0 arithmetic themselves. Agents choose metrics well; they should not compute the score. Next step: a bundled CVSS 4.0 calculator, so the score is always computed by a script.
- **Disagreements on metrics** were few: SQL injection scored read-only (VI:N, VA:N) where the reference assumes the driver allows writes, and the TLS-verification finding scored AV:A with AC:L where the reference uses AC:H/AT:P.

Each folder holds the findings as written, the score, the coverage summary, the engagement settings and the run summary.
