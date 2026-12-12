# Benchmark against django.csv

- Recall: **7/8 (88%)** planted issues found
- Precision: **n/a (truth list not exhaustive)**
- Severity: exact 1/7, within one band 5/7
- Findings not matching a planted issue: 3 (review: may be real extra issues)

## Missed

- GT-06 CWE-285 at `approvals.py`: approve() does not refuse approval by the officer who verified the application (maker-checker)
