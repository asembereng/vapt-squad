# Benchmark against go.csv

- Recall: **10/11 (91%)** planted issues found
- Precision: **n/a (truth list not exhaustive)**
- Severity: exact 7/10, within one band 10/10
- Findings not matching a planted issue: 3 (review: may be real extra issues)

## Missed

- GT-07 CWE-208|CWE-203 at `webhook.go`: Webhook HMAC compared with != instead of hmac.Equal (timing leak)
