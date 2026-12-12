# Benchmark against go.csv

- Recall: **9/11 (82%)** planted issues found
- Precision: **n/a (truth list not exhaustive)**
- Severity (technical): exact 7/9, within one band 9/9
- Findings not matching a planted issue: 4 (review: may be real extra issues)

## Missed

- GT-07 CWE-208|CWE-203 at `webhook.go`: Webhook HMAC compared with != instead of hmac.Equal (timing leak)
- GT-11 CWE-1357 at `go.mod`: replace directive points the database driver at an unreviewed fork; no go.sum committed

## Severity against the reference CVSS 4.0 vectors

Technical severity is the CVSS band of the finding's score; priority also includes mission impact.

| Planted | Finding | Reference | Finding (CVSS band) | Priority | Metrics that differ (finding≠reference) |
|---|---|---|---|---|---|
| GT-01 | F-301 | high | high | High | — |
| GT-02 | F-302 | high | high | High | — |
| GT-03 | F-401 | high | high | High | VI N≠H, VA N≠H |
| GT-04 | F-101 | medium | medium | Critical | — |
| GT-05 | F-102 | medium | medium | Critical-Silent | — |
| GT-06 | F-502 | critical | high | High | — |
| GT-08 | F-501 | high | high | Critical | AC L≠H, AT N≠P |
| GT-09 | F-405 | medium | high | High | VA H≠L |
| GT-10 | F-403 | medium | medium | Medium | — |

Metrics most often scored differently: VA (2), VI (1), AC (1), AT (1)
