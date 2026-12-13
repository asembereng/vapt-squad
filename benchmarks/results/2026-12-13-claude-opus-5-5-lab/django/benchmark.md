# Benchmark against django.csv

- Recall: **7/8 (88%)** planted issues found
- Precision: **n/a (truth list not exhaustive)**
- Severity (technical): exact 6/7, within one band 7/7
- Findings not matching a planted issue: 2 (review: may be real extra issues)

## Missed

- GT-01 CWE-798|CWE-321 at `settings.py`: SECRET_KEY hard-coded in settings

## Severity against the reference CVSS 4.0 vectors

Technical severity is the CVSS band of the finding's score; priority also includes mission impact.

| Planted | Finding | Reference | Finding (CVSS band) | Priority | Metrics that differ (finding≠reference) |
|---|---|---|---|---|---|
| GT-02 | F-403 | medium | medium | Medium | — |
| GT-03 | F-301 | high | high | Critical-Silent | — |
| GT-04 | F-102 | high | high | Critical-Silent | — |
| GT-05 | F-401 | high | medium | High | VI N≠H, VA N≠H |
| GT-06 | F-101 | medium | medium | Medium | — |
| GT-07 | F-402 | high | high | Critical-Silent | — |
| GT-08 | F-302 | medium | medium | Medium | — |

Metrics most often scored differently: VI (1), VA (1)
