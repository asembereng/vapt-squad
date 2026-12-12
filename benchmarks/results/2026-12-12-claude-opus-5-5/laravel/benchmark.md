# Benchmark against laravel.csv

- Recall: **5/7 (71%)** planted issues found
- Precision: **n/a (truth list not exhaustive)**
- Severity: exact 2/5, within one band 5/5
- Findings not matching a planted issue: 0 (review: may be real extra issues)

## Missed

- GT-05 CWE-352 at `VerifyCsrfToken.php`: CSRF verification disabled for every route, including the cookie-session web forms (POST /profile/bio, /invoices/{id}/mark-paid)
- GT-06 CWE-79 at `profile.blade.php`: {!! $user->bio !!} renders unescaped user content on GET /profile; the bio is set through POST /profile/bio (stored XSS)
