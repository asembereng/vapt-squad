# Stack: Django / Python

Detected by `manage.py`, `settings.py`, `django` in requirements/pyproject.

## Tools
`python manage.py check --deploy`; Semgrep (`p/django`, `p/python`); Bandit; pip-audit; gitleaks/trufflehog; Trivy for images; sqlmap only on local instances; Burp/ZAP for dynamic tests.

## Mandatory coverage
- [ ] `check --deploy` clean in production settings (DEBUG, SECRET_KEY source, ALLOWED_HOSTS, secure cookies, HSTS, SSL redirect)
- [ ] Every view/viewset has an explicit permission (no reliance on DRF defaults being changed later); object-level checks in `get_queryset`/`get_object`
- [ ] Querysets filtered by the authenticated user's scope (tenant, region, ownership), not by request parameters
- [ ] Serializers: explicit `fields`, read-only sensitive fields (no mass assignment of `is_staff`, `owner`, `status`, `approved_by`)
- [ ] Raw SQL, `.extra()`, `RawSQL`, f-strings in queries
- [ ] Django admin: exposure, MFA, which models are editable there (admin edits can bypass workflow and audit)
- [ ] Management commands, migrations, data migrations and Celery tasks that modify critical data
- [ ] File uploads: storage location, content-type checks, served from a separate domain or with `Content-Disposition`
- [ ] Templates: `|safe`, `mark_safe`, `autoescape off`; HTMX/Alpine attribute injection
- [ ] CSRF exemptions (`@csrf_exempt`) justified
- [ ] Pickle/YAML deserialisation, `eval`, `subprocess` with user input
- [ ] Database role used by the app is not superuser/owner (otherwise RLS and triggers can be bypassed)

## Common flaws and fixes
**Missing object-level authorization**
```python
class SubmissionViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated, HasMFA, CanAccessSubmission]
    def get_queryset(self):
        return Submission.objects.filter(station__in=self.request.user.allowed_stations())
```
Enforce in the queryset so list, detail, update and delete are all covered; add a test per role.

**Mass assignment**: `fields = "__all__"` → list fields explicitly; mark `status`, `owner`, `verified_by`, `approved_by` as `read_only_fields`; set them in `perform_create/perform_update` from `request.user`.

**Two-person rule only in the view**: also add a database constraint (`CheckConstraint(check=~Q(approved_by=F("verified_by")), name="no_self_approval")`) and re-check inside `transaction.atomic()` with `select_for_update()` to stop races.

**Admin bypass**: register critical models with `has_change_permission → False` or read-only admins; route changes through the workflow service so the audit ledger is written.

**Settings**: `SECURE_HSTS_SECONDS=31536000`, `SESSION_COOKIE_SECURE=True`, `CSRF_COOKIE_SECURE=True`, `SESSION_COOKIE_HTTPONLY=True`, `SECURE_CONTENT_TYPE_NOSNIFF=True`, `X_FRAME_OPTIONS="DENY"`, CSP via middleware with nonces; `SECRET_KEY` from the environment or a secrets manager, never in the repo.

**PostgreSQL row-level security**: the app connects as a role without `BYPASSRLS` and is not the table owner; use `FORCE ROW LEVEL SECURITY`.
