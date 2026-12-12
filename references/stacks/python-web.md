# Stack: Python web without Django (FastAPI, Flask, Starlette, Litestar, aiohttp, Quart)

Detected by `fastapi`, `flask`, `starlette`, `litestar`, `aiohttp`, `quart`, `sanic` or `tornado` in `requirements*.txt` / `pyproject.toml`. Django projects use the `django` pack.

## Tools
Bandit; Semgrep (`p/python`, `p/flask`, plus FastAPI rules in `p/python`); CodeQL `python`; pip-audit; gitleaks; Schemathesis against the OpenAPI schema (`/openapi.json`) of a local instance; Burp/ZAP.

## Mandatory coverage
- [ ] Authentication on every route: FastAPI dependencies (`Depends(get_current_user)`) at router level (`APIRouter(dependencies=[...])`), not only on some endpoints; Flask `@login_required` or `before_request` hooks; WebSocket and background routes included
- [ ] Object-level authorization in queries (owner/tenant from the token, not from path or body)
- [ ] Pydantic models: separate input models (no `role`, `is_admin`, `owner_id`, `status` on create/update), `extra="forbid"` on security-relevant models; response models that do not leak `password_hash` or internal fields
- [ ] SQL: f-strings or `%` into `text()`, `execute()`, `cursor.execute()`; SQLAlchemy `order_by(text(user))`
- [ ] Templates: Jinja2 `Environment(autoescape=False)` or `render_template_string(user_input)` (server-side template injection); `|safe` and `Markup()` on user data
- [ ] Deserialisation and evaluation: `pickle`, `marshal`, `shelve`, `yaml.load` without `SafeLoader`, `eval`/`exec`, `jsonpickle` on untrusted data (including cookies, caches and queue messages)
- [ ] Commands: `subprocess` with `shell=True`, `os.system`, `os.popen` with user input
- [ ] Files: `send_file`/`FileResponse` with user paths; `os.path.join(base, user)` (an absolute user path replaces the base); upload names not sanitised (`werkzeug.utils.secure_filename`)
- [ ] SSRF: `requests`/`httpx` with user URLs; follows redirects to internal addresses
- [ ] Flask: `SECRET_KEY` hard-coded or weak (sessions are signed, not encrypted: anyone with the key forges any session); `app.run(debug=True)` or the Werkzeug debugger reachable (remote code execution); `SESSION_COOKIE_SECURE`, `HTTPONLY`, `SAMESITE`
- [ ] FastAPI: `/docs`, `/redoc`, `/openapi.json` exposed in production when they should not be; `CORSMiddleware(allow_origins=["*"], allow_credentials=True)`; `TrustedHostMiddleware`
- [ ] JWT (`python-jose`, `PyJWT`, `authlib`): `algorithms=[...]` pinned on decode; `verify_signature`/`verify_exp` not disabled; key not hard-coded
- [ ] Async correctness: blocking calls (`requests`, `time.sleep`, CPU work) inside `async def` handlers (one slow request stalls the event loop for everyone); shared mutable state across requests
- [ ] Limits: request body size, upload size and timeouts set at the ASGI server or proxy (Uvicorn/Gunicorn/Hypercorn do not limit body size by default); rate limiting on login and OTP endpoints
- [ ] Errors: `debug=True`, tracebacks or exception messages returned to clients
- [ ] Password hashing: `passlib`/`argon2-cffi`/`bcrypt`, not `hashlib.sha256(password)`
- [ ] Dependencies pinned with hashes (`pip-compile --generate-hashes`, `uv.lock`, `poetry.lock`) and audited

## Common flaws and fixes
**Router-level authentication**
```python
router = APIRouter(prefix="/api", dependencies=[Depends(require_user)])
@router.get("/invoices/{invoice_id}")
async def get_invoice(invoice_id: int, user: User = Depends(require_user), db: AsyncSession = Depends(get_db)):
    inv = await db.scalar(select(Invoice).where(Invoice.id == invoice_id, Invoice.org_id == user.org_id))
    if inv is None:
        raise HTTPException(404)
    return InvoiceOut.model_validate(inv)
```

**Separate models**: `class UserCreate(BaseModel): model_config = ConfigDict(extra="forbid"); email: EmailStr; password: SecretStr` and set `role` on the server.

**SSTI**: never `render_template_string(request.args["t"])`; render fixed templates with data as variables.

**Flask production settings**: `SECRET_KEY` from the environment (32+ random bytes), `debug` off, `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_SAMESITE="Lax"`, run behind Gunicorn/uWSGI, never `app.run()`.

**YAML/pickle**: `yaml.safe_load`; replace pickle with JSON plus schema validation; if pickle is unavoidable between trusted services, sign it with HMAC and verify before loading.

**Blocking in async**: use `httpx.AsyncClient`, `asyncio.sleep`, or move CPU-bound work to `run_in_threadpool`/a worker queue.
