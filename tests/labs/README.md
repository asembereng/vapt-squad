# Lab smoke-test apps

Tiny apps, one per lab template, used to check that `scripts/lab.py` builds, starts and seeds each stack, and
that a proof can be run from the toolbox. They share one API and **one deliberate flaw**: any logged-in user
can read any note (`GET /api/notes/{id}` has no owner check), so a test can show a canary being read across
accounts. Never deploy them.

| App | Stack | Storage | Port | Exercises |
|---|---|---|---|---|
| node | Express | PostgreSQL (lab database container) | `PORT` | database side-container, `DATABASE_URL` |
| python | FastAPI | SQLite in `/data` | `PORT` (uvicorn) | Python template, ASGI detection |
| spring | Spring Boot | in memory | `--server.port` | Maven build, fat jar |
| go | net/http | in memory | `PORT` | Go build, main package detection |
| rust | axum | in memory | hard-coded 8080 | release build, port detection |
| dotnet | ASP.NET Core minimal API | in memory | `ASPNETCORE_URLS` from `PORT` | .NET SDK choice, `dotnet publish`, assembly detection |
| wordpress | a plugin with a REST route | MariaDB (lab container) | Apache on 8000 | plugin install and activation, in-app seed with application passwords, private canary posts |

API: `POST /api/register {username,password}`, `POST /api/login {username,password}` → `{token}`,
`POST /api/notes {title}` and `GET /api/notes/{id}` with `Authorization: Bearer <token>`, `GET /` → `ok`.
The WordPress plugin is different: its flaw is `GET /wp-json/vapt-smoke/v1/note/{id}`, which returns any post, private ones included, to any logged-in user, and the lab seeds it itself (no hook). The other folders have the same `vapt-lab-seed-http.py`, which registers the lab accounts, logs them in and creates
one canary note per account.

Run one (needs Docker and the toolbox image):

```bash
mkdir -p /tmp/lt && cp -R tests/labs/go /tmp/lt/app
python scripts/preflight.py --target /tmp/lt/app --sandbox lab --out /tmp/lt/assessment
python scripts/lab.py up --workspace /tmp/lt
python scripts/toolbox.py run --workspace /tmp/lt --lab -- \
  'curl -s -H "Authorization: Bearer $VAPT_LAB_USER_1_TOKEN" "$VAPT_LAB_URL/api/notes/3"'
python scripts/lab.py down --workspace /tmp/lt
```
