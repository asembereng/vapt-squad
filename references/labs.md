# Test labs: proving findings on a throwaway copy

A lab is a running copy of the app under test, built from the code, with synthetic data, on a container network with no internet, with its databases beside it. It turns "the code looks vulnerable" (P1) into "we did it on a copy" (P2) and "we read or changed this canary record and nothing else" (P3), without touching any real system. Labs need `--sandbox lab` (the person's choice, see `sandbox.md`), a container runtime and the toolbox image.

## Contents
1. Supported stacks
2. Lifecycle
3. Databases
4. Accounts, sessions and canaries
5. Proof workflow
6. Seed hooks
7. Browser proof
8. What a lab is and is not
9. Safety

## 1. Supported stacks

| Stack | Detected by | Lab |
|---|---|---|
| Django | `manage.py` naming `DJANGO_SETTINGS_MODULE` (top two levels) | Python 3.13; dependencies from `requirements*.txt` or `pyproject.toml`; the project's settings with SQLite, in-memory cache and email, random secret key; `runserver` on port 8000 |
| Laravel | `artisan` + `composer.json` requiring `laravel/framework` | PHP 8.4; `composer install` of the project's own versions (vulnerable ones included); a synthetic `.env` with SQLite; `artisan serve` on port 8000 |
| Spring Boot | `pom.xml` or `build.gradle(.kts)` using Spring Boot | JDK 21 build with the project's `mvnw`/`gradlew` (or Maven/Gradle), tests skipped; JRE 21 runs the boot jar with `--server.port` |
| FastAPI, Flask | `fastapi` or `flask` in `requirements.txt`/`pyproject.toml`, and the file that creates the app object | Python 3.13; uvicorn (FastAPI) or gunicorn (Flask) serving the detected `module:app` |
| Node.js | `package.json` with a server framework (Express, Fastify, Koa, NestJS, Hapi, Next…) or a `start` script | Node 22; `npm ci`/`yarn`/`pnpm` from the lock file, `npm run build` if present; `npm start`, or the `main` file |
| Go | `go.mod` and a `package main` with `func main` (root first, then `cmd/…`) | Go 1.27 build of that package; the binary runs from the project folder |
| Rust | `Cargo.toml` with a binary (`[[bin]]` or `src/main.rs`) | Rust 1.100 release build; the binary runs on a slim Debian image |
| ASP.NET Core | a `*.csproj` using `Microsoft.NET.Sdk.Web` | `dotnet publish` with the .NET 10 SDK for `net10.0` projects, otherwise .NET 9 (older targets run on the 9 runtime with roll-forward, noted in `lab.md`); `ASPNETCORE_URLS` on the lab port; connection strings as `ConnectionStrings__DefaultConnection` (and `__Redis`, `__MongoDb`) |
| WordPress | a plugin (a PHP file with a `Plugin Name:` header), a theme (`style.css` with `Theme Name:`) or a site folder with `wp-content` | WordPress 6 on PHP 8.3 with Apache on port 8000 as `www-data`, a MariaDB lab container, wp-cli; the plugin or theme is installed and activated (for a site, its `wp-content` plugins and themes, into an empty database) |

Other stacks keep `toolbox`. Every app gets `PORT` (and `HOST`, `ADDR`, `BIND`, `SERVER_PORT`) set to its lab port. Apps that read `PORT` listen on 8000; for Go, Rust and Node apps that hard-code a port, the lab detects it from the code (`lab.py plan` shows it) and warns if the app listens on localhost only, which other containers cannot reach. If an app needs other environment variables to start, give synthetic values with `lab.py up --env-file FILE`, never real secrets. `--prepare "npx prisma migrate deploy"` runs a command before the app starts; `--start "…"` replaces the start command; `--port` overrides the detected port.

## 2. Lifecycle

```bash
python scripts/lab.py plan   --workspace <ws>    # stack, image, accounts, seed hook; changes nothing
python scripts/lab.py up     --workspace <ws>    # build (first time), start, wait, seed, snapshot
python scripts/lab.py status --workspace <ws>
python scripts/lab.py reset  --workspace <ws>    # back to the freshly seeded state (after a destructive test)
python scripts/lab.py logs   --workspace <ws>
python scripts/lab.py down   --workspace <ws>    # remove container, network, volume, image and lab credentials
```

`up` copies the target without `.git`, `.env` files, keys and certificates, local databases and dumps, virtualenvs, `vendor`, `node_modules`, build output (`target/`, `dist/`, `build/`) and symlinks (`assessment/lab/left-out.json` lists what was left out), builds `vapt-lab-<id>` (dependencies are installed with network, in the build container), creates the internal network `vapt-lab-<id>` and starts the app as user 10001 with no Linux capabilities, `no-new-privileges`, a process and memory limit, no published ports and a lab volume for its data. It waits until the app answers, seeds accounts and canaries, takes a snapshot, records the lab in `engagement.json` and writes `assessment/lab/lab.md`. `--rebuild` rebuilds the image and starts from an empty database. `reset` restores a snapshot for Django and Laravel; for the other stacks (WordPress included) it recreates the app and its databases and seeds again, so canary ids and tokens change (read the new ones in `lab.md`).

## 3. Databases

For stacks other than Django and Laravel (which use SQLite), the lab reads the dependency manifests and starts what the app needs beside it, on the same internal network, each with a random password stored in `assessment/lab/services.json` (mode 0600):

| Detected from | Container (alias) | The app receives |
|---|---|---|
| `pg`, `psycopg`, `asyncpg`, `pgx`, `lib/pq`, `tokio-postgres`, sqlx/Prisma with Postgres, the PostgreSQL JDBC driver | PostgreSQL 17 (`db`) | `DATABASE_URL`, `PG*`, `POSTGRES_*`, `SPRING_DATASOURCE_*` |
| `mysql2`, `pymysql`, `mysqlclient`, `go-sql-driver/mysql`, the MySQL or MariaDB JDBC driver | MariaDB 11 (`mysql`) | `DATABASE_URL`, `MYSQL_*`, `DB_*`, `SPRING_DATASOURCE_*` |
| `redis`, `ioredis`, `go-redis`, Spring Data Redis, Jedis, Lettuce | Redis 7 (`redis`) | `REDIS_URL`, `REDIS_HOST`, `SPRING_DATA_REDIS_HOST` |
| `mongodb`, `mongoose`, `pymongo`, `motor`, the Go Mongo driver, Spring Data MongoDB | MongoDB 8 (`mongo`) | `MONGODB_URI`, `MONGO_URL`, `SPRING_DATA_MONGODB_URI` |

If two SQL databases are detected, the first keeps `DATABASE_URL`. Database containers run with only the capabilities their images need to switch to their own user, `no-new-privileges` and memory limits; their data is removed with the lab. Apps that create their schema on start work as they are; others need `--prepare` with the project's migration command. `lab.py logs --service postgres` shows a database's log.

## 4. Accounts, sessions and canaries

One account per role in the engagement's `auth` block, or `admin` plus two `user` accounts by default. The second account of a role is put in a different organisation where the schema has one (`organisation_id`), for cross-tenant tests. Each account gets:

- a username and a random password;
- a canary marker (`CANARY-ADMIN-0001`, `CANARY-USER-1-0001`…) in its name;
- **Django:** a ready session (cookie name in `VAPT_LAB_SESSION_COOKIE`), created through the project's own session engine; membership of a group named after the role; staff and superuser for admin roles;
- **Laravel:** a Sanctum API token when Sanctum is installed; `role`, `is_admin` and `organisation_id` set when those columns exist.
- **WordPress:** a WordPress user with the matching role (`administrator` for admin roles, a WordPress role of the same name if one exists, otherwise `subscriber`), an application password for the REST API, and one **private post** titled with its canary. Send `Authorization: $VAPT_LAB_<KEY>_AUTH` (`Basic …`); a proof that another role can read `/wp-json/wp/v2/posts/<id>` of a private post it does not own is a P3 canary read. Seed hooks are not supported for WordPress yet.
- **Other stacks:** whatever the project's HTTP seed hook returns (usually an API token from the app's own login); without a hook, the accounts are listed as not seeded, and the agent registers them through the app's sign-up with the lab credentials, then records the canary records it creates with `lab.py canary --add CANARY-NOTE-0001 --where "notes" --id 4 --owner user`.

Credentials are stored only in `assessment/lab/accounts.json` (mode 0600) and reach toolbox commands as environment variables: `VAPT_LAB_URL`, `VAPT_LAB_<KEY>_USER`, `_PASSWORD`, `_SESSION`, `_TOKEN`, and `_AUTH` (a ready `Authorization` header value, `Bearer …` or `Basic …`) (the keys are in `lab.md`). `toolbox.py run --lab` replaces their values with the variable names in its output and in the evidence chain, and `validate_findings.py` rejects a finding that contains one.

## 5. Proof workflow

1. Trace the flaw in code first (P1). The lab confirms behaviour; it does not replace reading the code.
2. Reproduce from the toolbox, on the lab network, with the lab accounts. Quote commands in single quotes so the variables expand inside the toolbox:
   ```bash
   python scripts/toolbox.py run --workspace <ws> --lab --agent A03 -- \
     'curl -s -b "$VAPT_LAB_SESSION_COOKIE=$VAPT_LAB_USER_1_SESSION" "$VAPT_LAB_URL/api/applications/3/"'
   ```
3. **P2** when the behaviour shows (a bypassed check, an error, a difference between accounts). **P3** when impact is shown on a canary record: read another account's canary, or change one canary field. Name the canary in the finding's Evidence; the validator warns on a P3 finding in a lab engagement that names none.
4. After anything destructive, `lab.py reset`. Never use a lab to test denial of service.
5. Record what the lab cannot show (see section 6) in the finding when it matters, for example an injection that depends on the production database engine.

## 6. Seed hooks

A project, or the assessor with the client's agreement, can add synthetic domain records so impact can be shown on real features:

- **Django:** `vapt-lab-seed.py` in the app folder (or `--seed PATH`). It runs inside `manage.py shell` with `ACCOUNTS` (role, username, id) defined; append `{"canary", "where", "id", "owner"}` entries to `CANARIES`.
- **Laravel:** `vapt-lab-seed.php`. It runs inside the booted application with `$ACCOUNTS` defined; append to `$CANARIES`.
- **Any other stack:** `vapt-lab-seed-http.py`, run in the toolbox on the lab network with `VAPT_LAB_URL` and `VAPT_LAB_ACCOUNTS` (role, username, password, canary) set. It seeds through the app's own API (sign up, log in, create records) and prints one line, `VAPT_LAB_RESULT=` followed by `{"accounts": [{"role", "username", "id", "token" or "session"}], "canaries": [...]}`. Because it uses the app's public API, it seeds exactly what a real user could create. `tests/labs/*/vapt-lab-seed-http.py` is a complete example.

Put the word `CANARY` in every seeded value that a proof might read, so a proof can show it touched nothing else. The benchmark sample apps for Django and Laravel include hooks as examples.

## 7. Browser proof

Some flaws only show in a browser: stored XSS that runs in a page, a role seeing a screen it should not, a CSRF flow. The toolbox's **browser** variant (headless Chromium from Debian, Playwright, and the `vapt-browse` helper) handles them:

```bash
python scripts/toolbox.py build --variant browser            # once (or pull, when published)
python scripts/toolbox.py run --workspace <ws> --lab --browser --agent A03 -- \
  'vapt-browse /api/notes/6 --as USER_1 --finding F-301'
```

`vapt-browse` opens one page as a lab account (its session cookie or bearer token), saves a full-page screenshot, a HAR of the traffic and a request log under `assessment/evidence/<finding>/browser/`, and prints the status, title and visible text. For multi-step proofs, a short script with the `vapt_browser` module does the same with `Session(finding=..., role=...)`, `login_form()`, `shot()` and `text()`. The helper follows only the lab, localhost and the engagement's allowed hosts, aborts everything else (listed in `blocked.json`), and replaces lab passwords, sessions and tokens in the HAR and log with their variable names. Chromium runs without its own sandbox inside the container, which keeps Docker's system-call filter on.

## 8. What a lab is and is not

It **is** the project's own code and settings, including `DEBUG`, middleware and dependencies at the versions the project declares. It **is not** production: Django and Laravel labs use SQLite (SQL behaviour can differ, so SQL findings also need P1); other labs use empty database containers of the same kind, possibly another version; cache and email may be in memory, secrets are random, configuration is synthetic, there is no internet so outside integrations fail, and there is no reverse proxy, TLS or WAF in front of it. Findings about those layers stay P1, or are tested in an authorised staging system.

## 9. Safety

- The running lab has **no internet**: the network is internal, with no published ports. Agents reach it only from toolbox containers attached with `--lab`, which then have no internet either.
- Building it **does** have network, to install dependencies; the build container sees only the filtered copy of the code.
- The lab runs code you may not have written. Nothing from your machine is mounted into it; its data lives in a lab volume removed by `lab.py down`.
- Scope: the lab is `http://lab-app:<port>` (in `$VAPT_LAB_URL`), a container name, which the scope gate treats as local. Every other host stays blocked as usual.
