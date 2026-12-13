# Test lab (django)

Throwaway copy of `<run folder>/target/django`, reachable only from the toolbox at **http://app:8000** (`python scripts/toolbox.py run --lab -- …`). No internet, no published ports.

## Accounts

| Role | Username | Environment variables |
|---|---|---|
| admin | `lab-admin` | `VAPT_LAB_ADMIN_USER`, `VAPT_LAB_ADMIN_PASSWORD`, `VAPT_LAB_ADMIN_SESSION` |
| user | `lab-user-1` | `VAPT_LAB_USER_1_USER`, `VAPT_LAB_USER_1_PASSWORD`, `VAPT_LAB_USER_1_SESSION` |
| user | `lab-user-2` | `VAPT_LAB_USER_2_USER`, `VAPT_LAB_USER_2_PASSWORD`, `VAPT_LAB_USER_2_SESSION` |

Passwords, sessions and tokens are only in `accounts.json` (mode 0600) and in the environment of toolbox commands. They are synthetic and valid only in this lab.

## Canary records

Prove impact (P3) by reading or changing one of these, never anything else.

| Canary | Where | Record | Belongs to |
|---|---|---|---|
| `CANARY-ADMIN-0001` | auth.User.first_name | 1 | admin |
| `CANARY-USER-1-0001` | auth.User.first_name | 2 | user |
| `CANARY-USER-2-0001` | auth.User.first_name | 3 | user |
| `CANARY-APPLICATION-0001` | awards.Application | 1 | admin |
| `CANARY-APPLICATION-0002` | awards.Application | 2 | user |
| `CANARY-APPLICATION-0003` | awards.Application | 3 | user |

## How the lab differs from the real system

- Database: SQLite in a lab volume, not the production engine; SQL dialect differences can hide or create injection behaviour, so confirm SQL findings in code (P1) too.
- Cache and email: in memory. Secret key: random for this lab. Allowed hosts: the lab names.
- Data: synthetic accounts and canaries only. Integrations with outside services do not work (no internet).
- Everything else is the project's own code and settings, including DEBUG and middleware.

## Left out of the copy

`.git`
