# Authenticated testing

Most serious flaws sit behind the login: one user reading another's records, a clerk reaching an approver's action, a workflow step skipped. Testing them needs working test accounts for every role, kept separate, with credentials that never end up in notes, evidence or reports.

## 1. Accounts

- **Dedicated test accounts only**, created for the engagement on the local copy or the approved test environment. Never a real person's account, never production accounts.
- **At least two accounts per role you test horizontally** (clerk and clerk-2: can one read or change the other's data?) and **one per level you test vertically** (clerk vs approver vs administrator).
- Seed each account with its own synthetic data so cross-account access is visible.
- Plan for lockout: keep login attempts per account low (rules of engagement), and know how to unlock an account.

## 2. The `auth` block

In the engagement config (`assets/templates/engagement.example.yaml` has a full example):

| Key | Meaning |
|---|---|
| `login_type` | `form` (browser login), `sso` (identity provider in the browser), `api` (JSON login endpoint), `token` (pre-issued API token), `none` |
| `login_url` | Page where the login starts (form, sso) |
| `accounts` | One entry per account: `role`, and the **names** of environment variables: `username_env`, `password_env`, optional `totp_secret_env`, or `token_env` |
| `login_flow` | The steps a person takes, with exact field labels and button text, using `$username`, `$password`, `$totp` |
| `success_condition` | How to tell the login worked: `url_contains`, `url_equals`, `element_present`, `status_code`, `json_has` |
| `api` | For `api`: `method`, `url`, `body` with placeholders, optional `headers`, `token_path` (where the token is in the JSON response) |
| `token_check_url`, `token_header` | For `token`: a protected URL and the header format (default `Bearer $token`) |

A credential written literally in the config stops preflight (S9). Set the variables in the shell that runs the agent, not in a file inside the target or the workspace.

## 3. Check the logins before the long run

```bash
python scripts/preflight.py --config engagement.yaml --validate-auth --out <ws>/assessment
python scripts/auth_check.py --workspace <ws>            # config valid? which variables are set (never their values)
python scripts/auth_check.py --workspace <ws> --live     # api/token: one real login per account, through the scope gate
python scripts/auth_check.py --workspace <ws> --plan     # form/SSO: the browser steps to follow
```

With `--validate-auth`, stop after this step and report the result per role. A login that fails now would fail every logged-in test later.

## 4. Logging in during the assessment

- **api / token**: `auth_check.py --live` stores each role's token in `assessment/sessions/<role>.json` (owner-only permissions). Agents read the token from there for their requests and write `$token` in evidence.
- **form / SSO**: use the harness's browser tool (for example a Playwright or Chrome automation tool). Follow `login_flow` exactly. Get each value only at the moment of typing it: `auth_check.py --role clerk --value password`, and `--totp` for the current one-time code. Keep **one browser profile or session per role**, so a test never runs as the wrong user by accident. Save the browser state per role inside `assessment/sessions/` if the tool supports it.
- Confirm the success condition after logging in and before testing. If it fails twice, stop and raise a doubt ticket; do not test half-logged-in.
- Avoid logout, password-change and account-deletion actions unless they are the test: they destroy the session other agents rely on. Use a separate account for those tests.
- Record the outcome per role in `assessment/auth-status.json`.

## 5. Credentials never written down

The evidence chain masks the values of the test-account variables as `$username`, `$password`, `$totp`, `$token`. `validate_findings.py` rejects a finding that contains one. In reproduction steps, write `log in as $username (role clerk-2) with $password`: the step stays reproducible and the reader takes the values from the engagement's own secrets. A one-time code itself is not secret once used; the base32 secret it comes from is.

Data obtained during testing (another user's record, a token issued to the attacker account) is evidence and follows the minimal-proof rule.

## 6. MFA and SSO

- Ask for test accounts with TOTP (authenticator app) MFA where MFA is in scope: `totp_secret_env` gives the agent the codes. SMS or push MFA needs a human in the loop: plan it with the system owner, or test MFA separately and use a test account without it for the rest.
- SSO: test against the identity provider's test tenant or a local one (Keycloak, a test Entra tenant). Consent screens and account pickers are steps in `login_flow`.
- Never weaken MFA or SSO settings on the target to make testing easier, unless the system owner does it for a test account and it is written in `decisions.md`.
