# Stack: Odoo

Detected by `__manifest__.py`, `odoo.conf`, `odoo-bin`, `from odoo import`.

## Tools
Semgrep (`p/python` plus custom rules below); Bandit; pip-audit; `pylint-odoo`; review of `ir.model.access.csv` and `ir.rule` XML; Burp/ZAP against `/web`, `/jsonrpc`, `/xmlrpc/2`, custom controllers.

## Mandatory coverage
- [ ] `ir.model.access.csv` for every custom model (missing rows = no access or, if granted to `base.group_user`, too much)
- [ ] Record rules (`ir.rule`) for multi-company / ownership isolation, tested with two users per group
- [ ] `sudo()` usage: each call justified; never on records chosen from request parameters without a check
- [ ] Controllers: `auth='public'`/`'none'` routes, `csrf=False`, `type='json'` routes reachable without login
- [ ] Raw SQL through `self.env.cr.execute` with string formatting
- [ ] `safe_eval`/`eval` on user-provided domains, server actions and automated actions editable by non-admins
- [ ] XML-RPC/JSON-RPC exposure and API keys
- [ ] Database manager (`/web/database/manager`) disabled (`list_db = False`, strong `admin_passwd`)
- [ ] `proxy_mode`, workers, `dbfilter` in production config
- [ ] Mail templates and QWeb with `t-raw`/`Markup` on user data
- [ ] Scheduled actions (`ir.cron`) and their run-as user
- [ ] Posted accounting entries cannot be edited; lock dates enforced

## Common flaws and fixes
**`sudo()` on user-chosen records**
```python
# Bad
rec = request.env['hr.payslip'].sudo().browse(int(kw['id']))
# Good
rec = request.env['hr.payslip'].browse(int(kw['id']))
rec.check_access_rights('read'); rec.check_access_rule('read')
```

**Public JSON route leaking data**: change `auth='public'` to `auth='user'`, or validate a signed token; never return `read()` of arbitrary fields.

**Production config**: `list_db = False`, `admin_passwd` long and random (stored hashed), `proxy_mode = True` behind a reverse proxy, `dbfilter = ^<dbname>$`, workers > 0, `longpolling`/`gevent` port not exposed publicly.

**Segregation of duties**: separate groups for vendor creation and payment validation; check `account.move` lock dates and that `button_draft` is restricted.
