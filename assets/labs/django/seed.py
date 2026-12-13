"""vapt-squad lab seed for Django, run with `manage.py shell`. Creates one account per role, each with a
canary marker, issues a session for each, runs the project's own lab seed if it has one, and prints JSON.

Input (environment): VAPT_LAB_ACCOUNTS = [{"role", "username", "password", "canary", "admin"}].
Output: one line starting with VAPT_LAB_RESULT= and a JSON object.
"""
import json
import os
import runpy
from importlib import import_module

from django.conf import settings
from django.contrib.auth import BACKEND_SESSION_KEY, HASH_SESSION_KEY, SESSION_KEY, get_user_model
from django.contrib.auth.models import Group

User = get_user_model()
out = {"accounts": [], "canaries": [], "notes": []}
fields = {f.name for f in User._meta.get_fields()}
for acc in json.loads(os.environ["VAPT_LAB_ACCOUNTS"]):
    kw = {User.USERNAME_FIELD: acc["username"]}
    if "email" in fields and User.USERNAME_FIELD != "email":
        kw["email"] = f"{acc['username']}@lab.invalid"
    user = User.objects.filter(**{User.USERNAME_FIELD: acc["username"]}).first() or User(**kw)
    if "first_name" in fields:
        user.first_name = acc["canary"]
    if "last_name" in fields:
        user.last_name = acc["role"]
    user.is_staff = bool(acc.get("admin"))
    user.is_superuser = bool(acc.get("admin"))
    user.set_password(acc["password"])
    user.save()
    group, _ = Group.objects.get_or_create(name=acc["role"])
    user.groups.add(group)
    session = ""
    if "signed_cookies" not in settings.SESSION_ENGINE:
        store = import_module(settings.SESSION_ENGINE).SessionStore()
        store[SESSION_KEY] = str(user.pk)
        store[BACKEND_SESSION_KEY] = settings.AUTHENTICATION_BACKENDS[0] if getattr(settings, "AUTHENTICATION_BACKENDS", None) \
            else "django.contrib.auth.backends.ModelBackend"
        store[HASH_SESSION_KEY] = user.get_session_auth_hash()
        store.create()
        session = store.session_key
    out["accounts"].append({"role": acc["role"], "username": acc["username"], "id": user.pk,
                            "session_cookie": settings.SESSION_COOKIE_NAME, "session": session})
    out["canaries"].append({"canary": acc["canary"], "where": f"{User._meta.label}.first_name", "id": user.pk,
                            "owner": acc["role"]})

hook = os.environ.get("VAPT_LAB_SEED_HOOK")
if hook and os.path.exists(hook):
    ctx = runpy.run_path(hook, init_globals={"ACCOUNTS": out["accounts"]})
    out["canaries"] += list(ctx.get("CANARIES", []))
    out["notes"].append(f"ran project seed {os.path.basename(hook)}")
print("VAPT_LAB_RESULT=" + json.dumps(out))
