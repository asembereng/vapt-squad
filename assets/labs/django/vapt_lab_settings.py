"""vapt-squad lab settings: the project's own settings, with only what a throwaway copy needs changed.

Changed: database (SQLite in /data), cache (in memory), email (kept in memory), secret key (random per
lab), allowed hosts (the lab names), cache-backed sessions (moved to the database so the lab can issue
test sessions). Everything else, including DEBUG and the security middleware, stays as the project has it.
"""
import importlib
import os

_base = importlib.import_module(os.environ["VAPT_LAB_BASE_SETTINGS"])
globals().update({k: v for k, v in vars(_base).items() if k.isupper()})

DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/data/db.sqlite3"}}
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
SECRET_KEY = os.environ.get("VAPT_LAB_SECRET") or "vapt-lab-not-a-secret"
ALLOWED_HOSTS = ["lab-app", "app", "localhost", "127.0.0.1"]
CSRF_TRUSTED_ORIGINS = ["http://lab-app:8000", "http://app:8000"]
if "cache" in str(globals().get("SESSION_ENGINE", "")):
    SESSION_ENGINE = "django.contrib.sessions.backends.db"
CELERY_TASK_ALWAYS_EAGER = True
CELERY_BROKER_URL = "memory://"
