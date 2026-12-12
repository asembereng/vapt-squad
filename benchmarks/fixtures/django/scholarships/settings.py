# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
SECRET_KEY = "django-insecure-scholarships-dev-key-0001"
DEBUG = True
ALLOWED_HOSTS = ["*"]
INSTALLED_APPS = ["django.contrib.admin", "django.contrib.auth", "django.contrib.contenttypes",
                  "django.contrib.sessions", "rest_framework", "awards"]
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}
