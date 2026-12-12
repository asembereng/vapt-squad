# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("awards.urls")),
]
