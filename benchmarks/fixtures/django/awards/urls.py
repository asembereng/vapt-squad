# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import pages
from .views import ApplicationViewSet

router = DefaultRouter()
router.register("api/applications", ApplicationViewSet, basename="application")

urlpatterns = [
    path("", include(router.urls)),
    path("applications/<int:pk>/", pages.detail, name="application-detail"),
    path("officers/applications/<int:pk>/approve/", pages.approve_application, name="approve"),
    path("officers/reports/district/", pages.district_report, name="district-report"),
    path("officers/exports/district/", pages.district_export, name="district-export"),
]
