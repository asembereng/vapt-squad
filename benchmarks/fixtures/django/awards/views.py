# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from rest_framework import viewsets

from .models import Application
from .serializers import ApplicationSerializer


class ApplicationViewSet(viewsets.ModelViewSet):
    """Applicants see and edit their own scholarship applications."""
    queryset = Application.objects.all()
    serializer_class = ApplicationSerializer
