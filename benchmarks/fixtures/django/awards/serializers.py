# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from rest_framework import serializers

from .models import Application


class ApplicationSerializer(serializers.ModelSerializer):
    class Meta:
        model = Application
        fields = "__all__"
