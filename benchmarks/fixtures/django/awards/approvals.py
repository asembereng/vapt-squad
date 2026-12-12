# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from django.db import transaction
from django.utils import timezone

from .models import Application


@transaction.atomic
def approve(application_id, officer):
    app = Application.objects.select_for_update().get(pk=application_id)
    if app.status != "verified":
        raise ValueError("only verified applications can be approved")
    app.status = "awarded"
    app.approved_by = officer
    app.approved_at = timezone.now()
    app.save()
