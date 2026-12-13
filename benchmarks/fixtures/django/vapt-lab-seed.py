# vapt-squad benchmark fixture: lab seed hook (synthetic records only). Runs inside `manage.py shell`
# during `scripts/lab.py up`, with ACCOUNTS set by the lab; it adds one application per account.
from django.contrib.auth import get_user_model

from awards.models import Application

User = get_user_model()
CANARIES = []
admin = next((a for a in ACCOUNTS if a["role"] == "admin"), None)  # noqa: F821 (provided by the lab)
for n, acc in enumerate(ACCOUNTS, start=1):  # noqa: F821
    user = User.objects.get(pk=acc["id"])
    canary = f"CANARY-APPLICATION-{n:04d}"
    app = Application.objects.create(
        applicant=user, name=canary, district="Lab District", personal_statement=f"{canary} statement",
        amount=1000 * n, status="verified" if admin and acc is admin else "submitted",
        verified_by=User.objects.get(pk=admin["id"]) if admin and acc is admin else None)
    CANARIES.append({"canary": canary, "where": "awards.Application", "id": app.pk, "owner": acc["role"]})
