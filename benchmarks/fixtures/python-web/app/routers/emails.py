# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from fastapi import APIRouter, Depends
from jinja2 import Template

from app.security import current_user

router = APIRouter(prefix="/api/emails")


@router.post("/preview")
def preview(template: str, user=Depends(current_user)):
    return {"html": Template(template).render(user=user)}
