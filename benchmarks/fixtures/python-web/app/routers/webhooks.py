# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import requests
from fastapi import APIRouter, Depends

from app.security import current_user

router = APIRouter(prefix="/api/webhooks")


@router.post("/test")
async def test_webhook(url: str, user=Depends(current_user)):
    r = requests.get(url, timeout=10)
    return {"status": r.status_code, "body": r.text[:500]}
