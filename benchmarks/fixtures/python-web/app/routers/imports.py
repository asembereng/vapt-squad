# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import yaml
from fastapi import APIRouter, Depends, UploadFile

from app.security import current_user

router = APIRouter(prefix="/api/imports")


@router.post("/catalogue")
async def catalogue(file: UploadFile, user=Depends(current_user)):
    data = yaml.load(await file.read(), Loader=yaml.Loader)
    return {"items": len(data.get("items", []))}
