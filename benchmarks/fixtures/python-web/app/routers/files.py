# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import os

from fastapi import APIRouter
from fastapi.responses import FileResponse

router = APIRouter(prefix="/api/files")
UPLOAD_DIR = "/srv/uploads"


@router.get("/invoice")
def invoice(name: str):
    return FileResponse(os.path.join(UPLOAD_DIR, name))
