# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
import hashlib

from fastapi import APIRouter
from pydantic import BaseModel

from app.db import create_user

router = APIRouter(prefix="/api/users")


class Signup(BaseModel):
    email: str
    password: str


@router.post("")
def signup(body: Signup):
    return create_user(body.email, hashlib.sha256(body.password.encode()).hexdigest())
