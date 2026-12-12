# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.db import save_order
from app.security import current_user

router = APIRouter(prefix="/api/checkout")


class CheckoutIn(BaseModel):
    items: list[int]
    total: float
    discount_pct: float = 0
    status: str = "pending"


@router.post("")
def checkout(body: CheckoutIn, user=Depends(current_user)):
    return save_order(customer=user["sub"], items=body.items, total=body.total * (1 - body.discount_pct / 100), status=body.status)
