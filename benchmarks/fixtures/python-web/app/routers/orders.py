# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from fastapi import APIRouter, Depends
from sqlalchemy import text

from app.db import session
from app.security import current_user

router = APIRouter(prefix="/api/orders")


@router.get("/{order_id}")
def get_order(order_id: int, user=Depends(current_user)):
    row = session.execute(text("SELECT id, customer_id, total, address FROM orders WHERE id = :id"), {"id": order_id}).first()
    return dict(row._mapping) if row else {}
