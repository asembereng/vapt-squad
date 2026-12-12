# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from fastapi import APIRouter, Depends
from sqlalchemy import text

from app.db import session
from app.security import current_user

router = APIRouter(prefix="/api/reports")


@router.get("/sales")
def sales(group_by: str = "day", user=Depends(current_user)):
    q = f"SELECT {group_by} AS bucket, sum(total) FROM orders GROUP BY {group_by}"
    return [dict(r._mapping) for r in session.execute(text(q))]
