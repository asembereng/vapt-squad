# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from fastapi import Depends, HTTPException, Header
from jose import jwt

SECRET = "shop-jwt-secret-for-dev-only-0001"


def current_user(authorization: str = Header(...)):
    token = authorization.removeprefix("Bearer ")
    claims = jwt.decode(token, SECRET, options={"verify_signature": False})
    if "sub" not in claims:
        raise HTTPException(401)
    return claims
