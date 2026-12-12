# vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import checkout, emails, files, imports, orders, reports, users, webhooks

app = FastAPI(title="Shop API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
for r in (orders, checkout, reports, emails, imports, files, users, webhooks):
    app.include_router(r.router)
