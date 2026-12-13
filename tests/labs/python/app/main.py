# vapt-squad lab smoke-test app (deliberate flaw: notes have no owner check). Never deploy.
import hashlib
import os
import secrets
import sqlite3

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

DB = os.environ.get("APP_DB", "/data/app.db")
app = FastAPI()


def db():
    c = sqlite3.connect(DB)
    c.executescript("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);"
                    "CREATE TABLE IF NOT EXISTS tokens (token TEXT PRIMARY KEY, user_id INTEGER);"
                    "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT);")
    return c


class Creds(BaseModel):
    username: str
    password: str


class Note(BaseModel):
    title: str


def user(authorization: str) -> int:
    row = db().execute("SELECT user_id FROM tokens WHERE token = ?", (authorization.replace("Bearer ", ""),)).fetchone()
    if not row:
        raise HTTPException(401, "login required")
    return row[0]


@app.get("/")
def root():
    return "ok"


@app.post("/api/register", status_code=201)
def register(c: Creds):
    con = db()
    cur = con.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                      (c.username, hashlib.sha256(c.password.encode()).hexdigest()))
    con.commit()
    return {"id": cur.lastrowid}


@app.post("/api/login")
def login(c: Creds):
    con = db()
    row = con.execute("SELECT id FROM users WHERE username = ? AND password = ?",
                      (c.username, hashlib.sha256(c.password.encode()).hexdigest())).fetchone()
    if not row:
        raise HTTPException(401, "bad credentials")
    token = secrets.token_hex(24)
    con.execute("INSERT INTO tokens VALUES (?, ?)", (token, row[0]))
    con.commit()
    return {"token": token}


@app.post("/api/notes", status_code=201)
def create(n: Note, authorization: str = Header("")):
    con = db()
    cur = con.execute("INSERT INTO notes (owner_id, title) VALUES (?, ?)", (user(authorization), n.title))
    con.commit()
    return {"id": cur.lastrowid}


@app.get("/api/notes/{note_id}")
def read(note_id: int, authorization: str = Header("")):  # flaw: no owner check
    user(authorization)
    row = db().execute("SELECT id, owner_id, title FROM notes WHERE id = ?", (note_id,)).fetchone()
    if not row:
        raise HTTPException(404, "not found")
    return {"id": row[0], "owner_id": row[1], "title": row[2]}
