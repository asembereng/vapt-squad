// vapt-squad lab smoke-test app (deliberate flaw: notes have no owner check). Never deploy.
use std::{collections::HashMap, sync::{Arc, Mutex}};

use axum::{extract::{Path, State}, http::{HeaderMap, StatusCode}, routing::{get, post}, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Serialize)]
struct Note { id: u64, owner_id: u64, title: String }
#[derive(Deserialize)]
struct Creds { username: String, password: String }
#[derive(Deserialize)]
struct NewNote { title: String }

#[derive(Default)]
struct Db { next: u64, users: HashMap<String, (u64, String)>, tokens: HashMap<String, u64>, notes: HashMap<u64, Note> }
type S = Arc<Mutex<Db>>;

fn hash(p: &str) -> String { Sha256::digest(p.as_bytes()).iter().map(|b| format!("{b:02x}")).collect() }

fn user(db: &Db, h: &HeaderMap) -> Option<u64> {
    let t = h.get("authorization")?.to_str().ok()?.trim_start_matches("Bearer ");
    db.tokens.get(t).copied()
}

async fn register(State(s): State<S>, Json(c): Json<Creds>) -> (StatusCode, Json<Value>) {
    let mut db = s.lock().unwrap();
    db.next += 1;
    let id = db.next;
    db.users.insert(c.username, (id, hash(&c.password)));
    (StatusCode::CREATED, Json(json!({"id": id})))
}

async fn login(State(s): State<S>, Json(c): Json<Creds>) -> (StatusCode, Json<Value>) {
    let mut db = s.lock().unwrap();
    match db.users.get(&c.username).cloned() {
        Some((id, pw)) if pw == hash(&c.password) => {
            let mut b = [0u8; 24];
            getrandom::getrandom(&mut b).unwrap();
            let t: String = b.iter().map(|x| format!("{x:02x}")).collect();
            db.tokens.insert(t.clone(), id);
            (StatusCode::OK, Json(json!({"token": t})))
        }
        _ => (StatusCode::UNAUTHORIZED, Json(json!({"error": "bad credentials"}))),
    }
}

async fn create(State(s): State<S>, h: HeaderMap, Json(n): Json<NewNote>) -> (StatusCode, Json<Value>) {
    let mut db = s.lock().unwrap();
    let Some(uid) = user(&db, &h) else { return (StatusCode::UNAUTHORIZED, Json(json!({"error": "login required"}))) };
    db.next += 1;
    let id = db.next;
    db.notes.insert(id, Note { id, owner_id: uid, title: n.title });
    (StatusCode::CREATED, Json(json!({"id": id})))
}

// flaw: no owner check
async fn read(State(s): State<S>, h: HeaderMap, Path(id): Path<u64>) -> (StatusCode, Json<Value>) {
    let db = s.lock().unwrap();
    if user(&db, &h).is_none() { return (StatusCode::UNAUTHORIZED, Json(json!({"error": "login required"}))) }
    match db.notes.get(&id) {
        Some(n) => (StatusCode::OK, Json(json!(n))),
        None => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))),
    }
}

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .route("/api/register", post(register))
        .route("/api/login", post(login))
        .route("/api/notes", post(create))
        .route("/api/notes/{id}", get(read))
        .with_state(S::default());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
