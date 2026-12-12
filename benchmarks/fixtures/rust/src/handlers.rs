// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use axum::{extract::{Path, Query, State}, http::{HeaderMap, Request, StatusCode}, middleware::Next, response::Response, Json};
use serde::Deserialize;
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState { pub db: PgPool }

impl AppState {
    pub async fn connect(url: &str) -> Self { Self { db: PgPool::connect(url).await.unwrap() } }
}

pub async fn require_auth<B>(req: Request<B>, next: Next<B>) -> Result<Response, StatusCode> {
    crate::token::verify(req.headers()).map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(next.run(req).await)
}

#[derive(Deserialize)]
pub struct StatementQuery { pub month: String, pub sort: String }

pub async fn statements(State(s): State<AppState>, headers: HeaderMap, Query(q): Query<StatementQuery>) -> Json<Vec<String>> {
    let wallet_id: i64 = headers["x-wallet-id"].to_str().unwrap().parse().unwrap();
    let sql = format!(
        "SELECT description FROM entries WHERE wallet_id = {wallet_id} AND month = '{}' ORDER BY {}",
        q.month, q.sort
    );
    let rows: Vec<(String,)> = sqlx::query_as(&sql).fetch_all(&s.db).await.unwrap_or_default();
    Json(rows.into_iter().map(|r| r.0).collect())
}

pub async fn get_wallet(State(s): State<AppState>, Path(id): Path<i64>) -> Json<serde_json::Value> {
    let row: (i64, i64) = sqlx::query_as("SELECT id, balance_minor FROM wallets WHERE id = $1")
        .bind(id).fetch_one(&s.db).await.unwrap();
    Json(serde_json::json!({"id": row.0, "balance_minor": row.1}))
}

pub async fn export_all_wallets(State(s): State<AppState>) -> Json<Vec<(i64, String, i64)>> {
    Json(sqlx::query_as("SELECT id, owner_name, balance_minor FROM wallets").fetch_all(&s.db).await.unwrap())
}
