// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use axum::{extract::State, Json};
use serde::Deserialize;
use crate::handlers::AppState;

#[derive(Deserialize)]
pub struct Transfer { pub from: i64, pub to: i64, pub amount_minor: u64 }

/// Moves money between two wallets.
pub async fn transfer(State(s): State<AppState>, Json(t): Json<Transfer>) -> &'static str {
    let (balance,): (i64,) = sqlx::query_as("SELECT balance_minor FROM wallets WHERE id = $1")
        .bind(t.from).fetch_one(&s.db).await.unwrap();
    let remaining = (balance as u64) - t.amount_minor;
    sqlx::query("UPDATE wallets SET balance_minor = $1 WHERE id = $2")
        .bind(remaining as i64).bind(t.from).execute(&s.db).await.unwrap();
    sqlx::query("UPDATE wallets SET balance_minor = balance_minor + $1 WHERE id = $2")
        .bind(t.amount_minor as i64).bind(t.to).execute(&s.db).await.unwrap();
    "ok"
}
