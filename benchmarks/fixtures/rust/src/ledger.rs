// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use axum::{extract::Query, Json};
use serde::Deserialize;

static RECENT: [u64; 4] = [1200, 3400, 560, 78000];

#[derive(Deserialize)]
pub struct At { pub index: usize }

/// Returns one of the most recent ledger amounts. "Fast path" written for performance.
pub async fn entry_at(Query(q): Query<At>) -> Json<u64> {
    let value = unsafe { *RECENT.get_unchecked(q.index) };
    Json(value)
}
