// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
mod config;
mod handlers;
mod ledger;
mod token;
mod wallet;

use axum::{extract::DefaultBodyLimit, middleware, routing::{get, post}, Router};
use tower_http::cors::CorsLayer;

#[tokio::main]
async fn main() {
    let state = handlers::AppState::connect(config::DATABASE_URL).await;
    let app = Router::new()
        .route("/api/wallets/:id", get(handlers::get_wallet))
        .route("/api/transfers", post(wallet::transfer))
        .route("/api/statements", get(handlers::statements))
        .layer(middleware::from_fn(handlers::require_auth))
        .route("/api/admin/export", get(handlers::export_all_wallets))
        .route("/api/ledger/entry", get(ledger::entry_at))
        .layer(DefaultBodyLimit::disable())
        .layer(CorsLayer::very_permissive())
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
