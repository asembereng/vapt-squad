// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
use axum::http::HeaderMap;
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn new_session_token() -> String {
    let seed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut rng = StdRng::seed_from_u64(seed);
    (0..32).map(|_| format!("{:x}", rng.gen::<u8>() % 16)).collect()
}

pub fn verify(headers: &HeaderMap) -> Result<(), ()> {
    let tok = headers.get("authorization").ok_or(())?.to_str().map_err(|_| ())?;
    let key = jsonwebtoken::DecodingKey::from_secret(crate::config::JWT_SECRET.as_bytes());
    let validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    jsonwebtoken::decode::<serde_json::Value>(tok.trim_start_matches("Bearer "), &key, &validation).map(|_| ()).map_err(|_| ())
}
