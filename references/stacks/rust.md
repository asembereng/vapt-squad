# Stack: Rust (Axum, Actix-web, Rocket, Warp, Tonic gRPC, Tauri)

Detected by `Cargo.toml`.

Rust removes most memory-safety bugs from safe code. It does not remove logic, authorization, injection, crypto-misuse or denial-of-service flaws. Spend review time there, and on every place where the compiler's guarantees are switched off (`unsafe`, FFI, build scripts, procedural macros).

## Tools
cargo-audit (RustSec advisories, needs `Cargo.lock`); cargo-deny (advisories, licences, banned and duplicate crates, allowed sources); cargo-geiger (counts `unsafe` in the code and dependencies); `cargo clippy -- -W clippy::unwrap_used -W clippy::expect_used -W clippy::indexing_slicing -W clippy::arithmetic_side_effects -W clippy::cast_possible_truncation`; Semgrep (`p/rust`); CodeQL `rust` (no build needed); Miri on `unsafe`-heavy modules (`cargo +nightly miri test`); cargo-fuzz for parsers; gitleaks.

## Mandatory coverage
- [ ] Every `unsafe` block, `unsafe fn`, `unsafe impl Send/Sync`, `transmute`, raw pointer, `from_raw_parts`, `get_unchecked`, `MaybeUninit`, `set_len`: a written safety argument (`// SAFETY:`) that holds for all inputs reaching it
- [ ] FFI boundaries (`extern "C"`, bindgen, `cxx`): lengths, null pointers, ownership and lifetimes, strings without NUL terminators, panics unwinding across FFI
- [ ] Panics reachable from request data: `unwrap()`, `expect()`, slice indexing `v[i]`, `&s[a..b]` on UTF-8 boundaries, division by zero, `panic!`/`unreachable!`; in Actix a panic kills a worker, in Tokio it kills the task and can poison shared state (`Mutex` poisoning)
- [ ] Integer overflow: release builds wrap silently (`overflow-checks = false` by default in release); `as` casts that truncate (`u64 as u32`, `i64 as usize`); arithmetic on lengths, offsets, quantities and amounts
- [ ] Authorization: Axum extractors / Actix guards / middleware applied to every router, including routes merged with `.merge()` or `.nest()` after the auth layer was added (layer order matters); object ownership checked in the handler or query
- [ ] SQL: `format!` into `sqlx::query(...)`, `diesel::sql_query`, `sea_orm` raw statements instead of bound parameters or `sqlx::query!` macros
- [ ] Command execution: `Command::new("sh").arg("-c").arg(user)`; file paths from users joined with `Path::join` (an absolute user path replaces the base)
- [ ] Deserialisation of untrusted input: Serde without size/depth limits (`serde_json` recursion on deeply nested input, `bincode` without limit configuration → huge allocations), `#[serde(flatten)]` or `deny_unknown_fields` missing on security-relevant structs (mass assignment of `role`, `is_admin`)
- [ ] Request limits: Axum `DefaultBodyLimit` / Actix `PayloadConfig` / `JsonConfig` limits, timeouts (`tower::timeout`), concurrency limits; regex built from user input (`regex` is linear-time, but `fancy-regex` is not)
- [ ] Crypto: audited crates (RustCrypto, `ring`, `rustls`); no hand-rolled crypto; randomness from `OsRng`/`rand::rngs::OsRng` or `getrandom` for secrets (not `thread_rng` seeded predictably, never `SmallRng`/`StdRng::seed_from_u64`); constant-time comparison (`subtle::ConstantTimeEq`); secrets zeroised (`zeroize`, `secrecy::Secret`) and not printed by `#[derive(Debug)]`
- [ ] TLS: `rustls` or `native-tls` with verification on; `danger_accept_invalid_certs(true)` / `dangerous()` custom verifiers absent outside tests
- [ ] JWT (`jsonwebtoken`): `Validation::new(Algorithm::RS256)` with `set_audience`/`set_issuer`; `insecure_disable_signature_validation` absent
- [ ] CORS: `CorsLayer::permissive()` / `very_permissive()` or `allow_origin(Any)` combined with credentials
- [ ] Errors returned to clients: `anyhow`/`eyre` error chains or `Debug` output in HTTP responses
- [ ] Concurrency: `std::sync::Mutex` held across `.await`, check-then-act on balances without a database transaction, `Arc<Mutex<..>>` state that panics when poisoned
- [ ] Supply chain: `Cargo.lock` committed for applications; `build.rs` and procedural macros of dependencies (they run arbitrary code at build time); `git =` dependencies without `rev =`; `[patch]` sections; yanked or unmaintained crates; typosquatted names
- [ ] Tauri apps: capabilities/permissions (`capabilities/*.json`, v1 `allowlist`) scoped to what the UI needs; `shell`, `fs` and `http` scopes; IPC commands validate their arguments and check the calling window; CSP set; no remote content loaded with IPC access

## Common flaws and fixes
**Panic as denial of service**
```rust
// Bad: a short or malformed header crashes the handler
let id: u64 = headers["x-id"].to_str().unwrap().parse().unwrap();
// Good: return a 400
let id: u64 = headers.get("x-id").and_then(|v| v.to_str().ok()).and_then(|s| s.parse().ok())
    .ok_or(AppError::BadRequest)?;
```
Add `#![deny(clippy::unwrap_used, clippy::expect_used)]` in non-test code and a `CatchPanicLayer` (tower-http) as a last line of defence.

**Overflow on amounts**
```rust
// Bad: wraps in release builds
let total = price * qty;
// Good
let total = price.checked_mul(qty).ok_or(AppError::Overflow)?;
let small: u32 = u32::try_from(big).map_err(|_| AppError::OutOfRange)?;
```
Set `overflow-checks = true` in `[profile.release]` for services handling money or quotas; the cost is small.

**SQL**
```rust
// Bad
sqlx::query(&format!("SELECT * FROM users WHERE name = '{name}'"))
// Good (checked at compile time)
sqlx::query_as!(User, "SELECT id, name FROM users WHERE name = $1", name)
```

**Layer order in Axum**: build all routes first, then `.layer(auth)` (or `route_layer`); routes added after `.layer()` are not covered. Test an unauthenticated request against every route.

**Body limits**: `Router::new()...layer(DefaultBodyLimit::max(1 << 20))`; for bincode use `bincode::config::standard().with_limit::<1_000_000>()`.

**Supply chain**: commit `cargo-deny`'s `deny.toml` with `[advisories] yanked = "deny"`, `[sources] allow-git = []` (or pinned revs), and run `cargo deny check` and `cargo audit` in CI.

**Unsafe**: wrap each `unsafe` block in a small safe function with documented preconditions, assert them (`assert!(idx < len)`), test under Miri, and track the `unsafe` count with cargo-geiger so it does not grow unnoticed.
