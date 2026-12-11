//! Vuln Watch core library: all logic lives here so it can be tested
//! without a web server.
//! Modules: `models` + `error` (Step 2); `db` (Step 3); `kev`
//! (Step 4); `osv` (Step 5); `matcher` — priority, dedupe, sync
//! orchestration (Step 6).

pub mod db;
pub mod error;
pub mod kev;
pub mod matcher;
pub mod models;
pub mod osv;

// F-11 manifest hygiene: re-export the two client/pool types the
// server stores in its AppState, so `server` needs no direct
// reqwest/sqlx dependencies (it only ever names these types).
pub use reqwest::Client;
pub use sqlx::SqlitePool;
