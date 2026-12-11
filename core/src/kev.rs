//! CISA Known Exploited Vulnerabilities (KEV) catalog client.
//!
//! Two layers, deliberately separated:
//! - `fetch_kev_bytes()` — network only: HTTPS, timeouts, size cap.
//! - `parse_kev()` — pure: bytes in, catalog out. Testable offline
//!   against a saved fixture, no network in tests.
//!
//! How `in_kev` stays fresh: at sync time, never from a stale join.
//! Sync always loads KEV first (Step 6), then for each OSV vulnerability
//! computes `in_kev` fresh via `db::vuln_in_kev` (id OR any alias matched
//! against `kev_cves`) and derives priority from that same-sync value.
//! The stored flag is thus refreshed every sync; its staleness is bounded
//! by the last sync, exactly like every other feed field. A per-query
//! JOIN was rejected: more SQL complexity on every read to gain freshness
//! that only changes when a sync happens anyway.

use std::time::Duration;

use serde::Deserialize;

use crate::error::AppError;

/// Official CISA KEV JSON feed (verified against cisa.gov, Dec 2026:
/// HTTP 200, ~1.9 MiB, ~1,800 entries at time of writing).
pub const KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// Hard cap on the downloaded body, enforced while streaming (the
/// server's Content-Length is never trusted). ~8x the current feed size.
const MAX_KEV_BYTES: usize = 16 * 1024 * 1024;

const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// What we keep from a KEV catalog download: just the CVE IDs, plus
/// provenance. Everything else in the feed is ignored on purpose.
#[derive(Debug, Clone, PartialEq)]
pub struct KevCatalog {
    pub catalog_version: Option<String>,
    pub date_released: Option<String>,
    /// Validated, de-duplicated CVE IDs.
    pub cve_ids: Vec<String>,
    /// Entries dropped because cveID was missing or malformed.
    pub skipped: usize,
}

/// Download the raw KEV feed bytes with the caller's shared client
/// (the same one sync uses for OSV). HTTPS only, time-bounded,
/// redirect-bounded, size-capped while streaming.
pub async fn fetch_kev_bytes(client: &reqwest::Client) -> Result<Vec<u8>, AppError> {
    fetch_url(client, KEV_FEED_URL).await
}

fn network_err(e: reqwest::Error) -> AppError {
    AppError::Network(e.to_string())
}

/// Build the ONE HTTP client configuration used for every external
/// feed (KEV here, OSV in Step 5): HTTPS only (including redirects —
/// `.https_only(true)` stops an https->http downgrade), rustls TLS,
/// timeouts, limited redirects. Building a `Client` is cheap-ish but
/// it pools connections; callers should build once and reuse it
/// (sync in Step 6 does).
pub fn http_client() -> Result<reqwest::Client, AppError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30)) // whole request, start to finish
        .connect_timeout(Duration::from_secs(10)) // just establishing the connection
        .redirect(reqwest::redirect::Policy::limited(3))
        .https_only(true) // redirects must never downgrade https -> http
        .user_agent(USER_AGENT)
        .tls_backend_rustls() // explicit: never silently fall back to native-tls
        .build()
        .map_err(|e| AppError::Network(format!("building HTTP client failed: {e}")))
}

/// Stream a response body into memory, aborting the moment more than
/// `max_bytes` arrive. Content-Length is never trusted — bytes actually
/// received are what counts. Shared by the KEV and OSV fetchers.
pub(crate) async fn read_body_capped(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, AppError> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_err)? {
        if chunk.len() > max_bytes - body.len() {
            return Err(AppError::Network(format!(
                "response exceeded size limit of {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn fetch_url(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, AppError> {
    // HTTPS only, enforced here so no future caller can downgrade.
    if !url.starts_with("https://") {
        return Err(AppError::Network(format!("refusing non-HTTPS URL: {url}")));
    }

    let response = client.get(url).send().await.map_err(network_err)?;

    if !response.status().is_success() {
        return Err(AppError::Network(format!(
            "KEV feed returned HTTP {}",
            response.status().as_u16()
        )));
    }

    read_body_capped(response, MAX_KEV_BYTES).await
}

/// Parse KEV feed JSON we already downloaded. Pure function: no network,
/// no DB. Unknown JSON fields are ignored; only `cveID` per entry is read.
pub fn parse_kev(bytes: &[u8]) -> Result<KevCatalog, AppError> {
    // Bad JSON is a Parse error at this boundary — callers never see
    // serde_json's error type, and nothing here can panic on bad input.
    // F-03: check the root is an object by its first byte instead of
    // building a whole serde_json::Value DOM (up to 16 MiB) just to
    // call is_object() — serde structs also accept JSON arrays, so an
    // explicit check is still required.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(AppError::Parse(
            "KEV feed JSON root is not an object".to_string(),
        ));
    }
    let feed: KevFeedRaw = serde_json::from_slice(bytes)
        .map_err(|e| AppError::Parse(format!("KEV feed JSON: {e}")))?;

    let mut skipped = 0usize;
    let mut cve_ids: Vec<String> = Vec::new();
    for entry in feed.vulnerabilities {
        match entry.cve_id {
            Some(id) if is_valid_cve_id(&id) => cve_ids.push(id),
            // Missing or malformed: skip this entry, keep going, count it.
            _ => skipped += 1,
        }
    }

    // The iterator pipeline: sort, then drop duplicates (the official
    // feed shouldn't contain any; dedup is cheap insurance because
    // kev_cves has a PRIMARY KEY on cve_id).
    cve_ids.sort();
    cve_ids.dedup();

    Ok(KevCatalog {
        catalog_version: feed.catalog_version,
        date_released: feed.date_released,
        cve_ids,
        skipped,
    })
}

/// Shapes from the real feed that we deserialize. Renamed to the feed's
/// exact keys; everything else in the JSON is simply not modeled.
#[derive(Debug, Deserialize)]
struct KevFeedRaw {
    #[serde(rename = "catalogVersion", default)]
    catalog_version: Option<String>,
    #[serde(rename = "dateReleased", default)]
    date_released: Option<String>,
    #[serde(default)]
    vulnerabilities: Vec<KevEntryRaw>,
}

#[derive(Debug, Deserialize)]
struct KevEntryRaw {
    #[serde(rename = "cveID", default)]
    cve_id: Option<String>,
}

/// `CVE-YYYY-NNNNN` shape check (year exactly 4 digits, sequence at
/// least 4 digits, all numeric) — hand-written, no regex crate.
fn is_valid_cve_id(id: &str) -> bool {
    // Exactly 3 dash-separated parts, checked with the split iterator
    // directly (F-03: no per-entry Vec allocation over ~1,800 entries).
    let mut parts = id.split('-');
    let (Some("CVE"), Some(year), Some(sequence), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && sequence.len() >= 4
        && sequence.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real-shaped fixture saved under core/tests/fixtures/.
    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/kev_sample.json");

    #[test]
    fn parse_fixture_extracts_valid_ids_and_counts_skipped() {
        let catalog = parse_kev(FIXTURE).expect("fixture parses");
        assert_eq!(catalog.catalog_version.as_deref(), Some("2026.12.07"));
        assert!(catalog.date_released.is_some());
        // 3 valid entries in fixture; the malformed CVE-24-123 is skipped.
        // Entry 3 has only cveID (all optional fields missing) and parses fine.
        assert_eq!(catalog.cve_ids.len(), 3);
        assert!(catalog.cve_ids.contains(&"CVE-2021-44228".to_string()));
        assert!(catalog.cve_ids.contains(&"CVE-2023-4966".to_string()));
        assert!(catalog.cve_ids.contains(&"CVE-2024-3400".to_string()));
        assert_eq!(catalog.skipped, 1);
    }

    #[test]
    fn parse_rejects_garbage_instead_of_panicking() {
        let err = parse_kev(b"this is not json").unwrap_err();
        assert!(matches!(err, AppError::Parse(_)), "got: {err:?}");

        let err = parse_kev(b"[]").unwrap_err();
        assert!(matches!(err, AppError::Parse(_)), "got: {err:?}");

        // F-03 regression: non-object JSON roots are Parse errors under
        // the single-pass first-byte check too.
        let err = parse_kev(b"42").unwrap_err();
        assert!(matches!(err, AppError::Parse(_)), "got: {err:?}");
    }

    /// Spawn a one-shot HTTP server on a std thread that answers with
    /// the given chunked body pieces, and return its base URL. Std
    /// networking only: the point is exercising the real reqwest
    /// chunk stream `read_body_capped` consumes, without async-net
    /// dev-dependencies.
    fn serve_chunked_once(chunks: &[&[u8]]) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("mock server addr");
        let pieces: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_vec()).collect();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let mut resp =
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n"
                        .to_vec();
                for piece in &pieces {
                    resp.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                    resp.extend_from_slice(piece);
                    resp.extend_from_slice(b"\r\n");
                }
                resp.extend_from_slice(b"0\r\n\r\n");
                let _ = stream.write_all(&resp);
                let _ = stream.flush();
            }
        });
        (format!("http://{addr}/feed.json"), handle)
    }

    #[tokio::test]
    async fn read_body_capped_aborts_over_limit_mid_stream() {
        // R-06d/F-14: "hello" fits a 8-byte cap; the next chunk crosses
        // it — the read must abort with a Network size-limit error,
        // not return a truncated body.
        // Plain no-proxy client (not http_client(), which is
        // https-only): the cap logic under test is scheme-independent,
        // and no_proxy keeps HTTP(S)_PROXY environments from routing
        // the loopback mock through a proxy (whose 403 body would
        // otherwise trip/false-pass the cap).
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("no-proxy test client");
        let (url, server) = serve_chunked_once(&[b"hello", b"world"]);
        let response = client.get(&url).send().await.expect("mock response");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let err = read_body_capped(response, 8).await.unwrap_err();
        server.join().expect("mock server thread");
        assert!(
            matches!(&err, AppError::Network(msg) if msg.contains("exceeded size limit")),
            "got: {err:?}"
        );

        // Under the cap, the decoded chunks come back whole.
        let (url, server) = serve_chunked_once(&[b"hello", b"world"]);
        let response = client.get(&url).send().await.expect("mock response 2");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body = read_body_capped(response, 64).await.expect("under cap");
        server.join().expect("mock server thread");
        assert_eq!(body, b"helloworld");
    }

    #[test]
    fn entry_without_cve_id_is_skipped_not_fatal() {
        let json = br#"{"vulnerabilities": [ {}, {"cveID": "CVE-2024-3400"} ]}"#;
        let catalog = parse_kev(json).expect("parses");
        assert_eq!(catalog.cve_ids, vec!["CVE-2024-3400".to_string()]);
        assert_eq!(catalog.skipped, 1);
    }

    #[test]
    fn cve_id_format_validation() {
        assert!(is_valid_cve_id("CVE-2021-44228"));
        assert!(is_valid_cve_id("CVE-2024-12345")); // 5-digit sequence ok
        assert!(!is_valid_cve_id("CVE-24-123")); // 2-digit year
        assert!(!is_valid_cve_id("CVE-2021-123")); // sequence too short
        assert!(!is_valid_cve_id("cve-2021-44228")); // lowercase prefix
        assert!(!is_valid_cve_id("CVE-2021-ABCD")); // non-numeric sequence
        assert!(!is_valid_cve_id("NOT-A-CVE"));
        assert!(!is_valid_cve_id(""));
    }

    /// Manual/live check: downloads the real feed. Ignored by default so
    /// `cargo test` never touches the network:
    ///   cargo test -- --ignored live
    #[tokio::test]
    #[ignore = "live network test; run with: cargo test -- --ignored live"]
    async fn live_fetch_kev_feed() {
        let client = http_client().expect("client");
        let bytes = fetch_kev_bytes(&client).await.expect("live fetch");
        let catalog = parse_kev(&bytes).expect("live parse");
        assert!(!catalog.cve_ids.is_empty(), "expected a non-empty catalog");
        println!(
            "live KEV: version={:?} date={:?} ids={} skipped={}",
            catalog.catalog_version,
            catalog.date_released,
            catalog.cve_ids.len(),
            catalog.skipped
        );
    }
}
