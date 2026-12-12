//! The web server: hosts the page and relays SDP between browsers and peers.
//!
//! | Route                     | Caller  | Behavior                                         |
//! |---------------------------|---------|--------------------------------------------------|
//! | `GET /`                   | browser | the page                                         |
//! | `GET /sw.js`              | browser | the page's service worker, for downloads         |
//! | `POST /offer`             | browser | queues the offer, holds the request until a peer |
//! |                           |         | answers: 200 + answer SDP, or 504 after 30 s     |
//! | `GET /peer/offer`         | peer    | long-poll: 200 + offer SDP + session id header,  |
//! |                           |         | or 204 after 25 s                                |
//! | `POST /peer/answer/{id}`  | peer    | completes the held browser request; 410 if the   |
//! |                           |         | browser already gave up                          |
//!
//! Bodies are plain SDP text. The server never parses them. The browser's
//! session key for the data channels ([`KEY_HEADER`]) rides along with the
//! offer and is passed on to the peer just as opaquely.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout, timeout_at};
use tracing::info;

/// How long a browser's `POST /offer` waits for a peer to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a peer's `GET /peer/offer` waits for an offer.
pub const POLL_TIMEOUT: Duration = Duration::from_secs(25);
/// Carries the session id with an offer, so the peer can post the answer back.
pub const SESSION_HEADER: &str = "x-session-id";
/// The data channel key, 64 hex digits, from the browser to the peer.
pub const KEY_HEADER: &str = "x-dc-key";

const INDEX_HTML: &str = include_str!("../static/index.html");
const SW_JS: &str = include_str!("../static/sw.js");

struct Offer {
    id: u64,
    sdp: String,
    key: Option<header::HeaderValue>,
}

struct Hub {
    next_id: AtomicU64,
    offers_tx: mpsc::UnboundedSender<Offer>,
    /// Peers take turns on this: one long-poll waits at a time.
    offers_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Offer>>,
    /// Browsers waiting for their answer, by session id.
    waiting: Mutex<HashMap<u64, oneshot::Sender<String>>>,
}

pub fn router() -> Router {
    let (offers_tx, offers_rx) = mpsc::unbounded_channel();
    let hub = Arc::new(Hub {
        next_id: AtomicU64::new(1),
        offers_tx,
        offers_rx: tokio::sync::Mutex::new(offers_rx),
        waiting: Mutex::default(),
    });
    Router::new()
        .route("/", get(index))
        .route("/sw.js", get(service_worker))
        .route("/offer", post(browser_offer))
        .route("/peer/offer", get(peer_poll))
        .route("/peer/answer/{id}", post(peer_answer))
        .with_state(hub)
}

pub async fn serve(listener: TcpListener) -> crate::Result<()> {
    axum::serve(listener, router()).await?;
    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn service_worker() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SW_JS)
}

/// Removes a browser's entry when its request ends: answered, timed out, or the
/// browser hung up (axum then drops the handler future, which drops this).
struct Waiting<'a> {
    hub: &'a Hub,
    id: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.hub.waiting.lock().unwrap().remove(&self.id);
    }
}

async fn browser_offer(State(hub): State<Arc<Hub>>, headers: HeaderMap, sdp: String) -> Response {
    let id = hub.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel();
    hub.waiting.lock().unwrap().insert(id, tx);
    let _waiting = Waiting { hub: &hub, id };

    info!("session {id}: offer from browser");
    let key = headers.get(KEY_HEADER).cloned();
    // Cannot fail: the hub owns the receiver.
    let _ = hub.offers_tx.send(Offer { id, sdp, key });

    match timeout(ANSWER_TIMEOUT, rx).await {
        Ok(Ok(answer)) => ([(header::CONTENT_TYPE, "application/sdp")], answer).into_response(),
        _ => {
            info!("session {id}: no peer answered");
            (StatusCode::GATEWAY_TIMEOUT, "no peer answered\n").into_response()
        }
    }
}

async fn peer_poll(State(hub): State<Arc<Hub>>) -> Response {
    let deadline = Instant::now() + POLL_TIMEOUT;
    let Ok(mut offers) = timeout_at(deadline, hub.offers_rx.lock()).await else {
        return StatusCode::NO_CONTENT.into_response();
    };
    while let Ok(Some(offer)) = timeout_at(deadline, offers.recv()).await {
        // Skip offers whose browser already gave up.
        if hub.waiting.lock().unwrap().contains_key(&offer.id) {
            let mut res = ([(SESSION_HEADER, offer.id.to_string())], offer.sdp).into_response();
            if let Some(key) = offer.key {
                res.headers_mut().insert(KEY_HEADER, key);
            }
            return res;
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn peer_answer(State(hub): State<Arc<Hub>>, Path(id): Path<u64>, sdp: String) -> StatusCode {
    let waiting = hub.waiting.lock().unwrap().remove(&id);
    match waiting.map(|tx| tx.send(sdp)) {
        Some(Ok(())) => StatusCode::OK,
        _ => StatusCode::GONE,
    }
}
