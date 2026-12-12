//! The peer role: long-polls the signal server for offers, answers each one
//! with a new [`session`], and reads console commands.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use str0m::change::SdpOffer;
use str0m::{Candidate, Rtc};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::crypto::Key;
use crate::session::{self, Cmd, Folders};
use crate::signal::{KEY_HEADER, POLL_TIMEOUT, SESSION_HEADER};

pub struct Config {
    /// Signal server base URL, e.g. `http://127.0.0.1:8080`.
    pub server: String,
    /// The address advertised to browsers as our ICE host candidate.
    pub ip: IpAddr,
    /// Folders for files from browsers and for browsers to download.
    /// Created if missing.
    pub folders: Folders,
    /// Where console commands come from, one per line.
    pub console: Option<Console>,
}

/// Console input: stdin in the program, a pipe in tests.
pub type Console = Box<dyn AsyncRead + Send + Unpin>;

/// Live sessions by id, so the console can reach them.
type Registry = Arc<Mutex<BTreeMap<u64, mpsc::UnboundedSender<Cmd>>>>;

const HELP: &str = "console: a line of text goes to every browser; /list shows sessions";

/// An offer taken from the signal server.
struct Offer {
    id: u64,
    key: Option<String>,
    sdp: String,
}

pub async fn run(cfg: Config) -> crate::Result<()> {
    crate::install_crypto();
    let Config { server, ip, folders, console: input } = cfg;
    for dir in [&folders.received, &folders.shared] {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    let http = reqwest::Client::builder()
        .timeout(POLL_TIMEOUT + Duration::from_secs(10))
        .build()?;
    let registry = Registry::default();
    if let Some(input) = input {
        tokio::spawn(console(input, registry.clone()));
        info!("{HELP}");
    }
    info!("peer: taking offers from {server}, advertising {ip}");
    info!("peer: files from browsers go to {}", folders.received.display());
    info!("peer: browsers may download the files in {}", folders.shared.display());

    loop {
        match next_offer(&http, &server).await {
            Ok(Some(offer)) => {
                let id = offer.id;
                let started = start_session(&http, &server, ip, &folders, &registry, offer).await;
                if let Err(e) = started {
                    warn!("session {id}: setup failed: {e}");
                }
            }
            Ok(None) => {}
            Err(e) => {
                warn!("signal server: {e}; retrying in 1 s");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// One long-poll. `None` when it timed out without an offer.
async fn next_offer(http: &reqwest::Client, server: &str) -> crate::Result<Option<Offer>> {
    let res = http
        .get(format!("{server}/peer/offer"))
        .send()
        .await?
        .error_for_status()?;
    if res.status() == StatusCode::NO_CONTENT {
        return Ok(None);
    }
    let header = |name| res.headers().get(name).and_then(|v| v.to_str().ok());
    let id = header(SESSION_HEADER)
        .and_then(|v| v.parse().ok())
        .ok_or("offer without a session id")?;
    let key = header(KEY_HEADER).map(str::to_owned);
    Ok(Some(Offer { id, key, sdp: res.text().await? }))
}

async fn start_session(
    http: &reqwest::Client,
    server: &str,
    ip: IpAddr,
    folders: &Folders,
    registry: &Registry,
    offer: Offer,
) -> crate::Result<()> {
    let Offer { id, key, sdp } = offer;
    // Without the key we could not read anything the browser sends. Not
    // answering lets its request time out.
    let key = key
        .as_deref()
        .and_then(Key::from_hex)
        .ok_or(format!("the offer has no valid {KEY_HEADER} header; ignored"))?;

    // One UDP socket per session: no demultiplexing between browsers needed.
    let socket = crate::net::udp_socket(ip)?;
    let local = socket.local_addr()?;

    let mut rtc = Rtc::builder()
        .set_sctp_max_buffered_amount(session::SCTP_BUFFER)
        .build(Instant::now());
    rtc.add_local_candidate(Candidate::host(local, "udp")?);
    let answer = rtc
        .sdp_api()
        .accept_offer(SdpOffer::from_sdp_string(&sdp)?)?;

    // The socket is already bound, so the browser's first packets wait in the
    // OS buffer until the session task reads them.
    http.post(format!("{server}/peer/answer/{id}"))
        .body(answer.to_sdp_string())
        .send()
        .await?
        .error_for_status()?;

    let (tx, rx) = mpsc::unbounded_channel();
    registry.lock().unwrap().insert(id, tx);
    let registry = registry.clone();
    let folders = folders.clone();
    tokio::spawn(async move {
        info!("session {id}: answered, UDP on {local}");
        match session::run(id, rtc, socket, key, folders, rx).await {
            Ok(()) => info!("session {id}: closed"),
            Err(e) => warn!("session {id}: ended: {e}"),
        }
        registry.lock().unwrap().remove(&id);
    });
    Ok(())
}

async fn console(input: Console, registry: Registry) {
    let mut lines = BufReader::new(input).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        // Piped input on Windows can start with a UTF-8 byte order mark.
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let sessions: Vec<_> = registry.lock().unwrap().values().cloned().collect();
        match line {
            "/list" if sessions.is_empty() => println!("no sessions"),
            "/list" => sessions.iter().for_each(|tx| _ = tx.send(Cmd::Report)),
            _ if line.starts_with('/') => println!("{HELP}"),
            _ => {
                for tx in &sessions {
                    _ = tx.send(Cmd::Text(line.to_string()));
                }
                println!("-> {} browser(s)", sessions.len());
            }
        }
    }
}
