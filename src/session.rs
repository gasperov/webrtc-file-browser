//! One browser connection: a str0m `Rtc`, its UDP socket, and the app protocol.
//!
//! str0m is sans-IO: it never touches the network or the clock. The loop below
//! follows its one rule: after every mutation (packet in, timeout, channel
//! write) drain `poll_output` until it returns a `Timeout`, then wait.
//!
//! Every channel message is encrypted with the session key ([`crate::crypto`]).
//! A message that fails to decrypt closes the session.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use str0m::channel::{ChannelData, ChannelId};
use str0m::net::{Protocol, Receive};
use str0m::{Event, IceConnectionState, Input, Output, Rtc};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, interval, interval_at, sleep_until};
use tracing::{debug, info, warn};

use crate::crypto::{Chan, Cipher, Key, Side};
use crate::file::{self, Incoming, Outgoing};
use crate::proto::{
    self, BULK_LABEL, CTL_LABEL, Dir, FILE_ABORT, FILE_ACK_EVERY, FILE_DATA, FILE_LABEL,
    FILE_START, FILE_WINDOW, FileInfo, MAX_LISTED, Msg,
};

/// Bytes str0m may buffer (queued plus unacknowledged) across all channels of
/// a session; `Channel::write` refuses data beyond it. Must exceed
/// [`BULK_HIGH`] + [`FILE_HIGH`] by enough to always fit `ctl` messages.
pub const SCTP_BUFFER: usize = 2 << 20;
/// The bulk sender tops the buffer up to this level.
///
/// It trades latency for throughput: `ctl` messages queue behind up to this
/// much bulk data, and in-flight data is capped at about this much per round
/// trip. Measured with Edge 158 over loopback, 100 MiB download:
///
/// | BULK_HIGH | download    | ping RTT meanwhile |
/// |-----------|-------------|--------------------|
/// | 128 KiB   | ~28 MiB/s   | ~5 ms              |
/// | 512 KiB   | ~30 MiB/s   | ~17 ms             |
/// | 1 MiB     | ~30 MiB/s   | ~33 ms             |
/// | 3 MiB     | ~30 MiB/s   | ~105 ms            |
///
/// 512 KiB still allows ~500 MiB/s at a 1 ms LAN round trip. Raise it for
/// long-RTT links: throughput <= BULK_HIGH / RTT.
pub const BULK_HIGH: usize = 512 << 10;
/// The file sender tops the buffer up to this level. Same trade-off as
/// [`BULK_HIGH`].
pub const FILE_HIGH: usize = 512 << 10;
/// Largest bulk message the peer sends. Every browser accepts 64 KiB.
const MAX_CHUNK: usize = 64 << 10;
static ZEROS: [u8; MAX_CHUNK] = [0; MAX_CHUNK];

/// Largest file listing, as JSON. Messages over 256 KiB would be refused.
const MAX_LISTING: usize = 128 << 10;
/// File requests a browser may have waiting.
const MAX_REQUESTS: usize = 100;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PING_EVERY: Duration = Duration::from_secs(1);
const REPORT_EVERY: Duration = Duration::from_secs(10);

/// Commands from the console.
pub enum Cmd {
    Text(String),
    Report,
}

/// The peer's file folders.
#[derive(Clone)]
pub struct Folders {
    /// Where files from browsers go.
    pub received: PathBuf,
    /// What browsers may download.
    pub shared: PathBuf,
}

/// What woke the loop.
enum Wake {
    Packet(io::Result<(usize, SocketAddr)>),
    Timeout,
    Cmd(Option<Cmd>),
    Ping,
    Report,
}

/// Runs one session until the browser leaves. `key` is the session key from
/// the offer.
pub async fn run(
    id: u64,
    rtc: Rtc,
    socket: UdpSocket,
    key: Key,
    folders: Folders,
    mut cmds: mpsc::UnboundedReceiver<Cmd>,
) -> crate::Result<()> {
    let mut s = Session::new(id, rtc, socket, &key, folders)?;
    let mut buf = vec![0u8; 2048];
    let mut ping = interval(PING_EVERY);
    ping.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut report = interval_at((Instant::now() + REPORT_EVERY).into(), REPORT_EVERY);
    report.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let connect_by = Instant::now() + CONNECT_TIMEOUT;

    loop {
        let mut deadline = s.drain().await?;
        if !s.rtc.is_alive() {
            return match s.failed.take() {
                Some(why) => Err(why.into()),
                None => Ok(()),
            };
        }
        // Topping up bulk and file data is a mutation too: drain again before
        // waiting. `|`, not `||`: both get their turn.
        if s.failed.is_none() && (s.pump_bulk() | s.pump_file()) {
            continue;
        }
        if !s.connected {
            if Instant::now() >= connect_by {
                return Err("ICE did not connect within 30 s".into());
            }
            deadline = deadline.min(connect_by);
        }

        // Only pick what woke us here; the futures are dropped before handling.
        let wake = tokio::select! {
            r = s.socket.recv_from(&mut buf) => Wake::Packet(r),
            _ = sleep_until(deadline.into()) => Wake::Timeout,
            c = cmds.recv() => Wake::Cmd(c),
            _ = ping.tick() => Wake::Ping,
            _ = report.tick() => Wake::Report,
        };

        match wake {
            Wake::Packet(Ok((n, source))) => s.receive(&buf[..n], source)?,
            // Windows reports an ICMP port-unreachable for an earlier send as a
            // ConnectionReset on the next receive. Not fatal: ICE copes.
            Wake::Packet(Err(e)) => debug!("session {id}: recv: {e}"),
            Wake::Timeout => s.rtc.handle_input(Input::Timeout(Instant::now()))?,
            Wake::Cmd(Some(Cmd::Text(text))) => s.send_ctl(&Msg::Text { text }),
            Wake::Cmd(Some(Cmd::Report)) => println!("{}", s.summary()),
            Wake::Cmd(None) => return Ok(()),
            Wake::Ping => s.send_ping(),
            Wake::Report if s.connected => info!("{}", s.summary()),
            Wake::Report => {}
        }
    }
}

struct Session {
    id: u64,
    rtc: Rtc,
    socket: UdpSocket,
    local: SocketAddr,
    cipher: Cipher,
    /// Messages str0m accepted so far, on all channels.
    writes: u64,
    /// Set when the session must end; the loop then lets str0m send its close.
    failed: Option<String>,
    /// Zero point of this side's ping timestamps.
    started: Instant,
    connected: bool,
    ctl: Option<ChannelId>,
    bulk: Option<ChannelId>,
    file: Option<ChannelId>,
    ping_seq: u64,
    rtt: Rtt,
    bw_send: Option<BwSend>,
    bw_recv: BwRecv,
    folders: Folders,
    /// Shared files the browser asked for, after the one in `sending`.
    requests: VecDeque<String>,
    sending: Option<Sending>,
    receiving: Receiving,
}

/// Round-trip times of our pings, in ms.
#[derive(Default)]
struct Rtt {
    last: f64,
    min: f64,
    sum: f64,
    count: u64,
}

/// A running download test: bytes still to hand to str0m.
struct BwSend {
    remaining: u64,
    chunk: usize,
}

/// A running upload test. `bulk` and `ctl` are separate SCTP streams, so the
/// first bytes can arrive before the `bw_start` that announces them.
#[derive(Default)]
struct BwRecv {
    expected: Option<u64>,
    got: u64,
    first: Option<Instant>,
    last: Option<Instant>,
}

/// The file going to the browser, from the time it is opened until the
/// browser's `file_done` or `file_reject`.
struct Sending {
    out: Outgoing,
    /// Bytes the browser has stored, from its last `file_ack`.
    acked: u64,
    /// The next message to write before reading more: the header at first,
    /// then any message str0m refused.
    pending: Option<Vec<u8>>,
}

/// The file coming from the browser.
#[allow(clippy::large_enum_variant, reason = "one per session; boxing buys nothing")]
enum Receiving {
    Idle,
    Writing { file: Incoming, acked: u64 },
    /// We rejected the file: drop its data until the browser's [`FILE_ABORT`].
    Discarding,
}

impl Session {
    fn new(id: u64, rtc: Rtc, socket: UdpSocket, key: &Key, folders: Folders) -> io::Result<Self> {
        Ok(Session {
            id,
            rtc,
            local: socket.local_addr()?,
            socket,
            cipher: Cipher::new(key, Side::Peer),
            writes: 0,
            failed: None,
            started: Instant::now(),
            connected: false,
            ctl: None,
            bulk: None,
            file: None,
            ping_seq: 0,
            rtt: Rtt::default(),
            bw_send: None,
            bw_recv: BwRecv::default(),
            folders,
            requests: VecDeque::new(),
            sending: None,
            receiving: Receiving::Idle,
        })
    }

    /// Sends every queued packet and handles every event; returns when str0m
    /// next needs a timeout.
    async fn drain(&mut self) -> crate::Result<Instant> {
        loop {
            if !self.rtc.is_alive() {
                return Ok(Instant::now());
            }
            match self.rtc.poll_output()? {
                Output::Timeout(t) => return Ok(t),
                Output::Transmit(t) => {
                    if let Err(e) = self.socket.send_to(&t.contents, t.destination).await {
                        debug!("session {}: send to {}: {e}", self.id, t.destination);
                    }
                }
                Output::Event(e) => self.on_event(e),
            }
        }
    }

    fn receive(&mut self, data: &[u8], source: SocketAddr) -> crate::Result<()> {
        let Ok(contents) = data.try_into() else {
            debug!("session {}: ignoring non-WebRTC packet from {source}", self.id);
            return Ok(());
        };
        let input = Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination: self.local,
                contents,
            },
        );
        self.rtc.handle_input(input)?;
        Ok(())
    }

    /// Ends the session: str0m sends SCTP shutdown and DTLS close_notify, so the
    /// browser notices at once, and `run` returns `why`.
    fn fail(&mut self, why: String) {
        if self.failed.is_none() {
            self.failed = Some(why);
            if let Err(e) = self.rtc.close() {
                debug!("session {}: close: {e}", self.id);
            }
        }
    }

    fn on_event(&mut self, event: Event) {
        let id = self.id;
        match event {
            Event::Connected => {
                self.connected = true;
                info!("session {id}: connected");
            }
            Event::IceConnectionStateChange(state) => {
                debug!("session {id}: ICE {state:?}");
                if state == IceConnectionState::Disconnected {
                    info!("session {id}: ICE disconnected");
                    self.rtc.disconnect();
                }
            }
            Event::ChannelOpen(cid, label) => {
                info!("session {id}: channel {label:?} open");
                match label.as_str() {
                    CTL_LABEL => self.ctl = Some(cid),
                    BULK_LABEL => self.bulk = Some(cid),
                    FILE_LABEL => self.file = Some(cid),
                    _ => warn!("session {id}: unexpected channel {label:?}"),
                }
            }
            Event::ChannelData(data) => self.on_data(data),
            Event::ChannelClose(cid) => {
                if self.ctl == Some(cid) {
                    self.ctl = None;
                }
                if self.bulk == Some(cid) {
                    self.bulk = None;
                    self.bw_send = None;
                }
                if self.file == Some(cid) {
                    self.file = None;
                    self.sending = None;
                    self.requests.clear();
                    self.stop_receiving("the file channel closed");
                }
            }
            Event::Closed => {
                info!("session {id}: closed by browser");
                self.stop_receiving("the browser left");
            }
            _ => {}
        }
    }

    fn channel_id(&self, chan: Chan) -> Option<ChannelId> {
        match chan {
            Chan::Ctl => self.ctl,
            Chan::Bulk => self.bulk,
            Chan::File => self.file,
        }
    }

    fn chan_of(&self, id: ChannelId) -> Option<Chan> {
        [Chan::Ctl, Chan::Bulk, Chan::File]
            .into_iter()
            .find(|&c| self.channel_id(c) == Some(id))
    }

    fn buffered(&mut self, chan: Chan) -> Option<usize> {
        let id = self.channel_id(chan)?;
        self.rtc.channel(id).map(|mut ch| ch.buffered_amount())
    }

    /// Encrypts `plaintext` and writes it to `chan`. Returns whether str0m took
    /// it; only then does the channel's counter move on, so a refused message
    /// can be written again later.
    fn write(&mut self, chan: Chan, plaintext: &[u8]) -> bool {
        let Some(id) = self.channel_id(chan) else {
            return false;
        };
        let Some(mut ch) = self.rtc.channel(id) else {
            return false;
        };
        let sealed = self.cipher.seal(chan, plaintext);
        match ch.write(true, &sealed) {
            Ok(true) => {
                self.cipher.sent(chan);
                self.writes += 1;
                true
            }
            Ok(false) => false,
            Err(e) => {
                warn!("session {}: {chan:?} write: {e}", self.id);
                false
            }
        }
    }

    fn on_data(&mut self, data: ChannelData) {
        if self.failed.is_some() {
            return;
        }
        let Some(chan) = self.chan_of(data.id) else {
            return;
        };
        let plain = match self.cipher.open(chan, &data.data) {
            Ok(plain) => plain,
            Err(e) => return self.fail(e.to_string()),
        };
        match chan {
            Chan::Bulk => self.on_bulk(plain.len()),
            Chan::File => self.on_file(plain),
            Chan::Ctl => match Msg::from_json(&plain) {
                Some(msg) => self.on_ctl(msg),
                None => warn!("session {}: unreadable ctl message", self.id),
            },
        }
    }

    fn on_ctl(&mut self, msg: Msg) {
        match msg {
            Msg::Text { text } => println!("[{}] {text}", self.id),
            Msg::Ping { seq, ts } => self.send_ctl(&Msg::Pong { seq, ts }),
            Msg::Pong { ts, .. } => {
                let ms = self.now_ms() - ts;
                debug!("session {}: rtt {ms:.2} ms", self.id);
                self.rtt.add(ms);
            }
            Msg::BwStart { dir: Dir::Up, bytes, .. } => {
                info!("session {}: upload test, {bytes} bytes", self.id);
                self.bw_recv.expected = Some(bytes);
                self.finish_bw_recv();
            }
            Msg::BwStart { dir: Dir::Down, bytes, chunk } => self.start_bw_send(bytes, chunk),
            Msg::BwDone { dir: Dir::Down, bytes, ms } => info!(
                "session {}: download to browser: {}, measured by the browser",
                self.id,
                proto::rate(bytes, ms)
            ),
            // Upload results are ours to report, not the browser's.
            Msg::BwDone { dir: Dir::Up, .. } => {}
            Msg::FileList => self.send_listing(),
            Msg::FileGet { name } => self.request_file(name),
            Msg::FileAck { bytes } => {
                if let Some(s) = &mut self.sending {
                    s.acked = bytes.clamp(s.acked, s.out.sent);
                }
            }
            Msg::FileDone { name, bytes, ms } => self.file_delivered(&name, bytes, ms),
            Msg::FileReject { why } => self.file_rejected(&why),
            // Only the peer sends these.
            msg @ (Msg::FileAccept | Msg::Files { .. } | Msg::FileGone { .. }) => {
                warn!("session {}: unexpected {msg:?}", self.id)
            }
        }
    }

    // ---- bandwidth test ------------------------------------------------------

    fn on_bulk(&mut self, len: usize) {
        let now = Instant::now();
        let r = &mut self.bw_recv;
        r.first.get_or_insert(now);
        r.last = Some(now);
        r.got += len as u64;
        self.finish_bw_recv();
    }

    /// Reports the upload result once all announced bytes are in.
    fn finish_bw_recv(&mut self) {
        let r = &self.bw_recv;
        let (Some(expected), Some(first), Some(last)) = (r.expected, r.first, r.last) else {
            return;
        };
        if r.got < expected {
            return;
        }
        let bytes = r.got;
        let ms = (last - first).as_secs_f64() * 1000.0;
        self.bw_recv = BwRecv::default();
        info!("session {}: upload from browser: {}", self.id, proto::rate(bytes, ms));
        self.send_ctl(&Msg::BwDone { dir: Dir::Up, bytes, ms });
    }

    fn start_bw_send(&mut self, bytes: u64, chunk: usize) {
        let chunk = chunk.clamp(1, MAX_CHUNK);
        info!("session {}: download test, {bytes} bytes in {chunk}-byte messages", self.id);
        self.bw_send = Some(BwSend { remaining: bytes, chunk });
    }

    /// Writes bulk messages until [`BULK_HIGH`] bytes are buffered.
    /// Returns whether anything was written.
    fn pump_bulk(&mut self) -> bool {
        let mut wrote = false;
        while let Some(tx) = &self.bw_send {
            if tx.remaining == 0 {
                self.bw_send = None;
                break;
            }
            let n = tx.remaining.min(tx.chunk as u64) as usize;
            if self.buffered(Chan::Bulk).is_none_or(|b| b >= BULK_HIGH)
                || !self.write(Chan::Bulk, &ZEROS[..n])
            {
                break;
            }
            if let Some(tx) = &mut self.bw_send {
                tx.remaining -= n as u64;
            }
            wrote = true;
        }
        wrote
    }

    // ---- shared files, to the browser -----------------------------------------

    /// Sends the shared folder's listing.
    fn send_listing(&mut self) {
        let mut files = file::list_shared(&self.folders.shared).unwrap_or_else(|e| {
            warn!("session {}: listing {}: {e}", self.id, self.folders.shared.display());
            Vec::new()
        });
        let total = files.len();
        // As many as fit in one message.
        let mut room = MAX_LISTING;
        let fit = files
            .iter()
            .take(MAX_LISTED)
            .take_while(|f| {
                let len = serde_json::to_string(f).map_or(usize::MAX, |json| json.len() + 1);
                room.checked_sub(len).map(|left| room = left).is_some()
            })
            .count();
        files.truncate(fit);
        debug!("session {}: listing {fit} of {total} shared files", self.id);
        self.send_ctl(&Msg::Files { files, total });
    }

    /// Queues a requested file; [`Self::pump_file`] serves the queue in order.
    fn request_file(&mut self, name: String) {
        if self.requests.len() >= MAX_REQUESTS {
            let why = format!("more than {MAX_REQUESTS} requests waiting");
            return self.send_ctl(&Msg::FileGone { name, why });
        }
        info!("session {}: browser asks for {name:?}", self.id);
        self.requests.push_back(name);
    }

    /// Starts the next requested file, or answers `file_gone` for each one
    /// that is not shared (any more).
    fn start_next_request(&mut self) {
        while let Some(name) = self.requests.pop_front() {
            match file::open_shared(&self.folders.shared, &name) {
                Ok(out) => {
                    info!("session {}: sending {} ({} bytes)", self.id, out.path.display(), out.size);
                    let info = FileInfo { name: out.name.clone(), size: out.size };
                    let mut header = vec![FILE_START];
                    header.extend(serde_json::to_vec(&info).expect("file info serializes"));
                    self.sending = Some(Sending { out, acked: 0, pending: Some(header) });
                    return;
                }
                Err(why) => {
                    info!("session {}: cannot send {name:?}: {why}", self.id);
                    self.send_ctl(&Msg::FileGone { name, why });
                }
            }
        }
    }

    /// Starts the next requested file when none is being sent, then writes
    /// while the channel buffer and the browser's window allow. Returns
    /// whether anything was written, on any channel: a `file_gone` or an
    /// abort counts too.
    fn pump_file(&mut self) -> bool {
        let writes = self.writes;
        while self.buffered(Chan::File).is_some_and(|b| b < FILE_HIGH) {
            if self.sending.is_none() {
                self.start_next_request();
            }
            let Some(msg) = self.next_file_message() else {
                break;
            };
            if !self.write(Chan::File, &msg) {
                if let Some(s) = &mut self.sending {
                    s.pending = Some(msg);
                }
                break;
            }
        }
        self.writes != writes
    }

    /// The header, a refused message, or the next data if the browser's
    /// window has room.
    fn next_file_message(&mut self) -> Option<Vec<u8>> {
        let s = self.sending.as_mut()?;
        if let Some(msg) = s.pending.take() {
            return Some(msg);
        }
        if s.out.sent == s.out.size || s.out.sent - s.acked >= FILE_WINDOW {
            return None;
        }
        let mut msg = Vec::with_capacity(1 + file::CHUNK);
        msg.push(FILE_DATA);
        if let Err(e) = s.out.read_chunk(&mut msg) {
            let why = format!("reading {}: {e}", s.out.path.display());
            self.abort_sending(&why);
            return None;
        }
        Some(msg)
    }

    /// Stops the current file; the browser drops what it has.
    fn abort_sending(&mut self, why: &str) {
        if let Some(s) = self.sending.take() {
            warn!("session {}: stopped sending {}: {why}", self.id, s.out.path.display());
            if !self.write(Chan::File, &[FILE_ABORT]) {
                warn!("session {}: could not tell the browser", self.id);
            }
        }
    }

    fn file_delivered(&mut self, name: &str, bytes: u64, ms: f64) {
        let Some(s) = self.sending.take() else {
            return warn!("session {}: file_done without a file being sent", self.id);
        };
        let (id, path, size) = (self.id, s.out.path.display(), s.out.size);
        if bytes == size && s.out.sent == size {
            info!(
                "session {id}: sent {path} to browser as {name:?}: {}, measured by the browser; sha256 {}",
                proto::rate(bytes, ms),
                s.out.sha256()
            );
        } else {
            warn!("session {id}: browser reports {bytes} of {size} bytes of {path}");
        }
    }

    fn file_rejected(&mut self, why: &str) {
        let Some(s) = self.sending.take() else {
            return warn!("session {}: file_reject without a file being sent", self.id);
        };
        info!("session {}: browser rejected {}: {why}", self.id, s.out.path.display());
        // Marks where the rejected file's data ends; the browser drops it until here.
        if !self.write(Chan::File, &[FILE_ABORT]) {
            warn!("session {}: could not tell the browser", self.id);
        }
    }

    // ---- files from the browser ------------------------------------------------

    fn on_file(&mut self, msg: Vec<u8>) {
        let Some((&kind, body)) = msg.split_first() else {
            return warn!("session {}: empty file message", self.id);
        };
        match (kind, &self.receiving) {
            (FILE_START, Receiving::Idle) => self.start_receiving(body),
            (FILE_DATA, Receiving::Writing { .. }) => self.receive_data(body),
            (FILE_DATA, Receiving::Discarding) => {}
            (FILE_ABORT, _) => self.stop_receiving("the browser stopped sending"),
            _ => warn!("session {}: unexpected file message {:?}", self.id, kind as char),
        }
    }

    fn start_receiving(&mut self, body: &[u8]) {
        let Ok(offer) = serde_json::from_slice::<FileInfo>(body) else {
            return self.reject_file("unreadable offer".into());
        };
        match Incoming::create(&self.folders.received, &offer.name, offer.size) {
            Ok(file) => {
                info!(
                    "session {}: receiving {:?} ({} bytes) into {}",
                    self.id,
                    offer.name,
                    offer.size,
                    file.part().display()
                );
                self.receiving = Receiving::Writing { file, acked: 0 };
                self.send_ctl(&Msg::FileAccept);
                self.finish_receiving();
            }
            Err(e) => self.reject_file(format!("cannot create the file: {e}")),
        }
    }

    fn receive_data(&mut self, body: &[u8]) {
        let Receiving::Writing { file, acked } = &mut self.receiving else {
            return;
        };
        if let Err(why) = file.write(body) {
            let why = format!("{why}; partial data kept in {}", file.part().display());
            return self.reject_file(why);
        }
        if file.got - *acked >= FILE_ACK_EVERY {
            *acked = file.got;
            let bytes = file.got;
            self.send_ctl(&Msg::FileAck { bytes });
        }
        self.finish_receiving();
    }

    /// Renames the file into place once all announced bytes are in.
    fn finish_receiving(&mut self) {
        if !matches!(&self.receiving, Receiving::Writing { file, .. } if file.is_complete()) {
            return;
        }
        let Receiving::Writing { file, .. } = std::mem::replace(&mut self.receiving, Receiving::Idle)
        else {
            unreachable!()
        };
        let part = file.part().to_owned();
        match file.finish() {
            Ok(saved) => {
                info!(
                    "session {}: received {}: {}; sha256 {}",
                    self.id,
                    saved.path.display(),
                    proto::rate(saved.bytes, saved.ms),
                    saved.sha256
                );
                self.send_ctl(&Msg::FileDone { name: saved.name, bytes: saved.bytes, ms: saved.ms });
            }
            Err(e) => self.reject_file(format!("saving {}: {e}", part.display())),
        }
    }

    /// Tells the browser we give up on its file, and drops the rest of its data.
    fn reject_file(&mut self, why: String) {
        warn!("session {}: rejecting a file from the browser: {why}", self.id);
        self.send_ctl(&Msg::FileReject { why });
        self.receiving = Receiving::Discarding;
    }

    fn stop_receiving(&mut self, why: &str) {
        if let Receiving::Writing { file, .. } = &self.receiving {
            info!(
                "session {}: {why}; partial file kept: {} ({} of {} bytes)",
                self.id,
                file.part().display(),
                file.got,
                file.size
            );
        }
        self.receiving = Receiving::Idle;
    }

    // ---- ctl ------------------------------------------------------------------------

    fn send_ctl(&mut self, msg: &Msg) {
        if self.ctl.is_some() && !self.write(Chan::Ctl, msg.to_json().as_bytes()) {
            warn!("session {}: ctl message not sent", self.id);
        }
    }

    fn send_ping(&mut self) {
        if self.ctl.is_none() {
            return;
        }
        self.ping_seq += 1;
        let ping = Msg::Ping {
            seq: self.ping_seq,
            ts: self.now_ms(),
        };
        self.send_ctl(&ping);
    }

    fn now_ms(&self) -> f64 {
        self.started.elapsed().as_secs_f64() * 1000.0
    }

    fn summary(&self) -> String {
        let (id, r) = (self.id, &self.rtt);
        let mut s = if r.count == 0 {
            let state = if self.connected { "connected" } else { "connecting" };
            format!("session {id}: {state}, no pongs yet")
        } else {
            format!(
                "session {id}: rtt last {:.2} ms, min {:.2}, avg {:.2} ({} of {} pings answered)",
                r.last,
                r.min,
                r.sum / r.count as f64,
                r.count,
                self.ping_seq
            )
        };
        if let Some(tx) = &self.sending {
            s += &format!("; sending {} {}", tx.out.name, percent(tx.acked, tx.out.size));
        }
        if !self.requests.is_empty() {
            s += &format!(", {} more requested", self.requests.len());
        }
        if let Receiving::Writing { file, .. } = &self.receiving {
            s += &format!("; receiving {} {}", file.name, percent(file.got, file.size));
        }
        s
    }
}

fn percent(done: u64, total: u64) -> String {
    if total == 0 {
        return "100 %".into();
    }
    format!("{:.0} %", done as f64 * 100.0 / total as f64)
}

impl Rtt {
    fn add(&mut self, ms: f64) {
        self.min = if self.count == 0 { ms } else { self.min.min(ms) };
        self.last = ms;
        self.sum += ms;
        self.count += 1;
    }
}
