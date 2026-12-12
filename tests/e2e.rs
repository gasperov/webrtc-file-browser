//! End to end over loopback: this crate's signal server and peer, plus a str0m
//! `Rtc` standing in for the browser. Like the page, it makes the offer with
//! `ctl`, `bulk` and `file`, sends a fresh key with it, and encrypts every
//! message.
//!
//! Files go under the project's `tmp/e2e/<test>-<time>/` and stay there.
//!
//! Transfer size: E2E_MIB (default 10). For throughput numbers:
//!   $env:E2E_MIB=100; cargo test --release --test e2e -- --nocapture

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use str0m::change::SdpAnswer;
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, UdpSocket};
use webrtc_file_browser::crypto::{Chan, Cipher, KEY_LEN, Key, Side, hex};
use webrtc_file_browser::proto::{
    self, BULK_LABEL, CTL_LABEL, Dir, FILE_ABORT, FILE_ACK_EVERY, FILE_DATA, FILE_LABEL,
    FILE_START, FILE_WINDOW, FileInfo, Msg,
};
use webrtc_file_browser::session::Folders;
use webrtc_file_browser::signal::KEY_HEADER;
use webrtc_file_browser::{file, peer, session, signal};

const MIB: usize = 1 << 20;
const CHUNK: usize = 16 << 10;
static ZEROS: [u8; CHUNK] = [0; CHUNK];

#[tokio::test(flavor = "multi_thread")]
async fn pings_text_and_bandwidth() {
    let mut setup = start("bandwidth").await;
    let bytes = e2e_mib() << 20;

    let mut b = Browser::connect(&setup.server).await;
    b.wait_open().await;
    println!("channels open");

    // Our ping, the peer's pong.
    b.send(&Msg::Ping { seq: 7, ts: 1.5 });
    let pong = b.until(|_, i| match i {
        In::Ctl(Msg::Pong { seq, ts }) => Some((seq, ts)),
        _ => None,
    }).await;
    assert_eq!(pong, (7, 1.5));

    // The peer's ping (sent every second), answered by `common`.
    b.until(|b, _| (b.peer_pings > 0).then_some(())).await;
    println!("pings ok both ways");

    b.send(&Msg::Text { text: "hello from e2e".into() });
    // A line typed into the peer's console reaches the browser.
    setup.command("hello from the console").await;
    let text = b.until(|_, i| match i {
        In::Ctl(Msg::Text { text }) => Some(text),
        _ => None,
    }).await;
    assert_eq!(text, "hello from the console");

    // Upload: we send, the peer reports.
    b.send(&Msg::BwStart { dir: Dir::Up, bytes, chunk: CHUNK });
    b.up_remaining = bytes;
    let (got, ms) = b.until(|_, i| match i {
        In::Ctl(Msg::BwDone { dir: Dir::Up, bytes, ms }) => Some((bytes, ms)),
        _ => None,
    }).await;
    assert_eq!(got, bytes);
    println!("upload   {}", proto::rate(got, ms));

    // Download: the peer sends, we measure.
    b.send(&Msg::BwStart { dir: Dir::Down, bytes, chunk: CHUNK });
    let (mut got, mut first) = (0, None);
    let ms = b.until(|_, i| {
        if let In::Bulk(n) = i {
            first.get_or_insert_with(Instant::now);
            got += n as u64;
            if got >= bytes {
                return Some(first.unwrap().elapsed().as_secs_f64() * 1000.0);
            }
        }
        None
    }).await;
    assert_eq!(got, bytes);
    b.send(&Msg::BwDone { dir: Dir::Down, bytes: got, ms });
    println!("download {}", proto::rate(got, ms));

    b.settle().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn files_both_ways() {
    let setup = start("files").await;
    // Shared before the browser connects. E2E_MIB sets the download's size,
    // as for the bandwidth test.
    let down = pattern(e2e_mib() as usize * MIB + 7, 2);
    fs::write(setup.shared.join("down.bin"), &down).unwrap();
    fs::write(setup.shared.join("Empty.txt"), b"").unwrap();
    fs::create_dir(setup.shared.join("sub")).unwrap();
    fs::write(setup.shared.join("sub").join("inner.txt"), b"not listed").unwrap();

    let mut b = Browser::connect(&setup.server).await;
    b.wait_open().await;

    // Upload, past the window and several acks, ending in a partial chunk. The
    // name gets cleaned: no path, no characters Windows refuses.
    let data = pattern(5 * MIB + 123, 1);
    let reply = b.upload_file("../up:load.bin", data.clone()).await;
    let Msg::FileDone { name, bytes, .. } = reply else { panic!("{reply:?}") };
    assert_eq!((name.as_str(), bytes), ("up_load.bin", data.len() as u64));
    assert_eq!(fs::read(setup.received.join(&name)).unwrap(), data);

    // The same name again makes a new file and leaves the first alone.
    let reply = b.upload_file("up_load.bin", b"second".to_vec()).await;
    assert!(matches!(&reply, Msg::FileDone { name, .. } if name == "up_load (1).bin"), "{reply:?}");
    assert_eq!(fs::read(setup.received.join("up_load.bin")).unwrap(), data);

    let reply = b.upload_file("empty.txt", Vec::new()).await;
    assert!(matches!(reply, Msg::FileDone { bytes: 0, .. }), "{reply:?}");
    assert_eq!(fs::read(setup.received.join("empty.txt")).unwrap(), b"");

    // Downloads: the listing has the plain files only, sorted by name.
    let (files, total) = b.list_files().await;
    assert_eq!(files, [info("down.bin", down.len()), info("Empty.txt", 0)]);
    assert_eq!(total, 2);
    let (header, got) = b.get_file("down.bin").await.unwrap();
    assert_eq!(header, info("down.bin", down.len()));
    assert_eq!(hex(&Sha256::digest(&got)), hex(&Sha256::digest(&down)));
    let (header, got) = b.get_file("Empty.txt").await.unwrap();
    assert_eq!((header, got), (info("Empty.txt", 0), Vec::new()));

    b.settle().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_folder_serves_listed_files_only() {
    let setup = start("shared").await;
    let (a, z) = (pattern(3 * MIB, 3), pattern(100_000, 4));
    fs::write(setup.shared.join("a.bin"), &a).unwrap();
    fs::write(setup.shared.join("z.bin"), &z).unwrap();
    fs::create_dir(setup.shared.join("sub")).unwrap();
    fs::write(setup.shared.join("sub").join("inner.txt"), b"x").unwrap();
    fs::write(setup.received.join("secret.txt"), b"x").unwrap();

    let mut b = Browser::connect(&setup.server).await;
    b.wait_open().await;

    for name in [
        "missing.bin", "sub", "sub/inner.txt", "sub\\inner.txt", "..", "../received/secret.txt",
        "A.BIN", "a.bin.", "a.bin:x", "",
    ] {
        let why = b.get_file(name).await.unwrap_err();
        assert_eq!(why, "not in the shared folder", "{name:?}");
    }

    // Two requests at once are served in order.
    b.send(&Msg::FileGet { name: "z.bin".into() });
    b.send(&Msg::FileGet { name: "a.bin".into() });
    let header = b.answer().await.unwrap();
    assert_eq!((header.name.as_str(), b.take_data(&header).await), ("z.bin", z.clone()));
    let header = b.answer().await.unwrap();
    assert_eq!((header.name.as_str(), b.take_data(&header).await), ("a.bin", a.clone()));

    // A file that changed since the listing: the page compares the sizes,
    // refuses it and lists again. The file is appended to, not replaced.
    let (listed, _) = b.list_files().await;
    assert_eq!(listed[0], info("a.bin", a.len()));
    OpenOptions::new().append(true).open(setup.shared.join("a.bin")).unwrap().write_all(b"more").unwrap();
    b.send(&Msg::FileGet { name: "a.bin".into() });
    let header = b.answer().await.unwrap();
    assert_eq!(header, info("a.bin", a.len() + 4));
    b.refuse("changed on the peer").await;
    let (listed, _) = b.list_files().await;
    assert_eq!(listed[0], info("a.bin", a.len() + 4));

    // And the next request goes through.
    let (_, got) = b.get_file("z.bin").await.unwrap();
    assert_eq!(got, z);

    b.settle().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_checks_file_sizes() {
    let setup = start("sizes").await;
    let mut b = Browser::connect(&setup.server).await;
    b.wait_open().await;

    // Announce 10 bytes, then send 20: the peer refuses and keeps the partial file.
    b.send_file_msg(FILE_START, &offer_json("liar.bin", 10));
    b.until(|_, i| matches!(i, In::Ctl(Msg::FileAccept)).then_some(())).await;
    b.send_file_msg(FILE_DATA, &[1; 20]);
    let why = b.until(|_, i| match i {
        In::Ctl(Msg::FileReject { why }) => Some(why),
        _ => None,
    }).await;
    assert!(why.contains("more data than the announced 10 bytes"), "{why}");
    b.send_file_msg(FILE_ABORT, &[]);
    assert_eq!(fs::read(setup.received.join("liar.bin.part")).unwrap(), b"");
    assert!(!setup.received.join("liar.bin").exists());

    // An offer that is not JSON is rejected too.
    b.send_file_msg(FILE_START, b"not json");
    let why = b.until(|_, i| match i {
        In::Ctl(Msg::FileReject { why }) => Some(why),
        _ => None,
    }).await;
    assert_eq!(why, "unreadable offer");
    b.send_file_msg(FILE_ABORT, &[]);

    // After both, the next file goes through.
    let reply = b.upload_file("honest.bin", vec![7; 10]).await;
    assert!(matches!(reply, Msg::FileDone { bytes: 10, .. }), "{reply:?}");

    b.settle().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_message_closes_the_session() {
    let setup = start("tampered").await;
    let mut b = Browser::connect(&setup.server).await;
    b.wait_open().await;

    // A message under some other key, as a forger without the session key would send.
    let forger = Cipher::new(&new_key(), Side::Browser);
    let forged = forger.seal(Chan::Ctl, &Msg::Text { text: "forged".into() }.to_json().into_bytes());
    let ctl = b.ctl.unwrap();
    assert!(b.rtc.channel(ctl).unwrap().write(true, &forged).unwrap());

    let sent = Instant::now();
    b.until(|_, i| matches!(i, In::Closed).then_some(())).await;
    println!("peer closed the session {:?} after the forged message", sent.elapsed());
    assert!(sent.elapsed() < Duration::from_secs(5), "took {:?}", sent.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn offer_without_key_gets_no_answer() {
    let setup = start("nokey").await;
    let res = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
        .post(format!("{}/offer", setup.server))
        .body("v=0\r\n")
        .send()
        .await;
    assert!(res.as_ref().is_err_and(|e| e.is_timeout()), "{res:?}");

    // The peer ignored it and still serves the next browser.
    let mut b = Browser::connect(&setup.server).await;
    b.wait_open().await;
}

// ---- setup ------------------------------------------------------------------

/// A signal server and a peer on loopback, with a pipe into the peer's console.
struct Setup {
    server: String,
    /// Where the peer saves received files.
    received: PathBuf,
    /// What the peer lets browsers download.
    shared: PathBuf,
    console: DuplexStream,
}

impl Setup {
    async fn command(&mut self, line: &str) {
        self.console.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    }
}

async fn start(test: &str) -> Setup {
    webrtc_file_browser::install_crypto();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("webrtc_file_browser=info")
        .with_test_writer()
        .try_init();
    let root = scratch(test);
    let folders = Folders { received: root.join("received"), shared: root.join("shared") };
    // Made here too, so a test can fill them before the peer starts.
    fs::create_dir_all(&folders.received).unwrap();
    fs::create_dir_all(&folders.shared).unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(signal::serve(listener));
    let (console, peer_end) = tokio::io::duplex(4096);
    tokio::spawn(peer::run(peer::Config {
        server: server.clone(),
        ip: Ipv4Addr::LOCALHOST.into(),
        folders: folders.clone(),
        console: Some(Box::new(peer_end)),
    }));
    Setup { server, received: folders.received, shared: folders.shared, console }
}

/// Transfer size for the bandwidth test and the file download.
fn e2e_mib() -> u64 {
    std::env::var("E2E_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(10)
}

/// A new folder under the project's `tmp/e2e/`. Left in place afterwards.
fn scratch(test: &str) -> PathBuf {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tmp")
        .join("e2e")
        .join(format!("{test}-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A key no other connection uses, as the page's getRandomValues gives.
fn new_key() -> Key {
    static N: AtomicU64 = AtomicU64::new(0);
    let seed = format!("{:?} {}", SystemTime::now(), N.fetch_add(1, Ordering::Relaxed));
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&Sha256::digest(seed.as_bytes()));
    Key::new(key)
}

/// Deterministic bytes that are not all alike.
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn info(name: &str, size: usize) -> FileInfo {
    FileInfo { name: name.into(), size: size as u64 }
}

fn offer_json(name: &str, size: u64) -> Vec<u8> {
    serde_json::to_vec(&FileInfo { name: name.into(), size }).unwrap()
}

// ---- the stand-in browser -----------------------------------------------------

/// What arrived, decrypted.
enum In {
    Ctl(Msg),
    Bulk(usize),
    File(Vec<u8>),
    /// The peer closed the connection.
    Closed,
    Other,
}

struct Browser {
    rtc: Rtc,
    socket: UdpSocket,
    local: SocketAddr,
    buf: Vec<u8>,
    cipher: Cipher,
    ctl: Option<ChannelId>,
    bulk: Option<ChannelId>,
    file: Option<ChannelId>,
    peer_pings: u64,
    up_remaining: u64,
    up_file: Option<UpFile>,
}

/// A file being uploaded by [`Browser::pump`].
struct UpFile {
    data: Vec<u8>,
    sent: usize,
    acked: u64,
}

impl Browser {
    async fn connect(server: &str) -> Browser {
        let key = new_key();
        let socket = webrtc_file_browser::net::udp_socket(Ipv4Addr::LOCALHOST.into()).unwrap();
        let local = socket.local_addr().unwrap();
        let mut rtc = Rtc::builder()
            .set_sctp_max_buffered_amount(session::SCTP_BUFFER)
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());

        let mut api = rtc.sdp_api();
        api.add_channel(CTL_LABEL.into());
        api.add_channel(BULK_LABEL.into());
        api.add_channel(FILE_LABEL.into());
        let (offer, pending) = api.apply().unwrap();

        let answer = reqwest::Client::new()
            .post(format!("{server}/offer"))
            .header(KEY_HEADER, key.to_hex())
            .body(offer.to_sdp_string())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        rtc.sdp_api()
            .accept_answer(pending, SdpAnswer::from_sdp_string(&answer).unwrap())
            .unwrap();

        Browser {
            rtc,
            socket,
            local,
            buf: vec![0; 2048],
            cipher: Cipher::new(&key, Side::Browser),
            ctl: None,
            bulk: None,
            file: None,
            peer_pings: 0,
            up_remaining: 0,
            up_file: None,
        }
    }

    async fn wait_open(&mut self) {
        self.until(|b, _| (b.ctl.is_some() && b.bulk.is_some() && b.file.is_some()).then_some(()))
            .await;
    }

    /// Lets the peer read our last messages before the test tears everything down.
    async fn settle(&mut self) {
        let settle = Instant::now() + Duration::from_millis(200);
        self.until(|_, _| (Instant::now() > settle).then_some(())).await;
    }

    fn id_of(&self, chan: Chan) -> Option<ChannelId> {
        match chan {
            Chan::Ctl => self.ctl,
            Chan::Bulk => self.bulk,
            Chan::File => self.file,
        }
    }

    fn channel_id(&self, chan: Chan) -> ChannelId {
        self.id_of(chan).expect("channel open")
    }

    fn buffered(&mut self, chan: Chan) -> usize {
        let id = self.channel_id(chan);
        self.rtc.channel(id).unwrap().buffered_amount()
    }

    /// Encrypts and writes, as the page does. Returns whether str0m took it.
    fn write(&mut self, chan: Chan, plain: &[u8]) -> bool {
        let id = self.channel_id(chan);
        let sealed = self.cipher.seal(chan, plain);
        let took = self.rtc.channel(id).unwrap().write(true, &sealed).unwrap();
        if took {
            self.cipher.sent(chan);
        }
        took
    }

    fn send(&mut self, msg: &Msg) {
        assert!(self.write(Chan::Ctl, msg.to_json().as_bytes()), "ctl write refused");
    }

    fn send_file_msg(&mut self, kind: u8, body: &[u8]) {
        let mut msg = vec![kind];
        msg.extend_from_slice(body);
        assert!(self.write(Chan::File, &msg), "file write refused");
    }

    /// Sends `data` as a file named `name`; returns the peer's last word on it:
    /// `file_done` or `file_reject`.
    async fn upload_file(&mut self, name: &str, data: Vec<u8>) -> Msg {
        self.send_file_msg(FILE_START, &offer_json(name, data.len() as u64));
        let first = self.until(|_, i| match i {
            In::Ctl(m @ (Msg::FileAccept | Msg::FileReject { .. })) => Some(m),
            _ => None,
        }).await;
        if first != Msg::FileAccept {
            self.send_file_msg(FILE_ABORT, &[]);
            return first;
        }
        self.up_file = Some(UpFile { data, sent: 0, acked: 0 });
        let last = self.until(|_, i| match i {
            In::Ctl(m @ (Msg::FileDone { .. } | Msg::FileReject { .. })) => Some(m),
            _ => None,
        }).await;
        self.up_file = None;
        if matches!(last, Msg::FileReject { .. }) {
            self.send_file_msg(FILE_ABORT, &[]);
        }
        last
    }

    /// The shared folder's listing.
    async fn list_files(&mut self) -> (Vec<FileInfo>, usize) {
        self.send(&Msg::FileList);
        self.until(|_, i| match i {
            In::Ctl(Msg::Files { files, total }) => Some((files, total)),
            _ => None,
        }).await
    }

    /// Asks for a shared file: its header and bytes, or why the peer can't send it.
    async fn get_file(&mut self, name: &str) -> Result<(FileInfo, Vec<u8>), String> {
        self.send(&Msg::FileGet { name: name.into() });
        let header = self.answer().await?;
        let data = self.take_data(&header).await;
        Ok((header, data))
    }

    /// The peer's answer to the oldest open `file_get`: the file's header,
    /// or the `file_gone` reason.
    async fn answer(&mut self) -> Result<FileInfo, String> {
        self.until(|_, i| match i {
            In::File(m) if m[0] == FILE_START => Some(Ok(serde_json::from_slice(&m[1..]).unwrap())),
            In::File(m) => panic!("file message {:?} before a header", m[0] as char),
            In::Ctl(Msg::FileGone { why, .. }) => Some(Err(why)),
            _ => None,
        }).await
    }

    /// Refuses the file whose header just came, and drops its data until the
    /// peer's abort, as the page does.
    async fn refuse(&mut self, why: &str) {
        self.send(&Msg::FileReject { why: why.into() });
        self.until(|_, i| match i {
            In::File(m) if m == [FILE_ABORT] => Some(()),
            In::File(m) => {
                assert_eq!(m[0], FILE_DATA, "only data until the abort");
                None
            }
            _ => None,
        }).await;
    }

    /// Receives the data that follows `header`, acking as the page does, and
    /// confirms it with `file_done`.
    async fn take_data(&mut self, header: &FileInfo) -> Vec<u8> {
        let size = header.size;
        let (mut data, mut acked, mut first) = (Vec::new(), 0, None);
        if size > 0 {
            self.until(|b, i| {
                let In::File(m) = i else { return None };
                assert_eq!(m[0], FILE_DATA, "only data during a transfer");
                first.get_or_insert_with(Instant::now);
                data.extend_from_slice(&m[1..]);
                let got = data.len() as u64;
                assert!(got <= size, "more than the announced {size} bytes");
                if got - acked >= FILE_ACK_EVERY {
                    acked = got;
                    b.send(&Msg::FileAck { bytes: got });
                }
                (got == size).then_some(())
            }).await;
        }
        let ms = first.map_or(0.0, |t: Instant| t.elapsed().as_secs_f64() * 1000.0);
        println!("received {} from the peer: {}", header.name, proto::rate(size, ms));
        self.send(&Msg::FileDone { name: header.name.clone(), bytes: size, ms });
        data
    }

    fn decode(&mut self, e: Event) -> In {
        match e {
            Event::ChannelOpen(id, label) => {
                match label.as_str() {
                    CTL_LABEL => self.ctl = Some(id),
                    BULK_LABEL => self.bulk = Some(id),
                    FILE_LABEL => self.file = Some(id),
                    _ => {}
                }
                In::Other
            }
            Event::ChannelData(d) => {
                let chan = [Chan::Ctl, Chan::Bulk, Chan::File]
                    .into_iter()
                    .find(|&c| self.id_of(c) == Some(d.id))
                    .expect("data on a known channel");
                let plain = self.cipher.open(chan, &d.data).expect("the peer's message decrypts");
                match chan {
                    Chan::Ctl => In::Ctl(Msg::from_json(&plain).expect("ctl message is JSON")),
                    Chan::Bulk => In::Bulk(plain.len()),
                    Chan::File => In::File(plain),
                }
            }
            Event::ChannelClose(id) if Some(id) == self.ctl => In::Closed,
            _ => In::Other,
        }
    }

    /// Bookkeeping every step needs: answering the peer's pings, file acks.
    fn common(&mut self, i: &In) {
        match i {
            In::Ctl(Msg::Ping { seq, ts }) => {
                self.peer_pings += 1;
                self.send(&Msg::Pong { seq: *seq, ts: *ts });
            }
            In::Ctl(Msg::FileAck { bytes }) => {
                if let Some(up) = &mut self.up_file {
                    up.acked = *bytes;
                }
            }
            _ => {}
        }
    }

    /// Writes bandwidth-test and file data while buffers and the window allow.
    fn pump(&mut self) -> bool {
        let mut wrote = false;
        while self.up_remaining > 0 && self.buffered(Chan::Bulk) < session::BULK_HIGH {
            let n = self.up_remaining.min(CHUNK as u64) as usize;
            if !self.write(Chan::Bulk, &ZEROS[..n]) {
                break;
            }
            self.up_remaining -= n as u64;
            wrote = true;
        }
        while let Some(up) = &self.up_file {
            let (sent, len, acked) = (up.sent, up.data.len(), up.acked);
            if sent == len
                || sent as u64 - acked >= FILE_WINDOW
                || self.buffered(Chan::File) >= session::FILE_HIGH
            {
                break;
            }
            let end = (sent + file::CHUNK).min(len);
            let mut msg = vec![FILE_DATA];
            msg.extend_from_slice(&self.up_file.as_ref().unwrap().data[sent..end]);
            if !self.write(Chan::File, &msg) {
                break;
            }
            self.up_file.as_mut().unwrap().sent = end;
            wrote = true;
        }
        wrote
    }

    /// Drives the connection until `f` returns `Some` or 60 s pass.
    async fn until<T>(&mut self, mut f: impl FnMut(&mut Browser, In) -> Option<T>) -> T {
        let give_up = Instant::now() + Duration::from_secs(60);
        loop {
            let deadline = loop {
                if !self.rtc.is_alive() {
                    match f(self, In::Closed) {
                        Some(v) => return v,
                        None => panic!("the connection closed"),
                    }
                }
                match self.rtc.poll_output().unwrap() {
                    Output::Timeout(t) => break t,
                    Output::Transmit(t) => {
                        self.socket.send_to(&t.contents, t.destination).await.unwrap();
                    }
                    Output::Event(e) => {
                        let i = self.decode(e);
                        self.common(&i);
                        if let Some(v) = f(self, i) {
                            return v;
                        }
                    }
                }
            };
            if self.pump() {
                continue;
            }
            assert!(Instant::now() < give_up, "e2e step timed out");
            // Re-check `f` regularly for time-based conditions.
            let deadline = deadline.min(Instant::now() + Duration::from_millis(50));

            let packet = tokio::select! {
                r = self.socket.recv_from(&mut self.buf) => Some(r),
                _ = tokio::time::sleep_until(deadline.into()) => None,
            };
            let now = Instant::now();
            let input = match packet {
                Some(Ok((n, source))) => Input::Receive(
                    now,
                    Receive {
                        proto: Protocol::Udp,
                        source,
                        destination: self.local,
                        contents: self.buf[..n].try_into().unwrap(),
                    },
                ),
                // Windows reports an ICMP port-unreachable as a reset on the next receive.
                Some(Err(_)) | None => Input::Timeout(now),
            };
            self.rtc.handle_input(input).unwrap();
        }
    }
}
