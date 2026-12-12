//! What the data channels carry, after decryption (see [`crate::crypto`]):
//!
//! - `ctl`: one JSON object per message, tagged by `t`.
//! - `bulk`: raw bandwidth-test bytes only, so a 100 MiB test never queues
//!   pings or text behind it.
//! - `file`: file transfers. Each message starts with one byte:
//!   [`FILE_START`] + JSON [`FileInfo`], then [`FILE_DATA`] + bytes, or
//!   [`FILE_ABORT`] when the sender stops early.
//!
//! One transfer at a time in each direction. The browser uploads like this:
//!
//! ```text
//! browser                                      peer
//!   file: S {name, size}           ──>
//!                                  <──  ctl: file_accept   (or file_reject {why})
//!   file: D <bytes> …              ──>
//!                                  <──  ctl: file_ack {bytes}  every FILE_ACK_EVERY
//!                                  <──  ctl: file_done {name, bytes, ms}
//! ```
//!
//! Downloads come from the peer's shared folder, like a basic file browser:
//!
//! ```text
//! browser                                      peer
//!   ctl: file_list                 ──>
//!                                  <──  ctl: files {files: [{name, size}], total}
//!   ctl: file_get {name}           ──>         (queued; served in order)
//!                                  <──  file: S {name, size}, D <bytes> …
//!                                               or ctl: file_gone {name, why}
//!   ctl: file_ack, file_done       ──>         (as for uploads)
//! ```
//!
//! The sender stays at most [`FILE_WINDOW`] bytes ahead of the last ack, so
//! a slow receiver never has to hold much. After a `file_reject`, sent before
//! or during the data, the sender stops and sends `X`; the receiver drops
//! data until then.

use serde::{Deserialize, Serialize};

pub const CTL_LABEL: &str = "ctl";
pub const BULK_LABEL: &str = "bulk";
pub const FILE_LABEL: &str = "file";

/// First byte of each message on the `file` channel.
pub const FILE_START: u8 = b'S';
pub const FILE_DATA: u8 = b'D';
pub const FILE_ABORT: u8 = b'X';

/// Most bytes a file sender may be ahead of the receiver's last ack.
pub const FILE_WINDOW: u64 = 4 << 20;
/// The receiver acks after storing this many more bytes.
pub const FILE_ACK_EVERY: u64 = 1 << 20;

/// Most files in one `files` listing; `total` says how many there are.
pub const MAX_LISTED: usize = 1000;

/// A file in a listing, and the header after [`FILE_START`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Msg {
    Text {
        text: String,
    },
    /// `ts` is the sender's own clock in ms. The pong echoes it unchanged, so
    /// the sender computes the round trip without any clock sync.
    Ping {
        seq: u64,
        ts: f64,
    },
    Pong {
        seq: u64,
        ts: f64,
    },
    /// Sent by the browser to start a bandwidth test.
    BwStart {
        dir: Dir,
        bytes: u64,
        chunk: usize,
    },
    /// Sent by the receiving side: `ms` is from the first to the last byte it received.
    BwDone {
        dir: Dir,
        bytes: u64,
        ms: f64,
    },
    /// The receiver takes the offered file: send the data.
    FileAccept,
    /// The receiver has stored this many bytes of the file.
    FileAck {
        bytes: u64,
    },
    /// The receiver has the whole file. `name` is what it saved it as; `ms`
    /// is from the first to the last data message.
    FileDone {
        name: String,
        bytes: u64,
        ms: f64,
    },
    /// The receiver declines the file, or gives up partway.
    FileReject {
        why: String,
    },
    /// The browser asks for the peer's shared files.
    FileList,
    /// The shared files, sorted by name: at most [`MAX_LISTED`] of `total`.
    Files {
        files: Vec<FileInfo>,
        total: usize,
    },
    /// The browser asks for one shared file, by its name in the listing.
    FileGet {
        name: String,
    },
    /// The peer cannot send a requested file.
    FileGone {
        name: String,
        why: String,
    },
}

/// Direction of a bandwidth test, seen from the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dir {
    /// Browser sends, peer receives.
    Up,
    /// Peer sends, browser receives.
    Down,
}

impl Msg {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("Msg always serializes")
    }

    pub fn from_json(bytes: &[u8]) -> Option<Msg> {
        serde_json::from_slice(bytes).ok()
    }
}

/// "100.0 MiB in 812 ms = 123.2 MiB/s (1033 Mbit/s)". Times run from the
/// first message to the last, so a transfer of one message takes ~0 ms:
/// under 1 ms gets no rate.
pub fn rate(bytes: u64, ms: f64) -> String {
    if ms < 1.0 {
        return format!("{} in under 1 ms", size(bytes));
    }
    let mib = bytes as f64 / (1024.0 * 1024.0);
    let secs = ms / 1000.0;
    let mbit = bytes as f64 * 8.0 / 1e6 / secs;
    format!(
        "{} in {ms:.0} ms = {:.1} MiB/s ({mbit:.0} Mbit/s)",
        size(bytes),
        mib / secs
    )
}

/// "26 B", "97.7 KiB", "100.0 MiB"
pub fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KiB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_and_sizes() {
        assert_eq!(rate(100 << 20, 812.0), "100.0 MiB in 812 ms = 123.2 MiB/s (1033 Mbit/s)");
        assert_eq!(rate(26, 0.0), "26 B in under 1 ms");
        assert_eq!(rate(100_000, 0.4), "97.7 KiB in under 1 ms");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1 << 20), "1.0 MiB");
    }

    #[test]
    fn json_matches_what_the_page_sends() {
        let ping = Msg::from_json(br#"{"t":"ping","seq":3,"ts":12.5}"#);
        assert_eq!(ping, Some(Msg::Ping { seq: 3, ts: 12.5 }));

        let start = Msg::from_json(br#"{"t":"bw_start","dir":"up","bytes":1024,"chunk":16384}"#);
        assert_eq!(
            start,
            Some(Msg::BwStart {
                dir: Dir::Up,
                bytes: 1024,
                chunk: 16384
            })
        );

        let done = Msg::BwDone {
            dir: Dir::Down,
            bytes: 5,
            ms: 1.0,
        };
        assert_eq!(
            done.to_json(),
            r#"{"t":"bw_done","dir":"down","bytes":5,"ms":1.0}"#
        );

        assert_eq!(Msg::FileAccept.to_json(), r#"{"t":"file_accept"}"#);
        assert_eq!(
            Msg::from_json(br#"{"t":"file_ack","bytes":1048576}"#),
            Some(Msg::FileAck { bytes: 1 << 20 })
        );
        assert_eq!(
            Msg::from_json(br#"{"t":"file_done","name":"a.txt","bytes":3,"ms":0.5}"#),
            Some(Msg::FileDone { name: "a.txt".into(), bytes: 3, ms: 0.5 })
        );
        assert_eq!(
            Msg::from_json(br#"{"t":"file_reject","why":"declined"}"#),
            Some(Msg::FileReject { why: "declined".into() })
        );
        let info: FileInfo = serde_json::from_slice(br#"{"name":"a.txt","size":3}"#).unwrap();
        assert_eq!(info, FileInfo { name: "a.txt".into(), size: 3 });

        assert_eq!(Msg::from_json(br#"{"t":"file_list"}"#), Some(Msg::FileList));
        assert_eq!(
            Msg::Files { files: vec![info], total: 1 }.to_json(),
            r#"{"t":"files","files":[{"name":"a.txt","size":3}],"total":1}"#
        );
        assert_eq!(
            Msg::from_json(br#"{"t":"file_get","name":"a.txt"}"#),
            Some(Msg::FileGet { name: "a.txt".into() })
        );
        assert_eq!(
            Msg::FileGone { name: "a.txt".into(), why: "no such file".into() }.to_json(),
            r#"{"t":"file_gone","name":"a.txt","why":"no such file"}"#
        );
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(Msg::from_json(b"hello"), None);
        assert_eq!(Msg::from_json(br#"{"t":"nope"}"#), None);
    }
}
