//! App-level encryption on top of DTLS. Every data channel message is
//! AES-256-GCM under a per-session key that the browser makes and sends with
//! its offer (`x-dc-key`), so the key travels the signal path, like the SDP.
//!
//! A message is the ciphertext followed by the 16-byte tag, exactly what
//! WebCrypto's AES-GCM produces. The nonce is never sent; both sides build it:
//!
//! | byte  | 0                       | 1                  | 2..4 | 4..12                     |
//! |-------|-------------------------|--------------------|------|---------------------------|
//! | value | sender: 0 browser, 1 peer | channel: [`Chan`] | 0    | message counter, big-endian |
//!
//! Channels are reliable and ordered, so both sides count the same way, and a
//! lost, replayed, reordered or altered message fails to decrypt. Each session
//! has a fresh key, so counters start at 0.

use std::fmt;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};

pub const KEY_LEN: usize = 32;
/// Bytes AES-GCM adds to every message.
pub const TAG_LEN: usize = 16;

/// The data channels, numbered as in the nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chan {
    Ctl = 0,
    Bulk = 1,
    File = 2,
}

/// The sending side, as in the nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Browser = 0,
    Peer = 1,
}

impl Side {
    fn other(self) -> Side {
        match self {
            Side::Browser => Side::Peer,
            Side::Peer => Side::Browser,
        }
    }
}

/// A session key. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    pub fn new(bytes: [u8; KEY_LEN]) -> Key {
        Key(bytes)
    }

    /// Parses the 64 hex digits of the `x-dc-key` header.
    pub fn from_hex(s: &str) -> Option<Key> {
        let s = s.trim().as_bytes();
        if s.len() != 2 * KEY_LEN {
            return None;
        }
        let mut key = [0u8; KEY_LEN];
        for (byte, [hi, lo]) in key.iter_mut().zip(s.as_chunks::<2>().0) {
            *byte = (hex_digit(*hi)? << 4) | hex_digit(*lo)?;
        }
        Some(Key(key))
    }

    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// A message that did not decrypt.
#[derive(Debug)]
pub struct Rejected(pub Chan);

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "message on {:?} failed to decrypt: wrong key, or altered, lost or out of order",
            self.0
        )
    }
}

impl std::error::Error for Rejected {}

/// One side's encryption state for a session: the key and a counter per
/// channel for each direction.
pub struct Cipher {
    aead: Aes256Gcm,
    me: Side,
    sent: [u64; 3],
    received: [u64; 3],
}

impl Cipher {
    pub fn new(key: &Key, me: Side) -> Cipher {
        Cipher {
            aead: Aes256Gcm::new_from_slice(&key.0).expect("key is 32 bytes"),
            me,
            sent: [0; 3],
            received: [0; 3],
        }
    }

    /// Encrypts `plaintext` as the next message this side sends on `chan`.
    ///
    /// The counter moves on only in [`Cipher::sent`], to be called once the
    /// message is accepted for sending. A message that was refused never left,
    /// so sealing the next one with the same nonce is safe: a nonce is reused
    /// only if two ciphertexts made with it are seen.
    pub fn seal(&self, chan: Chan, plaintext: &[u8]) -> Vec<u8> {
        let nonce = nonce(self.me, chan, self.sent[chan as usize]);
        self.aead.encrypt(&nonce, plaintext).expect("message under 64 GiB")
    }

    /// The message last sealed on `chan` was accepted for sending.
    pub fn sent(&mut self, chan: Chan) {
        self.sent[chan as usize] += 1;
    }

    /// Decrypts the next message received on `chan`.
    pub fn open(&mut self, chan: Chan, ciphertext: &[u8]) -> Result<Vec<u8>, Rejected> {
        let counter = &mut self.received[chan as usize];
        let nonce = nonce(self.me.other(), chan, *counter);
        let plaintext = self.aead.decrypt(&nonce, ciphertext).map_err(|_| Rejected(chan))?;
        *counter += 1;
        Ok(plaintext)
    }
}

fn nonce(sender: Side, chan: Chan, counter: u64) -> Nonce<Aes256Gcm> {
    let mut n = [0u8; 12];
    n[0] = sender as u8;
    n[1] = chan as u8;
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n.into()
}

/// Lowercase hex, as used for keys and SHA-256 digests.
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::with_capacity(2 * bytes.len()), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Cipher, Cipher) {
        let key = Key::new([7; KEY_LEN]);
        (Cipher::new(&key, Side::Browser), Cipher::new(&key, Side::Peer))
    }

    /// GCM spec test case 14: zero key, zero nonce, 16 zero bytes. Our first
    /// browser message on `ctl` uses the all-zero nonce, so this also pins the
    /// nonce layout and the ciphertext-then-tag order WebCrypto uses.
    #[test]
    fn matches_the_gcm_test_vector() {
        let browser = Cipher::new(&Key::new([0; KEY_LEN]), Side::Browser);
        let sealed = browser.seal(Chan::Ctl, &[0; 16]);
        assert_eq!(
            hex(&sealed),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
    }

    #[test]
    fn round_trip_both_ways() {
        let (mut browser, mut peer) = pair();
        for i in 0..3u8 {
            let m = browser.seal(Chan::Ctl, &[i; 5]);
            browser.sent(Chan::Ctl);
            assert_eq!(m.len(), 5 + TAG_LEN);
            assert_eq!(peer.open(Chan::Ctl, &m).unwrap(), [i; 5]);

            let m = peer.seal(Chan::File, b"back");
            peer.sent(Chan::File);
            assert_eq!(browser.open(Chan::File, &m).unwrap(), b"back");
        }
    }

    #[test]
    fn directions_and_channels_never_share_a_nonce() {
        let (browser, peer) = pair();
        let a = browser.seal(Chan::Ctl, b"same");
        assert_ne!(a, peer.seal(Chan::Ctl, b"same"));
        assert_ne!(a, browser.seal(Chan::Bulk, b"same"));
    }

    #[test]
    fn rejects_wrong_key() {
        let (browser, _) = pair();
        let mut other = Cipher::new(&Key::new([8; KEY_LEN]), Side::Peer);
        let m = browser.seal(Chan::Ctl, b"hello");
        assert!(other.open(Chan::Ctl, &m).is_err());
    }

    #[test]
    fn rejects_a_flipped_bit() {
        let (browser, mut peer) = pair();
        let mut m = browser.seal(Chan::Ctl, b"hello");
        m[2] ^= 1;
        assert!(peer.open(Chan::Ctl, &m).is_err());
    }

    #[test]
    fn rejects_replay_reorder_and_wrong_channel() {
        let (mut browser, mut peer) = pair();
        let first = browser.seal(Chan::Ctl, b"one");
        browser.sent(Chan::Ctl);
        let second = browser.seal(Chan::Ctl, b"two");
        browser.sent(Chan::Ctl);

        assert!(peer.open(Chan::Ctl, &second).is_err(), "reordered");
        assert!(peer.open(Chan::Bulk, &first).is_err(), "wrong channel");
        assert_eq!(peer.open(Chan::Ctl, &first).unwrap(), b"one");
        assert!(peer.open(Chan::Ctl, &first).is_err(), "replayed");
        assert_eq!(peer.open(Chan::Ctl, &second).unwrap(), b"two");
    }

    #[test]
    fn unsent_message_does_not_advance_the_counter() {
        let (browser, mut peer) = pair();
        let _refused = browser.seal(Chan::Ctl, b"refused");
        let resent = browser.seal(Chan::Ctl, b"resent");
        assert_eq!(peer.open(Chan::Ctl, &resent).unwrap(), b"resent");
    }

    #[test]
    fn key_hex() {
        let key = Key::new(std::array::from_fn(|i| i as u8 * 8));
        assert_eq!(Key::from_hex(&key.to_hex()), Some(key.clone()));
        assert_eq!(Key::from_hex(&key.to_hex().to_uppercase()), Some(key));
        assert_eq!(Key::from_hex("abcd"), None);
        assert_eq!(Key::from_hex(&"zz".repeat(KEY_LEN)), None);
        assert_eq!(format!("{:?}", Key::new([1; KEY_LEN])), "Key(..)");
    }
}
