# webrtc-file-browser

A Rust program that talks to browsers over WebRTC data channels.
It exchanges text, measures ping and runs bandwidth tests. Browsers upload files to the peer and download from its shared folder.
Everything on the channels is encrypted with a per-connection key.

Built on [str0m](https://github.com/algesten/str0m) (pure-Rust crypto backend), tokio and axum.

<img src="docs/screenshot.png" width="600" alt="The page in Brave: connected, one file uploaded to the peer and one downloaded from its shared folder">

## How it works

```
browser ──HTTP──> signal server <──HTTP── peer     (exchange offer, answer and key once)
browser <═══════ WebRTC data channels ══════> peer (UDP, direct, encrypted)
```

- The **signal server** hosts the page and passes the browser's offer and key to the peer, and the peer's answer back. Nothing else goes through it.
- The **peer** answers each browser and then talks to it directly over UDP.
- Three channels: `ctl` for text, pings and control messages (JSON), `bulk` for bandwidth-test bytes, `file` for files.

## Encryption

WebRTC already encrypts with DTLS. On top of that, every message on every channel is AES-256-GCM:

- The browser makes a random key for each connection and sends it with its offer (`x-dc-key` header), so the signal path carries it. Use HTTPS for that path outside a test setup.
- The nonce is never sent. Both sides build it from the sender, the channel and a message counter.
- A message that is altered, replayed, lost or out of order fails to decrypt, and the connection closes.

The page uses WebCrypto, which browsers offer only on `https://` or `localhost`.

## Run

```
cargo run --release                                   # server and peer in one process
cargo run --release -- signal                         # server only
cargo run --release -- peer --server http://host:8080 # peer only
```

Then open `http://localhost:8080/` in one or more browser tabs and press **Connect**.

| Option | Used by | Default |
|---|---|---|
| `--http <addr>` | signal | `0.0.0.0:8080` |
| `--server <url>` | peer | `http://127.0.0.1:8080` |
| `--ip <addr>` | peer | this machine's LAN IP |
| `--dir <path>` | peer | `tmp/received` (files from browsers) |
| `--share <path>` | peer | `tmp/shared` (files browsers may download) |

Logging: `RUST_LOG=webrtc_file_browser=debug`.

## Use

- **Page:** send text, watch the ping, run upload and download tests (up to 100 MiB), send files, and download the peer's shared files.
- **Peer console:**
  - Type a line to send it to every browser.
  - `/list` shows the sessions, their ping and any transfer.

## Files

- **Browser → peer:** the page reads the file 64 KiB at a time, so browser memory stays small whatever the size.
  The peer saves into `--dir` and never overwrites: a taken name becomes `name (1).ext`. A file in progress is `name.part`; a failed transfer keeps its `.part`.
- **Peer → browser:** a basic file browser.
  - The page lists the files in `--share`, with sizes. Only plain files directly in it are listed: no subfolders, no links. **Refresh** lists again.
  - Click a name to download it. One download runs at a time; later clicks wait as *queued*.
  - Chrome and Edge ask where to save at the click, then write straight to that file as the data arrives.
  - Brave (which turns that dialog off) and Firefox stream the file into the browser's own download, which starts at the click. A small service worker (`static/sw.js`) passes the data on and asks for more only as the download takes it, so memory stays small. Cancelling in the browser's downloads stops the transfer.
  - Without service workers (Firefox private windows), the page holds the file in memory and saves it to Downloads at the end, with a **Save** link in the log as a fallback. The limit is 1 GiB; larger files are greyed out. The memory is freed when the page closes.
  - The peer serves only names exactly as listed, so paths, `..`, subfolders and links are refused.
  - If a file's size changed since it was listed, the page refuses it and lists again.
- **Checks:**
  - Both sides check sizes: no more data than announced, and the final count must match.
  - The peer logs the SHA-256 of every file it sends or receives. Compare with `certutil -hashfile <file> SHA256`.
- **Flow control:** the sender stays at most 4 MiB ahead of what the receiver has stored.

## Test

```
cargo test
```

- The end-to-end tests use str0m in place of a browser. They cover files both ways, the listing and the names the peer refuses, the size checks, and a forged message closing the session.
- For headless browser runs, open the page with `?auto` (optional: `&mib=100&chunk=16384&filemib=10&close=1000`). It runs both bandwidth tests and uploads a file. Then it downloads every listed file and sends each back as `roundtrip-<name>`, so the SHA-256s can be compared.
- `scripts/run-headless.ps1` does all of that with headless Edge and Firefox, after `cargo build --release`. `scripts/dump-dom.ps1` does a run in headless Edge and screenshots the page. Their files go under `tmp/headless/`.

## Limits

- LAN only: there's no STUN or TURN, so it doesn't work across NAT.
- A browser that dies without closing is dropped after about 23 s (ICE timeout).
- One file at a time in each direction; more wait in a queue. Closing the connection is the only way to cancel.
- A download can stall for about 1 s. If the last packets of a burst are lost, SCTP recovers them only when its 1 s retransmission timer fires. This was seen on the first download in each of three headless Edge runs over loopback, for a 3 MiB file.
- The `rust-crypto` build still compiles some C code (AWS-LC, for certificate generation), pulled in by `dimpl` 0.9.0. A future dimpl release will drop it.

## Measured speed

100 MiB over loopback, encrypted, release build, one browser at a time, on one Windows machine (i7-6700K).

| | Bandwidth upload | Bandwidth download | File upload | File download |
|---|---|---|---|---|
| Edge 158 | 25–29 MiB/s | 36–42 MiB/s | 25–29 MiB/s | 22–31 MiB/s ¹ |
| Firefox 162 | 29–31 MiB/s | 12–15 MiB/s | 28 MiB/s | 11–13 MiB/s |
| str0m ↔ str0m | 54–58 MiB/s | 54–57 MiB/s | | 50–53 MiB/s |

¹ In headless runs Edge keeps the file in memory, because the save dialog needs a click. The peer isn't the limit there: it sends files to str0m at 50–53 MiB/s.

AES-GCM costs the peer about 2% of a core at these speeds (2 GiB/s on this CPU). The browsers spend 5–20% of a core on it, more with 16 KiB messages than with 64 KiB, because each WebCrypto call costs about 0.1 ms whatever the size. These rates are as high as or higher than the earlier, unencrypted ones. That difference comes from run-to-run variation, not from the encryption.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
