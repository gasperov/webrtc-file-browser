//! Files on the peer's disk. Received files go into one folder and never
//! overwrite anything. Browsers download from another, shared folder. Both
//! directions hash with SHA-256 as bytes pass, so a transfer can be checked
//! against the original (`certutil -hashfile x SHA256`).
//!
//! Nothing here deletes a file: a transfer that fails keeps its `.part` file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::crypto::hex;
use crate::proto::FileInfo;

/// The files a browser may download from `dir`: plain files directly in it,
/// sorted by name. Folders, links, and names that are not valid Unicode are
/// left out, as are entries that vanish while listing.
pub fn list_shared(dir: &Path) -> io::Result<Vec<FileInfo>> {
    let mut files: Vec<FileInfo> = fs::read_dir(dir)?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            // The entry's own type: a link is a link, wherever it points.
            if !entry.file_type().ok()?.is_file() {
                return None;
            }
            let name = entry.file_name().into_string().ok()?;
            Some(FileInfo { name, size: entry.metadata().ok()?.len() })
        })
        .collect();
    files.sort_by_cached_key(|f| (f.name.to_lowercase(), f.name.clone()));
    Ok(files)
}

/// Opens `name` for sending if [`list_shared`] lists it right now. Only a
/// name exactly as listed is served, so paths, `..`, folders, links, Windows
/// alternate data streams (`a.txt:x`), short names (`LONGNA~1.TXT`) and other
/// spellings of a name (`A.TXT`, `a.txt.`) are all refused.
pub fn open_shared(dir: &Path, name: &str) -> Result<Outgoing, String> {
    let listed = list_shared(dir).map_err(|e| format!("cannot read the shared folder: {e}"))?;
    if !listed.iter().any(|f| f.name == name) {
        return Err("not in the shared folder".into());
    }
    Outgoing::open(&dir.join(name)).map_err(|e| e.to_string())
}

/// File bytes per message. Every browser and str0m accept messages this big.
pub const CHUNK: usize = 64 << 10;

/// Longest name we create, in characters; Windows allows 255 per component.
const MAX_NAME: usize = 200;

/// Makes a file name from the other side safe to create on Windows and Unix:
/// the last path component only, no characters Windows refuses, no reserved
/// device names, no trailing dots or spaces.
pub fn clean_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '_' } else { c })
        .collect();
    let mut name = shorten(cleaned.trim().trim_end_matches(['.', ' ']));
    if name.is_empty() {
        name = "file".into();
    }
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    if is_reserved(stem) {
        name.insert(0, '_');
    }
    name
}

/// Cuts a long name to [`MAX_NAME`] characters, keeping a short extension.
fn shorten(name: &str) -> String {
    if name.chars().count() <= MAX_NAME {
        return name.into();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if name.len() - i <= 16 => name.split_at(i),
        _ => (name, ""),
    };
    let keep = MAX_NAME - ext.chars().count();
    let stem: String = stem.chars().take(keep).collect();
    format!("{}{ext}", stem.trim_end_matches(['.', ' ']))
}

/// Windows device names, reserved with any extension and in any case.
fn is_reserved(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'))
}

/// `name`, then `name (1)`, `name (2)`… with the number before the extension.
fn numbered(name: &str, n: u32) -> String {
    if n == 0 {
        return name.into();
    }
    match name.rfind('.') {
        Some(i) if i > 0 => format!("{} ({n}){}", &name[..i], &name[i..]),
        _ => format!("{name} ({n})"),
    }
}

/// A file being received: written to `<name>.part`, renamed when complete.
pub struct Incoming {
    /// The name the file gets once complete, unless taken by then.
    pub name: String,
    /// The cleaned name before numbering, and the number `name` has.
    clean: String,
    number: u32,
    dir: PathBuf,
    part: PathBuf,
    file: File,
    pub size: u64,
    pub got: u64,
    hash: Sha256,
    first: Option<Instant>,
    last: Option<Instant>,
}

/// A completed incoming file.
pub struct Saved {
    pub path: PathBuf,
    pub name: String,
    pub bytes: u64,
    /// From the first to the last data message.
    pub ms: f64,
    pub sha256: String,
}

impl Incoming {
    /// Creates `<dir>/<name>.part` for a file of `size` bytes, numbering the
    /// name until neither it nor its `.part` exists. Never opens an existing file.
    pub fn create(dir: &Path, name: &str, size: u64) -> io::Result<Incoming> {
        let clean = clean_name(name);
        for n in 0..10_000 {
            let name = numbered(&clean, n);
            if dir.join(&name).exists() {
                continue;
            }
            let part = dir.join(format!("{name}.part"));
            match OpenOptions::new().write(true).create_new(true).open(&part) {
                Ok(file) => {
                    return Ok(Incoming {
                        name,
                        clean,
                        number: n,
                        dir: dir.to_owned(),
                        part,
                        file,
                        size,
                        got: 0,
                        hash: Sha256::new(),
                        first: None,
                        last: None,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other(format!("no free name for {clean:?}")))
    }

    pub fn part(&self) -> &Path {
        &self.part
    }

    /// Appends data. Refuses anything past the announced size.
    pub fn write(&mut self, data: &[u8]) -> Result<(), String> {
        if self.got + data.len() as u64 > self.size {
            return Err(format!("more data than the announced {} bytes", self.size));
        }
        self.file
            .write_all(data)
            .map_err(|e| format!("writing {}: {e}", self.part.display()))?;
        self.hash.update(data);
        self.got += data.len() as u64;
        let now = Instant::now();
        self.first.get_or_insert(now);
        self.last = Some(now);
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.got == self.size
    }

    /// Closes the file and gives it its final name. If something took that
    /// name meanwhile, the next free number is used instead.
    pub fn finish(self) -> io::Result<Saved> {
        let Incoming { clean, number, dir, part, file, got, hash, first, last, .. } = self;
        // Closed first: Windows renames an open file only if every handle allows it.
        drop(file);
        let mut n = number;
        while dir.join(numbered(&clean, n)).exists() {
            n += 1;
        }
        let name = numbered(&clean, n);
        let path = dir.join(&name);
        fs::rename(&part, &path)?;
        let ms = match (first, last) {
            (Some(a), Some(b)) => (b - a).as_secs_f64() * 1000.0,
            _ => 0.0,
        };
        Ok(Saved { path, name, bytes: got, ms, sha256: hex(&hash.finalize()) })
    }
}

/// A file being sent, read one chunk at a time.
pub struct Outgoing {
    pub path: PathBuf,
    /// The name offered to the other side.
    pub name: String,
    file: File,
    /// Fixed when the file is opened; only this many bytes are sent.
    pub size: u64,
    /// Bytes read so far.
    pub sent: u64,
    hash: Sha256,
}

impl Outgoing {
    pub fn open(path: &Path) -> io::Result<Outgoing> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a file"));
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into());
        Ok(Outgoing {
            path: path.to_owned(),
            name,
            file,
            size: meta.len(),
            sent: 0,
            hash: Sha256::new(),
        })
    }

    /// Appends the next chunk, at most [`CHUNK`] bytes, to `buf`. Fails if the
    /// file got shorter than it was when opened.
    pub fn read_chunk(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        let n = (self.size - self.sent).min(CHUNK as u64) as usize;
        let start = buf.len();
        buf.resize(start + n, 0);
        self.file.read_exact(&mut buf[start..]).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::other("the file got shorter while sending")
            } else {
                e
            }
        })?;
        self.hash.update(&buf[start..]);
        self.sent += n as u64;
        Ok(())
    }

    /// SHA-256 of the bytes read so far: of the whole file once all are sent.
    pub fn sha256(&self) -> String {
        hex(&self.hash.clone().finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new folder under the project's `tmp/unit/`. Left in place afterwards.
    fn scratch(test: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tmp")
            .join("unit")
            .join(format!("{test}-{stamp}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cleans_names() {
        assert_eq!(clean_name("report.pdf"), "report.pdf");
        assert_eq!(clean_name("C:\\Users\\x\\secret.txt"), "secret.txt");
        assert_eq!(clean_name("../../etc/passwd"), "passwd");
        assert_eq!(clean_name("a<b>c:d\"e|f?g*h.txt"), "a_b_c_d_e_f_g_h.txt");
        assert_eq!(clean_name("tab\there"), "tab_here");
        assert_eq!(clean_name("trailing. . "), "trailing");
        assert_eq!(clean_name(".."), "file");
        assert_eq!(clean_name(""), "file");
        assert_eq!(clean_name("dir/"), "file");
        assert_eq!(clean_name("CON"), "_CON");
        assert_eq!(clean_name("nul.txt"), "_nul.txt");
        assert_eq!(clean_name("com7.tar.gz"), "_com7.tar.gz");
        assert_eq!(clean_name("COM10"), "COM10");
        assert_eq!(clean_name("console.log"), "console.log");
        assert_eq!(clean_name("žluťoučký kůň.txt"), "žluťoučký kůň.txt");

        let long = format!("{}.txt", "x".repeat(300));
        let short = clean_name(&long);
        assert_eq!(short.chars().count(), MAX_NAME);
        assert!(short.ends_with("x.txt"));
    }

    #[test]
    fn numbers_names() {
        assert_eq!(numbered("a.txt", 0), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("a.tar.gz", 1), "a.tar (1).gz");
        assert_eq!(numbered("noext", 1), "noext (1)");
        assert_eq!(numbered(".hidden", 1), ".hidden (1)");
    }

    #[test]
    fn receives_without_overwriting() {
        let dir = scratch("receives");
        fs::write(dir.join("a.txt"), "old").unwrap();
        fs::write(dir.join("a (1).txt.part"), "someone else's partial").unwrap();

        let mut f = Incoming::create(&dir, "a.txt", 3).unwrap();
        assert_eq!(f.part(), dir.join("a (2).txt.part"));
        f.write(b"abc").unwrap();
        assert!(f.is_complete());
        // Someone takes the planned name before we finish.
        fs::write(dir.join("a (2).txt"), "racer").unwrap();
        let saved = f.finish().unwrap();

        assert_eq!(saved.name, "a (3).txt");
        assert_eq!(fs::read(&saved.path).unwrap(), b"abc");
        assert_eq!(
            saved.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"old");
        assert_eq!(fs::read(dir.join("a (2).txt")).unwrap(), b"racer");
        assert_eq!(fs::read(dir.join("a (1).txt.part")).unwrap(), b"someone else's partial");
    }

    #[test]
    fn refuses_data_past_the_announced_size() {
        let dir = scratch("oversize");
        let mut f = Incoming::create(&dir, "b.bin", 4).unwrap();
        f.write(b"abc").unwrap();
        assert!(f.write(b"de").is_err());
        assert_eq!(f.got, 3);
        let part = f.part().to_owned();
        drop(f);
        // An unfinished transfer keeps its partial file.
        assert_eq!(fs::read(part).unwrap(), b"abc");
    }

    #[test]
    fn empty_file() {
        let dir = scratch("empty");
        let f = Incoming::create(&dir, "empty", 0).unwrap();
        assert!(f.is_complete());
        let saved = f.finish().unwrap();
        assert_eq!(fs::read(saved.path).unwrap(), b"");
    }

    #[test]
    fn reads_in_chunks_and_hashes() {
        let dir = scratch("reads");
        let path = dir.join("src.bin");
        let data: Vec<u8> = (0..CHUNK * 2 + 5).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data).unwrap();

        let mut out = Outgoing::open(&path).unwrap();
        assert_eq!((out.name.as_str(), out.size), ("src.bin", data.len() as u64));
        let mut all = Vec::new();
        while out.sent < out.size {
            let mut buf = vec![b'D'];
            out.read_chunk(&mut buf).unwrap();
            assert!(buf.len() <= 1 + CHUNK);
            all.extend_from_slice(&buf[1..]);
        }
        assert_eq!(all, data);
        assert_eq!(out.sha256(), hex(&Sha256::digest(&data)));
    }

    #[test]
    fn shares_plain_files_only() {
        let dir = scratch("shared");
        fs::write(dir.join("b.bin"), [0u8; 5]).unwrap();
        fs::write(dir.join("A.txt"), "abc").unwrap();
        fs::create_dir(dir.join("sub")).unwrap();
        fs::write(dir.join("sub").join("inner.txt"), "x").unwrap();
        // Needs Developer Mode or admin rights on Windows; checked when it works.
        let link = symlink(&dir.join("A.txt"), &dir.join("link.txt")).is_ok();

        let listed = list_shared(&dir).unwrap();
        let names: Vec<_> = listed.iter().map(|f| (f.name.as_str(), f.size)).collect();
        assert_eq!(names, [("A.txt", 3), ("b.bin", 5)]);

        let out = open_shared(&dir, "A.txt").unwrap();
        assert_eq!((out.name.as_str(), out.size), ("A.txt", 3));
        for bad in [
            "a.txt", "A.TXT", "A.txt.", "A.txt:x", "sub", "sub/inner.txt", "sub\\inner.txt",
            "..", "../A.txt", "", "missing.txt", "link.txt",
        ] {
            assert!(open_shared(&dir, bad).is_err(), "{bad:?} was served");
        }
        if !link {
            eprintln!("symlink not created; the link case only checked as a missing name");
        }
    }

    #[cfg(windows)]
    fn symlink(target: &Path, link: &Path) -> io::Result<()> {
        std::os::windows::fs::symlink_file(target, link)
    }

    #[cfg(unix)]
    fn symlink(target: &Path, link: &Path) -> io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[test]
    fn notices_a_file_that_shrank() {
        let dir = scratch("shrank");
        let path = dir.join("src.bin");
        fs::write(&path, vec![1u8; 1000]).unwrap();
        let mut out = Outgoing::open(&path).unwrap();
        // Truncate in place (not a delete) after the size was taken.
        OpenOptions::new().write(true).open(&path).unwrap().set_len(10).unwrap();
        let err = out.read_chunk(&mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("shorter"), "{err}");
    }
}
