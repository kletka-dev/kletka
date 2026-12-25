use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

use tar::EntryType;
use tokio::sync::mpsc;

use crate::error::{CliError, CliResult, io_error};

const MODE_MASK: u32 = 0o777;

#[derive(Debug)]
enum Node {
    Dir,
    File(u64),
    Symlink(PathBuf),
}

#[derive(Debug)]
struct Entry {
    path: PathBuf,
    mode: u32,
    mtime: u64,
    node: Node,
}

#[derive(Debug)]
pub struct Tree {
    root: PathBuf,
    entries: Vec<Entry>,
    pub mode: u32,
    pub files: u64,
    pub skipped: Vec<String>,
}

fn mtime(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |age| age.as_secs())
}

impl Tree {
    pub fn scan(root: &Path) -> CliResult<Self> {
        let read_err = |path: &Path, err| io_error(format!("cannot read '{}'", path.display()), err);
        let meta = fs::metadata(root).map_err(|err| read_err(root, err))?;
        let mut tree = Self {
            root: root.to_path_buf(),
            entries: Vec::new(),
            mode: meta.permissions().mode() & MODE_MASK,
            files: 0,
            skipped: Vec::new(),
        };
        let mut pending = vec![PathBuf::new()];
        while let Some(dir) = pending.pop() {
            let full = root.join(&dir);
            for child in fs::read_dir(&full).map_err(|err| read_err(&full, err))? {
                let child = child.map_err(|err| read_err(&full, err))?;
                let path = dir.join(child.file_name());
                let meta = child.metadata().map_err(|err| read_err(&child.path(), err))?;
                let node = if meta.is_dir() {
                    pending.push(path.clone());
                    Node::Dir
                } else if meta.is_file() {
                    tree.files += 1;
                    Node::File(meta.len())
                } else if meta.is_symlink() {
                    tree.files += 1;
                    let target =
                        fs::read_link(child.path()).map_err(|err| read_err(&child.path(), err))?;
                    Node::Symlink(target)
                } else {
                    tree.skipped.push(child.path().display().to_string());
                    continue;
                };
                tree.entries.push(Entry {
                    path,
                    mode: meta.permissions().mode() & MODE_MASK,
                    mtime: mtime(&meta),
                    node,
                });
            }
        }
        tree.entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(tree)
    }

    pub fn content_bytes(&self) -> u64 {
        self.entries.iter().fold(0, |sum: u64, entry| match entry.node {
            Node::File(size) => sum.saturating_add(size),
            _ => sum,
        })
    }

    pub fn archive_bytes(&self) -> CliResult<u64> {
        let mut count = Counted {
            inner: io::sink(),
            count: 0,
        };
        self.write_to(&mut count, |_| Ok(io::repeat(0)))?;
        Ok(count.count)
    }

    pub fn send(&self, chunk: usize, tx: mpsc::Sender<Vec<u8>>) -> CliResult<()> {
        let mut out = ChunkWriter {
            buf: Vec::with_capacity(chunk),
            chunk,
            tx,
        };
        self.write_to(&mut out, |entry| fs::File::open(self.root.join(&entry.path)))?;
        out.flush().map_err(|err| io_error("cannot send the archive", err))
    }

    fn write_to<R: Read>(
        &self,
        out: &mut impl Write,
        open: impl Fn(&Entry) -> io::Result<R>,
    ) -> CliResult<()> {
        let mut builder = tar::Builder::new(out);
        for entry in &self.entries {
            let mut header = tar::Header::new_gnu();
            header.set_mode(entry.mode);
            header.set_mtime(entry.mtime);
            header.set_uid(0);
            header.set_gid(0);
            header.set_size(0);
            let appended = match &entry.node {
                Node::Dir => {
                    header.set_entry_type(EntryType::Directory);
                    builder.append_data(&mut header, &entry.path, io::empty())
                }
                Node::Symlink(target) => {
                    header.set_entry_type(EntryType::Symlink);
                    builder.append_link(&mut header, &entry.path, target)
                }
                Node::File(size) => {
                    header.set_entry_type(EntryType::Regular);
                    header.set_size(*size);
                    open(entry).and_then(|inner| {
                        let exact = Exact { inner, left: *size };
                        builder.append_data(&mut header, &entry.path, exact)
                    })
                }
            };
            appended.map_err(|err| {
                let path = self.root.join(&entry.path);
                io_error(format!("cannot copy '{}'", path.display()), err)
            })?;
        }
        builder
            .finish()
            .map_err(|err| io_error("cannot finish the archive", err))
    }
}

struct Exact<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for Exact<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = usize::try_from(self.left).unwrap_or(usize::MAX).min(buf.len());
        if want == 0 {
            return Ok(0);
        }
        let read = self.inner.read(&mut buf[..want])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the file shrank while it was being read",
            ));
        }
        self.left -= read as u64;
        Ok(read)
    }
}

struct ChunkWriter {
    buf: Vec<u8>,
    chunk: usize,
    tx: mpsc::Sender<Vec<u8>>,
}

impl Write for ChunkWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let taken = data.len().min(self.chunk - self.buf.len());
        self.buf.extend_from_slice(&data[..taken]);
        if self.buf.len() == self.chunk {
            self.flush()?;
        }
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let full = std::mem::replace(&mut self.buf, Vec::with_capacity(self.chunk));
        self.tx
            .blocking_send(full)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the upload stopped"))
    }
}

pub struct ChannelReader<B> {
    rx: mpsc::Receiver<B>,
    chunk: Option<B>,
    offset: usize,
}

impl<B> ChannelReader<B> {
    pub fn new(rx: mpsc::Receiver<B>) -> Self {
        Self {
            rx,
            chunk: None,
            offset: 0,
        }
    }
}

impl<B: AsRef<[u8]>> Read for ChannelReader<B> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(chunk) = &self.chunk {
                let rest = &chunk.as_ref()[self.offset..];
                if !rest.is_empty() {
                    let taken = rest.len().min(buf.len());
                    buf[..taken].copy_from_slice(&rest[..taken]);
                    self.offset += taken;
                    return Ok(taken);
                }
            }
            self.chunk = self.rx.blocking_recv();
            self.offset = 0;
            if self.chunk.is_none() {
                return Ok(0);
            }
        }
    }
}

struct Counted<T> {
    inner: T,
    count: u64,
}

impl<T: Read> Read for Counted<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.count += read as u64;
        Ok(read)
    }
}

impl<T: Write> Write for Counted<T> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(data)?;
        self.count += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug, Default)]
pub struct Unpacked {
    pub files: u64,
    pub skipped: Vec<String>,
}

pub fn unpack(archive: impl Read, size: u64, target: &Path, mode: u32) -> CliResult<Unpacked> {
    if target.is_dir() {
        return unpack_into(archive, size, target).map_err(|err| {
            let hint = format!(
                "some files in '{}' may already have been replaced",
                target.display()
            );
            err.hint(hint)
        });
    }
    let write_err = |err| io_error(format!("cannot write '{}'", target.display()), err);
    let name = target
        .file_name()
        .ok_or_else(|| CliError::new(format!("'{}' is not a folder name", target.display())))?;
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(write_err)?;
    let mut partial = std::ffi::OsString::from(".");
    partial.push(name);
    partial.push(format!(".kletka-part-{}", uuid::Uuid::new_v4().simple()));
    let partial = parent.join(partial);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&partial)
        .map_err(write_err)?;
    let result = unpack_into(archive, size, &partial).and_then(|unpacked| {
        fs::rename(&partial, target).map_err(write_err)?;
        set_mode(target, mode).map_err(write_err)?;
        Ok(unpacked)
    });
    if result.is_err() {
        let _ = fs::remove_dir_all(&partial);
    }
    result
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode & MODE_MASK))
}

fn unpack_into(archive: impl Read, size: u64, root: &Path) -> CliResult<Unpacked> {
    let read_err = |err| CliError::new("the folder arrived damaged or incomplete").detail(err);
    let mut archive = tar::Archive::new(Counted {
        inner: archive,
        count: 0,
    });
    let mut unpacked = Unpacked::default();
    let mut dirs = Vec::new();
    for entry in archive.entries().map_err(read_err)? {
        let mut entry = entry.map_err(read_err)?;
        let raw = entry.path_bytes().into_owned();
        let shown = String::from_utf8_lossy(&raw).escape_debug().to_string();
        let relative = safe_path(&raw)
            .ok_or_else(|| CliError::new(format!("refusing the unsafe path '{shown}'")))?;
        let write_err = |err| io_error(format!("cannot write '{shown}'"), err);
        let kind = entry.header().entry_type();
        if relative.as_os_str().is_empty() {
            if kind.is_dir() {
                continue;
            }
            return Err(CliError::new(format!("refusing the unsafe path '{shown}'")));
        }
        if matches!(kind, EntryType::Fifo | EntryType::Char | EntryType::Block) {
            unpacked.skipped.push(shown);
            continue;
        }
        let path = root.join(&relative);
        create_parents(root, &relative)?;
        let existing = match fs::symlink_metadata(&path) {
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(write_err(err)),
        };
        let mode = entry.header().mode().map_err(read_err)?;
        if kind.is_dir() {
            match existing {
                Some(meta) if meta.is_dir() => {}
                Some(_) => {
                    return Err(CliError::new(format!(
                        "cannot write '{shown}': it exists and is not a folder"
                    )));
                }
                None => {
                    fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&path)
                        .map_err(write_err)?;
                    dirs.push((path, mode));
                }
            }
            continue;
        }
        if !kind.is_file() && !kind.is_symlink() {
            return Err(CliError::new(format!(
                "cannot copy '{shown}': unsupported entry type {kind:?}"
            )));
        }
        if let Some(meta) = existing {
            if meta.is_dir() {
                return Err(CliError::new(format!(
                    "cannot write '{shown}': it exists and is a folder"
                )));
            }
            fs::remove_file(&path).map_err(write_err)?;
        }
        if kind.is_symlink() {
            let target = entry
                .link_name_bytes()
                .ok_or_else(|| CliError::new(format!("the symlink '{shown}' has no target")))?;
            std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&target), &path)
                .map_err(write_err)?;
        } else {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(write_err)?;
            io::copy(&mut entry, &mut file).map_err(write_err)?;
            file.set_permissions(fs::Permissions::from_mode(mode & MODE_MASK))
                .map_err(write_err)?;
        }
        unpacked.files += 1;
    }
    let mut rest = archive.into_inner();
    io::copy(&mut rest, &mut io::sink()).map_err(read_err)?;
    if rest.count != size {
        return Err(read_err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("received {} of {size} bytes", rest.count),
        )));
    }
    for (path, mode) in dirs.iter().rev() {
        set_mode(path, *mode)
            .map_err(|err| io_error(format!("cannot write '{}'", path.display()), err))?;
    }
    Ok(unpacked)
}

fn safe_path(raw: &[u8]) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    for component in Path::new(std::ffi::OsStr::from_bytes(raw)).components() {
        match component {
            Component::Normal(name) => path.push(name),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(path)
}

fn create_parents(root: &Path, relative: &Path) -> CliResult<()> {
    let mut path = root.to_path_buf();
    for component in relative.parent().into_iter().flat_map(Path::components) {
        path.push(component);
        let shown = path.display().to_string().escape_debug().to_string();
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(meta) if meta.is_symlink() => {
                return Err(CliError::new(format!(
                    "refusing to write through the symlink '{shown}'"
                )));
            }
            Ok(_) => {
                return Err(CliError::new(format!(
                    "cannot write '{shown}': it exists and is not a folder"
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(&path)
                .map_err(|err| io_error(format!("cannot create '{shown}'"), err))?,
            Err(err) => return Err(io_error(format!("cannot create '{shown}'"), err)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::tests::TempDir;

    enum Fake<'a> {
        File(&'a str, &'a [u8]),
        Link(EntryType, &'a str, &'a str),
        Special(EntryType, &'a str),
    }

    fn archive(entries: &[Fake]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for entry in entries {
            let (kind, path, link, data) = match entry {
                Fake::File(path, data) => (EntryType::Regular, *path, "", *data),
                Fake::Link(kind, path, link) => (*kind, *path, *link, &b""[..]),
                Fake::Special(kind, path) => (*kind, *path, "", &b""[..]),
            };
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_mode(0o6755);
            header.set_size(data.len() as u64);
            let old = header.as_old_mut();
            old.name[..path.len()].copy_from_slice(path.as_bytes());
            old.linkname[..link.len()].copy_from_slice(link.as_bytes());
            header.set_cksum();
            builder.append(&header, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn unpack_bytes(bytes: &[u8], target: &Path) -> CliResult<Unpacked> {
        unpack(bytes, bytes.len() as u64, target, 0o755)
    }

    #[test]
    fn hostile_archives_cannot_leave_the_target() {
        let temp = TempDir::new();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "safe").unwrap();
        let outside_str = outside.to_str().unwrap();
        let absolute = format!("{outside_str}/evil");
        let secret = format!("{outside_str}/secret");
        let cases: Vec<Vec<Fake>> = vec![
            vec![Fake::File("../outside/evil", b"x")],
            vec![Fake::File("a/../../outside/evil", b"x")],
            vec![Fake::File(&absolute, b"x")],
            vec![
                Fake::Link(EntryType::Symlink, "link", outside_str),
                Fake::File("link/evil", b"x"),
            ],
            vec![
                Fake::Link(EntryType::Symlink, "link", "../outside"),
                Fake::File("link/evil", b"x"),
            ],
            vec![
                Fake::Link(EntryType::Symlink, "link", outside_str),
                Fake::Special(EntryType::Directory, "link/evil"),
            ],
            vec![
                Fake::Link(EntryType::Symlink, "link", outside_str),
                Fake::Special(EntryType::Directory, "link"),
            ],
            vec![Fake::Link(EntryType::Link, "hard", &secret)],
            vec![Fake::Link(EntryType::Link, "hard", "../outside/secret")],
            vec![Fake::File(".", b"x")],
        ];
        for (index, case) in cases.iter().enumerate() {
            let bytes = archive(case);
            let fresh = temp.path().join("fresh");
            assert!(unpack_bytes(&bytes, &fresh).is_err(), "case {index}");
            assert!(!fresh.exists(), "case {index}");
            let merged = temp.path().join(format!("merged-{index}"));
            fs::create_dir(&merged).unwrap();
            assert!(unpack_bytes(&bytes, &merged).is_err(), "case {index}");
        }
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"safe");
        let partial = fs::read_dir(temp.path())
            .unwrap()
            .any(|entry| entry.unwrap().file_name().to_string_lossy().contains("part"));
        assert!(!partial, "partial folders are removed");
    }

    #[test]
    fn a_file_replaces_a_symlink_instead_of_following_it() {
        let temp = TempDir::new();
        let secret = temp.path().join("secret");
        fs::write(&secret, "safe").unwrap();
        let target = temp.path().join("target");
        let bytes = archive(&[
            Fake::Link(EntryType::Symlink, "f", secret.to_str().unwrap()),
            Fake::File("f", b"new"),
        ]);
        unpack_bytes(&bytes, &target).unwrap();
        assert_eq!(fs::read(&secret).unwrap(), b"safe");
        assert_eq!(fs::read(target.join("f")).unwrap(), b"new");
        assert!(!target.join("f").is_symlink());
    }

    #[test]
    fn devices_are_skipped_and_setuid_is_dropped() {
        let temp = TempDir::new();
        let target = temp.path().join("target");
        let bytes = archive(&[
            Fake::File("tool", b"x"),
            Fake::Special(EntryType::Fifo, "pipe"),
            Fake::Special(EntryType::Char, "null"),
            Fake::Special(EntryType::Block, "disk"),
        ]);
        let unpacked = unpack_bytes(&bytes, &target).unwrap();
        assert_eq!(unpacked.skipped, ["pipe", "null", "disk"]);
        assert_eq!(fs::read_dir(&target).unwrap().count(), 1);
        let mode = fs::metadata(target.join("tool")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
    }

    #[test]
    fn truncated_archives_are_rejected() {
        let temp = TempDir::new();
        let target = temp.path().join("target");
        let bytes = archive(&[Fake::File("a", &[1; 2000]), Fake::File("b", b"x")]);
        for cut in [0, 512, 1000, 2560, bytes.len() - 512] {
            let err = unpack(&bytes[..cut], bytes.len() as u64, &target, 0o755);
            assert!(err.is_err(), "cut at {cut}");
            assert!(!target.exists());
        }
    }

    #[test]
    fn a_file_that_shrinks_fails_the_archive() {
        let temp = TempDir::new();
        fs::write(temp.path().join("log"), [1; 4096]).unwrap();
        let tree = Tree::scan(temp.path()).unwrap();
        fs::write(temp.path().join("log"), [1; 10]).unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let err = tree.send(1024, tx).unwrap_err();
        assert!(err.message.contains("shrank"), "{}", err.message);
    }
}
