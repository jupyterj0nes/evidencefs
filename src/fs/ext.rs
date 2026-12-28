//! ext2/3/4 volumes through the `ext4-view` crate. Symbolic links are described, not
//! followed; names are bytes on disk and are shown lossily when not UTF-8.
//!
//! Deleted files and previous versions come from the journal and directory slack
//! ([`crate::fs::extjournal`]), listed under `/$DELETED/<inode>/<path>` (a previous
//! version of a live file under `/$DELETED/<inode>.v<seq>/<path>`).

use std::io::Read;
use std::sync::{Arc, Mutex};

use ext4_view::{Ext4, Ext4Error};

use crate::diag;
use crate::error::{Error, Result};
use crate::fs::extjournal::{self, RecoveredFile, RecoveredKind, Recovery};
use crate::fs::{code as fscode, deleted_path_normalized, join, normalize_posix, parse_deleted_normalized, Entry, EntryKind, FileSystem, FsKind, Progress, Sink, DELETED_DIR};
use crate::source::SharedReader;
use crate::time::{Timestamp, Timestamps};

pub mod code {
    crate::codes! {
        EXT_OPEN = 450, "the volume's superblock or group descriptors could not be parsed as ext2/3/4; the offset is wrong, the superblock is damaged (ext keeps backups at block group 1, 3, 5...), or the feature set is one the driver refuses";
        EXT_READ_DIR = 451, "a directory could not be listed; its blocks are damaged or the image is truncated there";
        EXT_METADATA = 452, "an inode could not be read; the inode table is damaged there, the entry is listed without times";
        EXT_READ = 453, "reading a file's content failed part-way; an extent points outside the volume or the image is truncated";
        EXT_OPENED = 454, "an ext volume was opened: label, UUID";
        EXT_NAME_UNDECODABLE = 455, "a file name is not UTF-8; it is shown lossily";
        EXT_LINK_TARGET = 456, "a symbolic link's target could not be read; the entry is listed as a link without a target";
        EXT_PATH = 457, "a path is not valid for ext4-view (empty component, NUL byte); it was refused";
        EXT_JOURNAL_NOT_REPLAYED = 470, "the volume was not unmounted cleanly and its journal is of a kind the driver cannot replay (no 64-bit block numbers or no v3 checksums, as file systems made before about 2016 have); the volume is read as it is on disk, as `mount -o ro,noload` does: what was only in the journal is missing or older";
    }
}

/// An ext2/3/4 volume.
pub struct ExtFs {
    fs: Ext4,
    reader: SharedReader,
    label: Option<String>,
    uuid: String,
    recovery: Mutex<Option<Arc<Recovery>>>,
}

/// Where the superblock is, and how long.
const SUPERBLOCK_AT: u64 = 1024;
const SUPERBLOCK_LEN: usize = 1024;

/// CRC-32C as ext4 keeps it: seeded with all ones, and not inverted at the end.
pub(crate) fn crc32c_raw(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 };
        }
    }
    crc
}

/// Takes from a superblock the flag that says its journal has to be replayed
/// (`needs_recovery`), and writes its checksum again when it has one. Returns
/// whether the flag was there.
fn without_recovery(sb: &mut [u8; SUPERBLOCK_LEN]) -> bool {
    const MAGIC: usize = 0x38;
    const INCOMPAT: usize = 0x60;
    const RO_COMPAT: usize = 0x64;
    const CHECKSUM: usize = 0x3FC;
    let u32_at = |sb: &[u8; SUPERBLOCK_LEN], at: usize| u32::from_le_bytes([sb[at], sb[at + 1], sb[at + 2], sb[at + 3]]);
    if sb[MAGIC] != 0x53 || sb[MAGIC + 1] != 0xEF {
        return false;
    }
    let incompat = u32_at(sb, INCOMPAT);
    if incompat & 0x4 == 0 {
        return false;
    }
    sb[INCOMPAT..INCOMPAT + 4].copy_from_slice(&(incompat & !0x4).to_le_bytes());
    if u32_at(sb, RO_COMPAT) & 0x400 != 0 {
        let crc = crc32c_raw(&sb[..CHECKSUM]);
        sb[CHECKSUM..].copy_from_slice(&crc.to_le_bytes());
    }
    true
}

/// A volume read as it is on disk, its journal left alone: the reader of the
/// volume with the superblock of [`without_recovery`] over the one it has.
struct Unreplayed {
    inner: SharedReader,
    superblock: [u8; SUPERBLOCK_LEN],
}

impl ext4_view::Ext4Read for Unreplayed {
    fn read(&mut self, start_byte: u64, dst: &mut [u8]) -> std::result::Result<(), Box<dyn core::error::Error + Send + Sync + 'static>> {
        ext4_view::Ext4Read::read(&mut self.inner, start_byte, dst)?;
        let end = start_byte + dst.len() as u64;
        let (from, to) = (start_byte.max(SUPERBLOCK_AT), end.min(SUPERBLOCK_AT + SUPERBLOCK_LEN as u64));
        if from < to {
            dst[(from - start_byte) as usize..(to - start_byte) as usize].copy_from_slice(&self.superblock[(from - SUPERBLOCK_AT) as usize..(to - SUPERBLOCK_AT) as usize]);
        }
        Ok(())
    }
}

/// Opens a volume the driver refused, without its journal: only one that says
/// its journal has to be replayed, the one thing this changes.
fn load_unreplayed(volume: &SharedReader) -> Option<Ext4> {
    let mut superblock = [0u8; SUPERBLOCK_LEN];
    volume.read_at(SUPERBLOCK_AT, &mut superblock).ok()?;
    if !without_recovery(&mut superblock) {
        return None;
    }
    Ext4::load(Box::new(Unreplayed { inner: volume.clone(), superblock })).ok()
}

fn ts(t: ext4_view::Timestamp) -> Timestamp {
    Timestamp::from_unix(t.seconds(), t.nanoseconds())
}

fn map_err(e: Ext4Error, path: &str) -> Error {
    match e {
        Ext4Error::NotFound => Error::new(fscode::FS_NOT_FOUND, path.to_string()),
        Ext4Error::NotADirectory => Error::new(fscode::FS_NOT_A_DIR, path.to_string()),
        Ext4Error::IsADirectory => Error::new(fscode::FS_NOT_A_FILE, path.to_string()),
        other => Error::recorded(code::EXT_METADATA, format!("{path}: {other}")),
    }
}

impl ExtFs {
    /// Opens the volume whose first byte is the start of the partition.
    pub fn open(volume: SharedReader, label_for_logs: &str) -> Result<Self> {
        let reader = volume.clone();
        let fs = match Ext4::load(Box::new(volume)) {
            Ok(fs) => fs,
            // a journal the driver cannot replay: the volume as it is on disk
            Err(e) => match load_unreplayed(&reader) {
                Some(fs) => {
                    diag::warn(code::EXT_JOURNAL_NOT_REPLAYED, format!("{label_for_logs}: {e}"));
                    fs
                }
                None => return Err(Error::recorded(code::EXT_OPEN, format!("{label_for_logs}: {e}"))),
            },
        };
        // ext4-view needs 256-byte inodes when the volume carries metadata checksums: on a
        // volume with 128-byte inodes (ext2/3, or ext4 made with 128-byte inodes) and that
        // feature set it refuses every inode, the root included, so a walk floods with a
        // per-file error on each. Caught once here, so the volume is skipped with one clear
        // line. A 128-byte-inode volume without metadata checksums is read normally.
        if let Some(sb) = reader.bytes_at(SUPERBLOCK_AT, SUPERBLOCK_LEN) {
            const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
            let inode_size = u16::from_le_bytes([sb[0x58], sb[0x59]]);
            let ro_compat = u32::from_le_bytes([sb[0x64], sb[0x65], sb[0x66], sb[0x67]]);
            if inode_size == 128 && ro_compat & RO_COMPAT_METADATA_CSUM != 0 {
                return Err(Error::recorded(code::EXT_OPEN, format!("{label_for_logs}: 128-byte inodes with metadata checksums; this reader needs 256-byte inodes to read such a volume")));
            }
        }
        let label = fs.label().to_str().ok().map(|s| s.trim_end_matches('\0').to_string()).filter(|s| !s.is_empty());
        let uuid = format!("{}", fs.uuid());
        diag::info(code::EXT_OPENED, format!("{label_for_logs}: label {:?}, uuid {uuid}", label.as_deref().unwrap_or("")));
        Ok(ExtFs { fs, reader, label, uuid, recovery: Mutex::new(None) })
    }

    /// The file system UUID.
    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    /// The recovery pass (journal and slack), run once and cached.
    pub fn recovery(&self, progress: Option<Progress<'_>>) -> Result<Arc<Recovery>> {
        if let Some(r) = self.recovery.lock().ok().and_then(|g| g.clone()) {
            return Ok(r);
        }
        let rec = Arc::new(extjournal::recover(self.reader.clone(), progress)?);
        if let Ok(mut g) = self.recovery.lock() {
            *g = Some(rec.clone());
        }
        Ok(rec)
    }

    fn recovered_entry(&self, f: &RecoveredFile) -> Entry {
        let mut e = Entry::posix(&deleted_path_normalized(&f.id, &normalize_posix(&f.path)), EntryKind::File);
        e.id = f.ino as u64;
        e.size = f.size;
        e.times = Timestamps { created: f.crtime.map(|t| Timestamp::from_unix(t as i64, 0)), modified: (f.mtime != 0).then(|| Timestamp::from_unix(f.mtime as i64, 0)), accessed: None, changed: None };
        e.deleted = true;
        e.recoverable = f.recoverable;
        e.deleted_at = f.dtime.map(|t| Timestamp::from_unix(t as i64, 0));
        if f.kind == RecoveredKind::PreviousVersion {
            e.link_target = Some(format!("previous version of {} ({})", f.path, f.source));
        }
        e
    }

    fn find_recovered<'a>(&self, rec: &'a Recovery, id: &str, path: &str) -> Result<&'a RecoveredFile> {
        rec.files.iter().find(|f| f.id == id).ok_or_else(|| Error::new(fscode::FS_DELETED_NOT_FOUND, path.to_string()))
    }

    fn entry_of(&self, path: &str, meta: &ext4_view::Metadata) -> Entry {
        let ft = meta.file_type();
        let kind = if ft.is_dir() {
            EntryKind::Dir
        } else if ft.is_symlink() {
            EntryKind::Symlink
        } else if ft.is_regular_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        let mut e = Entry::posix(path, kind);
        e.size = if kind == EntryKind::File { meta.len() } else { 0 };
        e.times = Timestamps { created: meta.created().map(ts), modified: Some(ts(meta.modified())), accessed: Some(ts(meta.accessed())), changed: None };
        if kind == EntryKind::Symlink {
            match self.fs.read_link(path) {
                Ok(t) => e.link_target = Some(t.display().to_string()),
                Err(err) => {
                    diag::info(code::EXT_LINK_TARGET, format!("{path}: {err}"));
                }
            }
        }
        e
    }
}

impl FileSystem for ExtFs {
    fn kind(&self) -> FsKind {
        FsKind::Ext
    }

    fn label(&self) -> Option<String> {
        self.label.clone()
    }

    fn supports_deleted(&self) -> bool {
        true
    }

    fn deleted(&self, progress: Option<Progress<'_>>) -> Result<Vec<Entry>> {
        let rec = self.recovery(progress)?;
        Ok(rec.files.iter().map(|f| self.recovered_entry(f)).collect())
    }

    fn metadata(&self, path: &str) -> Result<Entry> {
        let norm = normalize_posix(path);
        if norm.trim_start_matches('/').eq_ignore_ascii_case(DELETED_DIR) {
            let mut e = Entry::posix(&format!("/{DELETED_DIR}"), EntryKind::Dir);
            e.deleted = true;
            return Ok(e);
        }
        if let Some((id, _)) = parse_deleted_normalized(&norm) {
            let rec = self.recovery(None)?;
            return Ok(self.recovered_entry(self.find_recovered(&rec, &id, path)?));
        }
        let meta = self.fs.symlink_metadata(norm.as_str()).map_err(|e| map_err(e, path))?;
        Ok(self.entry_of(&norm, &meta))
    }

    fn read_dir(&self, path: &str) -> Result<Vec<Entry>> {
        let norm = normalize_posix(path);
        if norm.trim_start_matches('/').eq_ignore_ascii_case(DELETED_DIR) {
            return self.deleted(None);
        }
        if parse_deleted_normalized(&norm).is_some() {
            self.metadata(path)?;
            return Err(Error::new(fscode::FS_NOT_A_DIR, path.to_string()));
        }
        let rd = self.fs.read_dir(norm.as_str()).map_err(|e| match e {
            Ext4Error::NotADirectory => Error::new(fscode::FS_NOT_A_DIR, path.to_string()),
            Ext4Error::NotFound => Error::new(fscode::FS_NOT_FOUND, path.to_string()),
            other => Error::recorded(code::EXT_READ_DIR, format!("{path}: {other}")),
        })?;
        let mut out = Vec::new();
        for item in rd {
            let item = match item {
                Ok(i) => i,
                Err(e) => {
                    diag::warn(code::EXT_READ_DIR, format!("{path}: {e}"));
                    break;
                }
            };
            let name = match item.file_name().as_str() {
                Ok(s) => s.to_string(),
                Err(_) => {
                    let lossy = item.file_name().display().to_string();
                    diag::info(code::EXT_NAME_UNDECODABLE, format!("{norm}: {lossy}"));
                    lossy
                }
            };
            if name == "." || name == ".." {
                continue;
            }
            let child = join(&norm, &name);
            match self.fs.symlink_metadata(child.as_str()) {
                Ok(m) => out.push(self.entry_of(&child, &m)),
                Err(e) => {
                    diag::warn(code::EXT_METADATA, format!("{child}: {e}"));
                    let kind = match item.file_type() {
                        Ok(t) if t.is_dir() => EntryKind::Dir,
                        Ok(t) if t.is_symlink() => EntryKind::Symlink,
                        Ok(t) if t.is_regular_file() => EntryKind::File,
                        _ => EntryKind::Other,
                    };
                    out.push(Entry::posix(&child, kind));
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn fill_page(
        &self,
        path: &str,
        stream: Option<&str>,
        offset: u64,
        buf: &mut [u8],
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        let norm = normalize_posix(path);
        if parse_deleted_normalized(&norm).is_some() {
            return super::inspect::stream_page(self, path, stream, offset, buf, cancel);
        }
        let f = self.fs.open(norm.as_str()).map_err(|e| map_err(e, path))?;
        super::inspect::seek_page(f, offset, buf)
    }
    fn layout(&self, e: &Entry, _stream: Option<&str>) -> Result<super::inspect::Layout> {
        let mut out = super::inspect::Layout::default();
        if e.deleted {
            return Ok(out);
        }
        let norm = normalize_posix(&e.path);
        let meta = self
            .fs
            .symlink_metadata(norm.as_str())
            .map_err(|err| map_err(err, &e.path))?;
        out.field("Mode", format!("{:o}", meta.mode()));
        out.field("UID", meta.uid());
        out.field("GID", meta.gid());
        let mut vol = super::extjournal::Volume::open(self.reader.clone())?;
        let mut number = 2;
        for component in norm.split('/').filter(|s| !s.is_empty()) {
            let Some(parent) = vol.read_inode(number) else {
                return Ok(out);
            };
            if !parent.is_dir() {
                return Ok(out);
            }
            let mut found = None;
            for b in vol.block_list(&parent, 16384) {
                let bytes = vol.read_block(b)?;
                if let Some(dir) = super::extjournal::parse_dir_block(&bytes) {
                    if let Some(it) = dir.iter().find(|it| it.ino != 0 && it.name == component) {
                        found = Some(it.ino);
                        break;
                    }
                }
            }
            let Some(next) = found else { return Ok(out) };
            number = next;
        }
        let Some(i) = vol.read_inode(number) else {
            return Ok(out);
        };
        if i.uid != meta.uid() || i.gid != meta.gid() || (e.is_file() && i.size != meta.len()) {
            return Ok(out);
        }
        let extra = i.ctime_extra.unwrap_or(0);
        let nanos = extra >> 2;
        if nanos < 1_000_000_000 {
            let secs = i.ctime as i32 as i64 + ((extra as i64 & 3) << 32);
            out.changed = Some(Timestamp::from_unix(secs, nanos));
        }
        out.record = Some(number as u64);
        out.field("Inode", number);
        out.field("Generation", i.generation);
        out.field("Links", i.links);
        out.field("Flags", format!("{:#x}", i.flags));
        let bs = vol.geo.block_size;
        out.field("Block size", bs);
        if i.is_regular() {
            for x in vol.extents(&i) {
                let at = x.logical as u64 * bs;
                if at >= i.size {
                    continue;
                }
                if x.physical
                    .checked_add(u64::from(x.len))
                    .is_none_or(|end| end > vol.geo.blocks_count)
                {
                    return Err(Error::new(fscode::FS_LAYOUT_INVALID, e.path.clone()));
                }
                let pos = x
                    .physical
                    .checked_mul(bs)
                    .ok_or_else(|| Error::new(fscode::FS_LAYOUT_INVALID, e.path.clone()))?;
                let (physical, kind) = if x.unwritten {
                    (None, "unwritten")
                } else {
                    (Some(pos), "allocated")
                };
                out.push(at, physical, (x.len as u64 * bs).min(i.size - at), kind)?;
            }
        }
        Ok(out)
    }

    fn copy_to(&self, path: &str, stream: Option<&str>, sink: Sink<'_>, progress: Option<Progress<'_>>) -> Result<u64> {
        let norm = normalize_posix(path);
        if stream.is_some_and(|s| !s.is_empty()) {
            return Err(Error::new(fscode::FS_STREAM_NOT_FOUND, path.to_string()));
        }
        if let Some((id, _)) = parse_deleted_normalized(&norm) {
            let rec = self.recovery(None)?;
            let f = self.find_recovered(&rec, &id, path)?;
            if !f.recoverable {
                return Err(Error::new(fscode::FS_DELETED_UNRECOVERABLE, format!("{path}: {}", if f.blocks_reused { "blocks reused" } else { "no inode copy with content" })));
            }
            return extjournal::stream(self.reader.clone(), f, sink, progress);
        }
        let meta = self.fs.symlink_metadata(norm.as_str()).map_err(|e| map_err(e, path))?;
        if meta.is_symlink() {
            return Err(Error::new(fscode::FS_SYMLINK_NOT_FOLLOWED, path.to_string()));
        }
        if meta.is_dir() {
            return Err(Error::new(fscode::FS_NOT_A_FILE, path.to_string()));
        }
        let mut f = self.fs.open(norm.as_str()).map_err(|e| map_err(e, path))?;
        let total = meta.len();
        let mut done = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        let mut progress = progress;
        loop {
            let n = match f.read(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    diag::warn(code::EXT_READ, format!("{path}: after {done} of {total} bytes: {e}"));
                    return Err(Error::new(fscode::FS_READ, format!("{path}: {e}")));
                }
            };
            if n == 0 {
                break;
            }
            sink.write_all(&buf[..n]).map_err(|e| Error::recorded(crate::extract::code::EXTRACT_WRITE, format!("{path}: {e}")))?;
            done += n as u64;
            if let Some(p) = progress.as_deref_mut() {
                p(done, total);
            }
        }
        Ok(done)
    }
}

impl std::fmt::Debug for ExtFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ExtFs(label {:?}, uuid {})", self.label, self.uuid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_not_ext() {
        crate::diag::set_quiet(true);
        crate::diag::drain();
        let r = SharedReader::from_bytes(vec![0u8; 1 << 20]);
        assert_eq!(ExtFs::open(r, "test").unwrap_err().code, code::EXT_OPEN);
        crate::diag::drain();
    }

    #[test]
    fn a_superblock_is_read_without_its_recovery_flag() {
        // the check value of CRC-32C, without the inversion ext4 leaves out
        assert_eq!(crc32c_raw(b"123456789"), !0xE306_9283);
        let mut sb = [0u8; SUPERBLOCK_LEN];
        sb[0x38] = 0x53;
        sb[0x39] = 0xEF;
        // extents, 64bit, and the journal to replay; no checksums
        sb[0x60..0x64].copy_from_slice(&(0x40u32 | 0x80 | 0x4).to_le_bytes());
        let mut plain = sb;
        assert!(without_recovery(&mut plain));
        assert_eq!(u32::from_le_bytes(plain[0x60..0x64].try_into().unwrap()), 0x40 | 0x80);
        assert_eq!(&plain[0x3FC..], &[0, 0, 0, 0], "no checksum where the volume has none");
        assert!(!without_recovery(&mut plain), "nothing to take the second time");
        // with metadata checksums the checksum is written again
        sb[0x64..0x68].copy_from_slice(&0x400u32.to_le_bytes());
        assert!(without_recovery(&mut sb));
        assert_eq!(u32::from_le_bytes(sb[0x3FC..].try_into().unwrap()), crc32c_raw(&sb[..0x3FC]));
        // what is not a superblock is left alone
        let mut other = [0xFFu8; SUPERBLOCK_LEN];
        assert!(!without_recovery(&mut other));
        assert_eq!(other, [0xFFu8; SUPERBLOCK_LEN]);
    }

    #[test]
    fn an_unreplayed_volume_shows_the_other_superblock_and_nothing_else() {
        let mut disk = vec![0xAAu8; 8192];
        disk[1024..2048].fill(0xBB);
        let mut r = Unreplayed { inner: SharedReader::from_bytes(disk), superblock: [0xCC; SUPERBLOCK_LEN] };
        let mut all = vec![0u8; 8192];
        ext4_view::Ext4Read::read(&mut r, 0, &mut all).unwrap();
        assert!(all[..1024].iter().all(|b| *b == 0xAA) && all[1024..2048].iter().all(|b| *b == 0xCC) && all[2048..].iter().all(|b| *b == 0xAA));
        // a read that starts inside it, one that ends inside it, one beside it
        let mut part = [0u8; 100];
        ext4_view::Ext4Read::read(&mut r, 2000, &mut part).unwrap();
        assert!(part[..48].iter().all(|b| *b == 0xCC) && part[48..].iter().all(|b| *b == 0xAA));
        ext4_view::Ext4Read::read(&mut r, 1000, &mut part).unwrap();
        assert!(part[..24].iter().all(|b| *b == 0xAA) && part[24..].iter().all(|b| *b == 0xCC));
        ext4_view::Ext4Read::read(&mut r, 4096, &mut part).unwrap();
        assert!(part.iter().all(|b| *b == 0xAA));
        // a volume that asks for no replay is not opened this way
        assert!(load_unreplayed(&SharedReader::from_bytes(vec![0u8; 1 << 16])).is_none());
    }

    #[test]
    fn error_mapping() {
        assert_eq!(map_err(Ext4Error::NotFound, "/x").code, fscode::FS_NOT_FOUND);
        assert_eq!(map_err(Ext4Error::NotADirectory, "/x").code, fscode::FS_NOT_A_DIR);
        assert_eq!(map_err(Ext4Error::IsADirectory, "/x").code, fscode::FS_NOT_A_FILE);
    }
}
