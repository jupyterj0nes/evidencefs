//! Bounded file windows and diagnostic byte maps. Logical and volume coordinates
//! are deliberately separate. A missing physical address is not a zero offset.
use super::{code, Entry, FileSystem};
use crate::error::{Error, Result};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
fn check(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(Error::new(code::FS_RANGE_CANCEL, "file window".to_owned()));
    }
    Ok(())
}
pub const PAGE_MAX: usize = 1024 * 1024;
#[derive(Clone, Debug)]
pub struct Run {
    pub file: u64,
    pub volume: Option<u64>,
    pub length: u64,
    pub kind: &'static str,
}
#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub changed: Option<crate::Timestamp>,
    pub record: Option<u64>,
    pub fields: Vec<(&'static str, String)>,
    pub runs: Vec<Run>,
}
impl Layout {
    pub fn field(&mut self, label: &'static str, value: impl ToString) {
        self.fields.push((label, value.to_string()));
    }
    pub fn push(
        &mut self,
        file: u64,
        volume: Option<u64>,
        length: u64,
        kind: &'static str,
    ) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        let invalid = || {
            Error::new(
                code::FS_LAYOUT_INVALID,
                format!("file {file:#x}, length {length}"),
            )
        };
        file.checked_add(length).ok_or_else(invalid)?;
        if let Some(v) = volume {
            v.checked_add(length).ok_or_else(invalid)?;
        }
        if let Some(last) = self.runs.last_mut() {
            let end = last.file + last.length;
            if end > file {
                return Err(invalid());
            }
            if end == file && last.kind == kind && last.volume.map(|v| v + last.length) == volume {
                last.length += length;
                return Ok(());
            }
        }
        if self.runs.len() >= 65536 {
            return Err(Error::new(code::FS_LAYOUT_LIMIT, file.to_string()));
        }
        self.runs.push(Run {
            file,
            volume,
            length,
            kind,
        });
        Ok(())
    }
}
pub fn stream_size(e: &Entry, stream: Option<&str>) -> Result<u64> {
    if !e.is_file() {
        return Err(Error::new(code::FS_NOT_A_FILE, e.path.clone()));
    }
    match stream.filter(|s| !s.is_empty()) {
        None => Ok(e.size),
        Some(s) => e
            .streams
            .iter()
            .find(|x| x.name.eq_ignore_ascii_case(s))
            .map(|x| x.size)
            .ok_or_else(|| Error::new(code::FS_STREAM_NOT_FOUND, format!("{}:{s}", e.path))),
    }
}
pub(super) fn page<F: FileSystem + ?Sized>(
    fs: &F,
    path: &str,
    stream: Option<&str>,
    offset: u64,
    length: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>> {
    check(cancel)?;
    if length > PAGE_MAX {
        return Err(Error::new(code::FS_RANGE_LIMIT, length.to_string()));
    }
    let size = stream_size(&fs.metadata(path)?, stream)?;
    let left = size
        .checked_sub(offset)
        .ok_or_else(|| Error::new(code::FS_RANGE_OFFSET, format!("{offset} > {size}")))?;
    let mut out = vec![0; left.min(length as u64) as usize];
    if !out.is_empty() {
        fs.fill_page(path, stream, offset, &mut out, cancel)?;
        check(cancel)?;
    }
    Ok(out)
}
pub(super) fn seek_page(
    mut r: impl io::Read + io::Seek,
    offset: u64,
    buf: &mut [u8],
) -> Result<()> {
    r.seek(io::SeekFrom::Start(offset))
        .map_err(|e| Error::new(code::FS_RANGE_SEEK, e.to_string()))?;
    r.read_exact(buf)
        .map_err(|e| Error::new(code::FS_RANGE_SHORT, e.to_string()))
}
struct Window<'a> {
    cancel: &'a AtomicBool,
    skip: u64,
    buf: &'a mut [u8],
    used: usize,
}
impl Write for Window<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("page cancelled"));
        }
        if self.used == self.buf.len() {
            return Err(io::Error::other("page complete"));
        }
        let k = self.skip.min(b.len() as u64) as usize;
        self.skip -= k as u64;
        let n = (b.len() - k).min(self.buf.len() - self.used);
        self.buf[self.used..self.used + n].copy_from_slice(&b[k..k + n]);
        self.used += n;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(super) fn stream_page<F: FileSystem + ?Sized>(
    fs: &F,
    path: &str,
    stream: Option<&str>,
    offset: u64,
    buf: &mut [u8],
    cancel: &AtomicBool,
) -> Result<()> {
    let mut sink = Window {
        skip: offset,
        buf,
        used: 0,
        cancel,
    };
    let res = fs.copy_to(path, stream, &mut sink, None);
    check(cancel)?;
    if sink.used != sink.buf.len() {
        res?;
        return Err(Error::new(code::FS_RANGE_SHORT, path.to_string()));
    }
    Ok(())
}
pub(super) fn clusters(
    r: &crate::source::SharedReader,
    offset: u64,
    buf: &mut [u8],
    size: u64,
    valid: u64,
    chain: &[u32],
    pos: impl Fn(u32) -> u64,
) -> Result<()> {
    let mut used = 0;
    while used < buf.len() {
        let at = offset + used as u64;
        if at >= valid {
            buf[used..].fill(0);
            break;
        }
        let c = *chain
            .get((at / size) as usize)
            .ok_or_else(|| Error::new(code::FS_RANGE_SHORT, at.to_string()))?;
        let n = (valid - at)
            .min(size - at % size)
            .min((buf.len() - used) as u64) as usize;
        r.read_at(pos(c) + at % size, &mut buf[used..used + n])
            .map_err(|e| Error::new(code::FS_READ, e.to_string()))?;
        used += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fs::{folder::FolderFs, EntryKind, Stream},
        source::SharedReader,
    };
    fn folder() -> (tempfile::TempDir, FolderFs) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), b"abcdefghij").unwrap();
        let fs = FolderFs::open(dir.path()).unwrap();
        (dir, fs)
    }
    #[test]
    fn exact_windows_at_every_boundary() {
        let (_d, f) = folder();
        for start in 0..=10 {
            for length in 0..=15 {
                assert_eq!(
                    f.read_range("/f", None, start as u64, length).unwrap(),
                    b"abcdefghij"[start..10.min(start + length)]
                );
            }
        }
    }
    #[test]
    fn streaming_fallback_matches_seek() {
        let (_d, f) = folder();
        let mut b = [0; 5];
        stream_page(&f, "/f", None, 3, &mut b, &AtomicBool::new(false)).unwrap();
        assert_eq!(&b, b"defgh");
    }
    #[test]
    fn short_is_not_zero_padded() {
        let (_d, f) = folder();
        assert_eq!(
            stream_page(&f, "/f", None, 9, &mut [0; 2], &AtomicBool::new(false))
                .unwrap_err()
                .code,
            code::FS_RANGE_SHORT
        );
    }
    #[test]
    fn refused_before_lookup() {
        let (_d, f) = folder();
        assert_eq!(
            f.read_range("/missing", None, 0, PAGE_MAX + 1)
                .unwrap_err()
                .code,
            code::FS_RANGE_LIMIT
        );
    }
    #[test]
    fn cancel_before_lookup() {
        let (_d, f) = folder();
        assert_eq!(
            f.read_range_cancel("/missing", None, 0, 10, &AtomicBool::new(true))
                .unwrap_err()
                .code,
            code::FS_RANGE_CANCEL
        );
    }
    #[test]
    fn offset_overflow() {
        let (_d, f) = folder();
        assert_eq!(
            f.read_range("/f", None, u64::MAX, 1).unwrap_err().code,
            code::FS_RANGE_OFFSET
        );
    }
    #[test]
    fn no_directory_content() {
        let (_d, f) = folder();
        assert_eq!(
            f.read_range("/", None, 0, 1).unwrap_err().code,
            code::FS_NOT_A_FILE
        );
    }
    #[test]
    fn stream_size_is_independent() {
        let mut f = Entry::new("/x", EntryKind::File);
        f.size = 411;
        f.streams.push(Stream {
            name: "other".into(),
            size: 3,
        });
        assert_eq!(stream_size(&f, None).unwrap(), 411);
        assert_eq!(stream_size(&f, Some("other")).unwrap(), 3);
        assert_eq!(
            stream_size(&f, Some("missing")).unwrap_err().code,
            code::FS_STREAM_NOT_FOUND
        );
    }
    #[test]
    fn coalescing_preserves_discontinuities() {
        let mut l = Layout::default();
        for (f, v, k) in [
            (0, Some(12), "data"),
            (2, Some(14), "data"),
            (4, None, "hole"),
            (6, None, "hole"),
            (8, Some(18), "data"),
            (10, Some(30), "data"),
        ] {
            l.push(f, v, 2, k).unwrap();
        }
        assert_eq!(l.runs.len(), 4);
        assert_eq!(l.runs[1].length, 4);
        assert_eq!(l.runs[1].volume, None);
    }
    #[test]
    fn invalid_mapping_is_atomic() {
        let mut l = Layout::default();
        l.push(12, None, 5, "sparse").unwrap();
        for (f, v) in [
            (11, None),
            (15, None),
            (u64::MAX, None),
            (22, Some(u64::MAX)),
        ] {
            assert_eq!(
                l.push(f, v, 2, "data").unwrap_err().code,
                code::FS_LAYOUT_INVALID
            );
        }
        assert_eq!(l.runs.len(), 1);
    }
    #[test]
    fn clusters_read_in_file_order() {
        let r = SharedReader::from_bytes(b"0123456789ABCDEF".to_vec());
        let mut b = [0; 9];
        clusters(&r, 3, &mut b, 4, 10, &[2, 0, 3], |c| c as u64 * 4).unwrap();
        assert_eq!(&b, b"B0123CD\0\0");
    }
    #[test]
    fn missing_cluster_is_not_a_hole() {
        let r = SharedReader::from_bytes(vec![0; 40]);
        assert_eq!(
            clusters(&r, 0, &mut [0; 6], 4, 6, &[2], |c| c as u64 * 4)
                .unwrap_err()
                .code,
            code::FS_RANGE_SHORT
        );
    }
    #[cfg(unix)]
    #[test]
    fn sparse_file_beyond_four_gib() {
        use std::io::{Seek, SeekFrom};
        let (d, fs) = folder();
        let p = 1u64 << 32;
        let mut f = std::fs::File::create(d.path().join("f")).unwrap();
        f.seek(SeekFrom::Start(p)).unwrap();
        f.write_all(b"end").unwrap();
        drop(f);
        assert_eq!(fs.read_range("/f", None, p - 1, 9).unwrap(), b"\0end");
    }
    #[cfg(unix)]
    #[test]
    fn selected_root_alias_is_resolved_once_and_preserves_its_label() {
        use std::os::unix::fs::symlink;
        let (dir, _) = folder();
        let parent = tempfile::tempdir().unwrap();
        let alias = parent.path().join("triage");
        symlink(dir.path(), &alias).unwrap();
        let fs = FolderFs::open(&alias).unwrap();
        assert_eq!(fs.root(), alias);
        assert_eq!(fs.label().as_deref(), Some("triage"));
        assert!(fs.metadata("/").unwrap().is_dir());
        assert!(fs.read_dir("/").unwrap().iter().any(|e| e.name == "f"));
        let before = fs.read_range("/f", None, 0, 3).unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(parent.path(), &alias).unwrap();
        assert_eq!(fs.read_range("/f", None, 0, 3).unwrap(), before);
        symlink(parent.path(), dir.path().join("internal")).unwrap();
        assert!(fs.read_dir("/internal").is_err());
        assert!(fs.read_range("/internal/triage/f", None, 0, 3).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn no_navigation_through_directory_link() {
        let (dir, fs) = folder();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("link")).unwrap();
        assert!(fs.read_dir("/link").is_err());
        assert!(fs.read_range("/link/f", None, 0, 2).is_err());
    }
}
