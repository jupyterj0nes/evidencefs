//! A byte view of one acquisition, including the outer file of an archive.
use super::{Evidence, EvidenceKind, MountSource};
use crate::error::{Error, Result};
use crate::fs::{code, folder::FolderFs, Entry, EntryKind, FileSystem, FsKind, Progress, Sink};
use std::path::Path;
use std::sync::atomic::AtomicBool;

impl Evidence {
    /// Read exactly the selected regular file. Do not unpack it, interpret it
    /// as a disk or expose the surrounding directory to the file browser.
    pub fn open_file_bytes(path: &Path) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.contains('\\'))
            .ok_or_else(|| Error::new(code::FS_NOT_A_FILE, path.display().to_string()))?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let fs = OneFile {
            folder: FolderFs::open(parent)?,
            path: format!("/{name}"),
        };
        fs.metadata(&fs.path)?;
        let mut ev = Self::empty(path);
        ev.kind = EvidenceKind::File;
        ev.single_file = Some(fs.path.clone());
        ev.add_mount("file", Box::new(fs), MountSource::Folder(parent.to_owned()));
        Ok(ev)
    }
}

struct OneFile {
    folder: FolderFs,
    path: String,
}
impl OneFile {
    fn file(&self, path: &str) -> Result<Entry> {
        if path != self.path {
            return Err(Error::new(code::FS_NOT_FOUND, path.to_owned()));
        }
        let entry = self.folder.metadata(path)?;
        if !entry.is_file() {
            return Err(Error::new(code::FS_NOT_A_FILE, path.to_owned()));
        }
        Ok(entry)
    }
}
impl FileSystem for OneFile {
    fn kind(&self) -> FsKind {
        self.folder.kind()
    }
    fn metadata(&self, path: &str) -> Result<Entry> {
        if path == "/" {
            Ok(Entry::new("/", EntryKind::Dir))
        } else {
            self.file(path)
        }
    }
    fn read_dir(&self, path: &str) -> Result<Vec<Entry>> {
        if path != "/" {
            return Err(Error::new(code::FS_NOT_A_DIR, path.to_owned()));
        }
        Ok(vec![self.file(&self.path)?])
    }
    fn copy_to(
        &self,
        path: &str,
        stream: Option<&str>,
        sink: Sink<'_>,
        progress: Option<Progress<'_>>,
    ) -> Result<u64> {
        self.file(path)?;
        self.folder.copy_to(path, stream, sink, progress)
    }
    fn fill_page(
        &self,
        path: &str,
        stream: Option<&str>,
        offset: u64,
        buf: &mut [u8],
        cancel: &AtomicBool,
    ) -> Result<()> {
        self.file(path)?;
        self.folder.fill_page(path, stream, offset, buf, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bytes_view_never_expands_a_container_or_opens_its_neighbors() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("input.zip");
        std::fs::write(&p, b"PK\x03\x04raw").unwrap();
        std::fs::write(dir.path().join("other"), b"unrelated").unwrap();
        let ev = Evidence::open_file_bytes(&p).unwrap();
        assert_eq!(ev.single_file.as_deref(), Some("/input.zip"));
        let fs = &ev.mounts[0].fs;
        assert_eq!(fs.read_dir("/").unwrap().len(), 1);
        assert_eq!(fs.child_kinds("/").unwrap()[0].0, "/input.zip");
        assert_eq!(fs.read_range("/input.zip", None, 4, 3).unwrap(), b"raw");
        assert_eq!(fs.read("/input.zip", None, 7).unwrap(), b"PK\x03\x04raw");
        for bad in ["/other", "/../other", "/input.zip/../other", "other"] {
            assert!(fs.metadata(bad).is_err());
            assert!(fs.read_range(bad, None, 0, 1).is_err());
            assert!(fs.copy_to(bad, None, &mut Vec::new(), None).is_err());
        }
        assert!(Evidence::open_file_bytes(dir.path()).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn a_link_cannot_be_substituted_for_the_selected_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("file");
        let other = dir.path().join("other");
        std::fs::write(&other, b"other").unwrap();
        std::fs::write(&p, b"first").unwrap();
        let ev = Evidence::open_file_bytes(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(other, &p).unwrap();
        assert!(ev.mounts[0].fs.read_range("/file", None, 0, 5).is_err());
        assert!(Evidence::open_file_bytes(&p).is_err());
    }
}
