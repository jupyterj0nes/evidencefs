use super::*;
use crate::fs::{FsKind, Progress, Sink, Stream};
use std::fs;

struct Input {
    fail: bool,
    short: bool,
    entries: Vec<String>,
}
impl Input {
    fn new() -> Self {
        Self {
            fail: false,
            short: false,
            entries: vec!["/item".into()],
        }
    }
}

impl FileSystem for Input {
    fn kind(&self) -> FsKind {
        FsKind::Folder
    }
    fn metadata(&self, path: &str) -> Result<Entry> {
        if path == "/" {
            return Ok(Entry::new("/", EntryKind::Dir));
        }
        let mut entry = Entry::new(path, EntryKind::File);
        entry.size = 5;
        if path == "/small" {
            entry.size = 2;
            entry.streams = vec![Stream {
                name: "extra".into(),
                size: 3,
            }];
        }
        if path == "/ads" {
            entry.streams = vec![Stream {
                name: "extra".into(),
                size: 3,
            }];
        }
        Ok(entry)
    }
    fn read_dir(&self, _: &str) -> Result<Vec<Entry>> {
        self.entries.iter().map(|p| self.metadata(p)).collect()
    }
    fn copy_to(
        &self,
        path: &str,
        stream: Option<&str>,
        sink: Sink<'_>,
        _: Option<Progress<'_>>,
    ) -> Result<u64> {
        let bytes: &[u8] = if self.fail || self.short {
            b"ab"
        } else if stream.is_some() {
            b"ads"
        } else if path == "/small" {
            b"ab"
        } else {
            b"abcde"
        };
        sink.write_all(bytes)
            .map_err(|e| Error::new(code::EXTRACT_WRITE, e.to_string()))?;
        if self.fail {
            Err(Error::new(code::EXTRACT_READ, "injected read failure"))
        } else {
            Ok(bytes.len() as u64)
        }
    }
}

#[test]
fn failed_tree_write_preserves_the_previous_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let dest = dir.join("item");
    fs::write(&dest, b"previous").unwrap();
    let input = Input {
        fail: true,
        ..Input::new()
    };
    let stats = extract_tree(
        &input,
        "/",
        dir,
        &ExtractOptions {
            overwrite: true,
            ..Default::default()
        },
        None,
    );
    assert_eq!(stats.errors, 1);
    assert_eq!(fs::read(dest).unwrap(), b"previous");
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}
#[test]
fn ok_with_short_read_is_not_a_complete_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let dest = dir.join("item");
    fs::write(&dest, b"previous").unwrap();
    let input = Input {
        short: true,
        ..Input::new()
    };
    assert!(extract_file(&input, "/item", None, &dest, true, None).is_err());
    assert_eq!(fs::read(dest).unwrap(), b"previous");
}
#[test]
fn tree_rejects_an_old_copy_even_if_length_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("item"), b"other").unwrap();
    let stats = extract_tree(&Input::new(), "/", dir, &Default::default(), None);
    assert_eq!((stats.files, stats.bytes, stats.errors), (0, 0, 1));
    assert_eq!(fs::read(dir.join("item")).unwrap(), b"other");
}
#[test]
fn stream_and_file_cannot_use_the_same_output_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let input = Input {
        entries: vec!["/ads".into(), "/ads__extra".into()],
        ..Input::new()
    };
    let stats = extract_tree(
        &input,
        "/",
        dir,
        &ExtractOptions {
            overwrite: true,
            ..Default::default()
        },
        None,
    );
    assert!(stats.errors > 0);
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
}
#[test]
fn sanitized_names_never_replace_one_another() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let input = Input {
        entries: vec!["/x:y".into(), "/x_y".into()],
        ..Input::new()
    };
    let stats = extract_tree(
        &input,
        "/",
        dir,
        &ExtractOptions {
            overwrite: true,
            ..Default::default()
        },
        None,
    );
    assert!(stats.errors > 0);
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
}

#[test]
fn tree_limit_applies_to_alternate_streams_too() {
    let dir = tempfile::tempdir().unwrap();
    let input = Input {
        entries: vec!["/small".into()],
        ..Input::new()
    };
    let stats = extract_tree(
        &input,
        "/",
        dir.path(),
        &ExtractOptions {
            max_bytes: 2,
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        (stats.files, stats.bytes, stats.skipped_large, stats.streams),
        (1, 2, 1, 0)
    );
    assert!(!dir.path().join("small__extra").exists());
    assert_eq!(fs::read(dir.path().join("small")).unwrap(), b"ab");
}
#[test]
fn tree_progress_accounts_for_streams_and_verified_copies() {
    let dir = tempfile::tempdir().unwrap();
    let input = Input {
        entries: vec!["/ads".into()],
        ..Input::new()
    };
    for retry in [false, true] {
        let mut steps = Vec::new();
        let stats = extract_tree(
            &input,
            "/",
            dir.path(),
            &Default::default(),
            Some(&mut |_, n, total| steps.push((n, total))),
        );
        assert_eq!(steps.last(), Some(&(8, 8)));
        assert!(steps.windows(2).all(|s| s[1].0 >= s[0].0));
        assert_eq!(stats.verified, if retry { 2 } else { 0 });
        assert_eq!(stats.bytes, if retry { 0 } else { 8 });
    }
}
