//! Copying files out of the evidence onto the host disk, with the original times, names
//! made safe for the host, and progress.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::diag;
use crate::error::{Error, Result};
use crate::fs::{walk, Entry, EntryKind, FileSystem, WalkOptions, WalkStep};
use crate::time::Timestamps;

pub mod code {
    crate::codes! {
        EXTRACT_DEST_CREATE = 650, "the destination folder could not be created; check the path, permissions and free space";
        EXTRACT_WRITE = 651, "writing the copy failed; the disk is full, the path is too long, or the file is locked";
        EXTRACT_READ = 652, "reading the source failed part-way; the copy is incomplete and was removed";
        EXTRACT_TIMES = 653, "the original times could not be set on the copy; the content is intact, the file carries the host's times";
        EXTRACT_NAME_CHANGED = 654, "the original name has characters or a form the host file system refuses; the copy carries a sanitised name (the original is in the manifest)";
        EXTRACT_SKIPPED_LARGE = 655, "a file above the size limit was not copied; raise max_bytes or copy it alone";
        EXTRACT_DONE = 656, "an extraction finished: files, bytes, errors";
        EXTRACT_STREAM = 657, "an alternate data stream was written as its own file, named `<file>__<stream>`";
        EXTRACT_LINK_SKIPPED = 658, "a symbolic link or reparse point was not copied; its target is noted";
        EXTRACT_LONG_PATH = 659, "a destination path is longer than 240 characters; the Windows long-path prefix was used";
        EXTRACT_EXISTS = 660, "an existing copy was verified against the source and kept";
        EXTRACT_DIFFERENT = 661, "the destination differs from the evidence and was left untouched. Choose another directory or explicitly replace it";
        EXTRACT_INCOMPLETE = 662, "the number of bytes read or written differs from the expected size. The previous output was preserved";
        EXTRACT_CONFLICT = 663, "several entries would share an output path. Extract them separately";
        EXTRACT_COMMIT = 664, "the completed copy could not be published. Check permissions, file locks and free space";
        EXTRACT_PARTIAL = 665, "the directory walk was incomplete due to a read error or a configured limit";
        EXTRACT_TARGET = 666, "the destination is not a regular file or is read-only. Choose a different path";
    }
}

/// Characters Windows refuses in names.
const BAD_CHARS: [char; 9] = ['<', '>', ':', '"', '|', '?', '*', '/', '\\'];
const RESERVED: [&str; 22] = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"];

/// A name the host accepts: bad characters and controls become `_`, trailing dots and
/// spaces go, reserved device names get a prefix.
pub fn safe_name(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if BAD_CHARS.contains(&c) || (c as u32) < 32 { '_' } else { c }).collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s = "_".to_string();
    }
    let stem = s.split('.').next().unwrap_or("").to_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        s = format!("_{s}");
    }
    s
}

/// Adds the Windows long-path prefix when needed.
pub fn long_path(p: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if s.len() > 240 && !s.starts_with("\\\\?\\") {
            if let Ok(abs) = std::path::absolute(p) {
                diag::info(code::EXTRACT_LONG_PATH, abs.display().to_string());
                let path = abs.to_string_lossy();
                return if let Some(share) = path.strip_prefix(r"\\") {
                    PathBuf::from(format!(r"\\?\UNC\{share}"))
                } else {
                    PathBuf::from(format!(r"\\?\{path}"))
                };
            }
        }
    }
    p.to_path_buf()
}

/// Sets the copy's times from the entry's.
pub fn set_times(dest: &Path, times: &Timestamps) {
    let mut opts = File::options();
    opts.write(true);
    #[cfg(windows)]
    {
        // FILE_FLAG_BACKUP_SEMANTICS: directories open for a handle too.
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0200_0000);
    }
    let Ok(f) = opts.open(dest) else {
        diag::info(code::EXTRACT_TIMES, dest.display().to_string());
        return;
    };
    let mut ft = std::fs::FileTimes::new();
    let mut any = false;
    if let Some(m) = times.modified.and_then(|t| t.to_system_time()) {
        ft = ft.set_modified(m);
        any = true;
    }
    if let Some(a) = times.accessed.and_then(|t| t.to_system_time()) {
        ft = ft.set_accessed(a);
        any = true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTimesExt;
        if let Some(c) = times.created.and_then(|t| t.to_system_time()) {
            ft = ft.set_created(c);
            any = true;
        }
    }
    if any {
        if let Err(e) = f.set_times(ft) {
            diag::info(code::EXTRACT_TIMES, format!("{}: {e}", dest.display()));
        }
    }
}

/// Copies one file (or one of its streams) to `dest`, creating parent folders. Returns
/// the bytes written. An existing destination is left alone unless `overwrite`.
pub fn extract_file(fs: &dyn FileSystem, path: &str, stream: Option<&str>, dest: &Path, overwrite: bool, progress: Option<&mut dyn FnMut(u64, u64)>) -> Result<u64> {
    let meta = fs.metadata(path)?;
    if meta.kind == EntryKind::Symlink {
        diag::info(code::EXTRACT_LINK_SKIPPED, format!("{path} -> {}", meta.link_target.as_deref().unwrap_or("?")));
        return Err(Error::new(crate::fs::code::FS_SYMLINK_NOT_FOLLOWED, path.to_string()));
    }
    if meta.kind != EntryKind::File {
        return Err(Error::new(crate::fs::code::FS_NOT_A_FILE, path.to_string()));
    }
    let expected = match stream {
        None => meta.size,
        Some(name) => meta.streams.iter().find(|s| s.name == name)
            .or_else(|| meta.streams.iter().find(|s| s.name.eq_ignore_ascii_case(name)))
            .ok_or_else(|| Error::recorded(crate::fs::code::FS_NOT_FOUND, format!("{path}:{name}")))?.size,
    };
    let n = checked_copy(dest, expected, overwrite, Some(&meta.times), |w| fs.copy_to(path, stream, w, progress))?;
    if let Some(s) = stream {
        diag::info(code::EXTRACT_STREAM, format!("{path}:{s} -> {}", dest.display()));
    }
    Ok(n)
}

/// Publish one complete copy. With overwrite off, EF660 is returned only when
/// the existing bytes match the source. A conflicting file is always an error.
pub fn checked_copy(
    dest: &Path,
    expected: u64,
    overwrite: bool,
    times: Option<&Timestamps>,
    copy: impl FnOnce(&mut dyn std::io::Write) -> Result<u64>,
) -> Result<u64> {
    use sha2::{Digest, Sha256};
    use std::io::{self, Write};
    let path = long_path(dest);
    let fail = |e: io::Error| Error::recorded(code::EXTRACT_WRITE, format!("{}: {e}", dest.display()));
    let differs = || Error::recorded(code::EXTRACT_DIFFERENT, dest.display().to_string());
    let short = |n: u64| Error::recorded(code::EXTRACT_INCOMPLETE, format!("{}: expected {expected} bytes, got {n}", dest.display()));
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if !meta.is_file() || (overwrite && meta.permissions().readonly()) => {
            return Err(Error::recorded(code::EXTRACT_TARGET, dest.display().to_string()));
        }
        Ok(meta) if !overwrite => {
            if meta.len() != expected { return Err(differs()); }
            let mut source = Sha256::new();
            let n = copy(&mut source)?;
            if n != expected { return Err(short(n)); }
            let mut current = Sha256::new();
            let read = io::copy(&mut File::open(&path).map_err(fail)?, &mut current).map_err(fail)?;
            if read != expected || source.finalize() != current.finalize() { return Err(differs()); }
            diag::info(code::EXTRACT_EXISTS, dest.display().to_string());
            return Err(Error::new(code::EXTRACT_EXISTS, dest.display().to_string()));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(fail(e)),
        _ => {}
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| Error::recorded(code::EXTRACT_DEST_CREATE, format!("{}: {e}", dir.display())))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(fail)?;
    let n = {
        let mut writer = io::BufWriter::with_capacity(128 << 10, tmp.as_file_mut());
        let n = copy(&mut writer).inspect_err(|err| {
            // The streaming callback also reports failures of the destination writer.
            if err.code != code::EXTRACT_WRITE {
                diag::warn(code::EXTRACT_READ, format!("{}: {err}", dest.display()));
            }
        })?;
        writer.flush().map_err(fail)?;
        n
    };
    if n != expected { return Err(short(n)); }
    let written = tmp.as_file().metadata().map_err(fail)?.len();
    if written != expected { return Err(short(written)); }
    if let Some(t) = times { set_times(tmp.path(), t); }
    tmp.as_file().sync_all().map_err(fail)?;
    let result = if overwrite { tmp.persist(&path) } else { tmp.persist_noclobber(&path) };
    result.map_err(|e| Error::recorded(code::EXTRACT_COMMIT, format!("{}: {}", dest.display(), e.error)))?;
    Ok(n)
}

fn stream_path(file: &Path, name: &str) -> PathBuf {
    file.with_file_name(format!("{}__{}",file.file_name().unwrap_or_default().to_string_lossy(),safe_name(name)))
}

fn unique_outputs(entries: &[Entry], root: &str, dest: &Path, streams: bool) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut insert = |path: PathBuf| {
        let key = if cfg!(any(windows, target_os = "macos")) { path.to_string_lossy().to_lowercase() }
                  else { path.to_string_lossy().into_owned() };
        if !seen.insert(key) {
            diag::error(code::EXTRACT_CONFLICT,path.display().to_string());
            return false;
        }
        true
    };
    for e in entries.iter().filter(|e| e.is_dir() || e.is_file()) {
        let (file, _) = host_path_for(dest, root, &e.path);
        if streams && e.streams.iter().any(|s| !insert(stream_path(&file,&s.name))) { return false; }
        if !insert(file) { return false; }
    }
    true
}

/// Limits of a tree extraction.
#[derive(Clone, Debug)]
pub struct ExtractOptions {
    pub walk: WalkOptions,
    /// Skip files above this size, including their streams. Apply the same limit to each stream of an eligible file (default 4 GB).
    pub max_bytes: u64,
    /// Also write alternate data streams as `<name>__<stream>`.
    pub streams: bool,
    pub overwrite: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        ExtractOptions { walk: WalkOptions::default(), max_bytes: 4 << 30, streams: true, overwrite: false }
    }
}

/// Progress of a tree extraction: the entry being copied, bytes done, bytes expected.
pub type TreeProgress<'a> = &'a mut dyn FnMut(&Entry, u64, u64);

/// What a tree extraction did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
    pub streams: usize,
    /// Identical files and streams already present. No bytes written for these.
    pub verified: usize,
    pub skipped_large: usize,
    pub skipped_links: usize,
    pub errors: usize,
    /// (evidence path, host path) for names that had to change.
    pub renamed: Vec<(String, PathBuf)>,
}

/// The host path for an evidence path under `dest`, every component made safe.
pub fn host_path_for(dest: &Path, root: &str, entry_path: &str) -> (PathBuf, bool) {
    let rel = entry_path.strip_prefix(root.trim_end_matches('/')).unwrap_or(entry_path);
    let mut p = dest.to_path_buf();
    let mut changed = false;
    for c in rel.split('/').filter(|c| !c.is_empty()) {
        let safe = safe_name(c);
        if safe != c {
            changed = true;
        }
        p.push(safe);
    }
    (p, changed)
}

/// Copies the tree under `root` into `dest`, folder by folder, with times.
pub fn extract_tree(fs: &dyn FileSystem, root: &str, dest: &Path, opts: &ExtractOptions, mut progress: Option<TreeProgress<'_>>) -> ExtractStats {
    let mut stats = ExtractStats::default();
    if let Err(e) = std::fs::create_dir_all(long_path(dest)) {
        diag::error(code::EXTRACT_DEST_CREATE, format!("{}: {e}", dest.display()));
        stats.errors += 1;
        return stats;
    }
    let root_norm = crate::fs::normalize_for(fs.kind(), root);
    let mut entries: Vec<Entry> = Vec::new();
    let walked = walk(fs, &root_norm, &opts.walk, &mut |e| {
        entries.push(e.clone());
        WalkStep::Continue
    });
    if walked.errors != 0 || walked.truncated {
        diag::warn(code::EXTRACT_PARTIAL,format!("{} unreadable, truncated={}", walked.errors,walked.truncated));
        stats.errors += walked.errors + usize::from(walked.truncated);
    }
    if !unique_outputs(&entries, &root_norm, dest, opts.streams) {
        stats.errors += 1;
        return stats;
    }
    let total = entries.iter().filter(|e| e.is_file() && e.size <= opts.max_bytes).fold(0u64, |sum, e| {
        let sum = sum.saturating_add(e.size);
        if !opts.streams { return sum; }
        e.streams.iter().filter(|s| s.size <= opts.max_bytes).fold(sum, |sum, s| sum.saturating_add(s.size))
    });
    let mut done_bytes = 0u64;
    for e in &entries {
        let (host, changed) = host_path_for(dest, &root_norm, &e.path);
        if changed {
            diag::info(code::EXTRACT_NAME_CHANGED, format!("{} -> {}", e.path, host.display()));
            stats.renamed.push((e.path.clone(), host.clone()));
        }
        match e.kind {
            EntryKind::Dir => {
                if let Err(err) = std::fs::create_dir_all(long_path(&host)) {
                    diag::warn(code::EXTRACT_DEST_CREATE, format!("{}: {err}", host.display()));
                    stats.errors += 1;
                } else {
                    stats.dirs += 1;
                }
            }
            EntryKind::Symlink => {
                diag::info(code::EXTRACT_LINK_SKIPPED, format!("{} -> {}", e.path, e.link_target.as_deref().unwrap_or("?")));
                stats.skipped_links += 1;
            }
            EntryKind::Other => {}
            EntryKind::File => {
                let streams = e.streams.iter().filter(|_| opts.streams).map(|s| (Some(s.name.as_str()), s.size));
                for (stream, size) in std::iter::once((None, e.size)).chain(streams) {
                    if size > opts.max_bytes {
                        let suffix = stream.map(|name| format!(":{name}")).unwrap_or_default();
                        diag::warn(code::EXTRACT_SKIPPED_LARGE, format!("{}{suffix}: {size} bytes", e.path));
                        stats.skipped_large += 1;
                        if stream.is_none() { break; }
                        continue;
                    }
                    let stream_host = stream.map(|name| stream_path(&host, name));
                    let target = stream_host.as_deref().unwrap_or(&host);
                    let base = done_bytes;
                    let mut reported = None;
                    let mut cb = |d: u64, _t: u64| {
                        reported = Some(d);
                        if let Some(p) = progress.as_deref_mut() {
                            p(e, base.saturating_add(d.min(size)), total);
                        }
                    };
                    match extract_file(fs, &e.path, stream, target, opts.overwrite, Some(&mut cb)) {
                        Ok(n) => {
                            if stream.is_some() { stats.streams += 1; } else { stats.files += 1; }
                            stats.bytes = stats.bytes.saturating_add(n);
                        }
                        Err(err) if err.code == code::EXTRACT_EXISTS => stats.verified += 1,
                        Err(_) => stats.errors += 1,
                    }
                    done_bytes = done_bytes.saturating_add(size);
                    if reported != Some(size) {
                        if let Some(p) = progress.as_deref_mut() {
                            p(e, done_bytes, total);
                        }
                    }
                }
            }
        }
    }
    // Directory times last, so writing children did not move them.
    for e in entries.iter().filter(|e| e.is_dir()) {
        let (host, _) = host_path_for(dest, &root_norm, &e.path);
        set_times(&long_path(&host), &e.times);
    }
    diag::info(code::EXTRACT_DONE, format!("{root_norm} -> {}: {} files, {} dirs, {} streams, {} bytes, {} verified, {} over limit, {} errors", dest.display(), stats.files, stats.dirs, stats.streams, stats.bytes, stats.verified, stats.skipped_large, stats.errors));
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::folder::FolderFs;

    #[test]
    fn write_failure_does_not_report_damaged_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("copy");
        diag::drain();
        let err = checked_copy(&dest, 10, false, None, |_| {
            Err(Error::recorded(code::EXTRACT_WRITE, "out of space"))
        }).unwrap_err();
        assert_eq!(err.code, code::EXTRACT_WRITE);
        assert!(diag::has(code::EXTRACT_WRITE));
        assert!(!diag::has(code::EXTRACT_READ));
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn safe_names() {
        assert_eq!(safe_name("normal.txt"), "normal.txt");
        assert_eq!(safe_name("a:b|c?d*e<f>g\"h"), "a_b_c_d_e_f_g_h");
        assert_eq!(safe_name("trailing. "), "trailing");
        assert_eq!(safe_name("..."), "_");
        assert_eq!(safe_name("CON"), "_CON");
        assert_eq!(safe_name("com1.txt"), "_com1.txt");
        assert_eq!(safe_name("console"), "console");
        assert_eq!(safe_name("tab\there"), "tab_here");
        assert_eq!(safe_name("$MFT"), "$MFT");
    }

    #[test]
    fn host_paths() {
        let (p, changed) = host_path_for(Path::new("out"), "/", "/Windows/System32/config/SYSTEM");
        assert_eq!(p, Path::new("out").join("Windows").join("System32").join("config").join("SYSTEM"));
        assert!(!changed);
        let (p, changed) = host_path_for(Path::new("out"), "/Users/bob", "/Users/bob/Desktop/a:b.txt");
        assert_eq!(p, Path::new("out").join("Desktop").join("a_b.txt"));
        assert!(changed);
        assert_eq!(long_path(Path::new("short")), PathBuf::from("short"));
    }

    #[test]
    fn extracts_a_tree_with_times_and_progress() {
        crate::diag::set_quiet(true);
        crate::diag::drain();
        let src = crate::fs::folder::tests::tree("extract-src");
        let fs = FolderFs::open(&src).unwrap();
        let dest = std::env::temp_dir().join(format!("evidencefs-extract-dest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dest);
        let mut last = (0u64, 0u64);
        let stats = extract_tree(&fs, "/", &dest, &ExtractOptions::default(), Some(&mut |_, d, t| last = (d, t)));
        assert_eq!(stats.files, 3);
        assert_eq!(stats.dirs, 3);
        assert_eq!(stats.bytes, 5 + 3000 + 7);
        assert_eq!(stats.errors, 0);
        assert_eq!(last, (3012, 3012));
        assert_eq!(std::fs::read(dest.join("sub").join("deep").join("c.txt")).unwrap(), b"charlie");
        assert!(dest.join("empty").is_dir());
        let src_m = std::fs::metadata(src.join("a.txt")).unwrap().modified().unwrap();
        let dst_m = std::fs::metadata(dest.join("a.txt")).unwrap().modified().unwrap();
        let diff = src_m.duration_since(dst_m).or_else(|e| Ok::<_, ()>(e.duration())).unwrap();
        assert!(diff.as_secs() < 2, "modified time kept ({diff:?})");
        assert!(crate::diag::has(code::EXTRACT_DONE));
        // A second run without overwrite leaves files and reports nothing new.
        crate::diag::drain();
        let stats2 = extract_tree(&fs, "/", &dest, &ExtractOptions::default(), None);
        assert_eq!(stats2.files, 0);
        assert_eq!(stats2.errors, 0);
        assert!(crate::diag::has(code::EXTRACT_EXISTS));
        // With overwrite the files are written again.
        let stats3 = extract_tree(&fs, "/", &dest, &ExtractOptions { overwrite: true, ..Default::default() }, None);
        assert_eq!(stats3.files, 3);
        // Size limit.
        crate::diag::drain();
        let dest2 = dest.with_file_name("evidencefs-extract-dest2");
        let _ = std::fs::remove_dir_all(&dest2);
        let stats4 = extract_tree(&fs, "/", &dest2, &ExtractOptions { max_bytes: 100, ..Default::default() }, None);
        assert_eq!(stats4.skipped_large, 1);
        assert_eq!(stats4.files, 2);
        assert!(crate::diag::has(code::EXTRACT_SKIPPED_LARGE));
        // A subtree, a single file, and the refusals.
        let one = dest2.join("single.bin");
        assert_eq!(extract_file(&fs, "/sub/b.bin", None, &one, false, None).unwrap(), 3000);
        assert_eq!(extract_file(&fs, "/sub/b.bin", None, &one, false, None).unwrap_err().code, code::EXTRACT_EXISTS);
        assert_eq!(extract_file(&fs, "/sub", None, &dest2.join("x"), false, None).unwrap_err().code, crate::fs::code::FS_NOT_A_FILE);
        assert_eq!(extract_file(&fs, "/nope", None, &dest2.join("x"), false, None).unwrap_err().code, crate::fs::code::FS_NOT_FOUND);
        let stats5 = extract_tree(&fs, "/sub", &dest2.join("subonly"), &ExtractOptions::default(), None);
        assert_eq!(stats5.files, 2);
        assert!(dest2.join("subonly").join("deep").join("c.txt").exists());
        std::fs::remove_dir_all(&src).ok();
        std::fs::remove_dir_all(&dest).ok();
        std::fs::remove_dir_all(&dest2).ok();
        crate::diag::drain();
    }
}

#[cfg(test)]
mod recovery_tests;
