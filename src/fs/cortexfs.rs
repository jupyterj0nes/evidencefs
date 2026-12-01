//! The host tree of a Cortex XDR online triage.
//!
//! The zip the console offers after an online triage holds one folder per collector. A
//! collector that brought raw files left them in `<collector>/<collector>_<id>_<id>.zip`,
//! under made-up names, with a `manifest.json` whose `entries[].files[]` say, for each
//! file, its `path` on the host and its `archivedPath` inside that zip. Read as it comes,
//! every collector looks like a host of its own and nothing is where a tool expects it.
//!
//! [`CortexOnlineFs`] is the package seen as the host: every file at the path it had, read
//! in place from its collector's zip, with the modification time the triage's own listing
//! (`bodyfile/bodyfile.csv`: `name`, `mtime` in milliseconds) has for it. The collectors'
//! zips carry no times, so a file the listing does not name has none: better no time than
//! the moment the package was made. A file its manifest does not name is kept under
//! [`LOOSE_DIR`]`/<collector>/`.

use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::path::PathBuf;

use crate::diag;
use crate::error::{Error, Result};
use crate::fs::zipfs::ZipFs;
use crate::fs::{code as fscode, join, normalize, Entry, EntryKind, FileSystem, FsKind, Progress, Sink};
use crate::time::{Timestamp, Timestamps};

pub mod code {
    crate::codes! {
        CORTEX_ONLINE_REBUILT = 585, "a Cortex XDR online triage was rebuilt as the tree of the host: how many files were put back at the path they had, how many are kept under their collector because no manifest names them, how many have no time because the triage's listing does not name them";
        CORTEX_COLLECTOR_UNREADABLE = 586, "the zip of one collector of a Cortex XDR online triage could not be read; its files are missing from the host tree, the others are there";
        CORTEX_NO_MANIFEST = 587, "the zip of one collector has no readable manifest.json: its files cannot be put back at their path on the host and are kept under the collector's name";
        CORTEX_LISTING_READ = 588, "the triage's own listing of the host (bodyfile/bodyfile.csv) was read: the modification times of the files come from it";
    }
}

/// Where the files no manifest names are kept: `/_collectors/<collector>/<name in the zip>`.
pub const LOOSE_DIR: &str = "_collectors";

/// What a collector's zip holds besides files of the host: its own report of the run.
const COLLECTOR_REPORTS: &[&str] = &["manifest.json", "stdout.txt", "stderr.txt", "script_output.txt"];

#[derive(Debug, Clone)]
struct Placed {
    /// Which collector's zip holds it.
    collector: usize,
    /// Its path inside that zip.
    member: String,
    size: u64,
    modified: Option<Timestamp>,
    /// Its manifest named its path on the host.
    by_manifest: bool,
}

/// A Cortex XDR online triage as the tree of the host it was taken from.
pub struct CortexOnlineFs {
    label: String,
    collectors: Vec<(String, ZipFs)>,
    /// Path on the host (normalized) -> where the file is.
    files: BTreeMap<String, Placed>,
    /// Directory -> child names, sorted.
    dirs: BTreeMap<String, Vec<String>>,
}

/// A path as the host had it, as a path of this tree: `/` separators, no drive colon
/// (`C:\Windows` is `/C/Windows`), no `.`, `..` or empty component.
pub fn host_path(path: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.split(['/', '\\']) {
        let comp = comp.trim_end_matches(':');
        if comp.is_empty() || comp == "." || comp == ".." {
            continue;
        }
        parts.push(comp.replace([':', '*', '?', '"', '<', '>', '|'], "_"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

/// The time the listing has for a file. On a usr-merged system `/lib`, `/bin` and `/sbin`
/// are `/usr/lib`, `/usr/bin` and `/usr/sbin`: the listing names a file one way and the
/// collector the other.
fn listed_time(mtimes: &HashMap<String, u64>, path: &str) -> Option<Timestamp> {
    const MERGED: [&str; 4] = ["/lib/", "/lib64/", "/bin/", "/sbin/"];
    let ms = mtimes.get(path).or_else(|| match path.strip_prefix("/usr") {
        Some(short) if MERGED.iter().any(|d| short.starts_with(d)) => mtimes.get(short),
        Some(_) => None,
        None if MERGED.iter().any(|d| path.starts_with(d)) => mtimes.get(&format!("/usr{path}")),
        None => None,
    })?;
    Some(Timestamp::from_unix((*ms / 1000) as i64, ((*ms % 1000) * 1_000_000) as u32))
}

/// The records of a CSV, field by field (quotes, doubled quotes, separators and line ends
/// inside a quoted field), handed to `each` one record at a time: the listing of a host is
/// hundreds of megabytes, and is never held whole.
pub fn csv_records<R: BufRead>(mut reader: R, mut each: impl FnMut(&[String]) -> bool) -> std::io::Result<()> {
    let mut record: Vec<String> = Vec::new();
    let mut field: Vec<u8> = Vec::new();
    let mut quoted = false;
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let mut i = 0;
        while i < line.len() {
            let b = line[i];
            if quoted {
                if b == b'"' {
                    if line.get(i + 1) == Some(&b'"') {
                        field.push(b'"');
                        i += 1;
                    } else {
                        quoted = false;
                    }
                } else {
                    field.push(b);
                }
            } else {
                match b {
                    b'"' if field.is_empty() => quoted = true,
                    b',' => record.push(String::from_utf8_lossy(&std::mem::take(&mut field)).into_owned()),
                    b'\r' | b'\n' => {}
                    _ => field.push(b),
                }
            }
            i += 1;
        }
        if quoted {
            // the field goes on in the next line
            continue;
        }
        record.push(String::from_utf8_lossy(&std::mem::take(&mut field)).into_owned());
        let go_on = record.iter().all(|f| f.is_empty()) || each(&record);
        record.clear();
        if !go_on {
            return Ok(());
        }
    }
    if !record.is_empty() || !field.is_empty() {
        record.push(String::from_utf8_lossy(&field).into_owned());
        each(&record);
    }
    Ok(())
}

/// The modification times of the host's files as the triage's listing gives them
/// (`name`, `mtime` in milliseconds since 1970): path on the host -> milliseconds.
pub fn listing_times<R: BufRead>(reader: R) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let mut columns: Option<(usize, usize)> = None;
    let mut header = true;
    let _ = csv_records(reader, |record| {
        if header {
            header = false;
            columns = record.iter().position(|c| c == "name").zip(record.iter().position(|c| c == "mtime"));
            return columns.is_some();
        }
        if let Some((name, mtime)) = columns {
            if let (Some(n), Some(Ok(ms))) = (record.get(name), record.get(mtime).map(|m| m.trim().parse::<u64>())) {
                if ms > 0 {
                    out.insert(n.clone(), ms);
                }
            }
        }
        true
    });
    out
}

/// `archivedPath` -> `path` on the host, from a collector's `manifest.json`.
fn manifest_paths(text: &str) -> Option<HashMap<String, String>> {
    let json: serde_json::Value = serde_json::from_str(text).ok()?;
    let mut out = HashMap::new();
    for entry in json.get("entries").and_then(|e| e.as_array()).into_iter().flatten() {
        for f in entry.get("files").and_then(|f| f.as_array()).into_iter().flatten() {
            if let (Some(p), Some(a)) = (f.get("path").and_then(|v| v.as_str()), f.get("archivedPath").and_then(|v| v.as_str())) {
                out.insert(normalize(a), p.to_string());
            }
        }
    }
    Some(out)
}

impl CortexOnlineFs {
    /// Builds the host tree from the collectors' zips (`(collector name, zip file)`, each
    /// a copy on disk of `<collector>/<collector>_<id>_<id>.zip`) and the times of the
    /// triage's listing (see [`listing_times`]). A zip that cannot be read is said and
    /// left out; with none readable there is no tree.
    pub fn open(label: &str, collectors: Vec<(String, PathBuf)>, mtimes: &HashMap<String, u64>) -> Result<Self> {
        let mut out = CortexOnlineFs { label: label.to_string(), collectors: Vec::new(), files: BTreeMap::new(), dirs: BTreeMap::new() };
        out.dirs.insert("/".to_string(), Vec::new());
        for (name, path) in collectors {
            let zip = match ZipFs::open(&path) {
                Ok(z) => z,
                Err(e) => {
                    diag::warn(code::CORTEX_COLLECTOR_UNREADABLE, format!("{label}: {name}: {e}"));
                    continue;
                }
            };
            let where_it_was = match zip.read_to_string("/manifest.json", 256 << 20).ok().and_then(|t| manifest_paths(&t)) {
                Some(m) => m,
                None => {
                    diag::warn(code::CORTEX_NO_MANIFEST, format!("{label}: {name}"));
                    HashMap::new()
                }
            };
            let index = out.collectors.len();
            for member in zip.names() {
                if COLLECTOR_REPORTS.contains(&member.as_str()) {
                    continue;
                }
                let member = format!("/{member}");
                let Ok(meta) = zip.metadata(&member) else { continue };
                if !meta.is_file() {
                    continue;
                }
                let named = where_it_was.get(&member);
                let (at, modified) = match named.and_then(|p| host_path(p).map(|h| (p, h))) {
                    Some((as_on_host, at)) => {
                        let modified = listed_time(mtimes, as_on_host);
                        (at, modified)
                    }
                    None => match host_path(&format!("{LOOSE_DIR}/{name}{member}")) {
                        Some(at) => (at, None),
                        None => continue,
                    },
                };
                out.place(at, Placed { collector: index, member, size: meta.size, modified, by_manifest: named.is_some() });
            }
            out.collectors.push((name, zip));
        }
        if out.collectors.is_empty() {
            return Err(Error::recorded(code::CORTEX_COLLECTOR_UNREADABLE, format!("{label}: no collector's zip could be read")));
        }
        for children in out.dirs.values_mut() {
            children.sort();
            children.dedup();
        }
        diag::info(code::CORTEX_ONLINE_REBUILT, format!("{label}: {} file(s) at their path on the host, {} kept under their collector, {} with no time", out.placed(), out.loose(), out.undated().len()));
        Ok(out)
    }

    fn place(&mut self, at: String, file: Placed) {
        // two collectors may bring the same file: the first one is the file
        if self.files.contains_key(&at) || self.dirs.contains_key(&at) {
            return;
        }
        let mut child = at.clone();
        while let Some((parent, name)) = child.rsplit_once('/') {
            let parent = if parent.is_empty() { "/".to_string() } else { parent.to_string() };
            // a file of one collector where another has a folder: the folder stays
            if self.files.contains_key(&parent) {
                return;
            }
            self.dirs.entry(parent.clone()).or_default().push(name.to_string());
            if parent == "/" {
                break;
            }
            child = parent;
        }
        self.files.insert(at, file);
    }

    /// Files put back at the path they had on the host.
    pub fn placed(&self) -> usize {
        self.files.values().filter(|f| f.by_manifest).count()
    }

    /// Files no manifest names, kept under [`LOOSE_DIR`].
    pub fn loose(&self) -> usize {
        self.files.values().filter(|f| !f.by_manifest).count()
    }

    /// The files whose time on the host is not known (the listing does not name them).
    pub fn undated(&self) -> Vec<String> {
        self.files.iter().filter(|(_, f)| f.modified.is_none()).map(|(p, _)| p.clone()).collect()
    }

    /// The collectors whose zips make the tree.
    pub fn collectors(&self) -> Vec<&str> {
        self.collectors.iter().map(|(n, _)| n.as_str()).collect()
    }

    fn lookup(&self, path: &str) -> Option<(String, Option<&Placed>)> {
        let norm = normalize(path);
        if let Some(f) = self.files.get(&norm) {
            return Some((norm, Some(f)));
        }
        if self.dirs.contains_key(&norm) {
            return Some((norm, None));
        }
        let lower = norm.to_lowercase();
        if let Some((k, f)) = self.files.iter().find(|(k, _)| k.to_lowercase() == lower) {
            return Some((k.clone(), Some(f)));
        }
        self.dirs.keys().find(|k| k.to_lowercase() == lower).map(|k| (k.clone(), None))
    }

    fn entry(&self, norm: &str, file: Option<&Placed>) -> Entry {
        let mut e = Entry::new(norm, if file.is_some() { EntryKind::File } else { EntryKind::Dir });
        if let Some(f) = file {
            e.size = f.size;
            e.times = Timestamps { modified: f.modified, ..Default::default() };
        }
        e
    }
}

impl FileSystem for CortexOnlineFs {
    fn kind(&self) -> FsKind {
        FsKind::Zip
    }

    fn label(&self) -> Option<String> {
        Some(self.label.clone())
    }

    fn size(&self) -> Option<u64> {
        Some(self.files.values().map(|f| f.size).sum())
    }

    fn metadata(&self, path: &str) -> Result<Entry> {
        let (norm, file) = self.lookup(path).ok_or_else(|| Error::new(fscode::FS_NOT_FOUND, path.to_string()))?;
        Ok(self.entry(&norm, file))
    }

    fn read_dir(&self, path: &str) -> Result<Vec<Entry>> {
        let (norm, file) = self.lookup(path).ok_or_else(|| Error::new(fscode::FS_NOT_FOUND, path.to_string()))?;
        if file.is_some() {
            return Err(Error::new(fscode::FS_NOT_A_DIR, path.to_string()));
        }
        Ok(self.dirs.get(&norm).into_iter().flatten().map(|name| {
            let child = join(&norm, name);
            self.entry(&child, self.files.get(&child))
        }).collect())
    }

    fn copy_to(&self, path: &str, stream: Option<&str>, sink: Sink<'_>, progress: Option<Progress<'_>>) -> Result<u64> {
        if stream.is_some_and(|s| !s.is_empty()) {
            return Err(Error::new(fscode::FS_STREAM_NOT_FOUND, path.to_string()));
        }
        let (_, file) = self.lookup(path).ok_or_else(|| Error::new(fscode::FS_NOT_FOUND, path.to_string()))?;
        let Some(file) = file else { return Err(Error::new(fscode::FS_NOT_A_FILE, path.to_string())) };
        self.collectors[file.collector].1.copy_to(&file.member, None, sink, progress)
    }
}

impl std::fmt::Debug for CortexOnlineFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CortexOnlineFs({}: {} collector(s), {} file(s))", self.label, self.collectors.len(), self.files.len())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    pub const ID: &str = "0123456789abcdef0123456789abcdef";

    /// A collector's zip: its manifest and its files under made-up names.
    pub fn collector_zip(dir: &std::path::Path, name: &str, files: &[(&str, &str, &[u8])], with_manifest: bool) -> PathBuf {
        let path = dir.join(format!("{name}_{ID}_{ID}.zip"));
        let mut w = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        if with_manifest {
            let listed: Vec<String> = files.iter().filter(|(host, _, _)| !host.is_empty()).map(|(host, archived, _)| format!("{{\"path\":{},\"archivedPath\":{}}}", serde_json::to_string(host).unwrap(), serde_json::to_string(archived).unwrap())).collect();
            w.start_file("manifest.json", opts).unwrap();
            w.write_all(format!("{{\"entries\":[{{\"files\":[{}]}}]}}", listed.join(",")).as_bytes()).unwrap();
        }
        w.start_file("stdout.txt", opts).unwrap();
        w.write_all(b"collected").unwrap();
        for (_, archived, data) in files {
            w.start_file(*archived, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
        path
    }

    #[test]
    fn csv_fields_with_quotes_commas_and_line_ends() {
        let text = "name,mtime,note\r\n/etc/crontab,1761460000123,plain\n\"/tmp/a,b\",5,\"says \"\"hi\"\"\"\n\"/tmp/two\nlines\",7,x\n\n/last,9,";
        let mut rows: Vec<Vec<String>> = Vec::new();
        csv_records(text.as_bytes(), |r| {
            rows.push(r.to_vec());
            true
        })
        .unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[1], vec!["/etc/crontab", "1761460000123", "plain"]);
        assert_eq!(rows[2], vec!["/tmp/a,b", "5", "says \"hi\""]);
        assert_eq!(rows[3], vec!["/tmp/two\nlines", "7", "x"]);
        assert_eq!(rows[4], vec!["/last", "9", ""]);
        let times = listing_times(text.as_bytes());
        assert_eq!(times.get("/etc/crontab"), Some(&1761460000123));
        assert_eq!(times.get("/tmp/a,b"), Some(&5));
        assert_eq!(times.len(), 5 - 1);
        // a listing with no such columns gives no times
        assert!(listing_times("path,size\n/x,1\n".as_bytes()).is_empty());
    }

    #[test]
    fn host_paths() {
        assert_eq!(host_path("/etc/cron.d/x").as_deref(), Some("/etc/cron.d/x"));
        assert_eq!(host_path("C:\\Windows\\System32\\config\\SOFTWARE").as_deref(), Some("/C/Windows/System32/config/SOFTWARE"));
        assert_eq!(host_path("/etc/../../x").as_deref(), Some("/etc/x"));
        assert_eq!(host_path("\\\\server\\share\\f").as_deref(), Some("/server/share/f"));
        assert_eq!(host_path("/"), None);
        assert_eq!(host_path(".."), None);
    }

    /// The package as the host: files at their path, with the listing's times; what the
    /// listing does not name has no time; what no manifest names stays under its collector.
    #[test]
    fn a_triage_is_read_as_the_tree_of_the_host() {
        crate::diag::set_quiet(true);
        let dir = crate::archive::TempDir::new(None, "cortexfs").unwrap();
        let cron = collector_zip(dir.path(), "cron_files", &[("/etc/cron.d/backup", "f0001", b"* * * * * root /tmp/x\n"), ("/var/spool/cron/crontabs/root", "f0002", b"@reboot /tmp/y\n"), ("", "stray.txt", b"not in the manifest")], true);
        let libs = collector_zip(dir.path(), "preload", &[("/lib/x86_64-linux-gnu/libevil.so", "a/b/f1", b"\x7fELF"), ("/etc/cron.d/backup", "dup", b"another collector's copy")], true);
        let bare = collector_zip(dir.path(), "auth_logs", &[("/var/log/auth.log", "auth.log", b"sshd")], false);
        let mut mtimes = HashMap::new();
        mtimes.insert("/etc/cron.d/backup".to_string(), 1_761_460_000_123u64);
        // usr-merge: the listing names the library under /usr
        mtimes.insert("/usr/lib/x86_64-linux-gnu/libevil.so".to_string(), 1_700_000_000_000u64);
        let _ = crate::diag::drain();
        let fs = CortexOnlineFs::open("triage.zip", vec![("cron_files".into(), cron), ("preload".into(), libs), ("auth_logs".into(), bare), ("gone".into(), dir.path().join("missing.zip"))], &mtimes).unwrap();
        assert!(crate::diag::has(code::CORTEX_ONLINE_REBUILT));
        assert!(crate::diag::has(code::CORTEX_NO_MANIFEST), "auth_logs has no manifest");
        assert!(crate::diag::has(code::CORTEX_COLLECTOR_UNREADABLE), "the missing zip is said");
        assert_eq!(fs.collectors(), vec!["cron_files", "preload", "auth_logs"]);
        assert_eq!((fs.placed(), fs.loose()), (3, 2));

        assert_eq!(fs.read("/etc/cron.d/backup", None, 1 << 20).unwrap(), b"* * * * * root /tmp/x\n", "the first collector's copy is the file");
        let meta = fs.metadata("/etc/cron.d/backup").unwrap();
        assert_eq!(meta.times.modified, Some(Timestamp::from_unix(1_761_460_000, 123_000_000)));
        assert_eq!(fs.metadata("/lib/x86_64-linux-gnu/libevil.so").unwrap().times.modified, Some(Timestamp::from_unix(1_700_000_000, 0)));
        assert_eq!(fs.metadata("/var/spool/cron/crontabs/root").unwrap().times.modified, None, "not in the listing: no time");
        assert_eq!(fs.undated(), vec!["/_collectors/auth_logs/auth.log", "/_collectors/cron_files/stray.txt", "/var/spool/cron/crontabs/root"]);

        // the tree
        let names = |p: &str| fs.read_dir(p).unwrap().into_iter().map(|e| e.name).collect::<Vec<_>>();
        assert_eq!(names("/"), vec!["_collectors", "etc", "lib", "var"]);
        assert_eq!(names("/etc/cron.d"), vec!["backup"]);
        assert_eq!(names("/_collectors"), vec!["auth_logs", "cron_files"]);
        assert_eq!(fs.read("/_collectors/auth_logs/auth.log", None, 1 << 20).unwrap(), b"sshd");
        assert!(fs.metadata("/etc").unwrap().is_dir());
        assert!(fs.metadata("/ETC/CRON.D/BACKUP").unwrap().is_file(), "any case finds it");
        // the collector's own report is not a file of the host
        assert!(!fs.exists("/stdout.txt") && !fs.exists("/_collectors/cron_files/stdout.txt") && !fs.exists("/manifest.json"));
        assert_eq!(fs.read_dir("/etc/cron.d/backup").unwrap_err().code, fscode::FS_NOT_A_DIR);
        assert_eq!(fs.read("/etc", None, 10).unwrap_err().code, fscode::FS_NOT_A_FILE);
        assert_eq!(fs.metadata("/nope").unwrap_err().code, fscode::FS_NOT_FOUND);

        // no collector readable: no tree
        assert!(CortexOnlineFs::open("x", vec![("gone".into(), dir.path().join("missing.zip"))], &mtimes).is_err());
        let _ = crate::diag::drain();
    }
}
