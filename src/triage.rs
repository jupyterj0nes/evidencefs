//! Triage packages: what collector made them (KAPE, Velociraptor, CyLR, UAC, Cortex XDR),
//! the host name their file name carries, and where the operating system roots are inside
//! them (`C/Windows/...`, `uploads/auto/C%3A/Windows/...`, `[root]/etc/...`).

use std::path::Path;

use crate::diag;
use crate::fs::{join, EntryKind, FileSystem};

pub mod code {
    crate::codes! {
        TRIAGE_DETECTED = 700, "the evidence is a triage package of a known collector; its layout is used to find the operating system roots";
        TRIAGE_HOSTNAME = 701, "the host name was taken from the package name (collectors put it there)";
        TRIAGE_UNKNOWN = 702, "the evidence is a folder or archive of files whose collector is not recognised; the operating system roots are searched by name";
        TRIAGE_WINDOWS_ROOT = 703, "a Windows root (a folder holding Windows/System32/config) was found at this path inside the evidence";
        TRIAGE_LINUX_ROOT = 704, "a Linux root (a folder holding etc/ with passwd or hostname) was found at this path inside the evidence";
        TRIAGE_NO_ROOT = 705, "no Windows or Linux root was found in the first levels of the evidence; files are read where they are, by name";
        TRIAGE_VELOCIRAPTOR_ENCODED = 706, "a Velociraptor folder encodes the drive letter as C%3A; it was decoded";
        TRIAGE_LINUX_HOSTNAME = 707, "the host name was read from etc/hostname inside the evidence";
    }
}

/// The collectors recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriageType {
    Kape,
    Velociraptor,
    CortexXdr,
    /// The zip the Cortex XDR console offers after an online triage: one folder per
    /// collector, raw files under made-up names with a manifest of where each was. It is
    /// read as the tree of the host ([`crate::fs::cortexfs`]).
    CortexXdrOnline,
    CyLr,
    Uac,
    Generic,
}

impl TriageType {
    /// Short label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Kape => "KAPE",
            Self::Velociraptor => "Velociraptor",
            Self::CortexXdr => "Cortex XDR",
            Self::CortexXdrOnline => "Cortex XDR online triage",
            Self::CyLr => "CyLR",
            Self::Uac => "UAC",
            Self::Generic => "generic triage",
        }
    }
}

/// What was learnt about a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageInfo {
    pub kind: TriageType,
    pub hostname: Option<String>,
}

/// `<LETTER>_<YYYYMMDD>-<HHMMSS>_<user>` or `Extracted_...`: Velociraptor's file names.
fn is_velociraptor_filename(stem: &str) -> bool {
    let without_prefix = stem.strip_prefix("Extracted_").unwrap_or(stem);
    let bytes = without_prefix.as_bytes();
    if bytes.len() < 19 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b'_' {
        return false;
    }
    if !bytes[2..10].iter().all(|b| b.is_ascii_digit()) || bytes[10] != b'-' {
        return false;
    }
    if !bytes[11..17].iter().all(|b| b.is_ascii_digit()) || bytes[17] != b'_' {
        return false;
    }
    bytes.len() > 18
}

fn is_velociraptor_path(path: &str) -> bool {
    path.replace('\\', "/").to_lowercase().contains("/velociraptor/")
}

fn norm(n: &str) -> String {
    n.replace('\\', "/").trim_start_matches("./").trim_start_matches('/').to_string()
}

/// Tables the Cortex XDR online triage writes as `<name>/<file>.csv`. They are what tells
/// one of its packages from any other zip of folders when it brought no raw files along.
const CORTEX_ONLINE_TABLES: &[&str] = &[
    "process_listing", "netstat", "bodyfile", "lsof", "uname", "mount", "env", "systemctl", "systemd", "history", "auditd", "sudo_log", "syslog", "lastb", "known_hosts", "authorized_keys", "modinfo", "ufw", "etc", "config",
];

/// `<collector>/<collector>_<32 hex>_<32 hex>.zip`: the raw files one collector of the
/// Cortex XDR online triage brought, with their manifest. `Some(collector)` when it is.
pub fn cortex_online_collector(entry: &str) -> Option<&str> {
    let entry = entry.trim_start_matches("./").trim_start_matches(['/', '\\']);
    let mut parts = entry.split(['/', '\\']);
    let (Some(dir), Some(file), None) = (parts.next(), parts.next(), parts.next()) else { return None };
    let rest = file.strip_suffix(".zip").and_then(|f| f.strip_prefix(dir))?;
    let ids: Vec<&str> = rest.split('_').collect();
    // "", <investigation id>, <collection id>
    (ids.len() == 3 && ids[0].is_empty() && ids[1..].iter().all(|i| i.len() == 32 && i.bytes().all(|b| b.is_ascii_hexdigit()))).then_some(dir)
}

/// The package Cortex XDR offers for download after an online triage: one folder per
/// collector at the top, holding either a table (`.csv`) or the collector's raw files in a
/// zip named after it. Two collectors' zips, one with two tables, or five tables tell it.
pub fn is_cortex_online_layout(entries: &[String]) -> bool {
    cortex_online_members(entries)
}

/// Folder discovery can stop as soon as the layout is conclusive.
pub(crate) fn cortex_online_members(entries: impl IntoIterator<Item = impl AsRef<str>>) -> bool {
    let (mut collectors, mut tables) = (0, 0);
    for name in entries {
        let path = name.as_ref();
        if path.ends_with(".zip") && cortex_online_collector(path).is_some() {
            collectors += 1;
        } else if path.ends_with(".csv") {
            let n = norm(path);
            let mut parts = n.split('/');
            if matches!((parts.next(), parts.next(), parts.next()), (Some(dir), Some(_), None) if CORTEX_ONLINE_TABLES.contains(&dir)) {
                tables += 1;
            }
        }
        if collectors >= 2 || (collectors >= 1 && tables >= 2) || tables >= 5 {
            return true;
        }
    }
    false
}

/// Detects the collector from the package's path and its member names (top levels are
/// enough).
pub fn detect(archive_path: &str, entries: &[String]) -> Option<TriageType> {
    let normed: Vec<String> = entries.iter().map(|e| norm(e)).collect();
    let lower: Vec<String> = normed.iter().map(|e| e.to_lowercase()).collect();
    // 1. UAC.
    let has_uac_log = normed.iter().any(|n| n == "uac.log" || n.ends_with("/uac.log"));
    let has_uac_layout = normed.iter().any(|n| n.starts_with("[root]/") || n.contains("/[root]/") || n.starts_with("live_response/") || n == "[root]" || n == "live_response");
    if has_uac_log && has_uac_layout {
        return Some(TriageType::Uac);
    }
    let stem = Path::new(archive_path).file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem.starts_with("uac-") {
        return Some(TriageType::Uac);
    }
    // 2. Cortex XDR.
    if lower.iter().any(|n| n == "output/manifest.json") && lower.iter().any(|n| n == "output/cortex-xdr-payload.log") {
        return Some(TriageType::CortexXdr);
    }
    if is_cortex_online_layout(&normed) {
        return Some(TriageType::CortexXdrOnline);
    }
    // 3. Velociraptor.
    let has_client_info = normed.iter().any(|n| n == "client_info.json" || n.ends_with("/client_info.json"));
    let has_collection_context = normed.iter().any(|n| n == "collection_context.json" || n.ends_with("/collection_context.json"));
    let has_uploads_json = normed.iter().any(|n| n == "uploads.json" || n.ends_with("/uploads.json"));
    if has_client_info && (has_collection_context || has_uploads_json) {
        return Some(TriageType::Velociraptor);
    }
    let has_metadata = normed.iter().any(|n| n == "metadata.json" || n.ends_with("/metadata.json"));
    let has_data_zip = normed.iter().any(|n| n == "data.zip" || n.ends_with("/data.zip"));
    if has_metadata && has_data_zip {
        return Some(TriageType::Velociraptor);
    }
    if normed.iter().any(|n| n.contains("uploads/auto/") || n.contains("uploads/ntfs/") || n == "uploads") || is_velociraptor_filename(stem) || is_velociraptor_path(archive_path) {
        return Some(TriageType::Velociraptor);
    }
    // 4. KAPE.
    if lower.iter().any(|n| n == "_kape.cli" || n.ends_with("/_kape.cli") || n.ends_with("/kape.log") || n == "kape.log") {
        return Some(TriageType::Kape);
    }
    let kape_layout = lower.iter().filter(|n| n.contains("/windows/system32/winevt/logs/") || n.starts_with("c/windows/system32/winevt/logs/")).count();
    if kape_layout >= 3 {
        return Some(TriageType::Kape);
    }
    // 5. CyLR.
    if lower.iter().any(|n| n.contains("cylr") || n.ends_with(".cylr.log")) {
        return Some(TriageType::CyLr);
    }
    // 6. Generic: a Windows or Linux tree without a collector mark.
    if lower.iter().any(|n| n == "c" || n == "c:" || n.starts_with("c/windows") || n.starts_with("windows/system32") || n == "windows") || lower.iter().any(|n| n == "etc" || n.starts_with("etc/") || n == "var/log" || n.starts_with("var/log/")) {
        return Some(TriageType::Generic);
    }
    None
}

/// Best-effort host name from a package's file name.
pub fn hostname_from_name(archive_path: &str, kind: TriageType) -> Option<String> {
    let stem = Path::new(archive_path).file_stem()?.to_str()?;
    // Strip a second extension (`host.tar.gz` -> `host`).
    let stem = stem.strip_suffix(".tar").unwrap_or(stem);
    match kind {
        TriageType::Uac => {
            // uac-<hostname>-<os>-<timestamp>
            let parts: Vec<&str> = stem.split('-').collect();
            if parts.len() >= 4 && parts[0] == "uac" {
                let host = parts[1..parts.len() - 2].join("-");
                if !host.is_empty() && !host.eq_ignore_ascii_case("unknown") {
                    return Some(host);
                }
            }
            None
        }
        TriageType::CortexXdr => {
            // offline_collector_output_<HOST>_<YYYY-MM-DD>_<HH-MM-SS>
            let rest = stem.strip_prefix("offline_collector_output_")?;
            let bytes = rest.as_bytes();
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'_' && i + 5 < bytes.len() {
                    let next4 = &bytes[i + 1..i + 5];
                    if next4.iter().all(|c| c.is_ascii_digit()) && bytes[i + 5] == b'-' {
                        return Some(rest[..i].to_string());
                    }
                }
            }
            None
        }
        TriageType::Velociraptor => {
            // Collection-<HOST>-<TIMESTAMP>
            let rest = stem.strip_prefix("Collection-")?;
            let bytes = rest.as_bytes();
            for (i, &b) in bytes.iter().enumerate() {
                if b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                    return Some(rest[..i].to_string());
                }
            }
            None
        }
        // (the package's own tables name the host: see `Evidence::open`)
        TriageType::CortexXdrOnline => None,
        TriageType::Kape | TriageType::CyLr | TriageType::Generic => {
            // <hostname>_<YYYYMMDD>_<HHMMSS>, <hostname>-triage, <hostname>-logs
            if let Some((head, tail)) = stem.split_once('_') {
                let tail_starts_with_digits = tail.len() >= 4 && tail.chars().take(4).all(|c| c.is_ascii_digit());
                if tail_starts_with_digits && !head.is_empty() {
                    return Some(head.to_string());
                }
            }
            for suffix in ["-triage", "_triage", "-logs", "-collection", "-kape", "-cylr"] {
                if let Some(head) = stem.to_lowercase().strip_suffix(suffix) {
                    if !head.is_empty() {
                        return Some(stem[..head.len()].to_string());
                    }
                }
            }
            None
        }
    }
}

/// Decodes Velociraptor's percent-encoded drive folders (`C%3A` -> `C:`).
pub fn decode_velociraptor(name: &str) -> String {
    if !name.contains('%') {
        return name.to_string();
    }
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// The operating system roots found inside a file system.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roots {
    /// Folders holding `Windows/System32/config` (the folder that plays `C:\`).
    pub windows: Vec<String>,
    /// Folders holding `etc/passwd` or `etc/hostname` (the folder that plays `/`).
    pub linux: Vec<String>,
}

impl Roots {
    /// Nothing found.
    pub fn is_empty(&self) -> bool {
        self.windows.is_empty() && self.linux.is_empty()
    }
}

fn has_child(fs: &dyn FileSystem, dir: &str, name: &str, want_dir: bool) -> bool {
    match fs.metadata(&join(dir, name)) {
        Ok(e) => e.kind == if want_dir { EntryKind::Dir } else { EntryKind::File } || (!want_dir && e.kind == EntryKind::File),
        Err(_) => {
            // Case-sensitive file systems: look through the listing.
            fs.read_dir(dir).map(|list| list.iter().any(|e| e.name.eq_ignore_ascii_case(name) && (e.kind == EntryKind::Dir) == want_dir)).unwrap_or(false)
        }
    }
}

fn subdir<'a>(list: &'a [(String, EntryKind)], name: &str, exact: bool) -> Option<&'a str> {
    list.iter().find_map(|(path, kind)| {
        let last = path.rsplit('/').next()?;
        let matches = if exact { last == name } else { last.eq_ignore_ascii_case(name) };
        (*kind == EntryKind::Dir && matches).then_some(path.as_str())
    })
}

fn is_windows_root(fs: &dyn FileSystem, list: &[(String, EntryKind)]) -> bool {
    let Some(win) = subdir(list, "Windows", false) else { return false };
    let Ok(children) = fs.child_kinds(win) else { return false };
    let Some(sys32) = subdir(&children, "System32", false) else { return false };
    has_child(fs, sys32, "config", true) || has_child(fs, sys32, "winevt", true)
}

fn is_linux_root(fs: &dyn FileSystem, list: &[(String, EntryKind)]) -> bool {
    let Some(etc) = subdir(list, "etc", true) else { return false };
    has_child(fs, etc, "passwd", false) || has_child(fs, etc, "hostname", false) || has_child(fs, etc, "os-release", false)
}

/// Finds the operating system roots in the first `max_depth` levels (the root itself
/// included). Velociraptor's `uploads/auto/C%3A` and KAPE's `C` both count.
pub fn locate_roots(fs: &dyn FileSystem, max_depth: usize) -> Roots {
    let mut roots = Roots::default();
    let mut frontier: Vec<(String, usize)> = vec![("/".to_string(), 0)];
    while let Some((dir, depth)) = frontier.pop() {
        let Ok(list) = fs.child_kinds(&dir) else { continue };
        if is_windows_root(fs, &list) {
            if dir.contains('%') {
                diag::info(code::TRIAGE_VELOCIRAPTOR_ENCODED, format!("{dir} -> {}", decode_velociraptor(&dir)));
            }
            diag::info(code::TRIAGE_WINDOWS_ROOT, dir.clone());
            roots.windows.push(dir.clone());
            continue;
        }
        if is_linux_root(fs, &list) {
            diag::info(code::TRIAGE_LINUX_ROOT, dir.clone());
            roots.linux.push(dir.clone());
            continue;
        }
        if depth >= max_depth {
            continue;
        }
        let mut dirs: Vec<_> = list.into_iter().filter(|(_, k)| *k == EntryKind::Dir).collect();
        dirs.sort_by(|a,b| a.0.cmp(&b.0));
        for (path, _) in dirs.into_iter().rev().take(64) {
            frontier.push((path, depth + 1));
        }
    }
    roots.windows.sort();
    roots.linux.sort();
    if roots.is_empty() {
        diag::info(code::TRIAGE_NO_ROOT, format!("within {max_depth} levels"));
    }
    roots
}

/// The host name a Linux root carries in `etc/hostname`.
pub fn linux_hostname(fs: &dyn FileSystem, root: &str) -> Option<String> {
    let text = fs.read_to_string(&join(&join(root, "etc"), "hostname"), 4096).ok()?;
    let host = text.lines().next()?.trim().to_string();
    if host.is_empty() {
        return None;
    }
    diag::info(code::TRIAGE_LINUX_HOSTNAME, host.clone());
    Some(host)
}

/// Detects the collector and host name of a mounted folder or zip from its top entries.
pub fn inspect(fs: &dyn FileSystem, source_name: &str) -> Option<TriageInfo> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(top) = fs.child_kinds("/") {
        for (path, kind) in top {
            names.push(path.trim_start_matches('/').to_string());
            if kind != EntryKind::Dir { continue; }
            if let Ok(sub) = fs.child_kinds(&path) {
                for (p, k) in sub.into_iter().take(200) {
                    names.push(p.trim_start_matches('/').to_string());
                    if k == EntryKind::Dir && names.len() < 2000 {
                        if let Ok(sub2) = fs.child_kinds(&p) {
                            for (s2, _) in sub2.into_iter().take(50) {
                                names.push(s2.trim_start_matches('/').to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    let kind = detect(source_name, &names);
    match kind {
        Some(kind) => {
            let hostname = hostname_from_name(source_name, kind);
            diag::info(code::TRIAGE_DETECTED, format!("{source_name}: {}{}", kind.label(), hostname.as_deref().map(|h| format!(", host {h}")).unwrap_or_default()));
            if hostname.is_some() {
                diag::info(code::TRIAGE_HOSTNAME, hostname.clone().unwrap_or_default());
            }
            Some(TriageInfo { kind, hostname })
        }
        None => {
            diag::info(code::TRIAGE_UNKNOWN, source_name.to_string());
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn velociraptor() {
        let kind = detect("Collection-SRV-DC01-20260406T100000Z.zip", &s(&["client_info.json", "collection_context.json", "uploads/auto/C%3A/Windows/System32/winevt/Logs/Security.evtx"]));
        assert_eq!(kind, Some(TriageType::Velociraptor));
        assert_eq!(hostname_from_name("Collection-SRV-DC01-20260406T100000Z.zip", TriageType::Velociraptor).as_deref(), Some("SRV-DC01"));
        assert_eq!(detect("F_20260406-100000_admin.zip", &s(&["x"])), Some(TriageType::Velociraptor));
        assert_eq!(detect("/data/Velociraptor/foo.zip", &s(&["x"])), Some(TriageType::Velociraptor));
        assert_eq!(detect("x.zip", &s(&["metadata.json", "data.zip"])), Some(TriageType::Velociraptor));
        assert_eq!(decode_velociraptor("C%3A"), "C:");
        assert_eq!(decode_velociraptor("plain"), "plain");
        assert_eq!(decode_velociraptor("bad%zz"), "bad%zz");
    }

    #[test]
    fn kape_cylr_generic() {
        assert_eq!(detect("DESKTOP-ABC123_20260406_183000.zip", &s(&["_kape.cli", "C/Windows/System32/winevt/Logs/Security.evtx"])), Some(TriageType::Kape));
        assert_eq!(hostname_from_name("DESKTOP-ABC123_20260406_183000.zip", TriageType::Kape).as_deref(), Some("DESKTOP-ABC123"));
        let three_logs = s(&["C/Windows/System32/winevt/Logs/a.evtx", "C/Windows/System32/winevt/Logs/b.evtx", "C/Windows/System32/winevt/Logs/c.evtx"]);
        assert_eq!(detect("whatever.zip", &three_logs), Some(TriageType::Kape));
        assert_eq!(detect("host.zip", &s(&["CyLR.log", "C/x"])), Some(TriageType::CyLr));
        assert_eq!(detect("dev-srv01-triage", &s(&["Windows", "Users", "Windows/System32"])), Some(TriageType::Generic));
        assert_eq!(hostname_from_name("dev-srv01-triage", TriageType::Generic).as_deref(), Some("dev-srv01"));
        assert_eq!(hostname_from_name("lnx01-logs.tar.gz", TriageType::Generic).as_deref(), Some("lnx01"));
        assert_eq!(hostname_from_name("random.zip", TriageType::Generic), None);
        assert_eq!(detect("linux.tgz", &s(&["etc/passwd", "var/log/auth.log"])), Some(TriageType::Generic));
        assert_eq!(detect("photos.zip", &s(&["a.jpg", "b.jpg"])), None);
    }

    #[test]
    fn cortex_and_uac() {
        assert_eq!(detect("offline_collector_output_WEBSERV01_2026-04-06_12-00-00.zip", &s(&["output/manifest.json", "output/cortex-xdr-payload.log"])), Some(TriageType::CortexXdr));
        assert_eq!(hostname_from_name("offline_collector_output_WEBSERV01_2026-04-06_12-00-00.zip", TriageType::CortexXdr).as_deref(), Some("WEBSERV01"));
        assert_eq!(detect("uac-ubuntuhost-linux-20260406120000.tar.gz", &s(&["uac.log", "[root]/var/log/syslog"])), Some(TriageType::Uac));
        assert_eq!(hostname_from_name("uac-ubuntuhost-linux-20260406120000.tar.gz", TriageType::Uac).as_deref(), Some("ubuntuhost"));
        assert_eq!(hostname_from_name("uac-unknown-linux-1.tar.gz", TriageType::Uac), None);
        assert_eq!(detect("uac-x.tgz", &s(&["whatever"])), Some(TriageType::Uac));
        assert_eq!(TriageType::Uac.label(), "UAC");
    }

    #[test]
    fn roots_in_a_kape_like_folder() {
        crate::diag::set_quiet(true);
        crate::diag::drain();
        let d = std::env::temp_dir().join(format!("evidencefs-triage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("C").join("Windows").join("System32").join("config")).unwrap();
        std::fs::create_dir_all(d.join("vr").join("C%3A").join("Windows").join("System32").join("winevt")).unwrap();
        std::fs::create_dir_all(d.join("lnx").join("etc")).unwrap();
        std::fs::write(d.join("lnx").join("etc").join("hostname"), "lnx01\n").unwrap();
        std::fs::write(d.join("_kape.cli"), "x").unwrap();
        let fs = crate::fs::folder::FolderFs::open(&d).unwrap();
        let roots = locate_roots(&fs, 4);
        assert_eq!(roots.windows, vec!["/C", "/vr/C%3A"]);
        assert_eq!(roots.linux, vec!["/lnx"]);
        assert!(crate::diag::has(code::TRIAGE_VELOCIRAPTOR_ENCODED));
        assert_eq!(linux_hostname(&fs, "/lnx").as_deref(), Some("lnx01"));
        assert_eq!(linux_hostname(&fs, "/C"), None);
        let info = inspect(&fs, "HOST01_20260101_120000.zip").unwrap();
        assert_eq!(info.kind, TriageType::Kape);
        assert_eq!(info.hostname.as_deref(), Some("HOST01"));
        let shallow = locate_roots(&fs, 0);
        assert!(shallow.is_empty());
        crate::diag::drain();
        std::fs::remove_dir_all(&d).ok();
    }
}

#[cfg(test)]
mod cortex_online_tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_collector_zip_by_its_name() {
        assert_eq!(cortex_online_collector(&format!("auth_logs/auth_logs_{ID}_{ID}.zip")), Some("auth_logs"));
        assert_eq!(cortex_online_collector(&format!("auth_logs\\auth_logs_{ID}_{ID}.zip")), Some("auth_logs"));
        assert_eq!(cortex_online_collector(&format!("/cron_files/cron_files_{ID}_{ID}.zip")), Some("cron_files"));
        // another collector's name, short ids, deeper, not a zip
        assert_eq!(cortex_online_collector(&format!("auth_logs/cron_files_{ID}_{ID}.zip")), None);
        assert_eq!(cortex_online_collector("auth_logs/auth_logs_0123_4567.zip"), None);
        assert_eq!(cortex_online_collector(&format!("a/auth_logs/auth_logs_{ID}_{ID}.zip")), None);
        assert_eq!(cortex_online_collector(&format!("auth_logs/auth_logs_{ID}_{ID}.csv")), None);
    }

    #[test]
    fn the_layout_needs_more_than_a_folder_of_csv() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let tables = s(&["process_listing/a.csv", "netstat/b.csv", "bodyfile/bodyfile.csv", "uname/u.csv", "mount/m.csv"]);
        assert!(is_cortex_online_layout(&tables));
        assert_eq!(detect("triage.zip", &tables), Some(TriageType::CortexXdrOnline));
        // folders of csv that are not its tables, or too few of them
        assert!(!is_cortex_online_layout(&s(&["reports/a.csv", "exports/b.csv", "data/c.csv", "x/d.csv", "y/e.csv"])));
        assert!(!is_cortex_online_layout(&s(&["netstat/b.csv"])));
        // one collector's zip and two tables, or two collectors' zips
        let one = format!("cron_files/cron_files_{ID}_{ID}.zip");
        assert!(!is_cortex_online_layout(std::slice::from_ref(&one)));
        assert!(is_cortex_online_layout(&[one.clone(), "uname/u.csv".to_string(), "mount/m.csv".to_string()]));
        assert!(is_cortex_online_layout(&[one, format!("auth_logs/auth_logs_{ID}_{ID}.zip")]));
        // the offline collector's package is still its own kind
        assert_eq!(detect("offline_collector_output_WEB_2026-04-06_12-00-00.zip", &s(&["output/manifest.json", "output/cortex-xdr-payload.log"])), Some(TriageType::CortexXdr));
        assert_eq!(hostname_from_name("triage.zip", TriageType::CortexXdrOnline), None);
        assert_eq!(TriageType::CortexXdrOnline.label(), "Cortex XDR online triage");
    }
}
