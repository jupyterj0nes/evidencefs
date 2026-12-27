//! Explicit fixture tests. Set EVIDENCEFS_LAB and run cargo test --test lab_data -- --ignored.
//! A requested test fails when its fixture is missing.

use std::path::Path;
use evidencefs::{Evidence, EvidenceKind, FsKind, OpenOptions, WalkOptions, WalkStep};

fn lab(rel: &str) -> std::path::PathBuf {
    let dir = std::env::var_os("EVIDENCEFS_LAB").map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(r"D:\evidence").to_owned());
    let p = dir.join(rel.replace('\\',"/"));
    assert!(p.exists(), "missing evidencefs lab fixture at {}", p.display());
    p
}

/// The disk of the lab's Windows server.
const LAB_SERVER_DISK: &str = r"rangeforge-20261110\DEV-SRV01-disk\rf-1a1a0fd2c8e-dev-srv01-snap-1794340067-img-1794343164.vmdk";

fn quiet() {
    evidencefs::diag::set_quiet(true);
    evidencefs::diag::drain();
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn carvelab_vhd_mounts_and_walks() {
    quiet();
    let p = lab(r"mixed-intake\carvelab.vhd");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    eprintln!("{}", ev.describe());
    assert!(matches!(ev.kind, EvidenceKind::Image(evidencefs::ImageKind::Vhd)));
    assert!(!ev.volumes.is_empty(), "the VHD has a partition table or a whole-disk volume");
    assert!(!ev.mounts.is_empty(), "at least one volume mounts: {}", ev.describe());
    let m = &ev.mounts[0];
    let top = m.fs.read_dir("/").expect("root lists");
    assert!(!top.is_empty());
    let names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
    eprintln!("root: {names:?}");
    // Walk everything, twice, and expect the same result: reliability first.
    let mut a = Vec::new();
    let sa = ev.walk_all(&WalkOptions::default(), &mut |_, e| {
        a.push((e.path.clone(), e.size, e.times));
        WalkStep::Continue
    });
    let mut b = Vec::new();
    let sb = ev.walk_all(&WalkOptions::default(), &mut |_, e| {
        b.push((e.path.clone(), e.size, e.times));
        WalkStep::Continue
    });
    assert_eq!(a, b, "two walks give the same entries");
    assert_eq!(sa, sb);
    eprintln!("{} entries, {} files, {} bytes", sa.entries(), sa.files, sa.bytes);
    assert!(sa.files > 0);
    // Every file's content can be streamed and matches its size (first 200 files).
    let mut checked = 0;
    for (path, size, _) in a.iter().filter(|(p, _, _)| !p.ends_with('/')).take(400) {
        let Ok(meta) = m.fs.metadata(path) else { continue };
        if !meta.is_file() || *size > 32 << 20 {
            continue;
        }
        let mut sink = Vec::new();
        match m.fs.copy_to(path, None, &mut sink, None) {
            Ok(n) => {
                assert_eq!(n, *size, "{path}: bytes streamed equal the size");
                checked += 1;
            }
            Err(e) => eprintln!("{path}: {e}"),
        }
    }
    eprintln!("{checked} files streamed");
    assert!(checked > 0);
    if m.kind() == FsKind::Ntfs {
        // NTFS metafiles are ordinary entries.
        assert!(m.fs.exists("/$MFT"), "$MFT is listed");
        let mft = m.fs.metadata("/$MFT").unwrap();
        assert!(mft.size > 0 && mft.times.created.is_some());
    }
    // The diagnostics are a list of codes, not a wall of text.
    let diags = evidencefs::diag::drain();
    let codes: std::collections::BTreeSet<String> = diags.iter().map(|d| d.code.to_string()).collect();
    eprintln!("codes: {codes:?}");
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn real_ext4_image_lists_etc_and_reads_hostname() {
    quiet();
    let p = lab(r"mixed-intake\real_ext4.img");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    eprintln!("{}", ev.describe());
    assert!(!ev.mounts.is_empty(), "{}", ev.describe());
    let m = ev.mounts.iter().find(|m| m.kind() == FsKind::Ext).expect("an ext mount");
    let top = m.fs.read_dir("/").unwrap();
    let names: Vec<&str> = top.iter().map(|e| e.name.as_str()).collect();
    eprintln!("root: {names:?}");
    assert!(names.iter().any(|n| *n == "etc" || *n == "lost+found" || *n == "home"), "a Linux root: {names:?}");
    if m.fs.exists("/etc/hostname") {
        let h = m.fs.read_to_string("/etc/hostname", 4096).unwrap();
        eprintln!("hostname: {}", h.trim());
        assert!(!h.trim().is_empty());
        assert_eq!(ev.hostname().as_deref(), Some(h.trim()));
    }
    let found = ev.find(&["**/etc/passwd", "*.log"], &WalkOptions::default()).unwrap();
    eprintln!("{} matches", found.len());
    let mut n = 0;
    let stats = ev.walk_all(&WalkOptions { max_files: 50_000, ..Default::default() }, &mut |_, e| {
        if e.kind == evidencefs::EntryKind::Symlink {
            assert!(e.link_target.is_some(), "{}: links carry their target", e.path);
        }
        n += 1;
        WalkStep::Continue
    });
    assert_eq!(stats.entries(), n);
    eprintln!("{} entries", n);
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn lnx01_tgz_unpacks_as_a_linux_root() {
    quiet();
    let p = lab(r"mixed-intake\lnx01.tgz");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    eprintln!("{}", ev.describe());
    assert!(matches!(ev.kind, EvidenceKind::Archive(_)));
    assert_eq!(ev.mounts[0].label, "tar");
    let stats = ev.walk_all(&WalkOptions::default(), &mut |_, _| WalkStep::Continue);
    assert!(stats.files > 0);
    let temp = ev.temp_path().map(|t| t.to_path_buf());
    drop(ev);
    if let Some(t) = temp {
        assert!(!t.exists(), "temp folder removed");
    }
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn phase_a_zip_is_read_in_place() {
    quiet();
    let p = lab(r"mixed-intake\phaseA.zip");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    eprintln!("{}", ev.describe());
    assert_eq!(ev.mounts[0].label, "zip");
    let stats = ev.walk_all(&WalkOptions::default(), &mut |_, _| WalkStep::Continue);
    assert!(stats.files > 0);
    let found = ev.find(&["*.evtx", "*.csv"], &WalkOptions::default()).unwrap();
    eprintln!("{} evtx/csv members", found.len());
    for f in found.iter().take(5) {
        let m = &ev.mounts[f.mount];
        let mut sink = Vec::new();
        let n = m.fs.copy_to(&f.entry.path, None, &mut sink, None).unwrap();
        assert_eq!(n, f.entry.size);
    }
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn triage_folder_finds_windows_root_and_hives() {
    quiet();
    let p = lab(r"lab-case\dev-srv01-triage");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    eprintln!("{}", ev.describe());
    assert_eq!(ev.kind, EvidenceKind::Folder);
    assert_eq!(ev.mounts[0].roots.windows, vec!["/"]);
    assert_eq!(ev.hostname().as_deref(), Some("dev-srv01"));
    let found = ev.find(&["**/config/SYSTEM", "**/config/SOFTWARE", "Users/*/NTUSER.DAT", "Amcache.hve"], &WalkOptions::default()).unwrap();
    let names: Vec<String> = found.iter().map(|f| f.entry.path.clone()).collect();
    eprintln!("{names:?}");
    assert!(names.iter().any(|n| n.ends_with("/config/SYSTEM")));
    assert!(names.iter().any(|n| n.ends_with("/Amcache.hve")));
    assert!(names.iter().filter(|n| n.ends_with("/NTUSER.DAT")).count() >= 3);
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn carvelab_vhd_lists_deleted_files_and_reads_them_back() {
    quiet();
    let p = lab(r"mixed-intake\carvelab.vhd");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    let live = &ev.mounts[0];
    assert_eq!(live.kind(), FsKind::Ntfs);
    let mut prog = Vec::new();
    let deleted = live.fs.deleted(Some(&mut |a, b| prog.push((a, b)))).expect("the $MFT scans");
    eprintln!("{} deleted entries on {}", deleted.len(), live.label);
    for e in deleted.iter().take(40) {
        eprintln!("  {} {} {} bytes recoverable={} {}", e.id, e.path, e.size, e.recoverable, e.times.modified.map(|t| t.to_string()).unwrap_or_default());
    }
    assert!(!deleted.is_empty(), "the lab VHD has planted deleted files");
    assert!(prog.last().is_some_and(|(a, b)| a == b && *b > 0));
    assert!(deleted.iter().all(|e| e.deleted && e.path.starts_with("/$DELETED/")));
    assert!(deleted.windows(2).all(|w| w[0].id < w[1].id), "sorted by record number");
    // Each recoverable file streams exactly its size, through the generic trait.
    let mut streamed = 0;
    for e in deleted.iter().filter(|e| e.recoverable && e.size > 0 && e.size < 8 << 20) {
        let meta = live.fs.metadata(&e.path).expect("metadata of a $DELETED path");
        assert_eq!(&meta, e);
        let mut sink = Vec::new();
        let n = live.fs.copy_to(&e.path, None, &mut sink, None).expect("streams");
        assert_eq!(n, e.size, "{}", e.path);
        streamed += 1;
    }
    eprintln!("{streamed} deleted files streamed");
    assert!(streamed > 0);
    // The listing is the same twice and reachable as a directory.
    let again = live.fs.read_dir("/$DELETED").unwrap();
    assert_eq!(again, deleted);
    assert!(live.fs.metadata("/$DELETED").unwrap().is_dir());
    assert_eq!(live.fs.metadata("/$DELETED/999999999").unwrap_err().code, evidencefs::fs::code::FS_DELETED_NOT_FOUND);
    // Evidence-wide: the shadow copy too.
    let all = ev.deleted_all(None);
    assert!(all.len() >= deleted.len());
    assert!(!live.fs.read_dir("/").unwrap().iter().any(|e| e.name == "$DELETED"), "the virtual folder is not in the live root");
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn carvelab_vhd_carves_known_structures() {
    quiet();
    let p = lab(r"mixed-intake\carvelab.vhd");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    let opts = evidencefs::CarveOptions::default();
    let (items, stats) = ev.carve(&opts, None, None).expect("carves");
    eprintln!("{} carved items, {} bytes read", items.len(), stats.bytes_read);
    let mut per: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for it in &items {
        *per.entry(it.kind.name()).or_default() += 1;
    }
    eprintln!("per kind: {per:?}");
    for it in items.iter().take(30) {
        eprintln!("  {}", it.describe());
    }
    assert!(items.iter().any(|c| c.kind == evidencefs::CarveKind::Hive), "an NTFS volume with user profiles has hives");
    let (again, _) = ev.carve(&opts, None, None).unwrap();
    assert_eq!(again, items, "two scans give the same list");
    // Read a few back.
    for it in items.iter().filter(|c| c.size < 4 << 20).take(10) {
        let mut sink = Vec::new();
        let n = ev.carve_read(it, &mut sink, None).expect("reads back");
        assert!(n > 0 && n <= it.size.max(1), "{}: {n} of {}", it.id(), it.size);
    }
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn rangeforge_mft_files_list_deleted_records() {
    quiet();
    for host in ["dev-srv01", "ptr-dc01", "ptr-srv01"] {
        let p = lab(&format!(r"rangeforge-20261103\{host}-ntfs\$MFT"));
        check_mft(&p, host);
    }
}

fn check_mft(p: &Path, host: &str) {
    let total = std::fs::metadata(p).unwrap().len();
    let f = std::fs::File::open(p).unwrap();
    let t0 = std::time::Instant::now();
    let scan = evidencefs::fs::mft::scan(std::io::BufReader::with_capacity(8 << 20, f), 1024, total, None);
    let recoverable = scan.deleted.iter().filter(|d| d.recoverable(false)).count();
    let complete = scan.deleted.iter().filter(|d| d.path_complete).count();
    eprintln!("{host}: {} records, {} in use, {} deleted ({complete} with a full path, {recoverable} resident) in {:.1?}", scan.records, scan.in_use, scan.deleted.len(), t0.elapsed());
    for d in scan.deleted.iter().filter(|d| d.path_complete).take(8) {
        eprintln!("  {} {} {} bytes", d.record.number, d.path, d.size());
    }
    assert_eq!(scan.records, total / 1024);
    assert!(scan.in_use > 1000);
    assert!(!scan.deleted.is_empty());
    assert!(complete > 0, "some deleted files still hang from live directories");
    // Resident content of a deleted file comes straight out of the $MFT.
    if let Some(d) = scan.deleted.iter().find(|d| d.recoverable(false) && d.size() > 0) {
        let data = d.record.main_data().unwrap();
        let mut out = Vec::new();
        let n = evidencefs::fs::mft::stream_data(data, 4096, &mut |_, _| unreachable!("resident"), &mut out, None).unwrap();
        assert_eq!(n, d.size());
    }
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB with a DEV-SRV01 MFT"]
fn single_server_mft_with_deleted_entries() {
    quiet();
    check_mft(&lab(r"rangeforge-20261103\dev-srv01-ntfs\$MFT"), "dev-srv01");
}

#[test]
#[ignore = "requires EVIDENCEFS_EXT4_FIXTURE or sibling faramir checkout"]
fn faramir_ext4_fixture_gives_back_deleted_files_and_previous_versions() {
    quiet();
    let src = std::env::var_os("EVIDENCEFS_EXT4_FIXTURE").map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../faramir/tests/fixtures/linux_disk/gpt_ext4.img.gz"));
    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("gpt_ext4.img");
    let mut gz = flate2::read::GzDecoder::new(std::fs::File::open(src).unwrap());
    std::io::copy(&mut gz, &mut std::fs::File::create(&img).unwrap()).unwrap();
    let ev = Evidence::open(&img, &OpenOptions::default()).expect("opens");
    eprintln!("{}", ev.describe());
    let m = ev.mounts.iter().find(|m| m.kind() == FsKind::Ext).expect("an ext4 mount");
    let deleted = m.fs.deleted(None).expect("recovery runs");
    for e in &deleted {
        eprintln!("  {} {} {} bytes recoverable={} deleted_at={:?} {}", e.id, e.path, e.size, e.recoverable, e.deleted_at.map(|t| t.to_string()), e.link_target.as_deref().unwrap_or(""));
    }
    let find = |orig: &str| deleted.iter().find(|e| e.path.ends_with(orig)).unwrap_or_else(|| panic!("{orig} not recovered"));
    for orig in ["/etc/cron.d/gone", "/etc/systemd/system/gone.service", "/home/bob/.ssh/authorized_keys2"] {
        let e = find(orig);
        assert!(e.recoverable && e.deleted_at.is_some() && e.size > 0, "{e:?}");
        assert!(e.link_target.is_none(), "a deleted file, not a previous version");
        let text = m.fs.read_to_string(&e.path, 1 << 20).unwrap();
        assert!(text.contains("gpt") && text.len() as u64 == e.size, "{orig}: {text:?}");
        assert!(!m.fs.exists(orig), "{orig} is not in the live tree");
    }
    let crontab = deleted.iter().find(|e| e.path.ends_with("/etc/crontab") && e.link_target.is_some()).expect("previous version of /etc/crontab");
    let old = m.fs.read_to_string(&crontab.path, 1 << 20).unwrap();
    assert!(old.contains("crontab.sh") && !old.contains("crontab_v2"), "{old:?}");
    let live = m.fs.read_to_string("/etc/crontab", 1 << 20).unwrap();
    assert!(live.contains("crontab_v2"));
    let sudo = deleted.iter().find(|e| e.path.ends_with("/etc/sudoers.d/lab") && e.link_target.is_some()).expect("previous version of sudoers");
    let old = m.fs.read_to_string(&sudo.path, 1 << 20).unwrap();
    assert!(old.contains("sudo.sh") && !old.contains("sudo_v2"), "{old:?}");
    assert_eq!(m.fs.read_dir("/$DELETED").unwrap(), deleted);
    let again = m.fs.deleted(None).unwrap();
    assert_eq!(again, deleted);
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn real_ext4_image_recovery_is_deterministic() {
    quiet();
    let p = lab(r"mixed-intake\real_ext4.img");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    let m = ev.mounts.iter().find(|m| m.kind() == FsKind::Ext).expect("ext4");
    let a = m.fs.deleted(None).expect("recovery runs");
    eprintln!("{} recovered entries", a.len());
    for e in a.iter().take(20) {
        eprintln!("  {} {} {} bytes recoverable={}", e.id, e.path, e.size, e.recoverable);
    }
    let b = m.fs.deleted(None).unwrap();
    assert_eq!(a, b);
    for e in a.iter().filter(|e| e.recoverable).take(20) {
        let mut sink = Vec::new();
        let n = m.fs.copy_to(&e.path, None, &mut sink, None).unwrap();
        assert_eq!(n, e.size);
    }
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn memory_dump_carves_hives_and_event_chunks() {
    quiet();
    let p = lab(r"mixed-intake\WS99-memory.dmp");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    assert_eq!(ev.kind, EvidenceKind::File);
    let opts = evidencefs::CarveOptions { kinds: vec![evidencefs::CarveKind::Hive, evidencefs::CarveKind::Evtx, evidencefs::CarveKind::Prefetch], ..Default::default() };
    let t0 = std::time::Instant::now();
    let (items, stats) = ev.carve(&opts, None, None).expect("carves");
    eprintln!("{} items from the memory dump in {:.1?}, {} bytes read", items.len(), t0.elapsed(), stats.bytes_read);
    for it in items.iter().take(20) {
        eprintln!("  {}", it.describe());
    }
    assert_eq!(stats.bytes_read, std::fs::metadata(&p).unwrap().len(), "the whole file is read");
    if stats.bytes_read > 64 << 20 {
        assert!(items.iter().any(|c| c.kind == evidencefs::CarveKind::Hive), "a real Windows memory dump holds hives");
    }
    let (again, _) = ev.carve(&opts, None, None).unwrap();
    assert_eq!(again, items);
}

/// Every file under `dir`, recursively (relative paths).
fn files_under(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p.strip_prefix(dir).unwrap_or(&p).display().to_string());
                }
            }
        }
    }
    out.sort();
    out
}

/// A compressed tar is decompressed into ONE file and read in place: no member is ever
/// written to disk on its own, so an antivirus never sees the evidence's files.
fn compressed_tar_leaves_one_file(rel: &str, expect_hostname: Option<&str>) {
    quiet();
    let p = lab(rel);
    let tag: String = rel.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    let temp_base = std::env::temp_dir().join(format!("evidencefs-lab-onefile-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_base);
    std::fs::create_dir_all(&temp_base).unwrap();
    let started = std::time::Instant::now();
    let ev = Evidence::open(&p, &OpenOptions { temp_dir: Some(temp_base.clone()), ..Default::default() }).expect("opens");
    let opened = started.elapsed();
    assert_eq!(ev.mounts[0].label, "tar");
    assert_eq!(ev.mounts[0].fs.kind(), FsKind::Tar);
    let files = files_under(&temp_base);
    assert_eq!(files.len(), 1, "only the decompressed tar: {files:?}");
    assert!(files[0].ends_with("tar.tar"), "{files:?}");
    let temp_bytes: u64 = std::fs::metadata(temp_base.join(&files[0])).map(|m| m.len()).unwrap_or(0);
    // Walk and read every file: still nothing else lands in the temp folder.
    let mut read = 0u64;
    let stats = ev.walk_all(&WalkOptions::default(), &mut |mi, e| {
        if e.is_file() {
            let mut sink = std::io::sink();
            read += ev.mounts[mi].fs.copy_to(&e.path, None, &mut sink, None).unwrap_or(0);
        }
        WalkStep::Continue
    });
    assert!(stats.files > 0);
    assert_eq!(files_under(&temp_base).len(), 1, "reading members writes nothing");
    if let Some(h) = expect_hostname {
        assert_eq!(ev.hostname().as_deref().map(|s| s.split('.').next().unwrap_or(s).to_ascii_lowercase()), Some(h.to_string()));
    }
    // Two walks give the same entries (no time comes from the host).
    let snap = |ev: &Evidence| {
        let mut v = Vec::new();
        ev.walk_all(&WalkOptions::default(), &mut |_, e| {
            v.push(format!("{} {} {:?} {:?}", e.path, e.size, e.kind, e.times));
            WalkStep::Continue
        });
        v
    };
    assert_eq!(snap(&ev), snap(&ev));
    eprintln!("{rel}: opened in {opened:?}, {} files, {} dirs, {read} bytes read, temp {temp_bytes} bytes in one file", stats.files, stats.dirs);
    drop(ev);
    assert!(files_under(&temp_base).is_empty(), "temp removed on drop");
    let _ = std::fs::remove_dir_all(&temp_base);
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn lnx01_tgz_is_read_through_one_decompressed_file() {
    let host = std::env::var("EVIDENCEFS_LNX01_HOST").unwrap_or_else(|_| "leo-lnx01".into());
    compressed_tar_leaves_one_file(r"mixed-intake\lnx01.tgz", Some(&host));
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn uac_tarball_is_read_through_one_decompressed_file() {
    compressed_tar_leaves_one_file(r"mixed-intake\uac-leo-lnx01-linux-20261028203103.tar.gz", None);
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn rangeforge_linux_triage_is_read_through_one_decompressed_file() {
    compressed_tar_leaves_one_file(r"rangeforge-20261110\LEO-LNX01-triage.tgz", None);
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn rangeforge_vmdk_mounts_the_efi_system_partition() {
    quiet();
    let p = lab(LAB_SERVER_DISK);
    let opts = OpenOptions { snapshots: false, ..OpenOptions::default() };
    let ev = Evidence::open(&p, &opts).expect("opens");
    eprintln!("{}", ev.describe());
    let efi = ev.mounts.iter().find(|m| m.fs.kind() == FsKind::Fat).expect("the EFI system partition is mounted as FAT");
    let mut files = Vec::new();
    evidencefs::fs::walk(efi.fs.as_ref(), "/", &WalkOptions::default(), &mut |e| {
        if e.kind == evidencefs::EntryKind::File {
            files.push((e.path.clone(), e.size));
        }
        WalkStep::Continue
    });
    eprintln!("{} files on {}: {:?}", files.len(), efi.label, files.iter().take(12).collect::<Vec<_>>());
    let boot = files.iter().find(|(p, _)| p.eq_ignore_ascii_case("/EFI/Microsoft/Boot/bootmgfw.efi")).expect("Windows boot manager on the ESP");
    let head = efi.fs.read(&boot.0, None, 64 << 20).expect("reads");
    assert_eq!(head.len() as u64, boot.1);
    assert_eq!(&head[..2], b"MZ", "a PE image");
    assert!(files.iter().any(|(p, _)| p.to_ascii_lowercase().ends_with("/bcd")), "the boot configuration store");
}

/// The change journal of a real Windows volume: every record is where its own number says,
/// the journal starts at the part of it that is on the disk, and a scheduled task that
/// was registered and removed in the lab is there with both times.
#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn lab_server_change_journal_names_what_was_created_and_deleted() {
    check_server_journal(true);
}

// An independently acquired server may not contain the November task.
// Keep the original assertion for that capture and check real file lifetimes here.
#[test]
#[ignore = "requires EVIDENCEFS_LAB with a DEV-SRV01 disk"]
fn server_journal_repeats_and_links_file_lifetimes() {
    check_server_journal(false);
}

fn check_server_journal(require_task: bool) {
    quiet();
    let p = lab(LAB_SERVER_DISK);
    let opts = OpenOptions { snapshots: false, ..OpenOptions::default() };
    let ev = Evidence::open(&p, &opts).expect("opens");
    let win = ev.mounts.iter().find(|m| m.fs.kind() == FsKind::Ntfs && m.fs.exists("/Windows/System32")).expect("the Windows volume");
    assert!(win.fs.supports_changes());
    let mut changes = Vec::new();
    let mut prog = Vec::new();
    let stats = win.fs.changes(&mut |c| changes.push(c), Some(&mut |a, b| prog.push((a, b)))).expect("the journal reads");
    eprintln!("{stats:?}");
    assert!(stats.records > 100_000, "a server two weeks old: {}", stats.records);
    assert_eq!(stats.records as usize, changes.len());
    assert_eq!(stats.misplaced, 0);
    assert!(!stats.truncated);
    assert!(stats.released > 0, "the journal has moved on from its start");
    assert!(prog.last().is_some_and(|(a, b)| a == b && *b == stats.bytes));
    assert!(changes.windows(2).all(|w| w[0].offset < w[1].offset), "in the order of the journal");
    assert!(stats.first <= stats.last);
    assert!(changes.iter().all(|c| !c.name.is_empty() && c.time.is_some() && c.path.ends_with(&c.name)));
    assert!(changes.iter().filter(|c| !c.path_complete).all(|c| c.path.starts_with("/$OrphanFiles/")));
    assert_eq!(changes.iter().filter(|c| !c.path_complete).count() as u64, stats.orphans);
    if require_task {
        // a task the lab registered and removed 15 seconds later
        let tasks: Vec<&evidencefs::Change> = changes.iter().filter(|c| c.path.starts_with("/Windows/System32/Tasks/") && !c.path["/Windows/System32/Tasks/".len()..].contains('/')).collect();
        for c in &tasks {
            eprintln!("  {} {} {}", c.time.unwrap().to_human(), c.reasons(), c.path);
        }
        let born = tasks.iter().find(|c| c.created()).expect("a task registered while the journal ran");
        assert!(born.path_complete && !born.is_dir);
        let gone = tasks.iter().find(|c| c.deleted()).expect("a task removed while the journal ran");
        let made = tasks.iter().find(|c| c.created() && c.id == gone.id && c.sequence == gone.sequence).expect("its creation is in the journal too");
        assert!(made.time < gone.time);
        assert!(!win.fs.exists(&gone.path), "it is not on the volume any more");
    } else {
        let mut created = std::collections::HashMap::new();
        let mut lifetimes = 0usize;
        for change in changes.iter().filter(|c| !c.is_dir && c.path_complete) {
            let key = (change.id, change.sequence);
            if change.created() {
                created.entry(key).or_insert(change.time);
            }
            if change.deleted() && created.remove(&key).is_some_and(|time| time < change.time) {
                lifetimes += 1;
            }
        }
        assert!(lifetimes > 0, "expected create and delete records for the same NTFS file reference");
        eprintln!("{lifetimes} complete file lifetimes");
    }
    // the same twice
    let mut again = Vec::new();
    let stats2 = win.fs.changes(&mut |c| again.push(c), None).unwrap();
    assert_eq!(stats, stats2);
    assert_eq!(changes, again);
}

/// The slack of a directory index on a real volume: names the directory no longer lists,
/// none of them one it does, and the same answer twice.
#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn lab_server_index_slack_holds_only_names_that_are_gone() {
    quiet();
    let p = lab(LAB_SERVER_DISK);
    let opts = OpenOptions { snapshots: false, ..OpenOptions::default() };
    let ev = Evidence::open(&p, &opts).expect("opens");
    let win = ev.mounts.iter().find(|m| m.fs.kind() == FsKind::Ntfs && m.fs.exists("/Windows/System32")).expect("the Windows volume");
    let mut total = 0;
    for dir in ["/Windows/Temp", "/Windows/System32", "/Windows/System32/Tasks", "/Windows/Prefetch", "/Users", "/"] {
        let live: Vec<String> = win.fs.read_dir(dir).unwrap().iter().map(|e| e.name.to_lowercase()).collect();
        let slack = win.fs.dir_slack(dir).expect("the index reads");
        eprintln!("{dir}: {} live, {} in the slack", live.len(), slack.len());
        for e in slack.iter().take(8) {
            eprintln!("  {} {} bytes, modified {}", e.path, e.size, e.times.modified.map(|t| t.to_human()).unwrap_or_default());
        }
        assert!(slack.iter().all(|e| e.deleted && !e.recoverable && e.id > 0 && e.parent().as_deref() == Some(dir)));
        assert!(slack.iter().all(|e| !live.contains(&e.name.to_lowercase())), "a name the directory lists is not in its slack");
        assert!(slack.iter().all(|e| e.times.created.is_some()));
        assert_eq!(win.fs.dir_slack(dir).unwrap(), slack);
        total += slack.len();
    }
    assert!(total > 0, "a Windows volume has names left in some index");
    assert_eq!(win.fs.dir_slack("/Windows/System32/cmd.exe").unwrap_err().code, evidencefs::fs::code::FS_NOT_A_DIR);
    assert_eq!(win.fs.dir_slack("/no/such/dir").unwrap_err().code, evidencefs::fs::code::FS_NOT_FOUND);
}

/// A volume with no change journal gives no change and no error; a file system with no
/// journal says so.
#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn a_volume_without_a_journal_gives_no_change() {
    quiet();
    {
        let p = lab(r"mixed-intake\carvelab.vhd");
        let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
        let live = &ev.mounts[0];
        let mut n = 0u64;
        let stats = live.fs.changes(&mut |_| n += 1, None).expect("no journal is not an error");
        eprintln!("{stats:?}");
        assert_eq!(stats.records, n);
        assert!(live.fs.dir_slack("/").is_ok());
    }
}

#[test]
fn a_folder_has_no_change_journal() {
    quiet();
    let dir = std::env::temp_dir().join(format!("efs-nojournal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), b"x").unwrap();
    let ev = Evidence::open(&dir, &OpenOptions::default()).expect("a folder opens");
    let fs = &ev.mounts[0].fs;
    assert!(!fs.supports_changes());
    assert_eq!(fs.changes(&mut |_| {}, None).unwrap_err().code, evidencefs::fs::code::FS_CHANGES_UNSUPPORTED);
    assert!(fs.dir_slack("/").unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An exFAT card image made on LEO-LNX01 with mkfs.exfat and the exfat-fuse driver: every
/// file of the manifest hashes the same, the fragmented one included, and the deleted
/// secret.txt is read back.
#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn exfat_card_image_matches_its_manifest() {
    use sha2::{Digest, Sha256};
    quiet();
    let p = lab(r"rangeforge-20261111\exfat\card.img");
    let dir = p.parent().unwrap().to_path_buf();
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    eprintln!("{}", ev.describe());
    let m = ev.mounts.iter().find(|m| m.fs.kind() == FsKind::ExFat).expect("the card is mounted as exFAT");
    assert_eq!(m.fs.label().as_deref(), Some("LABCARD"));
    let hex = |b: &[u8]| Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect::<String>();
    let manifest = std::fs::read_to_string(dir.join("manifest.txt")).unwrap();
    let mut checked = 0;
    for line in manifest.lines() {
        let (sha, path) = line.split_once("  ").unwrap();
        let path = path.trim_start_matches('.');
        if path.ends_with("secret.txt") {
            continue;
        }
        let data = m.fs.read(path, None, 64 << 20).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(hex(&data), sha, "{path}");
        let meta = m.fs.metadata(path).unwrap();
        assert!(meta.times.modified.is_some_and(|t| t.secs > 1_790_000_000), "{path}: a 2026 modification time");
        checked += 1;
    }
    assert_eq!(checked, 5);
    let gone = m.fs.deleted(None).unwrap();
    eprintln!("deleted: {:?}", gone.iter().map(|g| (&g.path, g.size, g.recoverable)).collect::<Vec<_>>());
    let secret = gone.iter().find(|g| g.path.ends_with("/Documents/secret.txt")).expect("the deleted file is listed with its folder");
    assert!(secret.recoverable);
    let want = std::fs::read_to_string(dir.join("secret.sha")).unwrap();
    assert_eq!(hex(&m.fs.read(&secret.path, None, 1 << 20).unwrap()), want.trim(), "read back");
    assert!(gone.iter().any(|g| g.path.ends_with("/a.bin")), "the file deleted to fragment frag.bin is listed too");
}

/// The same driver on an 8 MB card filled, thinned out and written again: scattered.bin
/// cannot be contiguous, so its clusters are a FAT chain across the holes.
#[test]
#[ignore = "requires EVIDENCEFS_LAB or the Windows fixture collection"]
fn exfat_fragmented_file_follows_its_fat_chain() {
    use sha2::{Digest, Sha256};
    quiet();
    let p = lab(r"rangeforge-20261111\exfat\frag.img");
    let dir = p.parent().unwrap().to_path_buf();
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    let m = ev.mounts.iter().find(|m| m.fs.kind() == FsKind::ExFat).expect("exFAT");
    let raw = std::fs::read(&p).unwrap();
    // The image itself says scattered.bin is chained, not contiguous.
    let name: Vec<u8> = "scattered.bin".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let at = raw.windows(name.len()).position(|w| w == name.as_slice()).expect("the name is in a directory") - 2;
    assert_eq!(raw[at - 32], 0xC0, "the stream extension before the name");
    assert_eq!(raw[at - 32 + 1] & 0x02, 0, "NoFatChain is clear: the file is fragmented");
    let hex = |b: &[u8]| Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect::<String>();
    let manifest = std::fs::read_to_string(dir.join("frag-manifest.txt")).unwrap();
    for line in manifest.lines() {
        let (sha, path) = line.split_once("  ").unwrap();
        let path = path.trim_start_matches('.');
        assert_eq!(hex(&m.fs.read(path, None, 64 << 20).unwrap()), sha, "{path}");
    }
    assert_eq!(manifest.lines().count(), 11);
    // Ten files were thinned out; scattered.bin's entry set took the first one's slot, so
    // nine are listed as deleted, and most of their clusters went to scattered.bin.
    let gone = m.fs.deleted(None).unwrap();
    assert_eq!(gone.len(), 9, "{gone:?}");
    assert!(!gone.iter().any(|g| g.path.ends_with("/fill01.bin")), "its slot holds scattered.bin now");
    assert!(gone.iter().filter(|g| !g.recoverable).count() >= 8, "most were overwritten by the scattered file");
}

#[test]
#[ignore = "requires EVIDENCEFS_LAB with service and interactive profiles"]
fn server_triage_matches_user_and_service_profiles_separately() {
    quiet();
    let p = lab(r"lab-case\dev-srv01-triage");
    let ev = Evidence::open(&p, &OpenOptions::default()).expect("opens");
    assert_eq!(ev.kind, EvidenceKind::Folder);
    assert_eq!(ev.mounts[0].roots.windows, vec!["/"]);
    assert_eq!(ev.hostname().as_deref(), Some("dev-srv01"));
    for (pattern, min) in [("**/config/SYSTEM", 1), ("Amcache.hve", 1), ("Users/*/NTUSER.DAT", 2),
                           ("Windows/ServiceProfiles/*/NTUSER.DAT", 2)] {
        let found = ev.find(&[pattern], &WalkOptions::default()).unwrap();
        assert!(found.len() >= min, "{pattern}: {}", found.len());
        for f in found {
            let content = ev.mounts[f.mount].fs.read(&f.entry.path, None, 64 << 20).unwrap();
            assert!(content.starts_with(b"regf"), "{}", f.entry.path);
            assert_eq!(content.len() as u64, f.entry.size);
        }
    }
}

/// The datavg case: a logical volume whose segments cross two disks. `/audit.log` (~335 MB)
/// lives in an LV spanning PV0 (`..._9-flat.vmdk`, /dev/sdb) and PV1 (`..._15-flat.vmdk`,
/// /dev/sde). Opening the two images together must read the file whole, with no EF603. Set
/// EVIDENCEFS_LVM_PV0 / EVIDENCEFS_LVM_PV1 to override the paths.
#[test]
#[ignore = "requires the datavg lab images (EVIDENCEFS_LVM_PV0/PV1)"]
fn datavg_audit_log_reads_across_two_physical_volumes() {
    quiet();
    let pv0 = std::env::var_os("EVIDENCEFS_LVM_PV0").map(std::path::PathBuf::from).unwrap_or_else(|| {
        std::path::PathBuf::from(r"K:\CEN26-2244R-C\Data From Client\Snapshot_Completa\PTBCBWSP02_CYBER_extracted\PTBCBWSP02_CYBER\PTBCBWSP02_CYBER_9.vmdk")
    });
    let pv1 = std::env::var_os("EVIDENCEFS_LVM_PV1").map(std::path::PathBuf::from).unwrap_or_else(|| {
        std::path::PathBuf::from(r"K:\CEN26-2244R-C\Data From Client\Snapshot_Completa\PTBCBWSP02_CYBER_extracted\PTBCBWSP02_CYBER\PTBCBWSP02_CYBER_15.vmdk")
    });
    assert!(pv0.exists(), "missing PV0 image at {}", pv0.display());
    assert!(pv1.exists(), "missing PV1 image at {}", pv1.display());

    let ev = Evidence::open_images(&[pv0, pv1], &OpenOptions::default()).expect("assembles the volume group");
    eprintln!("{}", ev.describe());

    // A sink that counts bytes without holding 335 MB in memory.
    struct Counter(u64);
    impl std::io::Write for Counter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len() as u64;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let target = "/audit.log";
    let mut streamed = None;
    for m in &ev.mounts {
        let Ok(meta) = m.fs.metadata(target) else { continue };
        if !meta.is_file() {
            continue;
        }
        eprintln!("{} holds {target} ({} bytes)", m.label, meta.size);
        let mut counter = Counter(0);
        let n = m.fs.copy_to(target, None, &mut counter, None).expect("/audit.log streams whole with no EF603");
        assert_eq!(n, meta.size, "every byte of /audit.log was read");
        assert_eq!(counter.0, meta.size);
        streamed = Some(n);
        break;
    }
    let n = streamed.expect("/audit.log was found in a mount");
    assert!(n > 300 * 1024 * 1024, "~335 MB expected, read {n} bytes");
    assert!(!evidencefs::diag::drain().iter().any(|d| d.code == evidencefs::fs::code::FS_READ), "no FS_READ (EF603) was recorded");
}
