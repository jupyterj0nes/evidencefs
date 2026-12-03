//! What an NTFS volume still says of files that are gone:
//! `cargo run --release --example recovered -- <image> [--under <path>] [--slack <dir>]... [--all]`.
//!
//! Prints, for every NTFS volume of the image, the deleted records of the `$MFT`, the
//! changes of the change journal and the names left in the slack of the directories
//! given. `--under` keeps the paths that start with it; `--all` prints every change
//! instead of the creations, deletions and renames.

use std::path::Path;

use evidencefs::{Evidence, FsKind, OpenOptions};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut image = None;
    let mut under = String::new();
    let mut slack = Vec::new();
    let mut all = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--under" => under = it.next().cloned().unwrap_or_default().to_lowercase(),
            "--slack" => slack.extend(it.next().cloned()),
            "--all" => all = true,
            other => image = Some(other.to_string()),
        }
    }
    let Some(image) = image else {
        eprintln!("usage: recovered <image> [--under <path>] [--slack <dir>]... [--all]");
        std::process::exit(2);
    };
    evidencefs::diag::set_quiet(true);
    let ev = match Evidence::open(Path::new(&image), &OpenOptions::default()) {
        Ok(ev) => ev,
        Err(e) => {
            eprintln!("{image}: {e}");
            std::process::exit(1);
        }
    };
    for mount in ev.mounts.iter().filter(|m| m.fs.kind() == FsKind::Ntfs) {
        let fs = mount.fs.as_ref();
        println!("== NTFS volume, label {:?}", fs.label().unwrap_or_default());

        let started = std::time::Instant::now();
        match fs.deleted(None) {
            Ok(list) => {
                let shown: Vec<_> = list.iter().filter(|e| e.path.to_lowercase().contains(&under)).collect();
                println!("deleted records: {} ({} with content), {} under the path, {:.1} s", list.len(), list.iter().filter(|e| e.recoverable).count(), shown.len(), started.elapsed().as_secs_f64());
                if !under.is_empty() {
                    for e in shown {
                        println!("  {} {:>9} {} {}", if e.recoverable { "+" } else { "-" }, e.size, e.times.modified.map(|t| t.to_human()).unwrap_or_default(), e.path);
                    }
                }
            }
            Err(e) => println!("deleted records: {e}"),
        }

        let started = std::time::Instant::now();
        let mut shown = 0u64;
        let stats = fs.changes(
            &mut |c| {
                if !c.path.to_lowercase().starts_with(&under) || !(all || c.created() || c.deleted() || c.renamed_from() || c.renamed_to()) {
                    return;
                }
                shown += 1;
                if !under.is_empty() {
                    println!("  {} {:<40} {}{}", c.time.map(|t| t.to_human()).unwrap_or_default(), c.reasons(), c.path, if c.path_complete { "" } else { "  (directory unknown)" });
                }
            },
            None,
        );
        match stats {
            Ok(s) => println!(
                "change journal: {} record(s), {} MB read, {} MB released, {} misplaced, {} without a directory, {} to {}, {} shown, {:.1} s",
                s.records,
                s.bytes >> 20,
                s.released >> 20,
                s.misplaced,
                s.orphans,
                s.first.map(|t| t.to_human()).unwrap_or_default(),
                s.last.map(|t| t.to_human()).unwrap_or_default(),
                shown,
                started.elapsed().as_secs_f64()
            ),
            Err(e) => println!("change journal: {e}"),
        }

        for dir in &slack {
            match fs.dir_slack(dir) {
                Ok(names) => {
                    println!("slack of {dir}: {} name(s)", names.len());
                    for e in names {
                        println!("  {:>9} {} {}", e.size, e.times.modified.map(|t| t.to_human()).unwrap_or_default(), e.path);
                    }
                }
                Err(e) => println!("slack of {dir}: {e}"),
            }
        }
    }
    let said = evidencefs::diag::drain();
    for d in said.iter().filter(|d| d.code.name.starts_with("NTFS_USN") || d.code.name.starts_with("NTFS_SLACK")) {
        eprintln!("[{}] {}", d.code.name, d.message);
    }
}
