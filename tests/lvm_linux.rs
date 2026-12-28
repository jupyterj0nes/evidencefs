//! Optional, unmodified Linux-generated volume group. The guest hashes its own
//! mapped devices before deactivation, independently of this reader.
use evidencefs::{source, volume, VolumeGroup};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[test]
#[ignore = "set EVIDENCEFS_LVM_LAB to the directory made by the Linux fixture generator"]
fn linux_and_evidencefs_agree_on_every_byte() {
    let dir = PathBuf::from(std::env::var_os("EVIDENCEFS_LVM_LAB").expect("EVIDENCEFS_LVM_LAB"));
    let sums = std::fs::read_to_string(dir.join("volumes.sha256")).unwrap();
    let expected: BTreeMap<_, _> = sums
        .lines()
        .map(|line| {
            let (sha, name) = line.split_once("  ").unwrap();
            (name.rsplit('/').next().unwrap(), sha)
        })
        .collect();
    assert_eq!(expected.len(), 9);
    for reverse in [false, true] {
        let mut pvs = Vec::new();
        for index in 0..5 {
            let path = dir.join(format!("pv{index}.raw"));
            let disk = source::open_image(&path).unwrap();
            let parts = volume::list_volumes(&disk.reader);
            assert_eq!(parts.len(), 1);
            pvs.push((parts[0].reader(&disk.reader), format!("pv{index}")));
        }
        if reverse {
            pvs.reverse();
        }
        let groups = VolumeGroup::assemble(pvs);
        assert_eq!(groups.len(), 1);
        let vg = &groups[0];
        let mut seen = Vec::new();
        for lv in vg.logical_volumes() {
            if let Some(reason) = vg.unreadable_reason(lv) {
                eprintln!("{} unavailable: {reason}", lv.name);
                continue;
            }
            let mut reader = vg.reader(lv);
            let mut sha = Sha256::new();
            assert_eq!(std::io::copy(&mut reader, &mut sha).unwrap(), lv.size);
            let digest = format!("{:x}", sha.finalize());
            assert_eq!(digest, expected[lv.name.as_str()], "{}", lv.name);
            let fs = evidencefs::fs::ext::ExtFs::open(reader, &lv.name).unwrap();
            use evidencefs::FileSystem;
            let file = fs.read("/home/rf/marker.txt", None, 4096).unwrap();
            let s = match lv.name.as_str() {
                "frozen" => "sparse",
                "sparse" => "changed after snapshot",
                name => name,
            };
            assert_eq!(file, format!("RF fixture {s}\n").as_bytes());
            eprintln!("{} {} bytes OK, reverse={reverse}", lv.name, lv.size);
            seen.push(lv.name.as_str());
        }
        assert_eq!(seen, expected.keys().copied().collect::<Vec<_>>());
    }
}

/// Only RAID6 uses disk 4. Every other LV must remain readable.
#[test]
#[ignore = "set EVIDENCEFS_LVM_LAB to the Linux fixture directory"]
fn a_missing_member_is_not_treated_as_zeros() {
    let dir = PathBuf::from(std::env::var_os("EVIDENCEFS_LVM_LAB").unwrap());
    let paths: Vec<_> = (0..4).map(|i| dir.join(format!("pv{i}.raw"))).collect();
    let set = evidencefs::LvmSet::scan(paths.iter().map(|p| p.as_path()));
    let (vg, owner) = set.member(&paths[0], 0).unwrap();
    assert!(owner);
    assert_eq!(vg.logical_volumes().len(), 9);
    for lv in vg.logical_volumes() {
        if lv.name == "r6" {
            assert!(vg.unreadable_reason(lv).unwrap().contains("pv4"));
            assert!(vg.reader(lv).bytes_at(0, 512).is_none());
        } else {
            assert!(vg.unreadable_reason(lv).is_none());
            assert_eq!(lv.kind, evidencefs::VolumeKind::Ext);
        }
    }
}

/// Dependencies are specified by the Linux generator, independently of the
/// metadata parser. A readable LV survives every subset containing its PVs.
#[test]
#[ignore = "set EVIDENCEFS_LVM_LAB to the Linux fixture directory"]
fn all_nonempty_disk_selections_expose_exactly_the_complete_volumes() {
    use evidencefs::FileSystem;
    let dir = PathBuf::from(std::env::var_os("EVIDENCEFS_LVM_LAB").unwrap());
    for mask in 1u32..32 {
        let paths: Vec<_> = (0..5)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| dir.join(format!("pv{i}.raw")))
            .collect();
        let set = evidencefs::LvmSet::scan(paths.iter().rev().map(|p| p.as_path()));
        let (vg, owner) = set.member(&paths[0], 0).unwrap();
        assert!(owner);
        assert_eq!(vg.logical_volumes().len(), 9);
        for lv in vg.logical_volumes() {
            let required = match lv.name.as_str() {
                "linear" => 0b00011,
                "stripes" => 0b00101,
                "r0" => 0b01010,
                "r1" => 0b01100,
                "r5" => 0b00111,
                "r6" => 0b11111,
                "r10" => 0b01111,
                "sparse" | "frozen" => 0b01000,
                other => panic!("unexpected logical volume {other}"),
            };
            let complete = mask & required == required;
            let reason = vg.unreadable_reason(lv);
            assert_eq!(
                reason.is_none(),
                complete,
                "{mask:05b} {} {reason:?}",
                lv.name
            );
            assert_eq!(
                lv.kind == evidencefs::VolumeKind::Ext,
                complete,
                "{mask:05b} {}",
                lv.name
            );
            if complete {
                let fs = evidencefs::fs::ext::ExtFs::open(vg.reader(lv), &lv.name).unwrap();
                let host = fs.read("/etc/hostname", None, 128).unwrap();
                let name = if lv.name == "frozen" {
                    "sparse"
                } else {
                    &lv.name
                };
                assert_eq!(host, format!("rf-{name}\n").as_bytes());
            }
        }
        evidencefs::diag::drain();
    }
}
