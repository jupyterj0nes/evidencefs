//! Read independent MD devices created by the RangeForge Linux guest.
use evidencefs::{
    fs::ext::ExtFs,
    source,
    volume::raid::{self, Policy},
    FileSystem, SharedReader,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
const SETS: [(u32, usize); 6] = [(0, 2), (1, 2), (4, 3), (5, 3), (6, 5), (10, 4)];
fn root() -> PathBuf {
    std::env::var_os("EVIDENCEFS_MD_LAB")
        .expect("EVIDENCEFS_MD_LAB")
        .into()
}
fn disks(level: u32, n: usize) -> Vec<SharedReader> {
    (0..n)
        .map(|i| {
            source::open_image(&root().join(format!("r{level}-{i}.raw")))
                .unwrap()
                .reader
        })
        .collect()
}
fn digest(mut disk: SharedReader) -> String {
    let mut sha = Sha256::new();
    assert_eq!(std::io::copy(&mut disk, &mut sha).unwrap(), disk.len());
    format!("{:x}", sha.finalize())
}
fn expected(level: u32) -> String {
    let lines = std::fs::read_to_string(root().join("arrays.sha256")).unwrap();
    lines
        .lines()
        .find(|line| line.ends_with(&format!("  r{level}")))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .into()
}
fn possible(level: u32, n: usize, bits: u32) -> bool {
    let lost = n - bits.count_ones() as usize;
    match level {
        0 => lost == 0,
        1 => lost < n,
        4 | 5 => lost <= 1,
        6 => lost <= 2,
        10 => bits & 3 != 0 && bits & 12 != 0,
        _ => false,
    }
}
#[test]
#[ignore = "set EVIDENCEFS_MD_LAB to the RangeForge RAID export"]
fn every_disk_subset_matches_linux_or_refuses_to_open() {
    let mut verified = 0;
    let mut refused = 0;
    for (level, n) in SETS {
        let d = disks(level, n);
        let reference = expected(level);
        let full = (1 << n) - 1;
        for bits in (1u32..=full).rev() {
            let chosen: Vec<_> = d
                .iter()
                .enumerate()
                .rev()
                .filter(|(i, _)| bits & (1 << i) != 0)
                .map(|(_, d)| d.clone())
                .collect();
            let strict = raid::assemble_md(&chosen, Policy::Complete);
            assert_eq!(
                strict.is_ok(),
                bits == full,
                "RAID{level} {bits:b} {strict:?}"
            );
            let result = raid::assemble_md(&chosen, Policy::Reconstruct);
            if !possible(level, n, bits) {
                assert_eq!(result.unwrap_err().code, raid::code::RAID_REDUNDANCY);
                refused += 1;
                continue;
            }
            let a = result.unwrap();
            assert_eq!(a.geometry.level, level);
            assert_eq!(a.missing.len(), n - chosen.len());
            assert_eq!(
                digest(a.reader.clone()),
                reference,
                "RAID{level} mask {bits:b}"
            );
            let fs = ExtFs::open(a.reader, "md").unwrap();
            assert_eq!(
                fs.read("/etc/hostname", None, 128).unwrap(),
                format!("rf-md{level}\n").as_bytes()
            );
            verified += 1;
            eprintln!("RAID{level} {bits:05b} verified");
        }
    }
    assert_eq!((verified, refused), (37, 29));
}
#[test]
#[ignore = "set EVIDENCEFS_MD_LAB to the RangeForge RAID export"]
fn explicit_controller_offsets_read_the_same_logical_bytes() {
    for (level, n) in SETS {
        let d = disks(level, n);
        let g = raid::inspect(&d[0]).unwrap().unwrap().geometry;
        let offset = if level == 1 { 0 } else { 1 << 20 };
        let mut slots: Vec<_> = d.into_iter().map(|d| Some(d.at(offset))).collect();
        if level != 0 {
            slots[0] = None;
        }
        if level == 6 {
            slots[2] = None;
        }
        let array = g.controller(slots, Policy::Reconstruct).unwrap();
        assert_eq!(digest(array.reader), expected(level));
    }
}

#[test]
#[ignore = "set EVIDENCEFS_DDF_LAB to the RangeForge DDF export"]
fn ddf_recovers_every_missing_member_by_reference_number() {
    let dir = PathBuf::from(std::env::var_os("EVIDENCEFS_DDF_LAB").expect("EVIDENCEFS_DDF_LAB"));
    let reference = std::fs::read_to_string(dir.join("arrays.sha256")).unwrap();
    let expected = reference.split_whitespace().next().unwrap();
    let disks: Vec<_> = (0..3)
        .map(|i| {
            source::open_image(&dir.join(format!("d{i}.raw")))
                .unwrap()
                .reader
        })
        .collect();
    for mask in 1u32..=7 {
        let chosen: Vec<_> = disks
            .iter()
            .enumerate()
            .rev()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, d)| d.clone())
            .collect();
        let strict = raid::assemble_ddf(&chosen, Policy::Complete);
        assert_eq!(strict.is_ok(), mask == 7, "{strict:?}");
        let result = raid::assemble_ddf(&chosen, Policy::Reconstruct);
        if mask.count_ones() == 1 {
            assert_eq!(result.unwrap_err().code, raid::code::RAID_REDUNDANCY);
            continue;
        }
        let a = result.unwrap();
        assert_eq!(digest(a.reader.clone()), expected);
        let fs = ExtFs::open(a.reader, "ddf").unwrap();
        assert_eq!(fs.read("/etc/hostname", None, 128).unwrap(), b"rf-ddf\n");
    }
}

#[test]
#[ignore = "set EVIDENCEFS_LVM_LAB to the RangeForge LVM export"]
fn dm_raid_missing_legs_match_original_linux_lvs() {
    let dir = PathBuf::from(std::env::var_os("EVIDENCEFS_LVM_LAB").expect("EVIDENCEFS_LVM_LAB"));
    let reference = std::fs::read_to_string(dir.join("volumes.sha256")).unwrap();
    let disks: Vec<_> = (0..5)
        .map(|i| {
            source::open_image(&dir.join(format!("pv{i}.raw")))
                .unwrap()
                .reader
        })
        .collect();
    let mut verified = 0;
    for (level, slots) in [
        (1, &[2, 3][..]),
        (5, &[0, 1, 2]),
        (6, &[0, 1, 2, 3, 4]),
        (10, &[0, 1, 2, 3]),
    ] {
        let name = format!("r{level}");
        let expected = reference
            .lines()
            .find(|line| line.ends_with(&format!("/{name}")))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        for mask in 1u32..1 << slots.len() {
            let chosen = slots
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, &i)| (disks[i].clone(), format!("pv{i}")))
                .collect();
            let groups = evidencefs::VolumeGroup::assemble_with_policy(chosen, Policy::Reconstruct);
            let vg = &groups[0];
            let lv = vg
                .logical_volumes()
                .iter()
                .find(|l| l.name == name)
                .unwrap();
            let reason = vg.unreadable_reason(lv);
            assert_eq!(
                reason.is_none(),
                possible(level, slots.len(), mask),
                "{name} {mask:b} {reason:?}"
            );
            if reason.is_none() {
                assert_eq!(digest(vg.reader(lv)), expected, "{name} {mask:b}");
                verified += 1;
            }
        }
    }
    assert_eq!(verified, 32);
}

#[test]
#[ignore = "set EVIDENCEFS_MD_LAB and EVIDENCEFS_DDF_LAB to the RangeForge exports"]
fn direct_evidence_mounts_one_virtual_disk_including_degraded_members() {
    let ddf = PathBuf::from(std::env::var_os("EVIDENCEFS_DDF_LAB").unwrap());
    for (paths, hostname) in [
        (vec![ddf.join("d2.raw"), ddf.join("d1.raw")], "rf-ddf"),
        (vec![root().join("r1-0.raw")], "rf-md1"),
        (
            vec![
                root().join("r6-0.raw"),
                root().join("r6-2.raw"),
                root().join("r6-4.raw"),
            ],
            "rf-md6",
        ),
    ] {
        let opts = evidencefs::OpenOptions::default();
        assert!(evidencefs::Evidence::open_raid(&paths, &opts, Policy::Complete).is_err());
        let ev = evidencefs::Evidence::open_raid(&paths, &opts, Policy::Reconstruct).unwrap();
        assert_eq!(ev.mounts.len(), 1);
        assert_eq!(ev.image.as_ref().unwrap().segments, paths);
        assert_eq!(
            ev.mounts[0].fs.read("/etc/hostname", None, 128).unwrap(),
            format!("{hostname}\n").as_bytes()
        );
    }
}

#[test]
#[ignore = "set EVIDENCEFS_DDF_LAB to a RangeForge DDF export"]
fn damaged_ddf_headers_and_tables_are_not_missing_members() {
    use std::io::{Seek, SeekFrom, Write};
    let ddf = PathBuf::from(std::env::var_os("EVIDENCEFS_DDF_LAB").unwrap());
    let f = source::open_image(&ddf.join("d0.raw")).unwrap().reader;
    let other = source::open_image(&ddf.join("d1.raw")).unwrap().reader;
    let load = |at| u64::from_be_bytes(f.bytes_at(at, 8).unwrap().try_into().unwrap());
    let anchor = f.len() - 512;
    let primary = load(anchor + 96) * 512;
    let secondary = load(anchor + 104) * 512;
    let offset = |i: u64| {
        u32::from_be_bytes(f.bytes_at(primary + i, 4).unwrap().try_into().unwrap()) as u64 * 512
    };
    let mut tmp = tempfile::tempfile().unwrap();
    // Only copy the two metadata regions into the temporary file.
    tmp.set_len(f.len()).unwrap();
    let start = primary.min(secondary);
    tmp.seek(SeekFrom::Start(start)).unwrap();
    std::io::copy(&mut f.at(start), &mut tmp).unwrap();
    for at in [
        anchor + 4,
        primary + 4,
        secondary + 4,
        primary + offset(216) + 512,
        secondary + offset(224) + 8,
    ] {
        let byte = f.bytes_at(at, 1).unwrap()[0];
        let mut write = |v| {
            tmp.seek(SeekFrom::Start(at)).unwrap();
            tmp.write_all(&[v]).unwrap();
        };
        write(byte ^ 1);
        let invalid = SharedReader::new(Box::new(tmp.try_clone().unwrap())).unwrap();
        let err = raid::assemble_ddf(&[other.clone(), invalid], Policy::Reconstruct).unwrap_err();
        assert!(matches!(
            err.code,
            raid::code::DDF_CRC | raid::code::DDF_STATE
        ));
        tmp.seek(SeekFrom::Start(at)).unwrap();
        tmp.write_all(&[byte]).unwrap();
    }
    assert_eq!(
        raid::assemble_ddf(&[f.clone(), f], Policy::Reconstruct)
            .unwrap_err()
            .code,
        raid::code::RAID_DUPLICATE
    );
}
