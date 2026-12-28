//! Small independent parity vectors and failure paths run without lab images.
use evidencefs::{
    diag,
    source::SharedReader,
    volume::raid::{code::*, Geometry, Policy},
};
use std::{io::Cursor, process::Command};

fn disk(bytes: &[u8]) -> Option<SharedReader> {
    Some(SharedReader::from_bytes(
        bytes.iter().flat_map(|&v| [v; 512]).collect(),
    ))
}

fn geometry(level: u32, layout: u32, blocks: u64) -> Geometry {
    Geometry {
        level,
        layout,
        chunk_bytes: 512,
        logical_bytes: blocks * 512,
    }
}
fn vector(g: Geometry, parts: &[Option<SharedReader>], expected: &[u8]) {
    let a = g.controller(parts.to_vec(), Policy::Reconstruct).unwrap();
    let data: Vec<_> = expected.iter().flat_map(|&v| [v; 512]).collect();
    assert_eq!(a.reader.bytes_at(0, data.len()).unwrap(), data);
    for start in [1, 510, 511, 512, 513, data.len() - 1] {
        if start >= data.len() {
            continue;
        }
        let n = 257.min(data.len() - start);
        assert_eq!(
            a.reader.bytes_at(start as u64, n).unwrap(),
            data[start..start + n]
        );
    }
    assert!(a.reader.bytes_at(data.len() as u64, 1).is_none());
}
#[test]
fn raid0_unaligned() {
    vector(
        geometry(0, 0, 4),
        &[disk(&[1, 3]), disk(&[2, 4])],
        &[1, 2, 3, 4],
    );
}
#[test]
fn raid0_missing_even_in_recovery_mode() {
    let e = geometry(0, 0, 2)
        .controller(vec![disk(&[1]), None], Policy::Reconstruct)
        .unwrap_err();
    assert_eq!(e.code, RAID_REDUNDANCY);
}
#[test]
fn mirror_disagreement_is_an_error() {
    let a = geometry(1, 0, 1)
        .controller(vec![disk(&[1]), disk(&[2])], Policy::Complete)
        .unwrap();
    assert!(a.reader.bytes_at(0, 1).is_none());
    assert!(diag::has(RAID_MIRROR));
}
#[test]
fn two_missing_members_in_different_pairs() {
    vector(
        geometry(10, 258, 4),
        &[None, disk(&[1, 3]), disk(&[2, 4]), None],
        &[1, 2, 3, 4],
    );
}
#[test]
fn two_missing_members_in_the_same_pair() {
    assert_eq!(
        geometry(10, 258, 2)
            .controller(
                vec![None, None, disk(&[2]), disk(&[2])],
                Policy::Reconstruct
            )
            .unwrap_err()
            .code,
        RAID_REDUNDANCY
    );
}
#[test]
fn raid4_rebuild_from_xor() {
    vector(
        geometry(4, 0, 4),
        &[disk(&[2, 4]), None, disk(&[1, 1])],
        &[2, 3, 4, 5],
    );
}
#[test]
fn raid5_rotation_all_erasures() {
    // Left symmetric rows [A B P], [D P C], [P E F].
    for lost in 0..=3 {
        let mut d = vec![disk(&[1, 4, 3]), disk(&[2, 7, 5]), disk(&[3, 3, 6])];
        if lost < 3 {
            d[lost] = None;
        }
        vector(geometry(5, 2, 6), &d, &[1, 2, 3, 4, 5, 6]);
    }
}
#[test]
fn raid5_bad_parity_on_second_row_does_not_poison_cache() {
    let d = vec![disk(&[1, 4]), disk(&[2, 8]), disk(&[3, 3])];
    let a = geometry(5, 2, 4).controller(d, Policy::Complete).unwrap();
    assert_eq!(a.reader.bytes_at(0, 1), Some(vec![1]));
    assert!(a.reader.bytes_at(1024, 1).is_none());
    assert!(diag::has(RAID_PARITY));
    assert_eq!(a.reader.bytes_at(512, 1), Some(vec![2]));
}
#[test]
fn raid6_p_and_q_all_two_disk_erasures() {
    // Fixed trailing P,Q. Data [0x81, 0x94] gives P=0x15, Q=0xb4.
    for i in 0..4 {
        for j in i + 1..4 {
            let mut d = vec![disk(&[0x81]), disk(&[0x94]), disk(&[0x15]), disk(&[0xb4])];
            d[i] = None;
            d[j] = None;
            vector(geometry(6, 5, 2), &d, &[0x81, 0x94]);
        }
    }
}
#[test]
fn raid6_single_loss_cross_checks_remaining_parity() {
    let a = geometry(6, 5, 2)
        .controller(
            vec![None, disk(&[0x94]), disk(&[0x15]), disk(&[0xb5])],
            Policy::Reconstruct,
        )
        .unwrap();
    assert!(a.reader.bytes_at(0, 1).is_none());
    assert!(diag::has(RAID_PARITY));
}
#[test]
fn supplied_read_error_never_becomes_an_erasure() {
    let short = SharedReader::with_len(Box::new(Cursor::new(vec![1; 10])), 512);
    let a = geometry(1, 0, 1)
        .controller(vec![Some(short), disk(&[1])], Policy::Reconstruct)
        .unwrap();
    assert!(a.reader.bytes_at(0, 512).is_none());
    assert!(diag::has(RAID_READ));
}
#[test]
fn rejects_empty_or_unaligned_data() {
    for size in [0, 1, 513, u64::MAX] {
        let mut g = geometry(5, 2, 2);
        g.logical_bytes = size;
        assert_eq!(
            g.controller(vec![disk(&[0]); 3], Policy::Complete)
                .unwrap_err()
                .code,
            RAID_GEOMETRY
        );
    }
}
#[test]
fn controller_rejects_invalid_chunk() {
    for chunk in [0, 511, 900, 4097, 1 << 25, u64::MAX] {
        let mut g = geometry(0, 0, 2);
        g.chunk_bytes = chunk;
        assert_eq!(
            g.controller(vec![disk(&[0]); 2], Policy::Complete)
                .unwrap_err()
                .code,
            RAID_GEOMETRY
        );
    }
}
#[test]
fn short_component_fails_before_reading() {
    assert_eq!(
        geometry(1, 0, 2)
            .controller(vec![disk(&[1]), disk(&[1, 2])], Policy::Reconstruct)
            .unwrap_err()
            .code,
        RAID_BOUNDS
    );
}
#[test]
fn md_and_ddf_are_explicit_formats() {
    assert_eq!(
        evidencefs::volume::raid::assemble_md(&[], Policy::Complete)
            .unwrap_err()
            .code,
        RAID_INCOMPLETE
    );
    assert_eq!(
        evidencefs::volume::raid::assemble_ddf(&[disk(&[1]).unwrap()], Policy::Complete)
            .unwrap_err()
            .code,
        DDF_HEADER
    );
}
#[test]
fn all_raid_diagnostics_are_registered() {
    for id in 320..=349 {
        let c = diag::lookup(&id.to_string()).unwrap();
        assert_eq!(c.id, id);
        assert!(!c.help.is_empty());
    }
}
#[test]
fn command_checks_hash_before_publishing() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::write(p.join("m.raw"), [0x53; 512]).unwrap();
    fs::write(p.join("config.json"),r#"{"level":1,"layout":0,"chunk_bytes":0,"logical_bytes":512,"slots":[null,{"file":"m.raw","offset_bytes":0}]}"#).unwrap();
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_evidencefs-raid"))
            .current_dir(p)
            .args(["--controller", "config.json", "--output", "out.raw"])
            .args(extra)
            .output()
            .unwrap()
    };
    let wrong = run(&["--degraded", "--sha256", &"0".repeat(64)]);
    assert!(!wrong.status.success() && String::from_utf8_lossy(&wrong.stderr).contains("EF344"));
    assert_eq!(fs::read_dir(p).unwrap().count(), 2);
    assert!(!run(&[]).status.success());
    assert!(!p.join("out.raw").exists());
    assert!(run(&["--degraded"]).status.success());
    assert_eq!(fs::read(p.join("out.raw")).unwrap(), [0x53; 512]);
    assert!(!run(&["--degraded"]).status.success());
}
