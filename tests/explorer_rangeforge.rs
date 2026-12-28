//! Run with the unmodified five-member RangeForge LVM fixture.
use evidencefs::{Evidence, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
#[test]
#[ignore = "set EVIDENCEFS_LVM_LAB to the RangeForge five-PV fixture"]
fn rangeforge_pages_streams_and_raw_pv_coordinates_agree() {
    let root = PathBuf::from(std::env::var_os("EVIDENCEFS_LVM_LAB").unwrap());
    let inputs: Vec<_> = (0..5).map(|k| root.join(format!("pv{k}.raw"))).collect();
    let ev = Evidence::open_images(&inputs, &OpenOptions::default()).unwrap();
    let mut mapped = 0;
    let mut checked = 0;
    for (i, m) in ev.mounts.iter().enumerate() {
        let path = "/home/rf/span.bin";
        let e = m.fs.metadata(path).unwrap();
        let data = m.fs.read(path, None, 64 << 20).unwrap();
        assert_eq!(data.len(), e.size as usize);
        assert!(data.len() > 16 << 20);
        for at in [0, 1, 4093, (16 << 20) - 129, data.len() - 15, data.len()] {
            let page = m.fs.read_range(path, None, at as u64, 4103).unwrap();
            assert_eq!(page, data[at..(at + 4103).min(data.len())], "{}", m.label);
        }
        let layout = m.fs.layout(&e, None).unwrap();
        assert!(layout.fields.iter().any(|(k, _)| *k == "Inode"));
        assert!(!layout.runs.is_empty());
        assert_eq!(ev.partition_start(i), None);
        if m.label.ends_with("_linear") || m.label.ends_with("_stripes") {
            let mut covered = 0;
            let mut disks = std::collections::BTreeSet::new();
            for run in layout.runs {
                let mut pos = 0;
                while pos < run.length {
                    let pv = ev.pv_coordinate(i, run.volume.unwrap() + pos).unwrap();
                    let n = pv.available.min(run.length - pos);
                    assert!(n > 0);
                    let mut raw = vec![0; n as usize];
                    let index: usize = pv.name.strip_prefix("pv").unwrap().parse().unwrap();
                    let mut disk = std::fs::File::open(&inputs[index]).unwrap();
                    disk.seek(SeekFrom::Start(pv.offset)).unwrap();
                    disk.read_exact(&mut raw).unwrap();
                    let a = (run.file + pos) as usize;
                    assert!(
                        raw == data[a..a + n as usize],
                        "{} {} +{}",
                        m.label,
                        pv.name,
                        pv.offset
                    );
                    if a > 0 {
                        let page = m.fs.read_range(path, None, a as u64 - 1, 2).unwrap();
                        assert_eq!(page, data[a - 1..a + 1]);
                    }
                    disks.insert(pv.uuid);
                    pos += n;
                    covered += n;
                }
            }
            assert!(disks.len() >= 2);
            assert_eq!(covered, e.size);
            mapped += 1;
        }
        checked += 1;
    }
    assert_eq!(mapped, 2);
    assert_eq!(checked, 9);
}
