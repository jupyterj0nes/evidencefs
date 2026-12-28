//! A real, cleanly unmounted ext4 image. The test guest prefilled its device
//! with 'Z', ran mkfs.ext4 with nodiscard, and used fallocate for three 4 KiB
//! blocks. Linux wrote only to the first and last. The middle must read zero.
use evidencefs::{fs::ext::ExtFs, FileSystem, SharedReader};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::io::Read;

#[test]
fn unwritten_middle_block_is_zero_without_displacing_the_last() {
    let source = include_bytes!("fixtures/ext4-unwritten.img.gz");
    let mut bytes = Vec::new();
    GzDecoder::new(&source[..]).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 8 << 20);
    let fs = ExtFs::open(SharedReader::from_bytes(bytes), "preallocated").unwrap();
    let data = fs.read("/example", None, 12288).unwrap();
    assert_eq!(&data[0..5], b"FIRST");
    assert_eq!(&data[8192..8196], b"LAST");
    assert!(data[4096..8192].iter().all(|&b| b == 0));
    let page = fs.read_range("/example", None, 4094, 4102).unwrap();
    assert_eq!(page, data[4094..8196]);
    let e = fs.metadata("/example").unwrap();
    let map = fs.layout(&e, None).unwrap();
    let hole = map.runs.iter().find(|r| r.file == 4096).unwrap();
    assert_eq!(hole.kind, "unwritten");
    assert_eq!(hole.volume, None);
    assert_eq!(hole.length, 4096);
    // sha256sum on the mounted filesystem under Linux 6.12.
    assert_eq!(
        format!("{:x}", Sha256::digest(&data)),
        "ccefecb14a6e48ccfbb4109aa1e33d24030ed258b044dd73ed684f35e3d1cb43"
    );
}
