//! Read-only ISO 9660 and Joliet directory trees (ECMA-119, sections 9–10).
//! The recording time is not a last-write time. Leave the MACB fields unset.
//! Interleaving, multi-extent files and spanned volumes are reported explicitly.
use super::{join, normalize, Entry, EntryKind, FileSystem, FsKind, Progress, Sink};
use crate::{
    error::{Error, Result},
    source::SharedReader,
};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

pub mod code {
    crate::codes! {
        ISO_DESCRIPTOR = 520, "the ISO 9660 volume descriptors are missing, inconsistent or truncated";
        ISO_RECORD = 521, "an ISO directory record is malformed, ambiguous or outside the volume";
        ISO_LAYOUT = 522, "unsupported ISO layout. Use a single volume with 2048-byte blocks and contiguous extents";
        ISO_READ = 523, "the optical image could not be read completely";
    }
}

const BLOCK: usize = 2048;
#[derive(Clone, Copy, Debug)]
struct Extent {
    start: u64,
    len: u64,
}
#[derive(Clone, Debug)]
struct Node {
    item: Entry,
    data: Extent,
}
type Children = BTreeMap<String, Node>;

pub struct IsoFs {
    image: SharedReader,
    root: Node,
    limit: u64,
    label: String,
    joliet: bool,
    // Keep only the last directory so reading siblings doesn't repeatedly scan the disc.
    recent: Mutex<Option<(String, Arc<Children>)>>,
}

fn bad(why: &str) -> Error {
    Error::recorded(code::ISO_RECORD, why)
}
fn layout(why: &str) -> Error {
    Error::recorded(code::ISO_LAYOUT, why)
}

fn both16(b: &[u8]) -> Result<u16> {
    let n = u16::from_le_bytes([b[0], b[1]]);
    if n != u16::from_be_bytes([b[2], b[3]]) {
        return Err(bad("inconsistent 16-bit field"));
    }
    Ok(n)
}
fn both32(b: &[u8]) -> Result<u64> {
    let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    if n != u32::from_be_bytes([b[4], b[5], b[6], b[7]]) {
        return Err(bad("inconsistent 32-bit field"));
    }
    Ok(n.into())
}

fn text(b: &[u8], joliet: bool) -> Result<String> {
    if joliet {
        let (pairs, tail) = b.as_chunks::<2>();
        if !tail.is_empty() {
            return Err(bad("odd-length Joliet identifier"));
        }
        String::from_utf16(
            &pairs
                .iter()
                .map(|p| u16::from_be_bytes(*p))
                .collect::<Vec<_>>(),
        )
        .map_err(|_| bad("invalid Joliet identifier"))
    } else {
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| bad("invalid primary identifier"))
    }
}
fn extent(record: &[u8], limit: u64) -> Result<Extent> {
    if record.len() < 34 || record[32] == 0 || 33 + usize::from(record[32]) > record.len() {
        return Err(bad("short directory record"));
    }
    if record[25] & 0x80 != 0 || record[26] != 0 || record[27] != 0 || both16(&record[28..])? != 1 {
        return Err(layout("multi-extent, interleaved or multi-volume entry"));
    }
    let start = (both32(&record[2..])? + u64::from(record[1])) * BLOCK as u64;
    let len = both32(&record[10..])?;
    if start + len > limit {
        return Err(bad("extent exceeds image"));
    }
    if record[25] & 2 != 0 && (len == 0 || len > 64 << 20) {
        return Err(layout("directory is empty or over 64 MiB"));
    }
    Ok(Extent { start, len })
}
impl IsoFs {
    pub fn open(image: SharedReader) -> Result<Self> {
        let mut primary = None;
        let mut enhanced = None;
        let mut terminated = false;
        for lba in 16..80 {
            let b = image
                .bytes_at(lba * BLOCK as u64, BLOCK)
                .ok_or_else(|| Error::recorded(code::ISO_DESCRIPTOR, "descriptor read"))?;
            if &b[1..6] != b"CD001" {
                return Err(Error::recorded(code::ISO_DESCRIPTOR, "missing CD001"));
            }
            match b[0] {
                1 if b[6] == 1 => primary = Some(b),
                2 if b[6] == 1 && matches!(&b[88..91], b"%/@" | b"%/C" | b"%/E") => {
                    enhanced = Some(b)
                }
                255 => {
                    terminated = true;
                    break;
                }
                _ => {}
            }
        }
        if !terminated || primary.is_none() {
            return Err(Error::recorded(
                code::ISO_DESCRIPTOR,
                "incomplete descriptor set",
            ));
        }
        let joliet = enhanced.is_some();
        let b = enhanced.or(primary).ok_or_else(|| bad("no volume"))?;
        if both16(&b[128..])? != BLOCK as u16 || both16(&b[120..])? != 1 || both16(&b[124..])? != 1
        {
            return Err(layout("block size or volume set"));
        }
        let limit = both32(&b[80..])? * BLOCK as u64;
        if limit > image.len() || b[156] != 34 || b[181] & 2 == 0 || b[188] != 1 || b[189] != 0 {
            return Err(Error::recorded(
                code::ISO_DESCRIPTOR,
                "root record or volume length",
            ));
        }
        let root = Node {
            item: Entry::new("/", EntryKind::Dir),
            data: extent(&b[156..190], limit)?,
        };
        let label = text(&b[40..72], joliet)?
            .trim_end_matches([' ', '\0'])
            .to_owned();
        Ok(Self {
            image,
            root,
            limit,
            label,
            joliet,
            recent: Mutex::new(None),
        })
    }
    fn children(&self, dir: &Node) -> Result<Arc<Children>> {
        if !dir.item.is_dir() {
            return Err(Error::recorded(super::code::FS_NOT_A_DIR, &dir.item.path));
        }
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((path, entries)) = recent.as_ref() {
            if path == &dir.item.path {
                return Ok(entries.clone());
            }
        }
        let mut out = Children::new();
        let mut block = [0u8; BLOCK];
        for offset in (0..dir.data.len).step_by(BLOCK) {
            let n = (dir.data.len - offset).min(BLOCK as u64) as usize;
            self.image
                .read_at(dir.data.start + offset, &mut block[..n])
                .map_err(|e| Error::recorded(code::ISO_READ, e.to_string()))?;
            let mut cursor = 0;
            while cursor < n && block[cursor] != 0 {
                let end = cursor + usize::from(block[cursor]);
                if end > n {
                    return Err(bad("record crosses sector boundary"));
                }
                let r = &block[cursor..end];
                cursor = end;
                let data = extent(r, self.limit)?;
                let raw = &r[33..33 + usize::from(r[32])];
                if raw == [0] || raw == [1] {
                    continue;
                }
                let is_dir = r[25] & 2 != 0;
                let mut name = text(raw, self.joliet)?;
                if !is_dir && name.ends_with(";1") {
                    name.truncate(name.len() - 2);
                    if name.ends_with('.') {
                        name.pop();
                    }
                }
                if name.is_empty()
                    || name == "."
                    || name == ".."
                    || name.contains(['/', '\\', '\0'])
                {
                    return Err(bad("invalid file identifier"));
                }
                let mut item = Entry::new(
                    &join(&dir.item.path, &name),
                    if is_dir {
                        EntryKind::Dir
                    } else {
                        EntryKind::File
                    },
                );
                if !is_dir {
                    item.size = data.len;
                }
                if out
                    .insert(name.to_lowercase(), Node { item, data })
                    .is_some()
                {
                    return Err(bad("ambiguous identifier"));
                }
            }
        }
        let result = Arc::new(out);
        *recent = Some((dir.item.path.clone(), result.clone()));
        Ok(result)
    }
    fn lookup(&self, path: &str) -> Result<Node> {
        let mut node = self.root.clone();
        let mut seen = HashSet::from([node.data.start]);
        for part in normalize(path).split('/').filter(|p| !p.is_empty()) {
            node = self
                .children(&node)?
                .get(&part.to_lowercase())
                .cloned()
                .ok_or_else(|| Error::new(super::code::FS_NOT_FOUND, path))?;
            if node.item.is_dir() && !seen.insert(node.data.start) {
                return Err(bad("directory cycle"));
            }
        }
        Ok(node)
    }
}
impl FileSystem for IsoFs {
    fn kind(&self) -> FsKind {
        FsKind::Iso9660
    }
    fn size(&self) -> Option<u64> {
        Some(self.limit)
    }
    fn label(&self) -> Option<String> {
        (!self.label.is_empty()).then(|| self.label.clone())
    }
    fn metadata(&self, path: &str) -> Result<Entry> {
        Ok(self.lookup(path)?.item)
    }
    fn read_dir(&self, path: &str) -> Result<Vec<Entry>> {
        Ok(self
            .children(&self.lookup(path)?)?
            .values()
            .map(|n| n.item.clone())
            .collect())
    }
    fn copy_to(
        &self,
        path: &str,
        stream: Option<&str>,
        sink: Sink<'_>,
        mut progress: Option<Progress<'_>>,
    ) -> Result<u64> {
        if stream.is_some() {
            return Err(Error::new(super::code::FS_NOT_FOUND, path));
        }
        let node = self.lookup(path)?;
        if !node.item.is_file() {
            return Err(Error::new(super::code::FS_NOT_A_FILE, path));
        }
        let mut done = 0;
        let mut buf = vec![0u8; 128 << 10];
        while done < node.data.len {
            let n = (node.data.len - done).min(buf.len() as u64) as usize;
            self.image
                .read_at(node.data.start + done, &mut buf[..n])
                .and_then(|_| sink.write_all(&buf[..n]))
                .map_err(|e| Error::recorded(code::ISO_READ, format!("{path}: {e}")))?;
            done += n as u64;
            if let Some(cb) = progress.as_deref_mut() {
                cb(done, node.data.len);
            }
        }
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair32(b: &mut [u8], n: u32) {
        b[..4].copy_from_slice(&n.to_le_bytes());
        b[4..8].copy_from_slice(&n.to_be_bytes());
    }
    fn pair16(b: &mut [u8], n: u16) {
        b[..2].copy_from_slice(&n.to_le_bytes());
        b[2..4].copy_from_slice(&n.to_be_bytes());
    }
    fn record(b: &mut [u8], name: &[u8], lba: u32, size: u32, dir: bool) {
        b[0] = (33 + name.len()).next_multiple_of(2) as u8;
        b[32] = name.len() as u8;
        b[33..33 + name.len()].copy_from_slice(name);
        b[25] = if dir { 2 } else { 0 };
        pair32(&mut b[2..], lba);
        pair32(&mut b[10..], size);
        pair16(&mut b[28..], 1);
    }
    fn image(joliet: bool) -> Vec<u8> {
        let mut disk = vec![0; BLOCK * 26];
        for (i, t) in [0u8, 1, if joliet { 2 } else { 255 }, 255]
            .into_iter()
            .enumerate()
        {
            let b = &mut disk[(16 + i) * BLOCK..];
            b[0] = t;
            b[1..7].copy_from_slice(b"CD001\x01");
            if t == 2 {
                b[88..91].copy_from_slice(b"%/E");
            }
            pair32(&mut b[80..], 26);
            pair16(&mut b[120..], 1);
            pair16(&mut b[124..], 1);
            pair16(&mut b[128..], BLOCK as u16);
            record(&mut b[156..], &[0], 20, 4096, true);
        }
        record(&mut disk[20 * BLOCK..], &[0], 20, 4096, true);
        let name = if joliet {
            "año.txt;1"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect::<Vec<_>>()
        } else {
            b"NOTE.TXT;1".to_vec()
        };
        record(&mut disk[21 * BLOCK..], &name, 22, 3000, false);
        disk[22 * BLOCK..22 * BLOCK + 3000].fill(42);
        disk
    }
    fn open(d: Vec<u8>) -> Result<IsoFs> {
        IsoFs::open(SharedReader::from_bytes(d))
    }
    #[test]
    fn primary_and_joliet_span_sector_boundaries() {
        for (joliet, name) in [(false, "NOTE.TXT"), (true, "año.txt")] {
            let f = open(image(joliet)).unwrap();
            assert_eq!(f.read_dir("/").unwrap()[0].name, name);
            let mut last = (0, 0);
            let mut bytes = Vec::new();
            assert_eq!(
                f.copy_to(
                    &format!("/{}", name.to_uppercase()),
                    None,
                    &mut bytes,
                    Some(&mut |n, t| last = (n, t))
                )
                .unwrap(),
                3000
            );
            assert_eq!(bytes, vec![42; 3000]);
            assert_eq!(last, (3000, 3000));
            assert!(f.read_dir(name).is_err());
            assert!(f.metadata("/missing").is_err());
        }
    }
    #[test]
    fn declared_volume_must_fit_the_image() {
        let mut d = image(false);
        d.pop();
        assert_eq!(open(d).err().unwrap().code, code::ISO_DESCRIPTOR);
    }
    #[test]
    fn extent_cannot_escape_the_declared_volume() {
        let mut d = image(false);
        pair32(&mut d[21 * BLOCK + 2..], 25);
        assert_eq!(
            open(d).unwrap().read_dir("/").unwrap_err().code,
            code::ISO_RECORD
        );
    }
    #[test]
    fn descriptor_without_terminator_fails() {
        let mut d = image(false);
        d[18 * BLOCK + 1] = 0;
        assert!(open(d).is_err());
    }
    #[test]
    fn multi_extent_record_is_not_a_complete_file() {
        let mut d = image(false);
        d[21 * BLOCK + 25] = 128;
        assert_eq!(
            open(d).unwrap().read_dir("/").unwrap_err().code,
            code::ISO_LAYOUT
        );
    }
    #[test]
    fn invalid_length_or_byte_order_is_rejected() {
        for offset in [0, 6, 32] {
            let mut d = image(false);
            d[21 * BLOCK + offset] = if offset == 0 { 1 } else { 255 };
            assert_eq!(
                open(d).unwrap().read_dir("/").unwrap_err().code,
                code::ISO_RECORD
            );
        }
    }
    #[test]
    fn looping_directories_are_not_followed() {
        let mut d = image(false);
        record(&mut d[21 * BLOCK..], b"LOOP", 20, 4096, true);
        assert!(open(d).unwrap().read_dir("/LOOP").is_err());
    }
    #[test]
    fn mounts_iso_by_extension_or_raw_signature() {
        let d = tempfile::tempdir().unwrap();
        for name in ["disc.iso", "disc.raw"] {
            let p = d.path().join(name);
            std::fs::write(&p, image(false)).unwrap();
            assert!(crate::source::is_primary_image_segment(&p));
            let ev = crate::Evidence::open(&p, &Default::default()).unwrap();
            assert_eq!(ev.mounts[0].fs.kind(), FsKind::Iso9660);
            assert_eq!(
                ev.mounts[0].fs.read("/NOTE.TXT", None, 4000).unwrap().len(),
                3000
            );
        }
    }
}
