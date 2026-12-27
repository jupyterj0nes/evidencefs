//! LVM2 volume groups. The logical volumes inside are read in place through the `lvm2`
//! crate's extent map. A volume group may span several physical volumes (disks): the PVs
//! are assembled together ([`VolumeGroup`]) and each extent is read from the disk that
//! holds it. Linear layouts are read; striped (more than one stripe), mirrored and thin
//! layouts are reported, not read. An extent whose PV is not in the evidence is reported
//! up front, naming the missing disk, instead of failing part-way through a read.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

use crate::diag;
use crate::error::{Error, Result};
use crate::source::SharedReader;
use crate::volume::{self, VolumeKind};

pub mod code {
    crate::codes! {
        LVM_OPEN = 300, "the LVM2 metadata of the physical volume could not be parsed; the PV is damaged, or it is only one PV of a volume group that spans several disks";
        LVM_NO_LVS = 301, "the volume group has no logical volumes; nothing to read";
        LVM_LV_UNREADABLE = 302, "a logical volume could not be opened through the extent map; its segments are not on this physical volume or use a layout the lvm2 crate does not resolve";
        LVM_LAYOUT_UNSUPPORTED = 303, "a logical volume segment is striped across several PVs, mirrored or thin; only linear segments (one stripe) are read, dump the LV from a live system for the rest";
        LVM_LISTED = 304, "the logical volumes of the volume group, with their sizes and what they hold";
        LVM_LV_READ = 305, "a read inside a logical volume failed; the extent it maps to is beyond the image or unreadable";
        LVM_VG_ASSEMBLED = 306, "a volume group was assembled from its physical volumes: the VG, how many PVs were found, and how many logical volumes are fully readable";
        LVM_VG_INCOMPLETE = 307, "the volume group lists physical volumes that are not in the evidence; logical volumes whose extents all fall on the present PVs are read, the others name the missing disk and are not read; add the images of the missing PVs";
        LVM_VG_SEQNO_MISMATCH = 308, "the physical volumes of the volume group carry metadata of different sequence numbers; the newest (highest seqno) was taken as the truth and the stale PV is named, it may have been imaged at a different time";
    }
}

/// One logical volume of a volume group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalVolume {
    pub vg: String,
    pub name: String,
    pub size: u64,
    pub kind: VolumeKind,
}

impl LogicalVolume {
    /// `partition_<n>_lvm_<vg>_<lv>`: the folder name the c00pr tools stage an LV under.
    pub fn dir_name(&self, partition_index: usize) -> String {
        format!("partition_{partition_index}_lvm_{}_{}", sanitize(&self.vg), sanitize(&self.name))
    }

    /// `vg/lv`.
    pub fn label(&self) -> String {
        format!("{}/{}", self.vg, self.name)
    }
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect()
}

/// What the LVM parser takes on trust, checked: the label's offset to the physical volume
/// header lies inside the label sector, the first metadata area lies inside the volume, and
/// the metadata text it points at is of a size LVM writes (kilobytes to a few megabytes),
/// not whatever the header says.
fn label_is_sane(pv: &SharedReader) -> std::result::Result<(), String> {
    const MAX_METADATA: u64 = 64 << 20;
    let le32 = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
    let le64 = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let label = pv.bytes_at(512, 512).ok_or("the label sector cannot be read")?;
    if &label[..8] != b"LABELONE" {
        return Err("no LVM label".to_string());
    }
    // label header: id[8] sector[8] crc[4] offset[4] type[8]; then the PV header:
    // uuid[32] size[8], data areas (offset, size)… ended by a zero pair, metadata areas
    // (offset, size)… ended by a zero pair
    let pvh = le32(&label, 20);
    if !(32..=512 - 40 - 16).contains(&pvh) {
        return Err(format!("the label points {pvh} bytes into its sector for the volume header"));
    }
    let mut at = pvh + 40;
    while at + 16 <= 512 && (le64(&label, at) != 0 || le64(&label, at + 8) != 0) {
        at += 16;
    }
    at += 16;
    if at + 16 > 512 {
        return Err("the volume header names no metadata area".to_string());
    }
    let (mda_offset, mda_size) = (le64(&label, at), le64(&label, at + 8));
    if mda_offset == 0 || mda_size == 0 {
        return Err("the volume header names no metadata area".to_string());
    }
    let mda = pv.bytes_at(mda_offset, 512).ok_or("the metadata area lies outside the volume")?;
    // metadata area header: crc[4] magic[16] version[4] start[8] size[8], then locations
    // (offset[8] size[8] crc[4] flags[4])… ended by a zero one
    let mut loc = 40;
    while loc + 24 <= 512 {
        let (o, s) = (le64(&mda, loc), le64(&mda, loc + 8));
        if o == 0 && s == 0 {
            break;
        }
        if s > MAX_METADATA {
            return Err(format!("the metadata is said to be {s} bytes long"));
        }
        loc += 24;
    }
    Ok(())
}

/// The committed VG metadata text of a PV (the record its first location descriptor points
/// at), for the sequence number. Navigates the label and the metadata area header the same
/// way [`label_is_sane`] does. None when the layout is not the expected one.
fn pv_metadata_text(pv: &SharedReader) -> Option<String> {
    const MAX_METADATA: u64 = 64 << 20;
    let le32 = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize;
    let le64 = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let label = pv.bytes_at(512, 512)?;
    if &label[..8] != b"LABELONE" {
        return None;
    }
    let pvh = le32(&label, 20);
    if !(32..=512 - 40 - 16).contains(&pvh) {
        return None;
    }
    let mut at = pvh + 40;
    while at + 16 <= 512 && (le64(&label, at) != 0 || le64(&label, at + 8) != 0) {
        at += 16;
    }
    at += 16;
    if at + 16 > 512 {
        return None;
    }
    let mda_offset = le64(&label, at);
    if mda_offset == 0 {
        return None;
    }
    let mda = pv.bytes_at(mda_offset, 512)?;
    // first location descriptor: offset[8] size[8] (relative to the metadata area start)
    let o = le64(&mda, 40);
    let s = le64(&mda, 48);
    if s == 0 || s > MAX_METADATA {
        return None;
    }
    let text = pv.bytes_at(mda_offset + o, s as usize)?;
    Some(String::from_utf8_lossy(&text).into_owned())
}

/// The `seqno = N` of a VG metadata record (the sequence number LVM bumps on every change).
fn parse_seqno(text: &str) -> Option<u64> {
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("seqno") {
            if let Some(v) = rest.trim_start().strip_prefix('=') {
                let digits: String = v.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(n) = digits.parse::<u64>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

/// The UUID of the volume group a physical volume belongs to, read from its LVM2 metadata,
/// or `None` if the view is not a parseable LVM physical volume. Cheap (label + metadata
/// only): for grouping the PVs of a case by VG before [`VolumeGroup::assemble`].
pub fn vg_uuid_of(pv: &SharedReader) -> Option<String> {
    if label_is_sane(pv).is_err() {
        return None;
    }
    let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lvm2::Lvm2::open(pv.clone())));
    match opened {
        Ok(Ok(lvm)) => Some(lvm.vg_id().to_string()),
        _ => None,
    }
}

/// One linear segment of an LV: the run of logical extents and the PV (by name) it sits on.
#[derive(Debug, Clone)]
struct Seg {
    /// First logical extent of the segment.
    start_extent: u64,
    /// One past the last logical extent.
    end_extent: u64,
    /// The physical volume the segment's single stripe is on (`None` if the metadata names none).
    pv_name: Option<String>,
    /// A linear run: `striped` with exactly one stripe. Anything else is not read here.
    linear: bool,
}

/// The segments of an LV, as owned data, sorted by start extent.
fn segments_of(lv: &lvm2::LV<'_>) -> Vec<Seg> {
    let mut segs: Vec<Seg> = lv
        .raw_metadata()
        .segments
        .0
        .values()
        .map(|s| Seg {
            start_extent: s.start_extent,
            end_extent: s.start_extent + s.extent_count,
            pv_name: s.stripes.as_ref().map(|(pv, _)| pv.clone()),
            linear: s.r#type == "striped" && s.stripe_count == Some(1),
        })
        .collect();
    segs.sort_by_key(|s| s.start_extent);
    segs
}

/// A parsed physical volume, kept with the reader over its disk.
struct PvHandle {
    lvm: Arc<lvm2::Lvm2>,
    reader: SharedReader,
    seqno: u64,
}

/// A PV parsed during assembly, before its VG is built.
struct Candidate {
    pv_name: String,
    vg_id: String,
    vg_name: String,
    extent_size: u64,
    handle: PvHandle,
}

/// A volume group assembled from one or more physical volumes (disks). Each logical volume
/// is read across the PVs that hold its extents.
pub struct VolumeGroup {
    vg_name: String,
    vg_id: String,
    extent_size: u64,
    /// The physical volumes present in the evidence, by their name in the metadata.
    pvs: HashMap<String, PvHandle>,
    lvs: Vec<LogicalVolume>,
    /// The segment map of each LV, by LV name.
    lv_segments: HashMap<String, Vec<Seg>>,
}

impl VolumeGroup {
    /// Assembles every volume group found among the given physical-volume views, grouping the
    /// PVs by their VG. Each entry is a reader over one PV and a label for diagnostics. PVs
    /// whose metadata cannot be parsed are reported and skipped. Returns one [`VolumeGroup`]
    /// per distinct VG (usually one).
    pub fn assemble(pvs: Vec<(SharedReader, String)>) -> Vec<VolumeGroup> {
        // Parse every candidate PV; a damaged one is reported and left out.
        let mut candidates: Vec<Candidate> = Vec::new();
        for (reader, label) in pvs {
            if let Err(why) = label_is_sane(&reader) {
                diag::warn(code::LVM_OPEN, format!("{label}: {why}"));
                continue;
            }
            let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lvm2::Lvm2::open(reader.clone())));
            let lvm = match opened {
                Ok(Ok(lvm)) => lvm,
                Ok(Err(e)) => {
                    diag::warn(code::LVM_OPEN, format!("{label}: {e:?}"));
                    continue;
                }
                Err(_) => {
                    diag::warn(code::LVM_OPEN, format!("{label}: the LVM metadata is damaged (its parser gave up)"));
                    continue;
                }
            };
            let seqno = pv_metadata_text(&reader).as_deref().and_then(parse_seqno).unwrap_or(0);
            candidates.push(Candidate {
                pv_name: lvm.pv_name().to_string(),
                vg_id: lvm.vg_id().to_string(),
                vg_name: lvm.vg_name().to_string(),
                extent_size: lvm.extent_size(),
                handle: PvHandle { lvm: Arc::new(lvm), reader, seqno },
            });
        }
        // Group the candidates by VG id, keeping their order stable.
        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, Vec<Candidate>> = HashMap::new();
        for c in candidates {
            if !groups.contains_key(&c.vg_id) {
                order.push(c.vg_id.clone());
            }
            groups.entry(c.vg_id.clone()).or_default().push(c);
        }
        order.into_iter().filter_map(|id| Self::build(groups.remove(&id).unwrap_or_default())).collect()
    }

    /// Builds one volume group from the candidate PVs of a single VG.
    fn build(mut group: Vec<Candidate>) -> Option<VolumeGroup> {
        if group.is_empty() {
            return None;
        }
        let vg_name = group[0].vg_name.clone();
        let vg_id = group[0].vg_id.clone();
        let extent_size = group[0].extent_size;
        if extent_size == 0 {
            diag::warn(code::LVM_OPEN, format!("{vg_name}: the metadata gives an extent size of zero"));
            return None;
        }
        // The newest metadata (highest seqno) is the truth; a PV behind it is named.
        group.sort_by(|a, b| b.handle.seqno.cmp(&a.handle.seqno));
        let newest = group[0].handle.seqno;
        let stale: Vec<String> = group.iter().filter(|c| c.handle.seqno != newest).map(|c| format!("{} (seqno {})", c.pv_name, c.handle.seqno)).collect();
        if !stale.is_empty() {
            diag::warn(code::LVM_VG_SEQNO_MISMATCH, format!("{vg_name}: newest seqno {newest}; stale: {}", stale.join(", ")));
        }
        let reference = Arc::clone(&group[0].handle.lvm);
        let present: Vec<String> = group.iter().map(|c| c.pv_name.clone()).collect();
        let pvs: HashMap<String, PvHandle> = group.into_iter().map(|c| (c.pv_name, c.handle)).collect();

        // The LVs come from the reference (newest) PV's metadata, identical on every PV of a
        // consistent VG. Each LV's segment map drives both reading and the readability report.
        let mut lvs: Vec<LogicalVolume> = Vec::new();
        let mut lv_segments: HashMap<String, Vec<Seg>> = HashMap::new();
        let mut incomplete: Vec<String> = Vec::new();
        for lv in reference.lvs() {
            let name = lv.name().to_string();
            let segs = segments_of(&lv);
            let size = segs.iter().map(|s| s.end_extent).max().unwrap_or(0) * extent_size;
            // Which segments can be read, and which name a PV not in the evidence.
            let mut missing: Vec<String> = Vec::new();
            for s in &segs {
                if !s.linear {
                    diag::warn(code::LVM_LAYOUT_UNSUPPORTED, format!("{vg_name}/{name}: extents {}..{} are not a linear segment", s.start_extent, s.end_extent));
                    continue;
                }
                match &s.pv_name {
                    Some(pv) if !pvs.contains_key(pv) => missing.push(format!("extents {}..{} need PV {pv}", s.start_extent, s.end_extent)),
                    None => missing.push(format!("extents {}..{} name no PV", s.start_extent, s.end_extent)),
                    _ => {}
                }
            }
            if !missing.is_empty() {
                incomplete.push(format!("{name}: {}", missing.join("; ")));
            }
            lv_segments.insert(name.clone(), segs);
            lvs.push(LogicalVolume { vg: vg_name.clone(), name, size, kind: VolumeKind::Unknown });
        }
        lvs.sort_by(|a, b| a.name.cmp(&b.name));

        let vg = VolumeGroup { vg_name: vg_name.clone(), vg_id, extent_size, pvs, lvs, lv_segments };

        // Sniff each readable LV's file system by reading its first sectors through the
        // assembled reader (so an LV whose superblock is on another PV is still identified).
        let mut lvs = vg.lvs;
        for lv in &mut lvs {
            if incomplete.iter().any(|m| m.starts_with(&format!("{}:", lv.name))) {
                continue; // a gap near the front would misidentify it
            }
            let reader = Self::lv_reader(&vg.pvs, &vg.lv_segments, vg.extent_size, &lv.name, lv.size);
            lv.kind = volume::sniff(&reader, 0);
        }
        let vg = VolumeGroup { lvs, ..vg };

        if vg.lvs.is_empty() {
            diag::warn(code::LVM_NO_LVS, vg_name);
        } else {
            diag::info(code::LVM_VG_ASSEMBLED, format!("{}: {} PV(s) [{}], {} LV(s): {}", vg.vg_name, present.len(), present.join(", "), vg.lvs.len(), vg.lvs.iter().map(|l| format!("{} {} ({})", l.label(), l.kind.label(), crate::volume::human_size(l.size))).collect::<Vec<_>>().join(", ")));
        }
        if !incomplete.is_empty() {
            diag::warn(code::LVM_VG_INCOMPLETE, format!("{}: {}", vg.vg_name, incomplete.join(" | ")));
        }
        Some(vg)
    }

    /// The volume group's name.
    pub fn vg_name(&self) -> &str {
        &self.vg_name
    }

    /// The volume group's UUID.
    pub fn vg_id(&self) -> &str {
        &self.vg_id
    }

    /// The names of the physical volumes present in the evidence.
    pub fn present_pv_names(&self) -> Vec<&str> {
        self.pvs.keys().map(|s| s.as_str()).collect()
    }

    /// The logical volumes, by name.
    pub fn logical_volumes(&self) -> &[LogicalVolume] {
        &self.lvs
    }

    /// A reader over one logical volume, reading each extent from the PV that holds it.
    pub fn reader(&self, lv: &LogicalVolume) -> SharedReader {
        Self::lv_reader(&self.pvs, &self.lv_segments, self.extent_size, &lv.name, lv.size)
    }

    fn lv_reader(pvs: &HashMap<String, PvHandle>, lv_segments: &HashMap<String, Vec<Seg>>, extent_size: u64, name: &str, size: u64) -> SharedReader {
        let handles = pvs.iter().map(|(k, v)| (k.clone(), (Arc::clone(&v.lvm), v.reader.clone()))).collect();
        let r = MultiLvReader { pvs: handles, segs: lv_segments.get(name).cloned().unwrap_or_default(), name: name.to_string(), extent_size, size, pos: 0 };
        SharedReader::with_len(Box::new(r), size)
    }
}

impl std::fmt::Debug for VolumeGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VolumeGroup(vg {}, {} PVs, {} LVs)", self.vg_name, self.pvs.len(), self.lvs.len())
    }
}

/// A linear logical volume read across the physical volumes of its group: every access finds
/// the segment the position falls in, picks the PV that holds it, and reads through the
/// `lvm2` crate's extent map of that PV (which applies that PV's own data-area offset).
struct MultiLvReader {
    pvs: HashMap<String, (Arc<lvm2::Lvm2>, SharedReader)>,
    segs: Vec<Seg>,
    name: String,
    extent_size: u64,
    size: u64,
    pos: u64,
}

impl Read for MultiLvReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let extent = self.pos / self.extent_size;
        let Some(seg) = self.segs.iter().find(|s| extent >= s.start_extent && extent < s.end_extent) else {
            diag::warn(code::LVM_LV_READ, format!("{}: no segment maps extent {extent}", self.name));
            return Err(io::Error::other(format!("no segment maps extent {extent} of {}", self.name)));
        };
        if !seg.linear {
            diag::warn(code::LVM_LAYOUT_UNSUPPORTED, format!("{}: extent {extent} is in a non-linear segment", self.name));
            return Err(io::Error::other(format!("{}: a non-linear segment is not read", self.name)));
        }
        let seg_end = seg.end_extent * self.extent_size;
        let want = buf.len().min((self.size - self.pos) as usize).min((seg_end - self.pos) as usize);
        let pv_name = seg.pv_name.clone();
        match pv_name.as_ref().and_then(|pv| self.pvs.get(pv)) {
            Some((lvm, reader)) => {
                let mut open = lvm.open_lv_by_name(&self.name, reader.clone()).ok_or_else(|| {
                    diag::warn(code::LVM_LV_UNREADABLE, self.name.clone());
                    io::Error::other(format!("LV {} vanished", self.name))
                })?;
                open.seek(SeekFrom::Start(self.pos))?;
                let n = open.read(&mut buf[..want])?;
                self.pos += n as u64;
                Ok(n)
            }
            None => {
                let pv = pv_name.unwrap_or_else(|| "?".to_string());
                diag::warn(code::LVM_VG_INCOMPLETE, format!("{}: extent {extent} needs PV {pv}, not in the evidence", self.name));
                Err(io::Error::other(format!("{}: extent {extent} is on PV {pv}, which is not in the evidence", self.name)))
            }
        }
    }
}

impl Seek for MultiLvReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(p) => p,
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?,
            SeekFrom::End(d) => self.size.checked_add_signed(d).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?,
        };
        Ok(self.pos)
    }
}

/// One physical volume, read on its own. A thin wrapper over a [`VolumeGroup`] of a single
/// PV, kept for callers that open one disk at a time; a VG that spans several disks needs
/// [`VolumeGroup::assemble`] with all of them.
pub struct PhysicalVolume {
    vg: VolumeGroup,
}

impl PhysicalVolume {
    /// Parses the LVM2 metadata of the volume `pv` (a partition or whole-disk view).
    pub fn open(pv: SharedReader, label: &str) -> Result<Self> {
        // The LVM parser trusts the label: an offset past its sector makes it panic, and it
        // reads as much metadata as the header claims. Both are checked before assembling, so
        // a bad label is this volume's error, not a silent skip.
        label_is_sane(&pv).map_err(|why| Error::recorded(code::LVM_OPEN, format!("{label}: {why}")))?;
        VolumeGroup::assemble(vec![(pv, label.to_string())])
            .into_iter()
            .next()
            .map(|vg| PhysicalVolume { vg })
            .ok_or_else(|| Error::recorded(code::LVM_OPEN, format!("{label}: the LVM metadata is damaged")))
    }

    /// The volume group's name.
    pub fn vg_name(&self) -> &str {
        self.vg.vg_name()
    }

    /// The logical volumes, by name.
    pub fn logical_volumes(&self) -> &[LogicalVolume] {
        self.vg.logical_volumes()
    }

    /// A reader over one logical volume.
    pub fn reader(&self, lv: &LogicalVolume) -> SharedReader {
        self.vg.reader(lv)
    }
}

impl std::fmt::Debug for PhysicalVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PhysicalVolume(vg {}, {} LVs)", self.vg.vg_name(), self.vg.logical_volumes().len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sanitised_for_folders() {
        let lv = LogicalVolume { vg: "ubuntu-vg".into(), name: "root/odd name".into(), size: 10, kind: VolumeKind::Ext };
        assert_eq!(lv.dir_name(2), "partition_2_lvm_ubuntu-vg_root_odd_name");
        assert_eq!(lv.label(), "ubuntu-vg/root/odd name");
    }

    #[test]
    fn garbage_is_not_an_lvm_pv() {
        crate::diag::set_quiet(true);
        crate::diag::drain();
        let r = SharedReader::from_bytes(vec![0u8; 1 << 20]);
        let e = PhysicalVolume::open(r, "test").unwrap_err();
        assert_eq!(e.code, code::LVM_OPEN);
        assert!(crate::diag::has(code::LVM_OPEN));
        crate::diag::drain();
    }

    #[test]
    fn seqno_is_read_from_metadata_text() {
        assert_eq!(parse_seqno("vg {\nid = \"x\"\nseqno = 7\n}"), Some(7));
        assert_eq!(parse_seqno("seqno=42\n"), Some(42));
        assert_eq!(parse_seqno("no number here"), None);
    }

    // --- Synthetic LVM2 fixtures: a VG `tvg` of two PVs and a linear LV `lvcross` whose two
    // segments live on different PVs. Extent size 512 bytes (metadata `extent_size = 1`), the
    // data area at byte 4096, images of 8 KiB. Matches what the `lvm2` crate parses. ---

    fn put_u32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// The VG metadata text, identical on every PV (LVM replicates it). `lvcross`: extents
    /// 0..2 on pv0, extents 2..4 on pv1.
    fn fixture_metadata(pv0_id: &str, pv1_id: &str) -> String {
        format!(
            "tvg {{\n\
             id = \"tvg00000000000000000000000000000\"\n\
             seqno = 1\n\
             status = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\n\
             flags = []\n\
             extent_size = 1\n\
             max_lv = 0\n\
             max_pv = 0\n\
             physical_volumes {{\n\
             pv0 {{\n\
             id = \"{pv0_id}\"\n\
             device = \"/dev/sdb\"\n\
             status = [\"ALLOCATABLE\"]\n\
             flags = []\n\
             dev_size = 16\n\
             pe_start = 8\n\
             pe_count = 8\n\
             }}\n\
             pv1 {{\n\
             id = \"{pv1_id}\"\n\
             device = \"/dev/sde\"\n\
             status = [\"ALLOCATABLE\"]\n\
             flags = []\n\
             dev_size = 16\n\
             pe_start = 8\n\
             pe_count = 8\n\
             }}\n\
             }}\n\
             logical_volumes {{\n\
             lvcross {{\n\
             id = \"lv0000000000000000000000000000CC\"\n\
             status = [\"READ\", \"WRITE\", \"VISIBLE\"]\n\
             flags = []\n\
             creation_time = 0\n\
             creation_host = \"test\"\n\
             segment_count = 2\n\
             segment1 {{\n\
             start_extent = 0\n\
             extent_count = 2\n\
             type = \"striped\"\n\
             stripe_count = 1\n\
             stripes = [\"pv0\", 0]\n\
             }}\n\
             segment2 {{\n\
             start_extent = 2\n\
             extent_count = 2\n\
             type = \"striped\"\n\
             stripe_count = 1\n\
             stripes = [\"pv1\", 0]\n\
             }}\n\
             }}\n\
             }}\n\
             }}\n"
        )
    }

    /// An 8 KiB PV image: zero sector, label+PV header at 512, metadata area at 1024 (text at
    /// 1536), data area at 4096 where `data` is written (the LV content of this PV's segment).
    fn mk_pv(pv_ident: &[u8; 32], metadata: &str, data: &[u8]) -> Vec<u8> {
        let mut img = vec![0u8; 8192];
        // Label sector at 512: "LABELONE", sector#, crc, data_offset (to PV header), "LVM2 001".
        let l = 512;
        img[l..l + 8].copy_from_slice(b"LABELONE");
        put_u64(&mut img, l + 8, 1);
        put_u32(&mut img, l + 20, 32);
        img[l + 24..l + 32].copy_from_slice(b"LVM2 001");
        // PV header at label+32 = 544.
        let p = l + 32;
        img[p..p + 32].copy_from_slice(pv_ident);
        put_u64(&mut img, p + 32, 8192); // pv_size
        put_u64(&mut img, p + 40, 4096); // data area: offset 4096
        put_u64(&mut img, p + 48, 0); //    size 0 = to the end
                                      // 16-zero terminator at p+56
        put_u64(&mut img, p + 72, 1024); // metadata area: offset 1024
        put_u64(&mut img, p + 80, 2048); //    size 2048
                                         // 16-zero terminator at p+88
                                         // Metadata area header at 1024.
        let m = 1024;
        img[m + 4..m + 20].copy_from_slice(b" LVM2 x[5A%r0N*>");
        put_u32(&mut img, m + 20, 1); // version
        put_u64(&mut img, m + 24, 1024); // metadata_area_offset
        put_u64(&mut img, m + 32, 2048); // metadata_area_size
        put_u64(&mut img, m + 40, 512); // location: data_area_offset (rel to mda) -> text at 1536
        put_u64(&mut img, m + 48, metadata.len() as u64); // location: data_area_size
                                                          // 24-zero terminator at m+64
                                                          // Metadata text at 1024+512 = 1536.
        img[1536..1536 + metadata.len()].copy_from_slice(metadata.as_bytes());
        // Data area at 4096.
        img[4096..4096 + data.len()].copy_from_slice(data);
        img
    }

    fn ids() -> (String, String) {
        (format!("pv0{}", "a".repeat(29)), format!("pv1{}", "b".repeat(29)))
    }

    fn pattern() -> Vec<u8> {
        (0..2048u32).map(|i| (i.wrapping_mul(7).wrapping_add(3)) as u8).collect()
    }

    #[test]
    fn an_lv_whose_extents_cross_two_pvs_reads_whole() {
        crate::diag::set_quiet(true);
        crate::diag::drain();
        let (pv0_id, pv1_id) = ids();
        let meta = fixture_metadata(&pv0_id, &pv1_id);
        let pat = pattern();
        let id0: [u8; 32] = pv0_id.as_bytes().try_into().unwrap();
        let id1: [u8; 32] = pv1_id.as_bytes().try_into().unwrap();
        let img0 = mk_pv(&id0, &meta, &pat[..1024]);
        let img1 = mk_pv(&id1, &meta, &pat[1024..]);
        let vgs = VolumeGroup::assemble(vec![(SharedReader::from_bytes(img0), "sdb".into()), (SharedReader::from_bytes(img1), "sde".into())]);
        assert_eq!(vgs.len(), 1, "one volume group assembled");
        let vg = &vgs[0];
        assert_eq!(vg.vg_name(), "tvg");
        let lv = vg.logical_volumes().iter().find(|l| l.name == "lvcross").expect("lvcross is listed");
        assert_eq!(lv.size, 2048, "four 512-byte extents");
        let r = vg.reader(lv);
        let got = r.bytes_at(0, 2048).expect("the whole LV reads across the PV boundary");
        assert_eq!(got, pat, "the content is whole across both disks");
        crate::diag::drain();
    }

    #[test]
    fn an_incomplete_vg_names_the_missing_pv_and_reads_what_is_present() {
        crate::diag::set_quiet(true);
        crate::diag::drain();
        let (pv0_id, pv1_id) = ids();
        let meta = fixture_metadata(&pv0_id, &pv1_id);
        let pat = pattern();
        let id0: [u8; 32] = pv0_id.as_bytes().try_into().unwrap();
        let img0 = mk_pv(&id0, &meta, &pat[..1024]);
        // Only pv0 is in the evidence; lvcross's second segment is on the absent pv1.
        let vgs = VolumeGroup::assemble(vec![(SharedReader::from_bytes(img0), "sdb".into())]);
        assert_eq!(vgs.len(), 1);
        let vg = &vgs[0];
        assert!(crate::diag::has(code::LVM_VG_INCOMPLETE), "the missing PV is reported up front");
        let lv = vg.logical_volumes().iter().find(|l| l.name == "lvcross").expect("still listed");
        let r = vg.reader(lv);
        assert_eq!(r.bytes_at(0, 1024).expect("the present half reads"), pat[..1024], "extents on pv0 read");
        assert!(r.bytes_at(0, 2048).is_none(), "the extents on the missing pv1 do not read");
        crate::diag::drain();
    }
}
