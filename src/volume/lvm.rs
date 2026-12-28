//! LVM2 volume groups. Logical volumes use one extent map for the entire group.
//! A volume group may span several physical volumes (disks). The PVs
//! are assembled together ([`VolumeGroup`]) and each extent is read from the disk that
//! holds it. Readers follow stripe, RAID and dm-thin mappings without activating LVs.
//! The selected sources remain read-only. Missing members are reported up front.

use std::collections::HashMap;
use std::sync::Arc;
use std::path::{Path, PathBuf};

use crate::diag;
use crate::error::{Error, Result};
use crate::source::SharedReader;
use crate::volume::{self, VolumeKind};

pub mod meta;
mod layout;
mod thin;
use layout::{Mapper, Problem};
use super::raid::Policy;

pub mod code {
    crate::codes! {
        LVM_OPEN = 300, "the LVM2 metadata of the physical volume could not be parsed; the PV is damaged, or it is only one PV of a volume group that spans several disks";
        LVM_NO_LVS = 301, "the volume group has no logical volumes; nothing to read";
        LVM_LV_UNREADABLE = 302, "a logical volume could not be opened through the extent map; its segments are not on this physical volume or use an unsupported layout";
        LVM_LAYOUT_UNSUPPORTED = 303, "an unsupported LVM target or geometry prevented a read. Supply a verified export of the mapped LV";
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
    pub vg_id: String,
    /// Parent name from LVM metadata. Never inferred from the LV name or time.
    pub origin: Option<String>,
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

/// Bounded, non-overlapping physical data areas from the label.
fn data_areas(pv: &SharedReader) -> std::result::Result<Vec<SharedReader>, String> {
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
    let mut areas = Vec::new();
    let mut end = 0;
    while at + 16 <= 512 && (le64(&label, at) != 0 || le64(&label, at + 8) != 0) {
        let (offset, size) = (le64(&label, at), le64(&label, at + 8));
        if offset < 1024 || offset < end || offset >= pv.len() {
            return Err("invalid or overlapping PV data area".into());
        }
        let area = if size == 0 { pv.at(offset) } else { pv.view(offset, size) };
        end = offset + area.len();
        areas.push(area);
        at += 16;
    }
    if areas.is_empty() { return Err("PV has no data area".into()); }
    Ok(areas)
}

/// The UUID of the volume group to which the PV label belongs.
pub fn vg_uuid_of(pv: &SharedReader) -> Option<String> {
    let mut reader = pv.clone();
    let id = meta::read_pv_uuid(&mut reader, 0)?;
    let group = meta::read_group(&mut reader, 0)?;
    group.physical_volume(&id)?;
    Some(group.id)
}

struct PvHandle {
    start: u64,
    areas: Vec<SharedReader>,
}

/// A PV parsed during assembly, before its VG is built.
struct Candidate {
    source: usize,
    id: String,
    meta: meta::Group,
    handle: PvHandle,
}

/// PV membership of one explicit selection. Only readers for LVM partitions
/// are retained. The lexicographically first image and partition owns the LV
/// traversal so parallel per-image consumers never emit a logical volume twice.
#[derive(Default)]
pub struct LvmSet {
    members: HashMap<PathBuf, HashMap<u64, (Arc<VolumeGroup>, bool)>>,
    paths: Vec<PathBuf>,
    // A pure PV owned by another reader has no independent tree to walk.
    // Keep mixed disks, including those with their own encrypted partitions.
    companions: std::collections::HashSet<PathBuf>,
}

impl LvmSet {
    /// Index only images in a mixed CLI or GUI selection. A lone image uses
    /// the normal single-image path, without probing its partitions twice.
    pub fn for_inputs<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Self {
        let paths: Vec<_> = paths.into_iter().collect();
        if paths.len() < 2 { return Self::default(); }
        let images: Vec<_> = paths.into_iter().filter(|p| p.is_file() && crate::evidence::image_input(p)).collect();
        if images.len() < 2 { return Self::default(); }
        Self::scan(images)
    }

    /// True only when the image contributes exclusively to groups already
    /// traversed elsewhere in this selection. Its reader remains in the set.
    pub fn companion(&self, path: &Path) -> bool {
        self.companions.contains(path)
    }

    /// Folders, individual files and archives retain their original semantics.
    pub fn open_item(&self, path: &Path, opts: &crate::OpenOptions) -> crate::Result<crate::Evidence> {
        if self.members.contains_key(path) {
            crate::Evidence::open_in_set(path, opts, self)
        } else {
            crate::Evidence::open(path, opts)
        }
    }

    /// Scan exactly the supplied paths. Invalid disks are still reported by
    /// the regular image worker and cannot contribute any physical volumes.
    pub fn scan<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Self {
        let mut paths: Vec<_> = paths.into_iter().collect();
        paths.sort();
        paths.dedup();
        let mut keys = Vec::new();
        let mut pvs = Vec::new();
        let mut pure = Vec::new();
        for path in paths {
            let Ok(disk) = crate::source::open_image(path) else { continue };
            let volumes = volume::list_volumes(&disk.reader);
            if !volumes.is_empty() && volumes.iter().all(|v| v.kind == VolumeKind::Lvm) {
                pure.push((path.to_owned(), volumes.len()));
            }
            for v in volumes {
                if v.kind == VolumeKind::Lvm {
                    keys.push((path.to_owned(), v.offset));
                    pvs.push((v.reader(&disk.reader), format!("{} @0x{:X}", path.display(), v.offset)));
                }
            }
        }
        let mut set = Self { paths: keys.iter().map(|(p, _)| p.clone()).collect(), ..Self::default() };
        for vg in VolumeGroup::assemble(pvs) {
            let vg = Arc::new(vg);
            for (n, &index) in vg.source_indices().iter().enumerate() {
                let (path, offset) = &keys[index];
                set.members.entry(path.clone()).or_default().insert(*offset, (Arc::clone(&vg), n == 0));
            }
        }
        for (path, count) in pure {
            if set.members.get(&path).is_some_and(|members|
                members.len() == count && members.values().all(|(_, owner)| !owner)) {
                set.companions.insert(path);
            }
        }
        set
    }

    /// The group at this image offset and whether this member owns traversal.
    pub fn member(&self, path: &Path, offset: u64) -> Option<(&VolumeGroup, bool)> {
        self.members.get(path)?.get(&offset).map(|(vg, first)| (vg.as_ref(), *first))
    }

    /// One path per disk in this group, in processing order.
    pub fn paths(&self, path: &Path, offset: u64) -> Vec<&Path> {
        let Some((vg, _)) = self.member(path, offset) else { return Vec::new() };
        let mut paths: Vec<_> = vg.source_indices().iter().map(|&i| self.paths[i].as_path()).collect();
        paths.dedup();
        paths
    }
}

/// A volume group assembled from one or more physical volumes (disks). Each logical volume
/// is read across the PVs that hold its extents.
pub struct VolumeGroup {
    pub(crate) coordinates: Arc<meta::Group>,
    sources: Vec<usize>,
    issues: HashMap<String, String>,
    vg_name: String,
    vg_id: String,
    /// The physical volumes present in the evidence, by their name in the metadata.
    pvs: HashMap<String, PvHandle>,
    lvs: Vec<LogicalVolume>,
    readers: HashMap<String, SharedReader>,
}

impl VolumeGroup {
    /// Assembles every volume group found among the given physical-volume views, grouping the
    /// PVs by their VG. Each entry is a reader over one PV and a label for diagnostics. PVs
    /// whose metadata cannot be parsed are reported and skipped. Returns one [`VolumeGroup`]
    /// per distinct VG (usually one).
    pub fn assemble(pvs: Vec<(SharedReader, String)>) -> Vec<VolumeGroup> {
        Self::assemble_with_policy(pvs, Policy::Complete)
    }

    /// Explicitly allow a missing PV in a redundant, synchronized dm-raid
    /// segment. Invalid or stale input is never silently treated as missing.
    pub fn assemble_with_policy(pvs: Vec<(SharedReader, String)>, policy: Policy) -> Vec<VolumeGroup> {
        // Parse every candidate PV; a damaged one is reported and left out.
        let mut candidates: Vec<Candidate> = Vec::new();
        for (source, (reader, label)) in pvs.into_iter().enumerate() {
            let areas = match data_areas(&reader) {
                Ok(areas) => areas,
                Err(why) => {
                    diag::warn(code::LVM_OPEN, format!("{label}: {why}"));
                    if policy == Policy::Reconstruct { return Vec::new(); }
                    continue;
                }
            };
            let mut reader = reader;
            let Some(id) = meta::read_pv_uuid(&mut reader, 0) else {
                diag::warn(code::LVM_OPEN, format!("{label}: invalid physical volume identifier"));
                if policy == Policy::Reconstruct { return Vec::new(); }
                continue;
            };
            let Some(meta) = meta::read_group(&mut reader, 0).filter(|m| m.physical_volume(&id).is_some()) else {
                diag::warn(code::LVM_OPEN, format!("{label}: no readable group metadata for PV {id}"));
                if policy == Policy::Reconstruct { return Vec::new(); }
                continue;
            };
            candidates.push(Candidate { source, id, meta, handle: PvHandle { start: areas[0].base_offset() - reader.base_offset(), areas } });
        }
        // Group the candidates by VG id, keeping their order stable.
        let mut order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, Vec<Candidate>> = HashMap::new();
        for c in candidates {
            if !groups.contains_key(&c.meta.id) {
                order.push(c.meta.id.clone());
            }
            groups.entry(c.meta.id.clone()).or_default().push(c);
        }
        order.into_iter().filter_map(|id| Self::build(groups.remove(&id).unwrap_or_default(), policy)).collect()
    }

    /// Builds one volume group from the candidate PVs of a single VG.
    fn build(mut group: Vec<Candidate>, policy: Policy) -> Option<VolumeGroup> {
        if group.is_empty() {
            return None;
        }
        let sources = group.iter().map(|c| c.source).collect();
        group.sort_by_key(|c| std::cmp::Reverse(c.meta.seqno));
        let reference = &group[0].meta;
        let vg_name = reference.name.clone();
        let vg_id = reference.id.clone();
        let Some(extent_size) = reference.extent_sectors.checked_mul(512).filter(|&n| n != 0) else {
            diag::warn(code::LVM_OPEN, format!("{vg_name}: invalid extent size"));
            return None;
        };
        let newest = reference.seqno;
        if group.iter().any(|c| c.meta.seqno == newest && &c.meta != reference) {
            diag::warn(code::LVM_OPEN, format!("{vg_name}: conflicting volume maps at seqno {newest}"));
            return None;
        }
        let stale: Vec<_> = group.iter().filter(|c| c.meta.seqno != newest)
            .map(|c| format!("{} (seqno {})", c.id, c.meta.seqno)).collect();
        if !stale.is_empty() {
            diag::warn(code::LVM_VG_SEQNO_MISMATCH, format!("{vg_name}: newest seqno {newest}; stale: {}", stale.join(", ")));
        }
        if policy == Policy::Reconstruct && !stale.is_empty() { return None; }
        // Never join by a stale alias. A replacement disk can reuse the same pvN.
        let reference = reference.clone();
        let mut present = Vec::new();
        let mut pvs = HashMap::new();
        for c in group {
            let Some(pv) = reference.physical_volume(&c.id) else {
                diag::warn(code::LVM_OPEN, format!("{vg_name}: PV {} is absent from seqno {newest}", c.id));
                if policy == Policy::Reconstruct { return None; }
                continue;
            };
            if pv.pe_start.checked_mul(512) != Some(c.handle.start) {
                diag::warn(code::LVM_OPEN, format!("{vg_name}: {} data area disagrees with pe_start", pv.name));
                if policy == Policy::Reconstruct { return None; }
                continue;
            }
            if pvs.insert(pv.name.clone(), c.handle).is_some() {
                diag::warn(code::LVM_OPEN, format!("{vg_name}: ambiguous duplicate PV {}, select a single acquisition", pv.name));
                return None;
            }
            present.push(pv.name.as_str());
        }
        let mut issues = HashMap::new();

        let mut mapper = Mapper::new(&reference, extent_size, &pvs, policy);
        let mut lvs = Vec::new();
        let mut readers = HashMap::new();
        for lv in reference.lvs.iter().filter(|lv| lv.visible) {
            // Pools supply data and metadata for user-facing LVs. Never parse
            // pool blocks as a filesystem or emit a second copy of snapshots.
            if lv.segments.iter().any(|s| s.kind == "thin-pool") {continue;}
            let name = lv.name.clone();
            let Some(size) = lv.segments.last().and_then(|s| s.start.checked_add(s.count)).and_then(|n| n.checked_mul(extent_size)) else {
                diag::warn(code::LVM_LAYOUT_UNSUPPORTED, format!("{vg_name}/{name}: empty or oversized extent map"));
                continue;
            };
            let (reader,problem) = match mapper.volume(&name) {
                Ok((reader,problem)) => (Some(reader),problem),
                Err(problem) => (None,Some(problem)),
            };
            let mut kind = VolumeKind::Unknown;
            if let Some(problem) = problem {
                let (code,reason) = match problem {
                    Problem::Missing(s) => (code::LVM_VG_INCOMPLETE,s),
                    Problem::Invalid(s) => (code::LVM_LV_UNREADABLE,s),
                    Problem::Layout(s) => (code::LVM_LAYOUT_UNSUPPORTED,s),
                };
                diag::warn(code, format!("{vg_name}/{name}: {reason}"));
                issues.insert(name.clone(),reason);
            } else if let Some(view) = &reader {
                kind = volume::sniff(view,0);
            }
            if let Some(view) = reader {readers.insert(name.clone(),view);}
            let origin = lv.segments.first().filter(|s| s.kind == "thin").and_then(|s| s.origin.as_ref())
                .filter(|o| !o.is_empty() && *o != &name && lv.segments.iter().all(|s| s.origin.as_ref() == Some(*o))).cloned();
            lvs.push(LogicalVolume {vg:vg_name.clone(),vg_id:vg_id.clone(),origin,name,size,kind});
        }
        lvs.sort_by(|a,b| a.name.cmp(&b.name));
        // Retain the selected metadata generation. A split PV data area
        // does not have a single affine PE-to-PV translation.
        let mut coordinates = reference.clone();
        coordinates.pvs.retain(|p| pvs.get(&p.name).is_some_and(|h| h.areas.len() == 1));
        coordinates.lvs.retain(|l| !issues.contains_key(&l.name));
        let vg = VolumeGroup {coordinates:Arc::new(coordinates),sources,issues,vg_name:vg_name.clone(),vg_id,pvs,lvs,readers};
        if vg.lvs.is_empty() {
            diag::warn(code::LVM_NO_LVS, vg_name);
        } else {
            diag::info(code::LVM_VG_ASSEMBLED, format!("{}: {} PV(s) [{}], {} LV(s): {}", vg.vg_name, present.len(), present.join(", "), vg.lvs.len(), vg.lvs.iter().map(|l| format!("{} {} ({})", l.label(), l.kind.label(), crate::volume::human_size(l.size))).collect::<Vec<_>>().join(", ")));
        }
        Some(vg)
    }

    /// Indices into the input of `assemble` in original order, independent of metadata freshness.
    pub fn source_indices(&self) -> &[usize] {
        &self.sources
    }

    /// Why the complete LV cannot be mounted. Partial reads still work for present extents.
    pub fn unreadable_reason(&self, lv: &LogicalVolume) -> Option<&str> {
        self.issues.get(&lv.name).map(String::as_str)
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
        self.readers.get(&lv.name).cloned().unwrap_or_else(|| SharedReader::from_bytes(Vec::new()))
    }
}

impl std::fmt::Debug for VolumeGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VolumeGroup(vg {}, {} PVs, {} LVs)", self.vg_name, self.pvs.len(), self.lvs.len())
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
        data_areas(&pv).map_err(|why| Error::recorded(code::LVM_OPEN, format!("{label}: {why}")))?;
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
        let lv = LogicalVolume { vg_id: "id".into(), origin: None, vg: "ubuntu-vg".into(), name: "root/odd name".into(), size: 10, kind: VolumeKind::Ext };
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
        let (a, b) = ids();
        let text = fixture_metadata(&a, &b).replace("seqno = 1", "seqno=42");
        assert_eq!(meta::group_of_text(&text).unwrap().seqno, 42);
        assert!(meta::group_of_text("no number here").is_none());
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
    fn interleaved_groups_keep_their_own_sources_and_use_the_latest_name() {
        let (a, b) = ids();
        let meta = fixture_metadata(&a, &b);
        let pv = |id: &str, text: &str| (SharedReader::from_bytes(mk_pv(id.as_bytes().try_into().unwrap(), text, &[0; 1024])), "test".into());
        let next = meta.replace("seqno = 1", "seqno = 2").replacen("tvg {", "renamed {", 1);
        let other = meta.replace("tvg000", "xyz000");
        let vgs = VolumeGroup::assemble(vec![pv(&a, &meta), pv(&a, &other), pv(&b, &next)]);
        assert_eq!(vgs.len(), 2);
        assert_eq!(vgs[0].vg_name(), "renamed");
        assert_eq!(vgs[0].source_indices(), &[0, 2]);
        assert_eq!(vgs[1].source_indices(), &[1]);
        assert!(VolumeGroup::assemble(vec![pv(&a, &meta), pv(&a, &meta)]).is_empty());
    }

    #[test]
    fn use_latest_extent_map_even_when_reading_the_stale_disk() {
        let (a, b) = ids();
        let old = fixture_metadata(&a, &b);
        let current = old.replace("seqno = 1", "seqno = 2").replace("[\"pv0\", 0]", "[\"pv0\", 1]");
        let pv = |id: &str, text: &str, data: &[u8]| (SharedReader::from_bytes(mk_pv(id.as_bytes().try_into().unwrap(), text, data)), "v".into());
        let mut disk = vec![0x44; 512];
        disk.extend_from_slice(&[0x55; 1024]);
        let groups = VolumeGroup::assemble(vec![pv(&a, &old, &disk), pv(&b, &current, &[0x66; 1024])]);
        let vg = &groups[0];
        let lv = &vg.logical_volumes()[0];
        assert_eq!(vg.reader(lv).bytes_at(0, 1), Some(vec![0x55]));
        assert_eq!(vg.reader(lv).bytes_at(1023, 2), Some(vec![0x55, 0x66]));
    }

    #[test]
    fn the_newest_alias_must_never_substitute_a_different_pv_uuid() {
        let (a, b) = ids();
        let old = fixture_metadata(&a, &b);
        let replacement = "Z".repeat(32);
        let new = fixture_metadata(&replacement, &b).replace("seqno = 1", "seqno = 2");
        let pv = |id: &str, text: &str| (SharedReader::from_bytes(mk_pv(id.as_bytes().try_into().unwrap(), text, &[0x44; 1024])), "test".into());
        let groups = VolumeGroup::assemble(vec![pv(&a, &old), pv(&b, &new)]);
        let vg = &groups[0];
        let lv = &vg.logical_volumes()[0];
        assert!(vg.reader(lv).bytes_at(0, 1).is_none());
        assert!(vg.unreadable_reason(lv).unwrap().contains("pv0"));
    }

    #[test]
    fn conflicting_latest_maps_are_rejected_in_either_order() {
        let (a, b) = ids();
        let first = fixture_metadata(&a, &b);
        let other = first.replace("[\"pv0\", 0]", "[\"pv0\", 1]");
        let pv = |id: &str, text: &str| (SharedReader::from_bytes(mk_pv(id.as_bytes().try_into().unwrap(), text, &[0; 1024])), "test".into());
        assert!(VolumeGroup::assemble(vec![pv(&a, &first), pv(&b, &other)]).is_empty());
        assert!(VolumeGroup::assemble(vec![pv(&b, &other), pv(&a, &first)]).is_empty());
    }

    #[test]
    fn a_striped_neighbour_does_not_hide_the_linear_volume() {
        let (a, b) = ids();
        let text = fixture_metadata(&a, &b).replace("lvcross {", r#"
          fast {
            status = ["READ", "VISIBLE"]
            segment1 {
              start_extent = 0
              extent_count = 2
              type = "striped"
              stripe_count = 2
              stripes = ["pv0", 3, "pv1", 3]
            }
          }
          lvcross {"#);
        let pv = |id: &str| (SharedReader::from_bytes(mk_pv(id.as_bytes().try_into().unwrap(), &text, &[0x34; 1024])), "test".into());
        let groups = VolumeGroup::assemble(vec![pv(&a), pv(&b)]);
        let vg = &groups[0];
        let lvs = vg.logical_volumes();
        assert_eq!(lvs.len(), 2);
        assert!(vg.unreadable_reason(&lvs[0]).is_some());
        assert!(vg.unreadable_reason(&lvs[1]).is_none());
        assert_eq!(vg.reader(&lvs[1]).bytes_at(1023, 2), Some(vec![0x34; 2]));
    }

    #[test]
    fn physical_extents_outside_the_supplied_image_are_not_mounted() {
        let (a, b) = ids();
        let text = fixture_metadata(&a, &b).replace("[\"pv1\", 0]", "[\"pv1\", 7]");
        let pv = |id: &str| (SharedReader::from_bytes(mk_pv(id.as_bytes().try_into().unwrap(), &text, &[0; 1024])), "test".into());
        let groups = VolumeGroup::assemble(vec![pv(&a), pv(&b)]);
        let vg = &groups[0];
        let lv = &vg.logical_volumes()[0];
        assert!(vg.unreadable_reason(lv).unwrap().contains("exceed"));
        assert!(vg.reader(lv).bytes_at(1536, 1).is_none());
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
        assert_eq!(vg.source_indices(), &[0, 1]);
        assert_eq!(vg.unreadable_reason(lv), None);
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
        assert!(vg.unreadable_reason(lv).unwrap().contains("pv1"));
        let r = vg.reader(lv);
        assert_eq!(r.bytes_at(0, 1024).expect("the present half reads"), pat[..1024], "extents on pv0 read");
        assert!(r.bytes_at(0, 2048).is_none(), "the extents on the missing pv1 do not read");
        crate::diag::drain();
    }
}
