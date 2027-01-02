//! One piece of evidence, whatever it is, as a list of mounts: every readable volume of
//! an image (and every shadow copy and logical volume inside), a folder, a zip, an
//! unpacked tar, or the folder around a single file. Tools walk the mounts the same way.

use std::path::{Path, PathBuf};

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::archive::{self, ArchiveKind, TempDir};
use crate::carve::{self, CarveOptions, CarveStats, Carved};
use crate::diag;
use crate::error::{Error, Result};
use crate::fs::{self, Entry, FileSystem, FsKind, Glob, WalkOptions, WalkStats, WalkStep};
use crate::source::{self, Image, ImageKind};
use crate::triage::{self, Roots, TriageInfo};
use crate::volume::{self, lvm::LogicalVolume, vss::Snapshot, Volume, VolumeKind};

pub mod code {
    crate::codes! {
        EVIDENCE_NOT_FOUND = 20, "the evidence path does not exist";
        EVIDENCE_KIND = 21, "what the evidence was taken for: image, folder, archive or single file";
        EVIDENCE_VOLUME_SKIPPED = 22, "a volume of the image could not be mounted; the others were, this one is listed without a mount";
        EVIDENCE_NO_MOUNTS = 23, "nothing in the evidence could be mounted; an image with only unsupported or encrypted volumes, or an archive format that is not read";
        EVIDENCE_MOUNTED = 24, "a mount was added: its label, kind and where it came from";
        EVIDENCE_SNAPSHOT_SKIPPED = 25, "a shadow copy could not be mounted; the live volume and the other snapshots were";
        EVIDENCE_NESTED_ARCHIVE = 26, "an archive inside the evidence was copied out and mounted as a nested mount";
        EVIDENCE_NESTED_SKIPPED = 27, "an archive inside the evidence was not opened: nesting limit reached, unsupported format, or it failed to open";
        EVIDENCE_TEMP = 28, "a temporary folder was created for unpacked archives; it is removed when the evidence is closed unless keep_temp was asked";
        EVIDENCE_SINGLE_FILE = 29, "the evidence is a single file; its folder is mounted and the file is the only entry of interest";
        EVIDENCE_DELETED_LISTED = 30, "the deleted entries of every mount that keeps them were listed: mounts asked, entries found";
        EVIDENCE_CARVE_SOURCE = 31, "what the carve scan reads: the whole image, or the single file given as evidence";
    }
}

/// What the evidence turned out to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceKind {
    Image(ImageKind),
    Folder,
    Archive(ArchiveKind),
    /// One file: a hive, an evtx, a database.
    File,
}

impl EvidenceKind {
    /// Short label.
    pub fn label(&self) -> String {
        match self {
            EvidenceKind::Image(k) => format!("image ({})", k.label()),
            EvidenceKind::Folder => "folder".to_string(),
            EvidenceKind::Archive(k) => format!("archive ({})", k.label()),
            EvidenceKind::File => "file".to_string(),
        }
    }
}

/// Where a mount's bytes come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountSource {
    /// A partition of the image.
    Volume(Volume),
    /// A shadow copy of a partition.
    Snapshot { volume: Volume, snapshot: Snapshot },
    /// A logical volume inside an LVM partition.
    LogicalVolume { volume: Volume, lv: LogicalVolume },
    /// The evidence folder itself.
    Folder(PathBuf),
    /// An archive, read in place (zip) or unpacked (tar).
    Archive { path: PathBuf, kind: ArchiveKind },
    /// An archive found inside another mount, copied out and opened.
    Nested { parent: String, path: String, kind: ArchiveKind },
}

/// A readable tree inside the evidence.
pub struct Mount {
    /// `partition_0`, `partition_0_vss_1`, `partition_1_lvm_vg_root`, `folder`, `zip`,
    /// `zip/uploads/data.zip`: the prefix the tools put before paths (`<label>/Windows/...`).
    pub label: String,
    pub fs: Box<dyn FileSystem>,
    pub source: MountSource,
    /// Operating system roots found inside (filled by [`Evidence::locate_roots`]).
    pub roots: Roots,
}

impl Mount {
    /// `<label>:<path>` or `<label>/<path>`, the way the c00pr tools cite a source file.
    pub fn source_path(&self, entry_path: &str) -> String {
        format!("{}{}", self.label, entry_path)
    }

    /// The file system kind.
    pub fn kind(&self) -> FsKind {
        self.fs.kind()
    }

    /// Is this a shadow copy?
    pub fn is_snapshot(&self) -> bool {
        matches!(self.source, MountSource::Snapshot { .. })
    }

    /// The snapshot, if this mount is one.
    pub fn snapshot(&self) -> Option<&Snapshot> {
        match &self.source {
            MountSource::Snapshot { snapshot, .. } => Some(snapshot),
            _ => None,
        }
    }

    /// One line: label, kind, source.
    pub fn describe(&self) -> String {
        let src = match &self.source {
            MountSource::Volume(v) => v.describe(),
            MountSource::Snapshot { volume, snapshot } => format!("{} {}", volume.describe(), snapshot.tag()),
            MountSource::LogicalVolume { volume, lv } => format!("{} LV {}", volume.describe(), lv.label()),
            MountSource::Folder(p) => p.display().to_string(),
            MountSource::Archive { path, kind } => format!("{} ({})", path.display(), kind.label()),
            MountSource::Nested { parent, path, kind } => format!("{parent}{path} ({})", kind.label()),
        };
        format!("{}: {}{} [{}]", self.label, self.fs.kind().label(), self.fs.label().map(|l| format!(" \"{l}\"")).unwrap_or_default(), src)
    }
}

/// How to open evidence.
#[derive(Clone, Debug)]
pub struct OpenOptions {
    /// Mount the Volume Shadow Copies of NTFS volumes.
    pub snapshots: bool,
    /// Open LVM physical volumes and mount their logical volumes.
    pub lvm: bool,
    /// How many levels of archives inside archives/folders to open (0: none).
    pub nested_archives: usize,
    /// Largest nested archive copied out for opening (default 4 GB).
    pub nested_max_bytes: u64,
    /// Where temporary unpacked data goes (default: the system temp dir).
    pub temp_dir: Option<PathBuf>,
    /// Leave the temporary folder on disk when the evidence is dropped.
    pub keep_temp: bool,
    /// Levels searched for operating system roots in folders and archives.
    pub root_search_depth: usize,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions { snapshots: true, lvm: true, nested_archives: 2, nested_max_bytes: 4 << 30, temp_dir: None, keep_temp: false, root_search_depth: 4 }
    }
}

/// One match of [`Evidence::find`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub mount: usize,
    pub entry: Entry,
}

/// A piece of evidence with its mounts.
pub struct Evidence {
    pub path: PathBuf,
    pub kind: EvidenceKind,
    pub image: Option<Image>,
    /// Every partition of the image, mounted or not.
    pub volumes: Vec<Volume>,
    pub mounts: Vec<Mount>,
    pub triage: Option<TriageInfo>,
    /// For a single-file evidence, the entry path inside its mount.
    pub single_file: Option<String>,
    temp: Option<TempDir>,
    /// Extra disk images opened together with [`Evidence::open_images`] (so their readers
    /// stay alive for logical volumes whose extents span them). `image` is the first.
    #[allow(dead_code)]
    extra_images: Vec<Image>,
    // Direct partitions and VSS stores precede logical and nested mounts in open_images.
    // Index their actual disks without inferring identity from the display label.
    mount_disks: Vec<PathBuf>,
    assembled: bool,
    coordinates: std::collections::HashMap<String,std::sync::Arc<volume::lvm::meta::Group>>,
}

impl std::fmt::Debug for Evidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Evidence({} {}, {} mount(s))", self.kind.label(), self.path.display(), self.mounts.len())
    }
}

pub(crate) fn image_input(path: &Path) -> bool {
    source::is_image_file(path) && !source::is_secondary_image_segment(path) || (archive::kind_by_extension(path).is_none() && (source::sniff_image(path).is_some() || source::sniff_raw(path)))
}

mod single;

impl Evidence {
    fn empty(path: &Path) -> Self {
        Self { path: path.to_path_buf(), kind: EvidenceKind::Folder, image: None, volumes: Vec::new(), mounts: Vec::new(), triage: None, single_file: None, temp: None, extra_images: Vec::new(), mount_disks: Vec::new(), assembled:false, coordinates:Default::default() }
    }

    /// Resolve the reader that supplied an artifact. Nested archives inherit
    /// their physical mount. An ambiguous parent cannot establish a location.
    pub fn origin_prefix(&self, index: usize) -> Option<std::sync::Arc<str>> {
        let id = crate::provenance::acquisition()?;
        Some(self.origin_location(index)?.prefix(id).into())
    }

    /// Ordered sources for a synthetic block device. The first member
    /// alone cannot identify the device or any particular stored extent.
    pub fn assembled_sources(&self) -> Option<&[PathBuf]> {
        self.assembled.then(|| self.image.as_ref().map(|img| img.segments.as_slice())).flatten()
    }

    /// Beginning of a direct partition in the logical disk image. Never
    /// return a physical member offset for a virtual array or snapshot.
    pub fn partition_start(&self, index: usize) -> Option<u64> {
        match &self.mounts.get(index)?.source {
            MountSource::Volume(v) if !self.assembled => Some(v.offset),
            _ => None,
        }
    }

    /// Translate a linear or striped LV byte into a PV-relative coordinate.
    /// The span stops at the next stripe or segment boundary.
    pub fn pv_coordinate(&self,index:usize,at:u64)->Option<volume::lvm::meta::Coordinate<'_>>{
        let MountSource::LogicalVolume{lv,..}=&self.mounts.get(index)?.source else{return None};
        if at>=lv.size{return None}
        self.coordinates.get(&lv.vg_id)?.coordinate(&lv.name,at)
    }

    /// Source coordinates independent of the current process environment.
    pub fn origin_location(&self, index: usize) -> Option<crate::provenance::Location> {
        use crate::provenance::Location;
        let mut current = index;
        for _ in 0..self.mounts.len() {
            let disk = || self.mount_disks.get(current).or_else(|| {
                (self.mount_disks.is_empty() && self.extra_images.is_empty()).then_some(&self.path)
            });
            let location = match &self.mounts.get(current)?.source {
                MountSource::LogicalVolume { lv, .. } => Location::logical(lv),
                MountSource::Volume(v) => Location::partition(disk()?, v.offset, None),
                MountSource::Snapshot { volume, snapshot } =>
                    Location::partition(disk()?, volume.offset, Some(snapshot.index)),
                MountSource::Nested { parent, .. } => {
                    let mut parents = self.mounts.iter().enumerate().filter(|(_, m)| &m.label == parent);
                    current = parents.next()?.0;
                    if parents.next().is_some() { return None; }
                    continue;
                }
                _ => return None,
            };
            return Some(location);
        }
        None
    }

    /// Every disk and container segment backing this view. Exports must stay separate.
    pub fn input_paths(&self) -> Vec<&Path> {
        let mut paths=vec![self.path.as_path()];
        for img in self.image.iter().chain(&self.extra_images) {
            paths.push(img.path.as_path());
            paths.extend(img.segments.iter().map(|p|p.as_path()));
        }
        paths
    }

    /// Opens anything: an image, a folder, an archive, a file.
    pub fn open(path: &Path, opts: &OpenOptions) -> Result<Self> {
        Self::open_inner(path, opts, None)
    }

    /// Open an individual disk in a previously indexed acquisition. Ordinary
    /// volumes stay with this disk; LVs mount once, on their designated owner.
    pub fn open_in_set(path: &Path, opts: &OpenOptions, set: &crate::LvmSet) -> Result<Self> {
        Self::open_inner(path, opts, Some(set))
    }

    fn open_inner(path: &Path, opts: &OpenOptions, set: Option<&crate::LvmSet>) -> Result<Self> {
        let meta = std::fs::metadata(path).map_err(|e| Error::recorded(code::EVIDENCE_NOT_FOUND, format!("{}: {e}", path.display())))?;
        let mut ev = Self::empty(path);
        if meta.is_dir() {
            ev.kind = EvidenceKind::Folder;
            let fs = fs::folder::FolderFs::open(path)?;
            ev.add_mount("folder", Box::new(fs), MountSource::Folder(path.to_path_buf()));
        } else if image_input(path) {
            ev.open_image(opts, set)?;
        } else if source::is_secondary_image_segment(path) && source::sniff_image(path).is_none() && archive::kind_by_extension(path).is_none() {
            return Err(Error::recorded(source::code::IMAGE_SECONDARY_SEGMENT, path.display().to_string()));
        } else if let Some(kind) = archive::archive_kind(path) {
            ev.open_archive(kind, opts)?;
        } else {
            ev.kind = EvidenceKind::File;
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
            let fs = fs::folder::FolderFs::open(&parent)?;
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            ev.single_file = Some(format!("/{name}"));
            diag::info(code::EVIDENCE_SINGLE_FILE, format!("{}: in {}", name, parent.display()));
            ev.add_mount("file", Box::new(fs), MountSource::Folder(parent));
        }
        diag::info(code::EVIDENCE_KIND, format!("{}: {}", path.display(), ev.kind.label()));
        if ev.single_file.is_none() {
            ev.mount_cortex_online(opts);
            ev.mount_nested_archives(opts);
            ev.detect_triage();
            ev.locate_roots(opts.root_search_depth);
        }
        if ev.mounts.is_empty() {
            diag::warn(code::EVIDENCE_NO_MOUNTS, path.display().to_string());
        }
        Ok(ev)
    }

    fn add_mount(&mut self, label: &str, fs: Box<dyn FileSystem>, source: MountSource) {
        let m = Mount { label: label.to_string(), fs, source, roots: Roots::default() };
        diag::info(code::EVIDENCE_MOUNTED, m.describe());
        self.mounts.push(m);
    }

    fn open_image(&mut self, opts: &OpenOptions, set: Option<&crate::LvmSet>) -> Result<()> {
        let image = source::open_image(&self.path)?;
        self.kind = EvidenceKind::Image(image.kind);
        let mut lvm_pvs: Vec<(source::SharedReader, String, Volume)> = Vec::new();
        let volumes = self.mount_image_volumes(&image, opts, &mut lvm_pvs);
        if let Some(set) = set {
            for (_, label, v) in lvm_pvs {
                match set.member(&self.path, v.offset) {
                    Some((vg, true)) => self.mount_group(vg, &v),
                    Some((_, false)) => (),
                    None => { diag::warn(volume::lvm::code::LVM_OPEN, format!("{label}: missing or ambiguous PV")); }
                }
            }
        } else {
            self.mount_lvm_groups(lvm_pvs, opts);
        }
        self.volumes = volumes;
        self.image = Some(image);
        Ok(())
    }

    /// Open a single Linux MD or SNIA DDF array without activating it. Select
    /// reconstruction explicitly. The virtual image retains every source path.
    pub fn open_raid(paths: &[PathBuf], opts: &OpenOptions, policy: volume::raid::Policy) -> Result<Self> {
        let array = volume::raid::open_members(paths, policy)?;
        Self::open_logical(paths, array.reader, opts)
    }

    /// Mount a read-only logical view with its ordered acquisition sources.
    pub fn open_logical(paths: &[PathBuf], reader: source::SharedReader, opts: &OpenOptions) -> Result<Self> {
        let first = paths.first().ok_or_else(|| Error::recorded(code::EVIDENCE_NOT_FOUND, "no members"))?;
        let image = Image { path: first.clone(), kind: ImageKind::Raw, size: reader.len(), segments: paths.to_vec(), reader };
        let mut ev = Evidence { path: first.clone(), kind: EvidenceKind::Image(image.kind), image: None, volumes: Vec::new(), mounts: Vec::new(), triage: None, single_file: None, temp: None, extra_images: Vec::new(), mount_disks: Vec::new(), assembled:false, coordinates:Default::default() };
        ev.assembled=true;
        let mut pvs = Vec::new();
        ev.volumes = ev.mount_image_volumes(&image, opts, &mut pvs);
        ev.mount_lvm_groups(pvs, opts);
        ev.image = Some(image);
        ev.mount_cortex_online(opts);
        ev.mount_nested_archives(opts);
        ev.detect_triage();
        ev.locate_roots(opts.root_search_depth);
        if ev.mounts.is_empty() {
            diag::warn(code::EVIDENCE_NO_MOUNTS, first.display().to_string());
        }
        Ok(ev)
    }

    /// Opens several disk images as one piece of evidence: every image's simple volumes are
    /// mounted on their own, and the LVM physical volumes of all of them are assembled by
    /// volume group, so a logical volume whose extents span several disks is read whole. The
    /// first image is the evidence's primary image; the rest are kept alive for their readers.
    pub fn open_images(paths: &[PathBuf], opts: &OpenOptions) -> Result<Self> {
        let first = paths.first().ok_or_else(|| Error::recorded(code::EVIDENCE_NOT_FOUND, "no images given".to_string()))?;
        let mut ev = Evidence { path: first.clone(), kind: EvidenceKind::Folder, image: None, volumes: Vec::new(), mounts: Vec::new(), triage: None, single_file: None, temp: None, extra_images: Vec::new(), mount_disks: Vec::new(), assembled:false, coordinates:Default::default() };
        let mut lvm_pvs: Vec<(source::SharedReader, String, Volume)> = Vec::new();
        let mut images: Vec<Image> = Vec::new();
        for (i, path) in paths.iter().enumerate() {
            let image = match source::open_image(path) {
                Ok(img) => img,
                Err(e) => {
                    diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{}: {e}", path.display()));
                    continue;
                }
            };
            if i == 0 {
                ev.kind = EvidenceKind::Image(image.kind);
            }
            let start = ev.mounts.len();
            let volumes = ev.mount_image_volumes(&image, opts, &mut lvm_pvs);
            ev.mount_disks.resize(ev.mounts.len(), path.clone());
            // Keep simple partitions and their VSS mounts distinct across members.
            // Logical volumes are added only after the complete group is assembled.
            if i > 0 {
                for mount in &mut ev.mounts[start..] {
                    mount.label = format!("disk_{i}_{}", mount.label);
                }
            }
            if i == 0 {
                ev.volumes = volumes;
            }
            images.push(image);
        }
        ev.mount_lvm_groups(lvm_pvs, opts);
        let mut images = images.into_iter();
        ev.image = images.next();
        ev.extra_images = images.collect();
        if ev.single_file.is_none() {
            ev.mount_cortex_online(opts);
            ev.mount_nested_archives(opts);
            ev.detect_triage();
            ev.locate_roots(opts.root_search_depth);
        }
        if ev.mounts.is_empty() {
            diag::warn(code::EVIDENCE_NO_MOUNTS, first.display().to_string());
        }
        Ok(ev)
    }

    /// Mounts the simple (non-LVM) volumes of one image and collects its LVM physical volumes
    /// into `lvm_pvs` for later assembly. Returns the image's volume list.
    fn mount_image_volumes(&mut self, image: &Image, opts: &OpenOptions, lvm_pvs: &mut Vec<(source::SharedReader, String, Volume)>) -> Vec<Volume> {
        let volumes = volume::list_volumes(&image.reader);
        for v in &volumes {
            let label = v.dir_name();
            let view = v.reader(&image.reader);
            match v.kind {
                VolumeKind::Ntfs => {
                    match fs::ntfs::NtfsFs::open(view.clone(), &label) {
                        Ok(fs) => self.add_mount(&label, Box::new(fs), MountSource::Volume(v.clone())),
                        Err(e) => {
                            diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{label}: {e}"));
                            continue;
                        }
                    }
                    if opts.snapshots {
                        self.mount_snapshots(v, &view);
                    }
                }
                VolumeKind::Ext => match fs::ext::ExtFs::open(view, &label) {
                    Ok(fs) => self.add_mount(&label, Box::new(fs), MountSource::Volume(v.clone())),
                    Err(e) => {
                        diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{label}: {e}"));
                    }
                },
                VolumeKind::Xfs => match fs::xfs::XfsFs::open(view, &label) {
                    Ok(fs) => self.add_mount(&label, Box::new(fs), MountSource::Volume(v.clone())),
                    Err(e) => {
                        diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{label}: {e}"));
                    }
                },
                VolumeKind::Fat => match fs::fat::FatFs::open(view, &label) {
                    Ok(fs) => self.add_mount(&label, Box::new(fs), MountSource::Volume(v.clone())),
                    Err(e) => {
                        diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{label}: {e}"));
                    }
                },
                VolumeKind::Iso9660 => match fs::iso9660::IsoFs::open(view) {
                    Ok(fs) => self.add_mount(&label, Box::new(fs), MountSource::Volume(v.clone())),
                    Err(e) => {
                        diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{label}: {e}"));
                    }
                },
                VolumeKind::ExFat => match fs::exfat::ExFatFs::open(view, &label) {
                    Ok(fs) => self.add_mount(&label, Box::new(fs), MountSource::Volume(v.clone())),
                    Err(e) => {
                        diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{label}: {e}"));
                    }
                },
                VolumeKind::Lvm if opts.lvm => lvm_pvs.push((view, label, v.clone())),
                _ => {}
            }
        }
        volumes
    }

    /// Assembles the collected LVM physical volumes into their volume groups and mounts each
    /// logical volume, reading its extents across the disks that hold them.
    fn mount_lvm_groups(&mut self, lvm_pvs: Vec<(source::SharedReader, String, Volume)>, _opts: &OpenOptions) {
        if lvm_pvs.is_empty() {
            return;
        }
        let (pvs, volumes): (Vec<_>, Vec<_>) = lvm_pvs.into_iter().map(|(r, l, v)| ((r, l), v)).unzip();
        for vg in volume::lvm::VolumeGroup::assemble(pvs) {
            let rep = &volumes[vg.source_indices()[0]];
            self.mount_group(&vg, rep);
        }
    }

    fn mount_group(&mut self, vg: &crate::VolumeGroup, rep: &Volume) {
        self.coordinates.insert(vg.vg_id().to_string(),vg.coordinates.clone());
        for lv in vg.logical_volumes() {
            let lv_label = lv.dir_name(rep.index);
            let reader = vg.reader(lv);
            let mounted: Result<Box<dyn FileSystem>> = match lv.kind {
                VolumeKind::Ext => fs::ext::ExtFs::open(reader, &lv_label).map(|f| Box::new(f) as Box<dyn FileSystem>),
                VolumeKind::Xfs => fs::xfs::XfsFs::open(reader, &lv_label).map(|f| Box::new(f) as Box<dyn FileSystem>),
                VolumeKind::Ntfs => fs::ntfs::NtfsFs::open(reader, &lv_label).map(|f| Box::new(f) as Box<dyn FileSystem>),
                other => {
                    diag::info(volume::code::PART_FS_UNSUPPORTED, format!("{lv_label}: {}", other.label()));
                    continue;
                }
            };
            match mounted {
                Ok(f) => self.add_mount(&lv_label, f, MountSource::LogicalVolume { volume: rep.clone(), lv: lv.clone() }),
                Err(e) => {
                    diag::warn(code::EVIDENCE_VOLUME_SKIPPED, format!("{lv_label}: {e}"));
                }
            }
        }
    }

    fn mount_snapshots(&mut self, v: &Volume, view: &source::SharedReader) {
        let label = v.dir_name();
        let snaps = match volume::vss::list_snapshots(view, &label) {
            Ok(s) => s,
            Err(_) => return,
        };
        for s in snaps {
            let slabel = s.dir_name(v.index);
            let reader = match volume::vss::snapshot_reader(view, s.index, &slabel) {
                Ok(r) => r,
                Err(e) => {
                    diag::warn(code::EVIDENCE_SNAPSHOT_SKIPPED, format!("{slabel}: {e}"));
                    continue;
                }
            };
            match fs::ntfs::NtfsFs::open(reader, &slabel) {
                Ok(fs) => self.add_mount(&slabel, Box::new(fs), MountSource::Snapshot { volume: v.clone(), snapshot: s }),
                Err(e) => {
                    diag::warn(code::EVIDENCE_SNAPSHOT_SKIPPED, format!("{slabel}: {e}"));
                }
            }
        }
    }

    fn temp(&mut self, opts: &OpenOptions) -> Result<PathBuf> {
        if self.temp.is_none() {
            let hint = self.path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            let mut t = TempDir::new(opts.temp_dir.as_deref(), &hint)?;
            if opts.keep_temp {
                t.keep();
            }
            diag::info(code::EVIDENCE_TEMP, t.path().display().to_string());
            self.temp = Some(t);
        }
        Ok(self.temp.as_ref().expect("just set").path().to_path_buf())
    }

    fn open_archive(&mut self, kind: ArchiveKind, opts: &OpenOptions) -> Result<()> {
        self.kind = EvidenceKind::Archive(kind);
        let path = self.path.clone();
        match kind {
            ArchiveKind::Zip => {
                let fs = fs::zipfs::ZipFs::open(&path)?;
                self.add_mount("zip", Box::new(fs), MountSource::Archive { path, kind });
            }
            ArchiveKind::Tar => {
                // Read in place: nothing is written.
                let fs = fs::tarfs::TarFs::open(&path)?;
                self.add_mount("tar", Box::new(fs), MountSource::Archive { path, kind });
            }
            ArchiveKind::TarGz | ArchiveKind::TarBz2 | ArchiveKind::TarXz => {
                // Decompressed once into one file, then read in place: no member on disk.
                let temp = self.temp(opts)?;
                let fs = fs::tarfs::TarFs::open_compressed(&path, kind, &temp.join("tar.tar"))?;
                self.add_mount("tar", Box::new(fs), MountSource::Archive { path, kind });
            }
            other => return Err(Error::recorded(archive::code::ARCHIVE_UNSUPPORTED, format!("{}: {}", path.display(), other.label()))),
        }
        Ok(())
    }

    /// A Cortex XDR online triage gets one more mount, `cortex_host`: the package as the
    /// tree of the host it was taken from (see [`fs::cortexfs`]), each file of the
    /// collectors' zips at the path it had, with the time the triage's own listing has for
    /// it. The zip itself stays mounted as it is (its tables are there), and the host is
    /// named by the `host_name` column of those tables.
    fn mount_cortex_online(&mut self, opts: &OpenOptions) {
        use fs::cortexfs::{self, CortexOnlineFs};
        if !matches!(self.kind, EvidenceKind::Folder | EvidenceKind::Archive(ArchiveKind::Zip)) || self.mounts.is_empty() {
            return;
        }
        // A full host-folder listing can contain millions of unrelated files.
        // Discover the few candidate table/archive names before reading metadata.
        if self.mounts[0].fs.kind() == FsKind::Folder {
            let folder = self.mounts[0].fs.as_ref();
            let names = folder.child_kinds("/").unwrap_or_default().into_iter()
                .filter(|(_, k)| *k == fs::EntryKind::Dir)
                .flat_map(|(dir, _)| folder.child_kinds(&dir).unwrap_or_default())
                .filter(|(_, k)| *k == fs::EntryKind::File)
                .map(|(path, _)| path);
            if !triage::cortex_online_members(names) { return; }
        }
        // one folder per collector at the top: its table, or its files in a zip
        let mut members: Vec<Entry> = Vec::new();
        if let Ok(top) = self.mounts[0].fs.read_dir("/") {
            for dir in top.into_iter().filter(|e| e.is_dir()) {
                members.extend(self.mounts[0].fs.read_dir(&dir.path).unwrap_or_default().into_iter().filter(|e| e.is_file()));
            }
        }
        let names: Vec<String> = members.iter().map(|e| e.path.trim_start_matches('/').to_string()).collect();
        if !triage::is_cortex_online_layout(&names) {
            return;
        }
        let label = self.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let Ok(temp) = self.temp(opts) else { return };
        let zip = self.mounts[0].fs.as_ref();

        // the collectors' zips, each copied out once and read in place from there
        let mut collectors: Vec<(String, PathBuf)> = Vec::new();
        for (n, e) in members.iter().enumerate() {
            let Some(collector) = triage::cortex_online_collector(&e.path) else { continue };
            if e.size > opts.nested_max_bytes {
                diag::warn(cortexfs::code::CORTEX_COLLECTOR_UNREADABLE, format!("{label}{}: {} bytes, more than the limit for an archive inside another", e.path, e.size));
                continue;
            }
            let copy = temp.join(format!("cortex_{n}_{collector}.zip"));
            match crate::extract::extract_file(zip, &e.path, None, &copy, true, None) {
                Ok(_) => collectors.push((collector.to_string(), copy)),
                Err(err) => {
                    diag::warn(cortexfs::code::CORTEX_COLLECTOR_UNREADABLE, format!("{label}{}: {err}", e.path));
                }
            }
        }
        // the triage's own listing of the host: the times of its files
        let mut mtimes = std::collections::HashMap::new();
        if let Some(listing) = members.iter().find(|e| e.path.eq_ignore_ascii_case("/bodyfile/bodyfile.csv")) {
            let copy = temp.join("cortex_bodyfile.csv");
            if crate::extract::extract_file(zip, &listing.path, None, &copy, true, None).is_ok() {
                if let Ok(f) = std::fs::File::open(&copy) {
                    mtimes = cortexfs::listing_times(std::io::BufReader::new(f));
                    diag::info(cortexfs::code::CORTEX_LISTING_READ, format!("{label}: {} file(s) with a time", mtimes.len()));
                }
                let _ = std::fs::remove_file(&copy);
            }
        }
        // the host: the `host_name` column its tables all carry, from the smallest one with a row
        let mut tables: Vec<&Entry> = members.iter().filter(|e| e.name.to_ascii_lowercase().ends_with(".csv") && e.size > 0 && e.size <= 16 << 20).collect();
        tables.sort_by_key(|e| e.size);
        let hostname = tables.into_iter().find_map(|e| {
            let text = zip.read(&e.path, None, 16 << 20).ok()?;
            let (mut column, mut host) = (None, None);
            let _ = cortexfs::csv_records(&text[..], |record| match column {
                None => {
                    column = record.iter().position(|c| c == "host_name");
                    column.is_some()
                }
                Some(c) => {
                    host = record.get(c).map(|h| h.trim().to_string()).filter(|h| !h.is_empty());
                    false
                }
            });
            host
        });
        diag::info(triage::code::TRIAGE_DETECTED, format!("{label}: {}{}", triage::TriageType::CortexXdrOnline.label(), hostname.as_deref().map(|h| format!(", host {h}")).unwrap_or_default()));
        self.triage = Some(TriageInfo { kind: triage::TriageType::CortexXdrOnline, hostname });
        // a package of tables only has no files to put back
        if collectors.is_empty() {
            return;
        }
        if let Ok(host) = CortexOnlineFs::open(&label, collectors, &mtimes) {
            let source = if matches!(self.kind, EvidenceKind::Folder) {
                MountSource::Folder(self.path.clone())
            } else {
                MountSource::Archive { path: self.path.clone(), kind: ArchiveKind::Zip }
            };
            self.add_mount("cortex_host", Box::new(host), source);
        }
    }

    /// Finds archives inside the mounts (first levels only) and opens them as nested mounts.
    fn mount_nested_archives(&mut self, opts: &OpenOptions) {
        if opts.nested_archives == 0 {
            return;
        }
        // (the collectors' zips of a Cortex XDR online triage are read as the host's tree,
        // not once more each as an archive of its own)
        let cortex_online = self.triage.as_ref().is_some_and(|t| t.kind == triage::TriageType::CortexXdrOnline);
        let mut level = 0;
        let mut from = 0;
        while level < opts.nested_archives && from < self.mounts.len() {
            let upto = self.mounts.len();
            let mut candidates: Vec<(usize, Entry)> = Vec::new();
            for (mi, m) in self.mounts.iter().enumerate().skip(from).take(upto - from) {
                // Images are not scanned for archives: that is a tool's decision.
                if matches!(m.source, MountSource::Volume(_) | MountSource::Snapshot { .. } | MountSource::LogicalVolume { .. }) {
                    continue;
                }
                let walk_opts = WalkOptions { max_depth: 3, max_files: 20_000, ..Default::default() };
                fs::walk(m.fs.as_ref(), "/", &walk_opts, &mut |e| {
                    if e.is_file() && archive::kind_by_extension(Path::new(&e.name)).is_some() && !(cortex_online && mi == 0 && triage::cortex_online_collector(&e.path).is_some()) {
                        candidates.push((mi, e.clone()));
                    }
                    WalkStep::Continue
                });
            }
            from = upto;
            for (mi, e) in candidates {
                let kind = archive::kind_by_extension(Path::new(&e.name)).expect("filtered");
                let parent_label = self.mounts[mi].label.clone();
                if !kind.is_supported() {
                    diag::info(code::EVIDENCE_NESTED_SKIPPED, format!("{parent_label}{}: {}", e.path, kind.label()));
                    continue;
                }
                if e.size > opts.nested_max_bytes {
                    diag::info(code::EVIDENCE_NESTED_SKIPPED, format!("{parent_label}{}: {} bytes", e.path, e.size));
                    continue;
                }
                let temp = match self.temp(opts) {
                    Ok(t) => t,
                    Err(_) => return,
                };
                let safe: String = e.path.trim_start_matches('/').chars().map(|c| if c == '/' || c == '\\' || c == ':' { '_' } else { c }).collect();
                let copy = temp.join(format!("nested{level}_{}_{safe}", mi));
                let copied = match crate::extract::extract_file(self.mounts[mi].fs.as_ref(), &e.path, None, &copy, true, None) {
                    Ok(_) => copy,
                    Err(err) => {
                        diag::info(code::EVIDENCE_NESTED_SKIPPED, format!("{parent_label}{}: {err}", e.path));
                        continue;
                    }
                };
                let label = format!("{parent_label}{}", e.path);
                let mounted: Result<Box<dyn FileSystem>> = match kind {
                    ArchiveKind::Zip => fs::zipfs::ZipFs::open(&copied).map(|f| Box::new(f) as Box<dyn FileSystem>),
                    ArchiveKind::Tar => fs::tarfs::TarFs::open(&copied).map(|f| Box::new(f) as Box<dyn FileSystem>),
                    _ => {
                        // One decompressed .tar beside the copy; the compressed copy goes.
                        let dest = copied.with_extension("decompressed.tar");
                        let opened = fs::tarfs::TarFs::open_compressed(&copied, kind, &dest).map(|f| Box::new(f) as Box<dyn FileSystem>);
                        let _ = std::fs::remove_file(&copied);
                        opened
                    }
                };
                match mounted {
                    Ok(f) => {
                        diag::info(code::EVIDENCE_NESTED_ARCHIVE, label.clone());
                        self.add_mount(&label, f, MountSource::Nested { parent: parent_label, path: e.path.clone(), kind });
                    }
                    Err(err) => {
                        diag::info(code::EVIDENCE_NESTED_SKIPPED, format!("{label}: {err}"));
                    }
                }
            }
            level += 1;
        }
    }

    fn detect_triage(&mut self) {
        if self.triage.is_some() || !matches!(self.kind, EvidenceKind::Folder | EvidenceKind::Archive(_)) {
            return;
        }
        let name = self.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        for m in &self.mounts {
            if let Some(info) = triage::inspect(m.fs.as_ref(), &name) {
                self.triage = Some(info);
                return;
            }
        }
    }

    /// Finds the operating system roots in folder and archive mounts (image volumes are
    /// their own roots).
    pub fn locate_roots(&mut self, depth: usize) {
        for m in &mut self.mounts {
            m.roots = match &m.source {
                MountSource::Volume(_) | MountSource::Snapshot { .. } | MountSource::LogicalVolume { .. } => {
                    let fs = m.fs.as_ref();
                    let mut r = Roots::default();
                    if fs.exists("/Windows") || fs.exists("/windows") {
                        r.windows.push("/".to_string());
                    } else if fs.exists("/etc") {
                        r.linux.push("/".to_string());
                    }
                    r
                }
                _ => triage::locate_roots(m.fs.as_ref(), depth),
            };
        }
    }

    /// The host name: from the package name, else from `etc/hostname` of a Linux root.
    pub fn hostname(&self) -> Option<String> {
        if let Some(h) = self.triage.as_ref().and_then(|t| t.hostname.clone()) {
            return Some(h);
        }
        for m in &self.mounts {
            for root in &m.roots.linux {
                if let Some(h) = triage::linux_hostname(m.fs.as_ref(), root) {
                    return Some(h);
                }
            }
        }
        None
    }

    /// Walks every mount; `f` gets the mount index and the entry.
    pub fn walk_all(&self, opts: &WalkOptions, f: &mut dyn FnMut(usize, &Entry) -> WalkStep) -> WalkStats {
        let mut total = WalkStats::default();
        for (i, m) in self.mounts.iter().enumerate() {
            let s = fs::walk(m.fs.as_ref(), "/", opts, &mut |e| f(i, e));
            total.files += s.files;
            total.dirs += s.dirs;
            total.links += s.links;
            total.others += s.others;
            total.bytes += s.bytes;
            total.errors += s.errors;
            total.truncated |= s.truncated;
        }
        total
    }

    /// Every entry of every mount matching any of the patterns.
    pub fn find(&self, patterns: &[&str], opts: &WalkOptions) -> Result<Vec<Found>> {
        let globs: Vec<Glob> = patterns.iter().map(|p| Glob::new(p)).collect::<Result<_>>()?;
        let mut out = Vec::new();
        for (i, m) in self.mounts.iter().enumerate() {
            for e in fs::find(m.fs.as_ref(), "/", &globs, opts) {
                out.push(Found { mount: i, entry: e });
            }
        }
        Ok(out)
    }

    /// A summary: kind, volumes, mounts, triage.
    pub fn describe(&self) -> String {
        let mut s = format!("{}: {}", self.path.display(), self.kind.label());
        if let Some(img) = &self.image {
            s.push_str(&format!(", {} ({} segment(s))", volume::human_size(img.size), img.segments.len()));
        }
        if let Some(t) = &self.triage {
            s.push_str(&format!(", {}", t.kind.label()));
        }
        if let Some(h) = self.hostname() {
            s.push_str(&format!(", host {h}"));
        }
        for v in &self.volumes {
            s.push_str(&format!("\n  {}", v.describe()));
        }
        for m in &self.mounts {
            s.push_str(&format!("\n  mount {}", m.describe()));
            for r in &m.roots.windows {
                s.push_str(&format!(" [windows root {r}]"));
            }
            for r in &m.roots.linux {
                s.push_str(&format!(" [linux root {r}]"));
            }
        }
        s
    }

    /// The temporary folder in use, if any.
    pub fn temp_path(&self) -> Option<&Path> {
        self.temp.as_ref().map(|t| t.path())
    }

    /// The deleted entries of one mount (empty for a mount that keeps none; an error only
    /// when the scan itself failed).
    pub fn deleted(&self, mount: usize, progress: Option<&mut dyn FnMut(u64, u64)>) -> Result<Vec<Entry>> {
        let m = self.mounts.get(mount).ok_or_else(|| Error::new(code::EVIDENCE_NO_MOUNTS, format!("mount {mount}")))?;
        if !m.fs.supports_deleted() {
            diag::info(fs::code::FS_DELETED_UNSUPPORTED, m.label.clone());
            return Ok(Vec::new());
        }
        m.fs.deleted(progress)
    }

    /// The deleted entries of every mount that keeps them, as `(mount index, entry)`.
    pub fn deleted_all(&self, mut progress: Option<&mut dyn FnMut(u64, u64)>) -> Vec<(usize, Entry)> {
        let mut out = Vec::new();
        let mut asked = 0;
        for (i, m) in self.mounts.iter().enumerate() {
            if !m.fs.supports_deleted() {
                continue;
            }
            asked += 1;
            let mut relay = |a: u64, b: u64| {
                if let Some(p) = progress.as_deref_mut() {
                    p(a, b);
                }
            };
            match m.fs.deleted(Some(&mut relay)) {
                Ok(list) => out.extend(list.into_iter().map(|e| (i, e))),
                Err(e) => {
                    diag::warn(e.code, format!("{}: {}", m.label, e.msg));
                }
            }
        }
        diag::info(code::EVIDENCE_DELETED_LISTED, format!("{asked} mount(s), {} entries", out.len()));
        out
    }

    /// A multi-image view has no single physical byte stream. Select a volume
    /// or a bounded image before doing byte-addressed work.
    pub fn is_multi_image(&self) -> bool {
        !self.extra_images.is_empty()
    }

    /// The bytes a carve scan reads: the whole image, or the single file given as
    /// evidence. `None` for folders and archives.
    pub fn carve_reader(&self) -> Option<(crate::source::SharedReader, String)> {
        if let Some(img) = &self.image {
            diag::info(code::EVIDENCE_CARVE_SOURCE, format!("image {} ({} bytes)", img.path.display(), img.size));
            return Some((img.reader.clone(), img.path.display().to_string()));
        }
        if self.kind == EvidenceKind::File {
            let f = std::fs::File::open(&self.path).ok()?;
            let r = crate::source::SharedReader::new(Box::new(f)).ok()?;
            diag::info(code::EVIDENCE_CARVE_SOURCE, format!("file {} ({} bytes)", self.path.display(), r.len()));
            return Some((r, self.path.display().to_string()));
        }
        None
    }

    /// Carves the image (or the single file) for the kinds in `opts`.
    pub fn carve(&self, opts: &CarveOptions, progress: Option<&mut dyn FnMut(u64, u64)>, cancel: Option<Arc<AtomicBool>>) -> Result<(Vec<Carved>, CarveStats)> {
        let (reader, _) = self.carve_reader().ok_or_else(|| Error::recorded(carve::code::CARVE_UNSUPPORTED_SOURCE, self.kind.label()))?;
        carve::scan(&reader, opts, progress, cancel)
    }

    /// Streams a carved item found by [`Evidence::carve`].
    pub fn carve_read(&self, item: &Carved, sink: &mut dyn std::io::Write, progress: Option<&mut dyn FnMut(u64, u64)>) -> Result<u64> {
        let (reader, _) = self.carve_reader().ok_or_else(|| Error::recorded(carve::code::CARVE_UNSUPPORTED_SOURCE, self.kind.label()))?;
        carve::read(&reader, item, sink, progress)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet() {
        crate::diag::set_quiet(true);
        crate::diag::drain();
    }

    #[test]
    fn folder_evidence_with_nested_zip_and_triage() {
        quiet();
        let d = std::env::temp_dir().join(format!("evidencefs-ev-folder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("C").join("Windows").join("System32").join("config")).unwrap();
        std::fs::write(d.join("C").join("Windows").join("System32").join("config").join("SYSTEM"), b"hive").unwrap();
        std::fs::write(d.join("_kape.cli"), b"x").unwrap();
        let z = crate::fs::zipfs::tests::sample_zip("ev-nested", &[("inner/notes.txt", b"inside")]);
        std::fs::copy(&z, d.join("exports").join("results.zip").with_file_name("results.zip")).ok();
        std::fs::create_dir_all(d.join("exports")).unwrap();
        std::fs::copy(&z, d.join("exports").join("results.zip")).unwrap();
        std::fs::write(d.join("exports").join("bundle.7z"), b"7z\xbc\xaf\x27\x1c").unwrap();
        let ev = Evidence::open(&d, &OpenOptions::default()).unwrap();
        assert_eq!(ev.kind, EvidenceKind::Folder);
        assert_eq!(ev.mounts.len(), 2, "{}", ev.describe());
        assert_eq!(ev.mounts[0].label, "folder");
        assert_eq!(ev.mounts[1].label, "folder/exports/results.zip");
        assert!(matches!(ev.mounts[1].source, MountSource::Nested { .. }));
        assert_eq!(ev.mounts[1].fs.read("/inner/notes.txt", None, 100).unwrap(), b"inside");
        assert_eq!(ev.triage.as_ref().map(|t| t.kind), Some(triage::TriageType::Kape));
        assert_eq!(ev.mounts[0].roots.windows, vec!["/C"]);
        assert!(crate::diag::has(code::EVIDENCE_NESTED_ARCHIVE));
        assert!(crate::diag::has(code::EVIDENCE_NESTED_SKIPPED), "the 7z is noted");
        assert!(ev.temp_path().is_some_and(|p| p.exists()));
        let found = ev.find(&["SYSTEM", "*.txt"], &WalkOptions::default()).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].mount, 0);
        assert_eq!(found[1].mount, 1);
        assert_eq!(ev.mounts[0].source_path("/C/Windows"), "folder/C/Windows");
        let mut n = 0;
        let stats = ev.walk_all(&WalkOptions::default(), &mut |_, _| {
            n += 1;
            WalkStep::Continue
        });
        assert_eq!(stats.entries(), n);
        assert!(stats.files >= 4);
        assert!(ev.describe().contains("KAPE"));
        assert!(format!("{ev:?}").contains("2 mount(s)"));
        let temp = ev.temp_path().unwrap().to_path_buf();
        drop(ev);
        assert!(!temp.exists(), "temp removed on drop");
        // No nesting when asked.
        let ev = Evidence::open(&d, &OpenOptions { nested_archives: 0, ..Default::default() }).unwrap();
        assert_eq!(ev.mounts.len(), 1);
        assert!(ev.temp_path().is_none());
        std::fs::remove_dir_all(&d).ok();
        std::fs::remove_file(&z).ok();
    }

    #[test]
    fn zip_tar_and_single_file_evidence() {
        quiet();
        let d = std::env::temp_dir().join(format!("evidencefs-ev-arch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let z = crate::fs::zipfs::tests::sample_zip("ev-zip", &[("Collection/uploads/auto/C%3A/Windows/System32/config/SYSTEM", b"hive"), ("Collection/client_info.json", b"{}"), ("Collection/collection_context.json", b"{}")]);
        let zpath = d.join("Collection-WS01-2026.zip");
        std::fs::copy(&z, &zpath).unwrap();
        let ev = Evidence::open(&zpath, &OpenOptions::default()).unwrap();
        assert_eq!(ev.kind, EvidenceKind::Archive(ArchiveKind::Zip));
        assert_eq!(ev.mounts[0].label, "zip");
        assert_eq!(ev.triage.as_ref().map(|t| t.kind), Some(triage::TriageType::Velociraptor));
        assert_eq!(ev.hostname().as_deref(), Some("WS01"));
        assert_eq!(ev.mounts[0].roots.windows, vec!["/Collection/uploads/auto/C%3A"]);
        // tar.gz with a Linux root.
        let tgz = crate::archive::tests::sample_tgz(&d, "lnx01-logs.tar.gz");
        let ev = Evidence::open(&tgz, &OpenOptions::default()).unwrap();
        assert_eq!(ev.kind, EvidenceKind::Archive(ArchiveKind::TarGz));
        assert_eq!(ev.mounts[0].label, "tar");
        assert_eq!(ev.mounts[0].fs.read_to_string("/etc/hostname", 100).unwrap(), "lnx01");
        assert_eq!(ev.mounts[0].roots.linux, vec!["/"]);
        assert_eq!(ev.hostname().as_deref(), Some("lnx01"));
        assert_eq!(ev.triage.as_ref().map(|t| t.kind), Some(triage::TriageType::Generic));
        // A single file.
        let hive = d.join("SYSTEM");
        std::fs::write(&hive, b"regf").unwrap();
        let ev = Evidence::open(&hive, &OpenOptions::default()).unwrap();
        assert_eq!(ev.kind, EvidenceKind::File);
        assert_eq!(ev.single_file.as_deref(), Some("/SYSTEM"));
        assert_eq!(ev.mounts[0].label, "file");
        assert_eq!(ev.mounts[0].fs.read("/SYSTEM", None, 10).unwrap(), b"regf");
        // Unsupported archive and missing path.
        std::fs::write(d.join("x.7z"), b"7z\xbc\xaf\x27\x1c").unwrap();
        assert_eq!(Evidence::open(&d.join("x.7z"), &OpenOptions::default()).unwrap_err().code, archive::code::ARCHIVE_UNSUPPORTED);
        assert_eq!(Evidence::open(&d.join("missing"), &OpenOptions::default()).unwrap_err().code, code::EVIDENCE_NOT_FOUND);
        std::fs::write(d.join("disk.E02"), b"junk").unwrap();
        assert_eq!(Evidence::open(&d.join("disk.E02"), &OpenOptions::default()).unwrap_err().code, source::code::IMAGE_SECONDARY_SEGMENT);
        std::fs::remove_dir_all(&d).ok();
        std::fs::remove_file(&z).ok();
    }

    #[test]
    fn each_direct_mount_keeps_its_disk_even_if_an_input_did_not_mount() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ["empty.raw", "first.raw", "other.raw"].map(|s| dir.path().join(s));
        std::fs::write(&paths[0], vec![0; 65536]).unwrap();
        let image = crate::fs::fat::testutil::volume(2880, 1, false, &[], None);
        for p in &paths[1..] {
            std::fs::write(p, &image).unwrap();
        }
        let ev = Evidence::open_images(&paths, &Default::default()).unwrap();
        assert_eq!(ev.mounts.len(), 2);
        for (i, p) in paths[1..].iter().enumerate() {
            assert_eq!(ev.origin_location(i).unwrap(), crate::provenance::Location::partition(p, 0, None));
        }
        assert!(ev.origin_location(2).is_none());
    }

    #[test]
    fn image_evidence_lists_volumes_even_when_none_mounts() {
        quiet();
        let d = std::env::temp_dir().join(format!("evidencefs-ev-img-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut img = crate::volume::tests::blank(600);
        crate::volume::tests::mbr_entry(&mut img, 0, 0x07, 64, 300);
        img[64 * 512 + 3..64 * 512 + 11].copy_from_slice(b"-FVE-FS-");
        let p = d.join("locked.raw");
        std::fs::write(&p, &img).unwrap();
        let ev = Evidence::open(&p, &OpenOptions::default()).unwrap();
        assert_eq!(ev.kind, EvidenceKind::Image(ImageKind::Raw));
        assert_eq!(ev.volumes.len(), 1);
        assert_eq!(ev.volumes[0].kind, VolumeKind::BitLocker);
        assert!(ev.mounts.is_empty());
        assert!(crate::diag::has(code::EVIDENCE_NO_MOUNTS));
        assert!(crate::diag::has(volume::code::PART_BITLOCKER));
        assert!(ev.describe().contains("BitLocker"));
        // A fixed VHD with an NTFS signature but no real file system: the volume is listed, the mount fails with a code.
        crate::diag::drain();
        let mut img = crate::volume::tests::blank(600);
        crate::volume::tests::mbr_entry(&mut img, 0, 0x07, 64, 300);
        crate::volume::tests::stamp_ntfs(&mut img, 64 * 512);
        let v = crate::source::vhd::tests::write_fixed_vhd("ev.vhd", &img);
        let ev = Evidence::open(&v, &OpenOptions::default()).unwrap();
        assert_eq!(ev.kind, EvidenceKind::Image(ImageKind::Vhd));
        assert_eq!(ev.volumes[0].kind, VolumeKind::Ntfs);
        assert!(ev.mounts.is_empty());
        assert!(crate::diag::has(code::EVIDENCE_VOLUME_SKIPPED));
        std::fs::remove_file(&v).ok();
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn kinds_and_labels() {
        assert_eq!(EvidenceKind::Image(ImageKind::Ewf).label(), "image (E01)");
        assert_eq!(EvidenceKind::Archive(ArchiveKind::TarGz).label(), "archive (tar.gz)");
        assert_eq!(EvidenceKind::Folder.label(), "folder");
        assert_eq!(EvidenceKind::File.label(), "file");
        let o = OpenOptions::default();
        assert!(o.snapshots && o.lvm && o.nested_archives >= 1 && !o.keep_temp);
    }
}

#[cfg(test)]
mod cortex_online_tests {
    use super::*;
    use crate::fs::cortexfs::tests::{collector_zip, ID};
    use std::io::Write;

    /// The zip of an online triage, as the console gives it: tables and collectors' zips.
    fn package(dir: &Path, tables: &[(&str, &str)], collectors: &[(&str, PathBuf)]) -> PathBuf {
        let path = dir.join("triage_web01.zip");
        let mut w = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, text) in tables {
            w.start_file(*name, opts).unwrap();
            w.write_all(text.as_bytes()).unwrap();
        }
        for (collector, zip_path) in collectors {
            w.start_file(format!("{collector}/{collector}_{ID}_{ID}.zip"), opts).unwrap();
            w.write_all(&std::fs::read(zip_path).unwrap()).unwrap();
        }
        w.finish().unwrap();
        path
    }

    /// An online triage opens as its zip and, beside it, as the tree of the host: files at
    /// their path with the listing's times, the host named by the tables, and no collector
    /// mounted once more as an archive of its own.
    #[test]
    fn a_cortex_online_triage_opens_as_the_host() {
        crate::diag::set_quiet(true);
        let dir = TempDir::new(None, "cortex-ev").unwrap();
        let inner = dir.path().join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        let cron = collector_zip(&inner, "cron_files", &[("/etc/cron.d/backup", "f1", b"* * * * * root /tmp/x\n"), ("/etc/passwd", "f2", b"root:x:0:0::/root:/bin/sh\n")], true);
        let ssh = collector_zip(&inner, "authorized_keys", &[("/root/.ssh/authorized_keys", "k1", b"ssh-ed25519 AAAA key\n")], true);
        let tables = [
            ("bodyfile/bodyfile.csv", "host_name,name,mtime\nweb01,/etc/cron.d/backup,1761460000000\nweb01,\"/root/.ssh/authorized_keys\",1761460001500\n"),
            ("uname/uname.csv", "host_name,sysname\nweb01,Linux\n"),
            ("mount/mount.csv", "host_name,device\n"),
        ];
        // The extracted package must also pass lightweight folder discovery.
        let folder = dir.path().join("unpacked");
        for (sub, archive) in [("cron_files", &cron), ("authorized_keys", &ssh)] {
            let target = folder.join(sub);
            std::fs::create_dir_all(&target).unwrap();
            std::fs::copy(archive, target.join(format!("{sub}_{ID}_{ID}.zip"))).unwrap();
        }
        let unpacked = Evidence::open(&folder, &OpenOptions::default()).unwrap();
        assert_eq!(unpacked.mounts[1].label, "cortex_host");
        assert_eq!(unpacked.mounts[1].fs.read("/etc/passwd", None, 4096).unwrap(), b"root:x:0:0::/root:/bin/sh\n");

        let zip = package(dir.path(), &tables, &[("cron_files", cron), ("authorized_keys", ssh)]);
        let _ = crate::diag::drain();
        let ev = Evidence::open(&zip, &OpenOptions::default()).unwrap();
        assert_eq!(ev.kind, EvidenceKind::Archive(ArchiveKind::Zip));
        let t = ev.triage.as_ref().unwrap();
        assert_eq!((t.kind, t.hostname.as_deref()), (triage::TriageType::CortexXdrOnline, Some("web01")));
        assert_eq!(ev.hostname().as_deref(), Some("web01"));
        let labels: Vec<&str> = ev.mounts.iter().map(|m| m.label.as_str()).collect();
        assert_eq!(labels, vec!["zip", "cortex_host"], "{}", ev.describe());
        assert!(crate::diag::has(crate::fs::cortexfs::code::CORTEX_ONLINE_REBUILT));
        assert!(crate::diag::has(crate::fs::cortexfs::code::CORTEX_LISTING_READ));

        let host = ev.mounts[1].fs.as_ref();
        assert_eq!(host.read("/etc/cron.d/backup", None, 1 << 20).unwrap(), b"* * * * * root /tmp/x\n");
        assert_eq!(host.metadata("/etc/cron.d/backup").unwrap().times.modified, Some(crate::time::Timestamp::from_unix(1_761_460_000, 0)));
        assert_eq!(host.metadata("/root/.ssh/authorized_keys").unwrap().times.modified, Some(crate::time::Timestamp::from_unix(1_761_460_001, 500_000_000)));
        assert_eq!(host.metadata("/etc/passwd").unwrap().times.modified, None, "not in the listing: no time");
        assert_eq!(ev.mounts[1].roots.linux, vec!["/"], "the host's root is the root of the tree");
        // found where a tool looks for it
        let found = ev.find(&["/etc/cron.d/*", "authorized_keys"], &WalkOptions::default()).unwrap();
        assert_eq!(found.iter().filter(|f| f.mount == 1).count(), 2, "{found:?}");
        // the tables are still read from the zip itself
        assert!(ev.mounts[0].fs.read_to_string("/uname/uname.csv", 1 << 20).unwrap().contains("Linux"));

        // An extracted package must expose the same virtual paths and listing times.
        let unpacked = dir.path().join("unpacked");
        zip::ZipArchive::new(std::fs::File::open(&zip).unwrap()).unwrap().extract(&unpacked).unwrap();
        let folder = Evidence::open(&unpacked, &OpenOptions::default()).unwrap();
        assert_eq!(folder.hostname(), ev.hostname());
        assert_eq!(folder.mounts.iter().map(|m| m.label.as_str()).collect::<Vec<_>>(), ["folder", "cortex_host"]);
        let rebuilt = &folder.mounts[1].fs;
        assert_eq!(rebuilt.read("/etc/cron.d/backup", None, 1 << 20).unwrap(), host.read("/etc/cron.d/backup", None, 1 << 20).unwrap());
        assert_eq!(rebuilt.metadata("/etc/cron.d/backup").unwrap().times.modified, host.metadata("/etc/cron.d/backup").unwrap().times.modified);
        // a package of tables only is known for what it is and has no host tree
        let only = package(&inner, &[("uname/uname.csv", "host_name,sysname\ndb02,Linux\n"), ("mount/m.csv", "a\n"), ("netstat/n.csv", "a\n"), ("env/e.csv", "a\n"), ("lsof/l.csv", "a\n")], &[]);
        let ev = Evidence::open(&only, &OpenOptions::default()).unwrap();
        assert_eq!(ev.triage.as_ref().map(|t| (t.kind, t.hostname.clone())), Some((triage::TriageType::CortexXdrOnline, Some("db02".to_string()))));
        assert_eq!(ev.mounts.len(), 1);
        let _ = crate::diag::drain();
    }
}
