//! Optional, versioned attribution in the existing source field of family timelines.
//! The parent supplies an acquisition ID to an isolated processor process. No file
//! is opened from a tag. All staged locations come from the reader doing the work.
use crate::{Code, LogicalVolume};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
};

pub mod code {
    crate::codes! {
        ORIGIN_VERSION = 870, "unsupported source attribution version. Use a reader compatible with this export";
        ORIGIN_FIELDS = 871, "the source attribution is truncated. Preserve the original CSV and reprocess the acquisition";
        ORIGIN_ESCAPE = 872, "invalid source field escape or encoding. This row cannot be assigned a verified location";
        ORIGIN_ID = 873, "missing or invalid acquisition ID. Use the ID of the actual case evidence";
        ORIGIN_IMAGE = 874, "source image identifier is empty or oversized. Check the original acquisition";
        ORIGIN_PARTITION = 875, "partition offset is missing or malformed. Check the image mapping before attributing this event";
        ORIGIN_VOLUME = 876, "invalid volume name in the source field. Check the acquisition inventory";
        ORIGIN_SNAPSHOT = 877, "the snapshot identifier is malformed. Verify the store or thin origin against the volume metadata";
        ORIGIN_AMBIGUOUS = 878, "two different file systems share a staging location. Attribution has been withheld";
        ORIGIN_REGISTRY = 879, "the staged source index is unavailable. Reprocess the affected acquisition";
    }
}
pub const ACQUISITION_ENV: &str = "EVIDENCEFS_ACQUISITION";
const PREFIX: &str = "efs1|";
pub const MEMBERS: &str = "members";
pub const LIVE: &str = "live";

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Location {
    pub image: String,
    pub partition: String,
    pub volume: String,
    pub snapshot: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Origin {
    pub acquisition: String,
    pub location: Location,
}

/// Borrow the acquisition and filesystem view for deduplication. Paths inside
/// one view can still be copies of the same event. This does not validate
/// untrusted input or authorize access, for that use Origin::parse.
pub fn view_key(source: &str) -> &str {
    if !source.starts_with(PREFIX) {
        return "";
    }
    let Some(path) = source.splitn(7, '|').nth(6) else { return "" };
    &source[..source.len() - path.len()]
}

pub fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
/// The processors are invoked once per acquisition. A standalone invocation
/// without an ID keeps its existing source format.
pub fn acquisition() -> Option<&'static str> {
    static ID: OnceLock<Option<String>> = OnceLock::new();
    ID.get_or_init(|| {
        let id = std::env::var(ACQUISITION_ENV).ok()?;
        if valid_id(&id) {
            Some(id)
        } else {
            crate::diag::warn(code::ORIGIN_ID, "invalid acquisition id");
            None
        }
    })
    .as_deref()
}
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '%' || c == '|' || c.is_ascii_control() {
            use std::fmt::Write;
            let _ = write!(out, "%{:02X}", c as u32);
        } else {
            out.push(c)
        }
    }
    out
}
fn decode(s: &str) -> Result<String, Code> {
    if s.len() > 4096 || s.bytes().any(|b| b.is_ascii_control()) {
        return Err(code::ORIGIN_ESCAPE);
    }
    let mut bytes = s.bytes();
    let mut out = Vec::with_capacity(s.len());
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut nibble = || {
                bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .ok_or(code::ORIGIN_ESCAPE)
            };
            out.push((nibble()? * 16 + nibble()?) as u8);
        } else {
            out.push(b)
        }
    }
    String::from_utf8(out).map_err(|_| code::ORIGIN_ESCAPE)
}
/// Shared by the CSV decoder and the case query parser.
pub fn valid_lv(s: &str) -> bool {
    fn name(s: &str) -> bool {
        (1..=128).contains(&s.len())
            && !matches!(s, "." | "..")
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_' | b'.'))
    }
    s.split_once('/')
        .is_some_and(|(vg, lv)| name(vg) && name(lv))
}
pub fn valid_image(s: &str) -> bool {
    (1..=1024).contains(&s.len())
        && !matches!(s, "." | "..")
        && !s.chars().any(|c| c.is_control() || matches!(c, '/' | '\\'))
}
pub fn valid_offset(s: &str) -> bool {
    s.strip_prefix("0x")
        .and_then(|x| u64::from_str_radix(x, 16).ok())
        .is_some_and(|n| s == format!("{n:#x}"))
}
pub fn valid_vss(s: &str) -> bool {
    s.strip_prefix("vss:")
        .and_then(|x| x.parse::<u32>().ok())
        .is_some_and(|n| s == format!("vss:{n}"))
}
impl Origin {
    /// Untagged legacy fields stay unassigned. Never search inside a path for
    /// something that happens to look like a tag.
    pub fn parse(field: &str) -> Result<Option<(Self, &str)>, Code> {
        use code::*;
        let Some(rest) = field.strip_prefix(PREFIX) else {
            if field
                .strip_prefix("efs")
                .and_then(|s| s.split_once('|'))
                .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(ORIGIN_VERSION);
            }
            return Ok(None);
        };
        let mut fields = rest.splitn(6, '|');
        let mut next = || fields.next().ok_or(ORIGIN_FIELDS);
        let id = next()?;
        let image = decode(next()?)?;
        let partition = next()?.to_string();
        let volume = decode(next()?)?;
        let snapshot = decode(next()?)?;
        let path = next()?;
        if !valid_id(id) {
            return Err(ORIGIN_ID);
        }
        if !valid_image(&image) {
            return Err(ORIGIN_IMAGE);
        }
        if partition == MEMBERS {
            if !image.starts_with("LVM-") || !valid_id(&image[4..]) {
                return Err(ORIGIN_IMAGE);
            }
            if !valid_lv(&volume) {
                return Err(ORIGIN_VOLUME);
            }
            if snapshot != LIVE
                && (!valid_lv(&snapshot)
                    || snapshot == volume
                    || snapshot.split('/').next() != volume.split('/').next())
            {
                return Err(ORIGIN_SNAPSHOT);
            }
        } else {
            if !valid_offset(&partition) {
                return Err(ORIGIN_PARTITION);
            }
            if volume != format!("partition@{partition}") {
                return Err(ORIGIN_VOLUME);
            }
            if snapshot != LIVE && !valid_vss(&snapshot) {
                return Err(ORIGIN_SNAPSHOT);
            }
        }
        Ok(Some((
            Self {
                acquisition: id.to_owned(),
                location: Location {
                    image,
                    partition,
                    volume,
                    snapshot,
                },
            },
            path,
        )))
    }
}
impl Location {
    pub fn partition(image: &Path, offset: u64, store: Option<usize>) -> Self {
        Self {
            image: image
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            partition: format!("{offset:#x}"),
            volume: format!("partition@{offset:#x}"),
            snapshot: store.map_or_else(|| LIVE.into(), |i| format!("vss:{i}")),
        }
    }
    pub fn logical(l: &LogicalVolume) -> Self {
        let (volume, snapshot) = match &l.origin {
            Some(original) => (format!("{}/{}", l.vg, original), l.label()),
            None => (l.label(), LIVE.to_owned()),
        };
        Self {
            image: format!("LVM-{}", l.vg_id),
            partition: MEMBERS.into(),
            volume,
            snapshot,
        }
    }
    pub fn prefix(&self, id: &str) -> String {
        format!(
            "{PREFIX}{id}|{}|{}|{}|{}|",
            escape(&self.image),
            self.partition,
            escape(&self.volume),
            escape(&self.snapshot)
        )
    }
    pub fn tag(&self, source: &str) -> String {
        match acquisition() {
            Some(id) => self.prefix(id) + source,
            None => source.to_owned(),
        }
    }
}

// Staging directories are private to the processor. Keep the mapping out of the
// evidence tree. A conflicting binding blocks fallback to a less specific parent.
#[derive(Default)]
struct Index(HashMap<PathBuf, Option<Location>>);
impl Index {
    fn bind(&mut self, path: &Path, loc: Location) -> Result<(), Code> {
        let entry = self
            .0
            .entry(path.to_owned())
            .or_insert_with(|| Some(loc.clone()));
        if entry.as_ref() != Some(&loc) {
            *entry = None;
            return Err(code::ORIGIN_AMBIGUOUS);
        }
        Ok(())
    }
    fn find(&self, path: &Path) -> Option<Location> {
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        path.ancestors()
            .find_map(|p| self.0.get(p))
            .cloned()
            .flatten()
    }
}
fn index() -> &'static RwLock<Index> {
    static INDEX: OnceLock<RwLock<Index>> = OnceLock::new();
    INDEX.get_or_init(Default::default)
}
pub fn bind(root: &Path, location: Location) {
    if acquisition().is_none() {
        return;
    }
    let result = index()
        .write()
        .map_err(|_| code::ORIGIN_REGISTRY)
        .and_then(|mut i| i.bind(root, location));
    if let Err(c) = result {
        crate::diag::warn(c, root.display().to_string());
    }
}
pub fn lookup(path: &Path) -> Option<Location> {
    acquisition()?;
    index().read().ok()?.find(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use code::*;
    fn disk(n: u64) -> Location {
        Location::partition(Path::new("evidence/ñ%|.E01"), n, None)
    }
    #[test]
    fn duplicate_scope_covers_acquisition_volume_and_snapshot_only() {
        let a = disk(0).prefix("acq");
        let s = Location::partition(Path::new("evidence/ñ%|.E01"), 0, Some(0)).prefix("acq");
        assert_eq!(view_key(&(a.clone() + "path|more")), a);
        assert_eq!(view_key(&(a.clone() + "other")), a);
        assert_ne!(view_key(&s), a);
        assert_ne!(view_key(&disk(1).prefix("acq")), a);
        assert_ne!(view_key(&disk(0).prefix("other")), a);
        assert!(view_key("archive.zip:efs1|not-a-label").is_empty());
        assert!(view_key("efs1|cut").is_empty());
    }
    #[test]
    fn image_offsets_and_unicode_round_trip() {
        for n in [0, 1, 512, 1 << 20, u64::MAX] {
            let l = disk(n);
            let native = "foo|bar:%0A|efs1|nested/ログ";
            let raw = l.prefix("id-1") + native;
            let (o, path) = Origin::parse(&raw).unwrap().unwrap();
            assert_eq!(path, native);
            assert_eq!(o.location, l);
            assert!(!raw.contains("evidence/"));
        }
    }
    #[test]
    fn accepts_plus_in_logical_names() {
        assert!(Origin::parse("efs1|acq|LVM-g|members|vg+ssd/data+2|live|a")
            .unwrap()
            .is_some());
        for v in ["./data", "vg/..", "-a/b", "vg/dir/sub"] {
            assert!(!valid_lv(v));
        }
    }
    #[test]
    fn store_zero_is_not_live() {
        let l = Location::partition(Path::new("disk.dd"), 0, Some(0));
        assert_eq!(
            Origin::parse(&l.prefix("a"))
                .unwrap()
                .unwrap()
                .0
                .location
                .snapshot,
            "vss:0"
        );
    }
    #[test]
    fn snapshot_is_identified_by_metadata_not_name() {
        let mut l = LogicalVolume {
            vg_id: "abc".into(),
            vg: "vg".into(),
            name: "live".into(),
            size: 1,
            kind: crate::VolumeKind::Ext,
            origin: Some("frozen".into()),
        };
        let loc = Location::logical(&l);
        assert_eq!(loc.volume, "vg/frozen");
        assert_eq!(loc.snapshot, "vg/live");
        assert_eq!(
            Origin::parse(&loc.prefix("case"))
                .unwrap()
                .unwrap()
                .0
                .location,
            loc
        );
        l.origin = None;
        assert_eq!(Location::logical(&l).snapshot, LIVE);
    }
    #[test]
    fn filenames_are_never_searched_for_a_prefix() {
        for s in ["", "efs.log", "/efi/efs1|id|bad", "a:efs2|", "efs|0"] {
            assert_eq!(Origin::parse(s), Ok(None));
        }
    }
    macro_rules! rejects {
        ($name:ident,$tag:expr,$code:expr) => {
            #[test]
            fn $name() {
                assert_eq!(Origin::parse($tag), Err($code));
            }
        };
    }
    rejects!(future_version, "efs2|a", ORIGIN_VERSION);
    rejects!(incomplete, "efs1|a|x|0x0|v|live", ORIGIN_FIELDS);
    rejects!(bad_escape, "efs1|a|x%|0x0|v|live|", ORIGIN_ESCAPE);
    rejects!(not_utf8, "efs1|a|%FF|0x0|v|live|", ORIGIN_ESCAPE);
    rejects!(no_id, "efs1||x|0x0|v|live|", ORIGIN_ID);
    rejects!(no_image, "efs1|a||0x0|v|live|", ORIGIN_IMAGE);
    rejects!(image_path, "efs1|a|a%2fb|0x0|v|live|", ORIGIN_IMAGE);
    rejects!(decimal_offset, "efs1|a|x|123|v|live|", ORIGIN_PARTITION);
    rejects!(alias_offset, "efs1|a|x|0x00|v|live|", ORIGIN_PARTITION);
    rejects!(
        wrong_partition,
        "efs1|a|x|0x0|partition@0x1|live|",
        ORIGIN_VOLUME
    );
    rejects!(fake_group, "efs1|a|x|members|vg/lv|live|", ORIGIN_IMAGE);
    rejects!(no_group, "efs1|a|LVM-g|members|lv|live|", ORIGIN_VOLUME);
    rejects!(
        other_group,
        "efs1|a|LVM-g|members|vg/a|other/b|",
        ORIGIN_SNAPSHOT
    );
    rejects!(
        self_origin,
        "efs1|a|LVM-g|members|vg/a|vg/a|",
        ORIGIN_SNAPSHOT
    );
    rejects!(
        vss_alias,
        "efs1|a|x|0x0|partition@0x0|vss:01|",
        ORIGIN_SNAPSHOT
    );
    rejects!(
        vss_overflow,
        "efs1|a|x|0x0|partition@0x0|vss:4294967296|",
        ORIGIN_SNAPSHOT
    );
    #[test]
    fn most_specific_binding_wins() {
        let mut i = Index::default();
        for n in [0, 1, 1] {
            i.bind(
                Path::new(if n == 0 { "stage" } else { "stage/var" }),
                disk(n),
            )
            .unwrap();
        }
        assert_eq!(i.find(Path::new("stage/var/log/auth.log")), Some(disk(1)));
        assert_eq!(i.find(Path::new("stage/various")), Some(disk(0)));
        assert_eq!(i.find(Path::new("stage/var/../etc")), None);
        assert_eq!(i.find(Path::new("stage2/foo")), None);
    }
    #[test]
    fn conflict_remains_unknown_even_with_parent() {
        let mut i = Index::default();
        i.bind(Path::new("stage"), disk(0)).unwrap();
        i.bind(Path::new("stage/a"), disk(1)).unwrap();
        for n in [2, 1] {
            assert_eq!(i.bind(Path::new("stage/a"), disk(n)), Err(ORIGIN_AMBIGUOUS));
        }
        assert_eq!(i.find(Path::new("stage/a/secret")), None);
    }
}
