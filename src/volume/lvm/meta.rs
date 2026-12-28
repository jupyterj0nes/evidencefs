//! What the text metadata of an LVM2 volume group says beyond where the plain segments lie:
//! the identity and the age of the group (UUID, `seqno`), every physical volume it is made
//! of, and for each logical volume the type of its segments and the volumes below it (the
//! legs of a mirror or of a RAID 1, the pool of a thin volume).
//!
//! Shared with CAAREA. An unsupported LV in a mixed group must leave its linear
//! neighbours readable. The physical identity comes from the label UUID.
//!
//! The format: <https://github.com/libyal/libvslvm/blob/main/documentation/Logical%20Volume%20Manager%20(LVM)%20format.asciidoc>

use std::io::{Read, Seek, SeekFrom};

/// The metadata text of a group is a few kilobytes; more than this is not metadata.
const MOST_TEXT: u64 = 16 << 20;

/// A value of the metadata text.
#[derive(Debug, Clone, PartialEq)]
enum Val {
    Str(String),
    Num(i64),
    List(Vec<Val>),
    Group(Vec<(String, Val)>),
}

impl Val {
    fn get(&self, name: &str) -> Option<&Val> {
        match self {
            Val::Group(entries) => entries.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Val::Str(s)) => Some(s),
            _ => None,
        }
    }

    fn number(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Val::Num(n)) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    fn list(&self, name: &str) -> &[Val] {
        match self.get(name) {
            Some(Val::List(items)) => items,
            _ => &[],
        }
    }

    fn groups(&self, name: &str) -> Vec<(&str, &Val)> {
        match self.get(name) {
            Some(Val::Group(entries)) => entries.iter().filter(|(_, v)| matches!(v, Val::Group(_))).map(|(n, v)| (n.as_str(), v)).collect(),
            _ => Vec::new(),
        }
    }
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    /// Skips blanks and `# comments`.
    fn blanks(&mut self) {
        while let Some(&c) = self.text.get(self.at) {
            if c == b'#' {
                while self.text.get(self.at).is_some_and(|&c| c != b'\n') {
                    self.at += 1;
                }
            } else if c.is_ascii_whitespace() {
                self.at += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.blanks();
        self.text.get(self.at).copied()
    }

    fn word(&mut self) -> Option<String> {
        self.blanks();
        let start = self.at;
        while self.text.get(self.at).is_some_and(|&c| !c.is_ascii_whitespace() && !b"{}=[],#\"".contains(&c) && c != 0) {
            self.at += 1;
        }
        (self.at > start).then(|| String::from_utf8_lossy(&self.text[start..self.at]).to_string())
    }

    fn value(&mut self, depth: usize) -> Option<Val> {
        match self.peek()? {
            b'"' => {
                self.at += 1;
                let mut out = Vec::new();
                loop {
                    match *self.text.get(self.at)? {
                        b'"' => break,
                        b'\\' => {
                            out.push(*self.text.get(self.at + 1)?);
                            self.at += 2;
                        }
                        c => {
                            out.push(c);
                            self.at += 1;
                        }
                    }
                }
                self.at += 1;
                Some(Val::Str(String::from_utf8_lossy(&out).to_string()))
            }
            b'[' if depth > 0 => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek()? {
                        b']' => break,
                        b',' => self.at += 1,
                        _ => items.push(self.value(depth - 1)?),
                    }
                }
                self.at += 1;
                Some(Val::List(items))
            }
            _ => {
                let word = self.word()?;
                Some(word.parse::<i64>().map(Val::Num).unwrap_or(Val::Str(word)))
            }
        }
    }

    /// `name = value` and `name { ... }`, to the closing brace or the end of the text.
    fn entries(&mut self, depth: usize) -> Option<Vec<(String, Val)>> {
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None | Some(0) => break,
                Some(b'}') => break,
                _ => {}
            }
            let name = self.word()?;
            match self.peek()? {
                b'=' => {
                    self.at += 1;
                    out.push((name, self.value(depth)?));
                }
                b'{' if depth > 0 => {
                    self.at += 1;
                    let inside = self.entries(depth - 1)?;
                    if self.peek()? != b'}' {
                        return None;
                    }
                    self.at += 1;
                    out.push((name, Val::Group(inside)));
                }
                _ => return None,
            }
        }
        Some(out)
    }
}

/// The metadata text as a tree. `None` for a text that is not written as LVM writes it.
fn parse(text: &str) -> Option<Val> {
    let mut p = Parser { text: text.as_bytes(), at: 0 };
    let entries = p.entries(16)?;
    matches!(p.peek(), None | Some(0)).then_some(Val::Group(entries))
}

/// One physical volume of a group, as the group's metadata names it.
#[derive(Debug, Clone, PartialEq)]
pub struct Pv {
    /// `pv0`, `pv1`...
    pub name: String,
    /// Its UUID, with the dashes LVM prints.
    pub id: String,
    /// The device it was on when the metadata was written (`/dev/sdb1`).
    pub device: String,
    /// The group had lost it when the metadata was written.
    pub missing: bool,
    /// Where its extents start, in units of 512 bytes from its own start.
    pub pe_start: u64,
}

/// One segment of a logical volume.
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    pub start: u64,
    pub count: u64,
    /// `striped` (linear when it has one stripe), `mirror`, `raid1`, `thin`, `thin-pool`...
    pub kind: String,
    pub stripe_count: u64,
    /// Stripe size in 512-byte sectors.
    pub stripe_size: u64,
    pub device_count: u64,
    pub copies: u64,
    pub metadata_lvs: Vec<String>,
    pub pool_data: Option<String>,
    pub pool_metadata: Option<String>,
    pub transaction_id: Option<u64>,
    pub chunk_size: u64,
    pub device_id: Option<u64>,
    pub external_origin: bool,
    /// Original LV named in this generation of thin snapshot metadata.
    pub origin: Option<String>,
    /// Where a `striped` segment lies: physical volume and first extent, one per stripe.
    /// For a `mirror`: its legs, each a logical volume and the extent it starts at there.
    pub areas: Vec<(String, u64)>,
    /// The data volumes of a RAID segment (`<lv>_rimage_<n>`), in order.
    pub images: Vec<String>,
    /// The pool of a thin volume.
    pub pool: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Lv {
    pub name: String,
    /// Shown by `lvs`: the legs of a mirror, the data and metadata of a pool are not.
    pub visible: bool,
    pub segments: Vec<Segment>,
}

/// A volume group as one of its physical volumes tells it.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub name: String,
    pub id: String,
    /// Counts the changes made to the group: of two copies, the higher is the newer.
    pub seqno: u64,
    /// The size of an extent, in units of 512 bytes.
    pub extent_sectors: u64,
    pub pvs: Vec<Pv>,
    pub lvs: Vec<Lv>,
}

/// A range on a named physical volume. The offset includes its PE start
/// and excludes any enclosing partition table or disk container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coordinate<'a> {
    pub name: &'a str,
    pub uuid: &'a str,
    pub offset: u64,
    pub available: u64,
}

impl Group {
    pub(crate) fn coordinate(&self, lv: &str, at: u64) -> Option<Coordinate<'_>> {
        let extent = self.extent_sectors.checked_mul(512)?;
        let pe = at.checked_div(extent)?;
        let segments = &self.lv(lv)?.segments;
        let s = segments.get(segments.partition_point(|s| s.start <= pe).checked_sub(1)?)?;
        let n = s.stripe_count;
        if s.kind != "striped" || n == 0 || n != s.areas.len() as u64 {
            return None;
        }
        let length = s.count.checked_mul(extent)?;
        let rel = at.checked_sub(s.start.checked_mul(extent)?)?;
        if rel >= length {
            return None;
        }
        let stripe = if n == 1 {
            length
        } else {
            s.stripe_size.checked_mul(512)?
        };
        let unit = rel.checked_div(stripe)?;
        let (name, first) = s.areas.get((unit % n) as usize)?;
        let pv = self.pvs.iter().find(|p| p.name == *name)?;
        let offset = pv
            .pe_start
            .checked_mul(512)?
            .checked_add(first.checked_mul(extent)?)?
            .checked_add((unit / n).checked_mul(stripe)?)?
            .checked_add(rel % stripe)?;
        let available = (stripe - rel % stripe).min(length - rel);
        offset.checked_add(available)?;
        Some(Coordinate {
            name: &pv.name,
            uuid: &pv.id,
            offset,
            available,
        })
    }

    /// Resolve the label UUID against this generation. Aliases like pv0 may be reused.
    pub fn physical_volume(&self, label_id: &str) -> Option<&Pv> {
        self.pvs.iter().find(|pv| pv.id.replace('-', "") == label_id)
    }

    pub fn lv(&self, name: &str) -> Option<&Lv> {
        self.lvs.iter().find(|l| l.name == name)
    }
}

/// Name and number pairs of a list: `["pv0", 0, "pv1", 512]`.
fn pairs(items: &[Val]) -> Vec<(String, u64)> {
    items
        .chunks(2)
        .filter_map(|c| match c {
            [Val::Str(name), Val::Num(n)] => Some((name.clone(), u64::try_from(*n).ok()?)),
            _ => None,
        })
        .collect()
}

/// The group a metadata text describes.
pub fn group_of_text(text: &str) -> Option<Group> {
    if text.len() as u64 > MOST_TEXT {
        return None;
    }
    let root = parse(text)?;
    let Val::Group(top) = &root else { return None };
    // beside the group the text holds a few values of its own (`contents`, `version`...)
    let mut groups = top.iter().filter(|(_, v)| v.get("physical_volumes").is_some());
    let (name, vg) = groups.next()?;
    if groups.next().is_some() {
        return None;
    }
    let pvs: Vec<Pv> = vg
        .groups("physical_volumes")
        .into_iter()
        .map(|(pv_name, pv)| Pv {
            name: pv_name.to_string(),
            id: pv.text("id").unwrap_or_default().to_string(),
            device: pv.text("device").unwrap_or_default().to_string(),
            missing: pv.list("flags").iter().any(|f| *f == Val::Str("MISSING".to_string())),
            pe_start: pv.number("pe_start").unwrap_or(0),
        })
        .collect();
    let id = vg.text("id")?;
    let mut names = std::collections::HashSet::new();
    let mut ids = std::collections::HashSet::new();
    if id.is_empty() || pvs.iter().any(|pv| pv.id.is_empty() || !names.insert(&pv.name) || !ids.insert(pv.id.replace('-', ""))) {
        return None;
    }
    let mut lvs = Vec::new();
    let mut lv_names = std::collections::HashSet::new();
    for (lv_name, lv) in vg.groups("logical_volumes") {
        if !lv_names.insert(lv_name) {
            return None;
        }
        let mut segments = Vec::new();
        let Val::Group(fields) = lv else { continue };
        for (_, seg) in fields.iter().filter(|(n, v)| n.starts_with("segment") && matches!(v, Val::Group(_))) {
            let kind = seg.text("type").unwrap_or_default().to_string();
            let names = |key: &str| seg.list(key).iter().filter_map(|v| if let Val::Str(s) = v { Some(s.clone()) } else { None }).collect::<Vec<String>>();
            // a RAID names its volumes in pairs, metadata then data; RAID 0 has no metadata
            let mut images: Vec<String> = names("raids").chunks(2).filter_map(|c| c.get(1).cloned()).collect();
            images.extend(names("raid0_lvs"));
            segments.push(Segment {
                start: seg.number("start_extent")?,
                count: seg.number("extent_count")?,
                stripe_count: seg.number("stripe_count").unwrap_or(0),
                stripe_size: seg.number("stripe_size").unwrap_or(0),
                device_count: seg.number("device_count").unwrap_or(0),
                copies: seg.number("data_copies").unwrap_or(2),
                metadata_lvs: names("raids").into_iter().step_by(2).collect(),
                pool_data: seg.text("pool").map(str::to_string),
                pool_metadata: seg.text("metadata").map(str::to_string),
                transaction_id: seg.number("transaction_id"),
                chunk_size: seg.number("chunk_size").unwrap_or(0),
                device_id: seg.number("device_id"),
                external_origin: seg.get("external_origin").is_some(),
                origin: seg.text("origin").map(str::to_owned),
                areas: if kind == "mirror" { pairs(seg.list("mirrors")) } else { pairs(seg.list("stripes")) },
                images,
                pool: seg.text("thin_pool").map(|s| s.to_string()),
                kind,
            });
        }
        segments.sort_by_key(|s| s.start);
        lvs.push(Lv { name: lv_name.to_string(), visible: lv.list("status").iter().any(|f| *f == Val::Str("VISIBLE".to_string())), segments });
    }
    Some(Group { name: name.clone(), id: id.to_string(), seqno: vg.number("seqno").unwrap_or(0), extent_sectors: vg.number("extent_size").unwrap_or(0), pvs, lvs })
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The metadata text of the physical volume at `pv_offset`: the label in its second 512
/// bytes leads to the metadata area, whose header says where in it the current text is.
/// The area is a ring: a text that reaches its end goes on after its first 512 bytes.
pub fn read_text<R: Read + Seek + ?Sized>(reader: &mut R, pv_offset: u64) -> Option<String> {
    let mut read = |at: u64, len: usize| -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        (reader.seek(SeekFrom::Start(pv_offset.checked_add(at)?)).is_ok() && reader.read_exact(&mut buf).is_ok()).then_some(buf)
    };
    let label = read(512, 512)?;
    if &label[0..8] != b"LABELONE" || &label[24..32] != b"LVM2 001" {
        return None;
    }
    // the header of the volume: its UUID and size, the data areas, then the metadata areas,
    // each list ended by an empty entry
    let pvh = u32::from_le_bytes(label[20..24].try_into().ok()?) as usize;
    if !(32..=456).contains(&pvh) {
        return None;
    }
    let mut at = pvh + 40;
    let mut lists = 0;
    let mut area: Option<u64> = None;
    while at + 16 <= label.len() && lists < 2 {
        let (offset, size) = (u64_at(&label, at), u64_at(&label, at + 8));
        at += 16;
        if offset == 0 && size == 0 {
            lists += 1;
        } else if lists == 1 && area.is_none() {
            area = Some(offset);
        }
    }
    let area = area?;
    let header = read(area, 512)?;
    if &header[4..20] != b" LVM2 x[5A%r0N*>" {
        return None;
    }
    let area_size = u64_at(&header, 32);
    let (text_at, text_len) = (u64_at(&header, 40), u64_at(&header, 48));
    if text_at < 512 || text_len == 0 || text_len > MOST_TEXT || (area_size != 0 && (text_at >= area_size || text_len > area_size.saturating_sub(512))) {
        return None;
    }
    let first = if area_size != 0 { text_len.min(area_size.saturating_sub(text_at)) } else { text_len };
    let mut text = read(area.checked_add(text_at)?, first as usize)?;
    if first < text_len {
        text.extend(read(area.checked_add(512)?, (text_len - first) as usize)?);
    }
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    Some(String::from_utf8_lossy(&text[..end]).to_string())
}

/// The UUID of the physical volume at `pv_offset`, from its label: 32 characters, with
/// none of the dashes LVM prints.
pub fn read_pv_uuid<R: Read + Seek + ?Sized>(reader: &mut R, pv_offset: u64) -> Option<String> {
    let mut label = [0u8; 512];
    if reader.seek(SeekFrom::Start(pv_offset.checked_add(512)?)).is_err() || reader.read_exact(&mut label).is_err() || &label[0..8] != b"LABELONE" {
        return None;
    }
    let at = u32::from_le_bytes(label[20..24].try_into().unwrap()) as usize;
    if !(32..=456).contains(&at) {
        return None;
    }
    let uuid = label.get(at..at + 32)?;
    Some(String::from_utf8_lossy(uuid).to_string())
}

/// The group the physical volume at `pv_offset` belongs to, as its own metadata tells it.
pub fn read_group<R: Read + Seek + ?Sized>(reader: &mut R, pv_offset: u64) -> Option<Group> {
    group_of_text(&read_text(reader, pv_offset)?)
}

#[cfg(test)]
mod coordinate_tests {
    use super::*;
    fn group() -> Group {
        group_of_text(r#"vg {
            id="group" seqno=1 extent_size=8192
            physical_volumes { pv0 { id="one" pe_start=2048 } pv1 { id="two" pe_start=4096 } }
            logical_volumes {
                data { id="data" status=["VISIBLE"]
                    segment1 { start_extent=0 extent_count=331 type="striped" stripe_count=1 stripes=["pv0",0] }
                    segment2 { start_extent=331 extent_count=949 type="striped" stripe_count=1 stripes=["pv1",7] }
                }
                split { id="split" status=["VISIBLE"]
                    segment1 { start_extent=0 extent_count=8 type="striped" stripe_count=2 stripe_size=128 stripes=["pv0",3,"pv1",5] }
                }
            }
        }"#).unwrap()
    }
    const M: u64 = 1 << 20;
    #[test]
    fn linear_crosses_exactly_at_pe_331() {
        let g = group();
        let end = g.coordinate("data", 331 * 4 * M - 1).unwrap();
        assert_eq!((end.name, end.offset, end.available), ("pv0", M + 331 * 4 * M - 1, 1));
        let next = g.coordinate("data", 331 * 4 * M).unwrap();
        assert_eq!((next.uuid, next.offset, next.available), ("two", 30 * M, 949 * 4 * M));
        assert!(g.coordinate("data", 1280 * 4 * M).is_none());
    }
    #[test]
    fn stripe_boundary_changes_pv_and_row() {
        let g = group();
        for n in 0..10 {
            let c = g.coordinate("split", n * 65536 + 100).unwrap();
            assert_eq!(c.offset, (if n % 2 == 0 { 13 } else { 22 }) * M + (n / 2) * 65536 + 100);
            assert_eq!(c.available, 65436);
        }
    }
    #[test]
    fn unavailable_not_inferred() {
        let mut g = group();
        g.pvs.remove(1);
        assert!(g.coordinate("data", 331 * 4 * M).is_none());
        assert!(g.coordinate("other", 0).is_none());
        g.lvs.iter_mut().find(|l| l.name == "data").unwrap().segments[0].kind = "thin".into();
        assert!(g.coordinate("data", 0).is_none());
        g.extent_sectors = 0;
        assert!(g.coordinate("split", 1).is_none());
    }
}
