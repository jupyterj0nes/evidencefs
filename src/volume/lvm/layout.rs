//! Translation of committed logical addresses to read-only disk views. No
//! device-mapper activation, resynchronisation or writes to acquired disks.
use super::{
    meta::{Group, Segment},
    thin::Thin,
    PvHandle,
};
use crate::source::SharedReader;
use crate::volume::raid::{Geometry, Policy};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Read, Seek, SeekFrom},
};

#[derive(Debug, Clone)]
pub(super) enum Problem {
    Missing(String),
    Layout(String),
    Invalid(String),
}
use Problem::{Invalid, Layout, Missing};
type Result<T> = std::result::Result<T, Problem>;

fn invalid(reason: &str) -> Problem {
    Invalid(reason.into())
}

pub(super) struct Mapper<'a> {
    group: &'a Group,
    pvs: HashMap<String, SharedReader>,
    extent: u64,
    policy: Policy,
    stack: HashSet<String>,
    cache: HashMap<String, SharedReader>,
}

impl<'a> Mapper<'a> {
    pub fn new(
        group: &'a Group,
        extent: u64,
        pvs: &HashMap<String, PvHandle>,
        policy: Policy,
    ) -> Self {
        let pvs = pvs
            .iter()
            .map(|(name, handle)| {
                let mut size = 0;
                let mut parts = Vec::new();
                for area in &handle.areas {
                    parts.push((size, Layer::Direct(area.clone())));
                    size += area.len();
                }
                (name.clone(), mapped(parts, size))
            })
            .collect();
        Self {
            group,
            pvs,
            extent,
            policy,
            stack: HashSet::new(),
            cache: HashMap::new(),
        }
    }

    /// Keep a partial view only for direct inspection. It cannot be used as
    /// backing for another volume or mounted as a complete file system.
    pub fn volume(&mut self, name: &str) -> Result<(SharedReader, Option<Problem>)> {
        if let Some(reader) = self.cache.get(name) {
            return Ok((reader.clone(), None));
        }
        if self.stack.len() >= 16 || !self.stack.insert(name.to_owned()) {
            return Err(invalid("cyclic or excessively nested LV map"));
        }
        let result = self.build(name);
        self.stack.remove(name);
        if let Ok((reader, None)) = &result {
            self.cache.insert(name.to_owned(), reader.clone());
        }
        result
    }

    fn child(&mut self, name: &str) -> Result<SharedReader> {
        let (reader, problem) = self.volume(name)?;
        if let Some(issue) = problem {
            return Err(issue);
        }
        Ok(reader)
    }

    fn build(&mut self, name: &str) -> Result<(SharedReader, Option<Problem>)> {
        let lv = self
            .group
            .lv(name)
            .ok_or_else(|| invalid("missing child LV"))?;
        let mut size = 0;
        let mut parts = Vec::new();
        let mut problem = None;
        for seg in &lv.segments {
            if seg.start.checked_mul(self.extent) != Some(size) || seg.count == 0 {
                return Err(invalid("overlap, gap or empty extent in LV"));
            }
            let len = seg
                .count
                .checked_mul(self.extent)
                .ok_or_else(|| invalid("LV segment overflow"))?;
            let layer = match self.layer(seg, len) {
                Ok(layer) => layer,
                Err(Missing(reason)) => {
                    if problem.is_none() {
                        problem = Some(Missing(reason.clone()));
                    }
                    Layer::Missing(reason)
                }
                Err(e) => return Err(e),
            };
            parts.push((size, layer));
            size = size
                .checked_add(len)
                .ok_or_else(|| invalid("LV length overflow"))?;
        }
        if size == 0 {
            return Err(invalid("empty LV"));
        }
        Ok((mapped(parts, size), problem))
    }

    fn layer(&mut self, s: &Segment, len: u64) -> Result<Layer> {
        let stripe = s
            .stripe_size
            .checked_mul(512)
            .ok_or_else(|| invalid("stripe size overflow"))?;
        match s.kind.as_str() {
            "striped" => {
                let n = s.stripe_count;
                if n == 0 || n != s.areas.len() as u64 || !len.is_multiple_of(n) {
                    return Err(invalid("inconsistent stripe count"));
                }
                let mut legs = Vec::new();
                for (name, pe) in &s.areas {
                    if self.policy == Policy::Reconstruct
                        && !self.group.pvs.iter().any(|pv| &pv.name == name)
                    {
                        return Err(invalid("unknown PV in segment map"));
                    }
                    let disk = self.pvs.get(name).ok_or_else(|| {
                        Missing(format!(
                            "extents {}..{} need PV {name}",
                            s.start,
                            s.start + s.count
                        ))
                    })?;
                    let offset = pe
                        .checked_mul(self.extent)
                        .ok_or_else(|| invalid("PV offset overflow"))?;
                    let bytes = len / n;
                    if offset.checked_add(bytes).is_none_or(|e| e > disk.len()) {
                        if self.policy == Policy::Reconstruct {
                            return Err(invalid("truncated supplied PV"));
                        }
                        return Err(Missing(format!(
                            "extents exceed the available data on PV {name}"
                        )));
                    }
                    legs.push(disk.view(offset, bytes));
                }
                if n == 1 {
                    return Ok(Layer::Direct(legs.remove(0)));
                }
                Array::layer(legs, stripe, len, Mode::Stripe)
            }
            "raid0" | "raid0_meta" | "raid1" | "raid5" | "raid5_ls" | "raid6" | "raid6_zr"
            | "raid10" => {
                let (mode, level, layout) = match s.kind.as_str() {
                    "raid1" => (Mode::Mirror, 1, 0),
                    "raid5" | "raid5_ls" => (Mode::LeftSymmetric, 5, 2),
                    "raid6" | "raid6_zr" => (Mode::ZeroRestart, 6, 8),
                    "raid10" if s.copies == 2 => (Mode::NearPairs, 10, 258),
                    "raid10" => return Err(Layout("RAID10 requires near pairs".into())),
                    _ => (Mode::Stripe, 0, 0),
                };
                let n = s.images.len();
                let with_meta = s.kind != "raid0";
                if n == 0
                    || n > 256
                    || (if level == 0 {
                        s.stripe_count
                    } else {
                        s.device_count
                    }) != n as u64
                    || (with_meta && n != s.metadata_lvs.len())
                    || s.images.iter().collect::<HashSet<_>>().len() != n
                {
                    return Err(invalid("inconsistent RAID membership"));
                }
                let mut events = None;
                let mut legs = Vec::new();
                for (i, name) in s.images.iter().enumerate() {
                    if with_meta {
                        let md = match self.child(&s.metadata_lvs[i]) {
                            Err(Missing(_)) if self.policy == Policy::Reconstruct && level != 0 => {
                                // Only an absent pair of data and metadata can be erased.
                                // A present leg without trustworthy metadata is ambiguous.
                                match self.child(name) {
                                    Err(Missing(_)) => {
                                        legs.push(None);
                                        continue;
                                    }
                                    Err(e) => return Err(e),
                                    Ok(_) => {
                                        return Err(invalid(
                                            "present RAID image lacks its metadata",
                                        ))
                                    }
                                }
                            }
                            other => other?,
                        };
                        let bytes = md
                            .bytes_at(0, 148)
                            .ok_or_else(|| invalid("short dm-raid superblock"))?;
                        let val =
                            |p: usize| u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
                        let wide =
                            |p: usize| u64::from_le_bytes(bytes[p..p + 8].try_into().unwrap());
                        // Linux drivers/md/dm-raid.c, struct dm_raid_superblock.
                        if &bytes[..4] != b"DmRd"
                            || val(4) != 1
                            || val(8) != n as u32
                            || val(12) != i as u32
                            || val(48) != level
                            || val(52) != layout
                            || u64::from(val(56)) != s.stripe_size
                            || wide(88) != len / 512
                            || val(144) != 0
                        {
                            return Err(invalid("dm-raid identity, size or geometry mismatch"));
                        }
                        if events
                            .replace(wide(16))
                            .is_some_and(|prev| prev != wide(16))
                            || wide(24) != 0
                            || wide(32) != u64::MAX
                            || wide(40) != u64::MAX
                            || val(60) != 0
                            || wide(64) != u64::MAX
                            || val(84) != 0
                            || wide(96) != 0
                            || wide(104) != 0
                            || bytes[120..144].iter().any(|&b| b != 0)
                        {
                            return Err(invalid(
                                "dm-raid members are degraded, reshaping or out of sync",
                            ));
                        }
                    }
                    legs.push(Some(self.child(name)?));
                }
                if self.policy == Policy::Reconstruct {
                    return Geometry {
                        level,
                        layout,
                        chunk_bytes: stripe,
                        logical_bytes: len,
                    }
                    .build(legs, self.policy, None)
                    .map(|a| Layer::Direct(a.reader))
                    .map_err(|e| Invalid(e.to_string()));
                }
                Array::layer(legs.into_iter().flatten().collect(), stripe, len, mode)
            }
            "thin" => {
                if s.external_origin {
                    return Err(Layout("external thin origin".into()));
                }
                let pool = s
                    .pool
                    .as_deref()
                    .and_then(|n| self.group.lv(n))
                    .ok_or_else(|| invalid("missing thin pool"))?;
                let [target] = pool.segments.as_slice() else {
                    return Err(invalid("invalid thin pool layout"));
                };
                if target.kind != "thin-pool" {
                    return Err(invalid("wrong thin pool target"));
                }
                let md = self.child(
                    target
                        .pool_metadata
                        .as_deref()
                        .ok_or_else(|| invalid("no thin metadata"))?,
                )?;
                let data = self.child(
                    target
                        .pool_data
                        .as_deref()
                        .ok_or_else(|| invalid("no thin data"))?,
                )?;
                let device = s
                    .device_id
                    .ok_or_else(|| invalid("missing thin device id"))?;
                Thin::open(md, data, device, target)
                    .map(Layer::Thin)
                    .map_err(|e| Invalid(format!("thin metadata: {e}")))
            }
            other => Err(Layout(format!("unsupported LVM target {other}"))),
        }
    }
}

enum Layer {
    Direct(SharedReader),
    Array(Array),
    Thin(Thin),
    Missing(String),
}
#[derive(Clone, Copy)]
enum Mode {
    Stripe,
    Mirror,
    NearPairs,
    LeftSymmetric,
    ZeroRestart,
}
struct Array {
    legs: Vec<SharedReader>,
    stripe: u64,
    mode: Mode,
    data: u64,
}
impl Array {
    fn layer(legs: Vec<SharedReader>, mut stripe: u64, len: u64, mode: Mode) -> Result<Layer> {
        let n = legs.len() as u64;
        let data = match mode {
            Mode::Stripe if n >= 2 => n,
            Mode::Mirror if n >= 2 => {
                stripe = len;
                1
            }
            Mode::NearPairs if n >= 4 && n.is_multiple_of(2) => n / 2,
            Mode::LeftSymmetric if n >= 3 => n - 1,
            Mode::ZeroRestart if n >= 4 => n - 2,
            _ => return Err(invalid("invalid number of array components")),
        };
        if stripe == 0
            || !len.is_multiple_of(data)
            || !(len / data).is_multiple_of(stripe)
            || legs.iter().any(|leg| leg.len() < len / data)
        {
            return Err(invalid("invalid stripe size or truncated RAID component"));
        }
        Ok(Layer::Array(Self {
            legs,
            stripe,
            mode,
            data,
        }))
    }

    fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        let unit = pos / self.stripe;
        let row = unit / self.data;
        let col = unit % self.data;
        let n = self.legs.len() as u64;
        let (disk, copies) = match self.mode {
            Mode::Stripe => (col, 1),
            Mode::Mirror => (0, n),
            Mode::NearPairs => (col * 2, 2),
            Mode::LeftSymmetric => ((n - row % n + col) % n, 1),
            Mode::ZeroRestart => {
                // P and Q advance together. Logical data restarts at the
                // first non-parity member on every row (including wrap).
                let p = row % n;
                let disk = if p == n - 1 {
                    col + 1
                } else if col >= p {
                    col + 2
                } else {
                    col
                };
                (disk, 1)
            }
        };
        let within = pos % self.stripe;
        let off = row * self.stripe + within;
        let count = buf.len().min((self.stripe - within) as usize).min(1 << 20);
        let dst = &mut buf[..count];
        self.legs[disk as usize].read_at(off, dst)?;
        if copies > 1 {
            let mut check = vec![0; count];
            for i in 1..copies {
                self.legs[(disk + i) as usize].read_at(off, &mut check)?;
                if check != dst {
                    return Err(io::Error::other("RAID mirror copies disagree"));
                }
            }
        }
        Ok(count)
    }
}

struct Mapped {
    parts: Vec<(u64, Layer)>,
    pos: u64,
    len: u64,
}
fn mapped(mut parts: Vec<(u64, Layer)>, len: u64) -> SharedReader {
    if parts.len() == 1 && matches!(parts[0].1, Layer::Direct(_)) {
        if let Layer::Direct(r) = parts.remove(0).1 {
            return r;
        }
    }
    SharedReader::with_len(Box::new(Mapped { parts, pos: 0, len }), len)
}
impl Read for Mapped {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let i = self.parts.partition_point(|(start, _)| *start <= self.pos) - 1;
        let (start, layer) = &mut self.parts[i];
        let offset = self.pos - *start;
        let n = match layer {
            Layer::Direct(reader) => {
                let count = buf.len().min((reader.len() - offset) as usize);
                reader.read_at(offset, &mut buf[..count])?;
                count
            }
            Layer::Array(array) => array.read_at(offset, buf)?,
            Layer::Thin(thin) => thin.read_at(offset, buf)?,
            Layer::Missing(reason) => return Err(io::Error::other(reason.clone())),
        };
        self.pos += n as u64;
        Ok(n)
    }
}
impl Seek for Mapped {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::other("LV seek outside bounds"))?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bytes(data: &[u8]) -> SharedReader {
        SharedReader::from_bytes(data.to_vec())
    }
    fn array(parts: &[&[u8]], mode: Mode, len: u64) -> SharedReader {
        let legs = parts.iter().map(|b| bytes(b)).collect();
        mapped(vec![(0, Array::layer(legs, 2, len, mode).unwrap())], len)
    }

    #[test]
    fn stripes_and_linear_segments_obey_unaligned_reads() {
        let a = array(&[b"abef", b"cdgh"], Mode::Stripe, 8);
        let all = mapped(
            vec![(0, Layer::Direct(bytes(b"00"))), (2, Layer::Direct(a))],
            10,
        );
        assert_eq!(all.bytes_at(1, 9).unwrap(), b"0abcdefgh");
        assert!(all.bytes_at(8, 3).is_none());
    }
    #[test]
    fn unreadable_leg_does_not_turn_into_zeros() {
        assert!(Array::layer(vec![bytes(b"abcd"), bytes(b"ef")], 2, 8, Mode::Stripe).is_err());
        assert!(Array::layer(vec![bytes(b"ab"), bytes(b"cd")], 0, 4, Mode::Stripe).is_err());
    }
    #[test]
    fn mirrors_require_identical_bytes() {
        let good = array(&[b"ab", b"ab"], Mode::Mirror, 2);
        assert_eq!(good.bytes_at(0, 2).unwrap(), b"ab");
        assert!(array(&[b"ab", b"ac"], Mode::Mirror, 2)
            .bytes_at(0, 2)
            .is_none());
        let near = array(&[b"abef", b"abef", b"cdgh", b"cdgh"], Mode::NearPairs, 8);
        assert_eq!(near.bytes_at(0, 8).unwrap(), b"abcdefgh");
        assert!(array(&[b"ab", b"ab", b"cd", b"fd"], Mode::NearPairs, 4)
            .bytes_at(2, 2)
            .is_none());
    }
    #[test]
    fn rotating_parity_is_not_file_content() {
        // Five consecutive rows for RAID6 include P at the last disk with Q wrapping to zero.
        let five = array(&[b"abghPP", b"cdPPij", b"PPefkl"], Mode::LeftSymmetric, 12);
        assert_eq!(five.bytes_at(0, 12).unwrap(), b"abcdefghijkl");
        let six = array(
            &[
                b"PPagamswQQ",
                b"QQPPbhtxxy",
                b"acQQPPuvza",
                b"bdciciPPbc",
                b"efdfdfQQPP",
            ],
            Mode::ZeroRestart,
            30,
        );
        assert_eq!(
            six.bytes_at(0, 30).unwrap(),
            b"acbdefagcidfambhdfswtxuvxyzabc"
        );
    }
}
