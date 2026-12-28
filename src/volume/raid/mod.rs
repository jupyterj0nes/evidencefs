//! Read-only assembly of Linux MD 1.x sets and explicitly described controller arrays.
//! Slot numbers are zero-based. No disk activation, write-back, or parity repair.
mod ddf;
mod md;
pub use ddf::assemble_ddf;
mod stripe;
use crate::{diag, Error, Result, SharedReader};
pub use md::{assemble_md, inspect, Member};
use std::io;

pub mod code {
    crate::codes! {
        RAID_HEADER = 320, "no Linux MD v1 superblock was found at an expected location. Check the partition boundary and metadata version";
        RAID_VERSION = 321, "the RAID metadata version is unsupported. Supply a verified logical export or explicit controller geometry";
        RAID_CHECKSUM = 322, "an MD superblock checksum failed. Preserve the member and check the acquisition";
        RAID_FEATURE = 323, "an MD feature requires additional state such as a bitmap, bad block log or journal. Do not ignore it";
        RAID_UNCLEAN = 324, "a member needs resynchronization, recovery or a reshape. Supply a clean consistent capture";
        RAID_GEOMETRY = 325, "the member count, chunk size or logical length is inconsistent with the RAID layout";
        RAID_BOUNDS = 326, "a member data area is truncated, overlaps metadata or lies outside the image";
        RAID_ROLE = 327, "the MD device number or slot assignment is invalid, spare, failed or ambiguous";
        RAID_IDENTITY = 328, "array identities differ or a member identifier is invalid. Select a single acquisition";
        RAID_GENERATION = 329, "MD event counters disagree. Do not mix generations";
        RAID_CONFLICT = 330, "members of one array disagree about geometry or slot assignments";
        RAID_DUPLICATE = 331, "the same slot or member was supplied twice";
        RAID_LAYOUT = 332, "unsupported RAID level, parity rotation or mirror layout. Check the controller report";
        RAID_INCOMPLETE = 333, "members are missing. Reconstruction requires explicit consent and enough independent members";
        RAID_REDUNDANCY = 334, "missing slots exceed available redundancy or eliminate a complete mirror pair";
        RAID_MIRROR = 335, "mirror copies disagree at the requested offset. Neither copy was chosen";
        RAID_PARITY = 336, "data and available parity disagree. The row cannot be verified";
        RAID_READ = 337, "a supplied RAID member could not be read. An I/O error is never replaced with zeros";
        RAID_RECOVERED = 338, "a degraded read-only virtual array was assembled. Preserve the missing slots and verify the resulting image independently";
        RAID_ASSEMBLED = 339, "a complete RAID virtual image was assembled from the selected members";
        RAID_AMBIGUOUS = 340, "multiple RAID headers were found. Verify offsets and acquisition boundaries";
        RAID_CONTROLLER = 341, "controller geometry was supplied explicitly. Confirm disk order, offsets, chunk size, length, parity and stripe layout independently";
        RAID_MANIFEST = 342, "the controller manifest is invalid or incomplete. Use the documented byte units and zero-based slots";
        RAID_OUTPUT = 343, "the derived image could not be written or published. Select an unused path and check free space";
        RAID_DIGEST = 344, "the logical image differs from the reference SHA-256. No derived file was published";
        DDF_HEADER = 345, "no supported SNIA DDF 1.2 anchor and primary header pair was found";
        DDF_CRC = 346, "the DDF CRC or section signature is invalid. Check the original controller export";
        DDF_STATE = 347, "a DDF member, configuration or virtual disk is inconsistent, foreign or initializing";
        DDF_MAPPING = 348, "the DDF reference list, data offsets or physical disk identities disagree";
        DDF_LAYOUT = 349, "unsupported DDF layout. This reader requires one simple initialized RAID 5 virtual disk";
    }
}
use code::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Complete,
    Reconstruct,
}

/// Linux layout numbers follow the MD on-disk convention (including 8 for DDF zero restart).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub level: u32,
    pub layout: u32,
    pub chunk_bytes: u64,
    pub logical_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Array {
    pub reader: SharedReader,
    pub geometry: Geometry,
    pub missing: Vec<usize>,
    pub md_uuid: Option<[u8; 16]>,
}

fn error(code: diag::Code, reason: impl Into<String>) -> Error {
    Error::recorded(code, reason)
}
fn read_error(code: diag::Code, reason: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error(code, reason))
}

impl Geometry {
    fn width(self, n: usize) -> Result<usize> {
        if !(2..=64).contains(&n) {
            return Err(error(RAID_GEOMETRY, format!("{n} slots")));
        }
        let data = match (self.level, self.layout) {
            (0, 0..=2) => n,
            (1, 0) => 1,
            (4, 0 | 5) if n >= 3 => n - 1,
            (5, 0..=5) if n >= 3 => n - 1,
            (6, 0..=5 | 8) if n >= 4 => n - 2,
            (10, 258) if n >= 4 && n.is_multiple_of(2) => n / 2,
            _ => {
                return Err(error(
                    RAID_LAYOUT,
                    format!(
                        "RAID {} layout {} with {n} members",
                        self.level, self.layout
                    ),
                ))
            }
        };
        if self.level != 1
            && (!(512..=(1 << 24)).contains(&self.chunk_bytes)
                || !self.chunk_bytes.is_power_of_two())
        {
            return Err(error(
                RAID_GEOMETRY,
                format!("invalid chunk {}", self.chunk_bytes),
            ));
        }
        Ok(data)
    }

    /// The caller supplies one bounded view per slot, starting at its data offset.
    /// Missing members must be explicit holes in the slot vector.
    pub fn controller(self, slots: Vec<Option<SharedReader>>, policy: Policy) -> Result<Array> {
        let array = self.build(slots, policy, None)?;
        diag::warn(RAID_CONTROLLER, format!("{self:?}"));
        Ok(array)
    }

    pub(crate) fn build(
        self,
        slots: Vec<Option<SharedReader>>,
        policy: Policy,
        md_uuid: Option<[u8; 16]>,
    ) -> Result<Array> {
        let data = self.width(slots.len())?;
        let missing: Vec<_> = slots
            .iter()
            .enumerate()
            .filter_map(|(i, d)| d.is_none().then_some(i))
            .collect();
        if policy == Policy::Complete && !missing.is_empty() {
            return Err(error(RAID_INCOMPLETE, format!("missing slots {missing:?}")));
        }
        if slots.len() - missing.len() < data
            || (self.level == 10
                && slots
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .any(|p| p.iter().all(Option::is_none)))
        {
            return Err(error(
                RAID_REDUNDANCY,
                format!("RAID {} missing slots {missing:?}", self.level),
            ));
        }
        let chunk = if self.level == 1 {
            65536
        } else {
            self.chunk_bytes
        };
        if self.logical_bytes == 0
            || !self.logical_bytes.is_multiple_of(if self.level == 1 {
                512
            } else {
                chunk * data as u64
            })
        {
            return Err(error(
                RAID_GEOMETRY,
                format!("invalid logical size {}", self.logical_bytes),
            ));
        }
        for (i, d) in slots.iter().enumerate() {
            if d.as_ref()
                .is_some_and(|r| r.len() < self.logical_bytes / data as u64)
            {
                return Err(error(RAID_BOUNDS, format!("short member in slot {i}")));
            }
        }
        let reader = stripe::reader(self, slots, data, chunk);
        let desc = format!(
            "RAID {} layout {}, {} bytes, missing slots {missing:?}",
            self.level, self.layout, self.logical_bytes
        );
        if missing.is_empty() {
            diag::info(RAID_ASSEMBLED, desc);
        } else {
            diag::warn(RAID_RECOVERED, desc);
        }
        Ok(Array {
            reader,
            geometry: self,
            missing,
            md_uuid,
        })
    }
}

/// A validated MD or DDF slot. Always validate the full set with open_members
/// before reading it, even if the group identifiers and slot counts match.
#[derive(Clone, Debug)]
pub struct MemberInfo {
    pub id: String,
    pub slot: usize,
    pub count: usize,
    pub geometry: Geometry,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

fn candidate(disk: &SharedReader) -> Result<Option<SharedReader>> {
    if ddf::detected(disk) || inspect(disk)?.is_some() {
        return Ok(Some(disk.clone()));
    }
    let mut candidate = None;
    for v in crate::volume::list_volumes(disk) {
        if v.offset == 0 {
            continue;
        }
        let part = v.reader(disk);
        if inspect(&part)?.is_some() && candidate.replace(part).is_some() {
            return Err(error(RAID_AMBIGUOUS, "multiple MD partitions"));
        }
    }
    Ok(candidate)
}

/// Discover a whole-disk member or the sole MD partition on a disk.
pub fn member_info(disk: &SharedReader) -> Result<Option<MemberInfo>> {
    let Some(part) = candidate(disk)? else {
        return Ok(None);
    };
    if ddf::detected(&part) {
        return ddf::describe(&part).map(Some);
    }
    Ok(inspect(&part)?.map(|m| MemberInfo {
        id: format!("MD-{}", hex(&m.uuid)),
        slot: m.slot,
        count: m.count,
        geometry: m.geometry,
    }))
}

/// One acquisition, possibly partition images. A disk with several MD
/// partitions is ambiguous here. Supply bounded views to assemble_md instead.
pub fn open_members(paths: &[std::path::PathBuf], policy: Policy) -> Result<Array> {
    let mut disks = Vec::new();
    for path in paths {
        let disk = crate::source::open_image(path)?.reader;
        disks
            .push(candidate(&disk)?.ok_or_else(|| error(RAID_HEADER, path.display().to_string()))?);
    }
    if disks.first().is_some_and(ddf::detected) {
        assemble_ddf(&disks, policy)
    } else {
        assemble_md(&disks, policy)
    }
}
