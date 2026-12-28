//! Linux include/uapi/linux/raid/md_p.h (mdp_superblock_1) and mdadm super1.c.
//! Addresses in v1 superblocks are expressed in 512-byte sectors.
use super::*;
use std::collections::BTreeSet;

const MAGIC: u32 = 0xa92b4efc;
fn word(buf: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(buf[i..i + 4].try_into().unwrap())
}
fn wide(buf: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(buf[i..i + 8].try_into().unwrap())
}
fn bytes(sectors: u64) -> Result<u64> {
    sectors
        .checked_mul(512)
        .ok_or_else(|| error(RAID_BOUNDS, "sector count overflow"))
}

fn checksum(block: &[u8]) -> u32 {
    let mut acc = 0u64;
    let (chunks, tail) = block.as_chunks::<4>();
    for (i, c) in chunks.iter().enumerate() {
        if i != 216 / 4 {
            acc += u64::from(word(c, 0));
        }
    }
    if let [a, b] = tail {
        acc += u64::from(u16::from_le_bytes([*a, *b]));
    }
    (acc as u32).wrapping_add((acc >> 32) as u32)
}

/// The slot comes from the device role table, never from input order.
#[derive(Clone, Debug)]
pub struct Member {
    pub uuid: [u8; 16],
    pub device_uuid: [u8; 16],
    pub minor: u8,
    pub slot: usize,
    pub count: usize,
    pub events: u64,
    pub geometry: Geometry,
    pub data_offset: u64,
    roles: Vec<u16>,
    data: SharedReader,
}

/// Inspect one whole disk or bounded partition. Returns None only when the MD
/// signature is absent. Any recognized but inconsistent metadata is an error.
pub fn inspect(disk: &SharedReader) -> Result<Option<Member>> {
    let mut positions = vec![(0u64, 1), (8, 2)];
    if let Some(tail) = (disk.len() / 512).checked_sub(16) {
        if tail & !7 > 8 {
            positions.push((tail & !7, 0));
        }
    }
    let mut found = None;
    for (sector, minor) in positions {
        let start = bytes(sector)?;
        if start + 4 > disk.len() {
            continue;
        }
        let mut magic = [0; 4];
        disk.read_at(start, &mut magic)
            .map_err(|e| error(RAID_READ, e.to_string()))?;
        if u32::from_le_bytes(magic) != MAGIC {
            continue;
        }
        if found.is_some() {
            return Err(error(RAID_AMBIGUOUS, "multiple MD headers on one member"));
        }
        found = Some((sector, minor));
    }
    let Some((sector, minor)) = found else {
        return Ok(None);
    };
    let b = disk
        .bytes_at(bytes(sector)?, 4096)
        .ok_or_else(|| error(RAID_HEADER, "incomplete MD header"))?;
    let u = |i| word(&b, i);
    let w = |i| wide(&b, i);
    if u(4) != 1 {
        return Err(error(RAID_VERSION, format!("MD major {}", u(4))));
    }
    let max = u(220) as usize;
    if !(1..=1920).contains(&max) {
        return Err(error(RAID_ROLE, "invalid device table length"));
    }
    let extent = 256 + max * 2;
    if checksum(&b[..extent]) != u(216) {
        return Err(error(
            RAID_CHECKSUM,
            format!("MD 1.{minor} at sector {sector}"),
        ));
    }
    let level = u(72);
    let features = u(8);
    if features & (2 | 4 | 16 | 32 | 64 | 128) != 0 || w(208) != u64::MAX {
        return Err(error(
            RAID_UNCLEAN,
            "incomplete sync, replacement or reshape",
        ));
    }
    if features != 0 && !(features == 4096 && level == 0) {
        return Err(error(RAID_FEATURE, format!("feature map {features:#x}")));
    }
    let count = u(92) as usize;
    let dev = u(160) as usize;
    let roles: Vec<_> = b[256..extent]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    let Some(&role) = roles.get(dev) else {
        return Err(error(RAID_ROLE, format!("device {dev} outside table")));
    };
    let slot = role as usize;
    let mut occupied = BTreeSet::new();
    if slot >= count
        || roles
            .iter()
            .any(|&r| r < 0xfffe && (r as usize >= count || !occupied.insert(r)))
    {
        return Err(error(RAID_ROLE, format!("device {dev} role {role}")));
    }
    let uuid = b[16..32].try_into().unwrap();
    let device_uuid = b[168..184].try_into().unwrap();
    if uuid == [0; 16] || device_uuid == [0; 16] {
        return Err(error(RAID_IDENTITY, "zero MD identity"));
    }
    let chunk_bytes = bytes(u(88) as u64)?;
    let mut geometry = Geometry {
        level,
        layout: u(76),
        chunk_bytes,
        logical_bytes: 0,
    };
    let width = geometry.width(count)?;
    let data_offset = bytes(w(128))?;
    let available = bytes(w(136))?;
    let size = if level == 0 {
        available / chunk_bytes * chunk_bytes
    } else {
        bytes(w(80))?
    };
    let end = data_offset
        .checked_add(available)
        .ok_or_else(|| error(RAID_BOUNDS, "data address overflow"))?;
    if sector != w(144)
        || size == 0
        || size > available
        || end > disk.len()
        || (minor == 0 && end > bytes(sector)?)
        || (minor != 0 && data_offset < bytes(sector + 8)?)
    {
        return Err(error(
            RAID_BOUNDS,
            format!("MD 1.{minor} slot {slot} data range"),
        ));
    }
    geometry.logical_bytes = size
        .checked_mul(width as u64)
        .ok_or_else(|| error(RAID_GEOMETRY, "logical size overflow"))?;
    Ok(Some(Member {
        uuid,
        device_uuid,
        minor,
        slot,
        count,
        events: w(200),
        geometry,
        data_offset,
        roles,
        data: disk.view(data_offset, size),
    }))
}

/// Assemble exactly one MD set. A corrupt or stale supplied member cannot
/// silently become an absent disk, even in reconstruction mode.
pub fn assemble_md(disks: &[SharedReader], policy: Policy) -> Result<Array> {
    let members = disks
        .iter()
        .map(|d| inspect(d)?.ok_or_else(|| error(RAID_HEADER, "missing Linux MD 1.x metadata")))
        .collect::<Result<Vec<_>>>()?;
    assemble(&members, policy)
}

pub(crate) fn assemble(members: &[Member], policy: Policy) -> Result<Array> {
    let first = members
        .first()
        .ok_or_else(|| error(RAID_INCOMPLETE, "empty MD set"))?;
    let mut slots = vec![None; first.count];
    let mut ids = BTreeSet::new();
    for m in members {
        if m.uuid != first.uuid {
            return Err(error(RAID_IDENTITY, "mixed array UUIDs"));
        }
        if m.events != first.events {
            return Err(error(
                RAID_GENERATION,
                format!("slot {} events {} vs {}", m.slot, m.events, first.events),
            ));
        }
        if m.geometry != first.geometry
            || m.count != first.count
            || m.minor != first.minor
            || m.roles != first.roles
        {
            return Err(error(
                RAID_CONFLICT,
                format!("slot {} conflicts with the first member", m.slot),
            ));
        }
        if !ids.insert(m.device_uuid) || slots[m.slot].replace(m.data.clone()).is_some() {
            return Err(error(
                RAID_DUPLICATE,
                format!("duplicate slot or device {}", m.slot),
            ));
        }
    }
    first.geometry.build(slots, policy, Some(first.uuid))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn disk(role: u8, edit: impl FnOnce(&mut [u8])) -> SharedReader {
        let mut d = vec![0; 32768];
        let h = &mut d[4096..8192];
        h[..4].copy_from_slice(&MAGIC.to_le_bytes());
        h[4] = 1;
        h[16] = 30;
        h[72] = 1;
        h[80] = 16;
        h[92] = 2;
        h[128] = 16;
        h[136] = 16;
        h[144] = 8;
        h[160] = role;
        h[168] = role + 1;
        h[200] = 4;
        h[208..216].fill(255);
        h[220] = 3;
        h[258] = 1;
        h[260..262].fill(255);
        edit(h);
        let sum = checksum(&h[..262]);
        h[216..220].copy_from_slice(&sum.to_le_bytes());
        d[8192..16384].fill(0x35);
        SharedReader::from_bytes(d)
    }
    fn reject(code: diag::Code, edit: impl FnOnce(&mut [u8])) {
        assert_eq!(inspect(&disk(0, edit)).unwrap_err().code, code);
    }
    #[test]
    fn absent_signature_is_not_an_array() {
        assert!(inspect(&SharedReader::from_bytes(vec![0; 16384]))
            .unwrap()
            .is_none());
    }
    #[test]
    fn role_table_has_an_odd_checksum_tail() {
        let a = disk(0, |_| {});
        assert_eq!(inspect(&a).unwrap().unwrap().slot, 0);
        let mut b = a.bytes_at(0, 32768).unwrap();
        b[4096 + 261] ^= 1;
        assert_eq!(
            inspect(&SharedReader::from_bytes(b)).unwrap_err().code,
            RAID_CHECKSUM
        );
    }
    #[test]
    fn detects_competing_headers() {
        let mut b = disk(0, |_| {}).bytes_at(0, 32768).unwrap();
        b[..4].copy_from_slice(&MAGIC.to_le_bytes());
        assert_eq!(
            inspect(&SharedReader::from_bytes(b)).unwrap_err().code,
            RAID_AMBIGUOUS
        );
    }
    #[test]
    fn unsupported_version() {
        reject(RAID_VERSION, |b| b[4] = 2);
    }
    #[test]
    fn role_array_does_not_fit_header() {
        reject(RAID_ROLE, |b| b[221] = 8);
    }
    #[test]
    fn spare_is_not_a_data_member() {
        reject(RAID_ROLE, |b| b[160] = 2);
    }
    #[test]
    fn invalid_device_number() {
        reject(RAID_ROLE, |b| b[160] = 4);
    }
    #[test]
    fn duplicate_slot_in_role_table() {
        reject(RAID_ROLE, |b| b[258] = 0);
    }
    #[test]
    fn zero_uuid() {
        reject(RAID_IDENTITY, |b| b[16] = 0);
    }
    #[test]
    fn bitmap_and_journal_are_not_ignored() {
        for flag in [1u32, 8, 256, 512, 1024, 2048, 8192] {
            reject(RAID_FEATURE, |b| {
                b[8..12].copy_from_slice(&flag.to_le_bytes())
            });
        }
    }
    #[test]
    fn refuses_reshape_and_recovery() {
        for flag in [2, 4, 16, 32, 64, 128] {
            reject(RAID_UNCLEAN, |b| b[8] = flag);
        }
        reject(RAID_UNCLEAN, |b| b[208] = 0);
    }
    #[test]
    fn bad_geometry_and_lengths() {
        reject(RAID_GEOMETRY, |b| b[92] = 65);
        reject(RAID_LAYOUT, |b| b[72] = 22);
        reject(RAID_BOUNDS, |b| b[128] = 8);
        reject(RAID_BOUNDS, |b| b[144] = 2);
        reject(RAID_BOUNDS, |b| b[80] = 17);
        reject(RAID_BOUNDS, |b| b[128..136].fill(255));
        reject(RAID_BOUNDS, |b| b[136] = 64);
    }
    fn conflict(code: diag::Code, edit: impl FnOnce(&mut [u8])) {
        let r = assemble_md(&[disk(0, |_| {}), disk(1, edit)], Policy::Reconstruct);
        assert_eq!(r.unwrap_err().code, code);
    }
    #[test]
    fn stale_event_counter() {
        conflict(RAID_GENERATION, |b| b[200] = 3);
    }
    #[test]
    fn mixed_uuids() {
        conflict(RAID_IDENTITY, |b| b[16] = 65);
    }
    #[test]
    fn conflicting_sizes() {
        conflict(RAID_CONFLICT, |b| b[80] = 15);
    }
    #[test]
    fn duplicate_device_uuid() {
        conflict(RAID_DUPLICATE, |b| b[168] = 1);
    }
    #[test]
    fn repeated_slot_is_not_redundancy() {
        conflict(RAID_DUPLICATE, |b| b[160] = 0);
    }
    #[test]
    fn device_number_need_not_match_slot() {
        let d = disk(2, |b| {
            b[256..258].fill(255);
            b[260..262].fill(0);
        });
        assert_eq!(inspect(&d).unwrap().unwrap().slot, 0);
    }
    #[test]
    fn bounded_partition_reads() {
        let d = disk(0, |_| {});
        let a = assemble_md(&[d], Policy::Reconstruct).unwrap();
        assert_eq!(a.reader.len(), 8192);
        assert_eq!(a.reader.bytes_at(8190, 2).unwrap(), [0x35; 2]);
        assert!(a.reader.bytes_at(8190, 3).is_none());
    }
}
