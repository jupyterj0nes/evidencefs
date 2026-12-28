//! SNIA DDF 1.2, big endian, 512-byte sectors. Single simple RAID 5 VD.
//! Only use confirmed primary configuration with a matching secondary if present.
use super::*;
use std::collections::BTreeSet;

const HEADER: u32 = 0xde11de11;
fn half(b: &[u8], i: usize) -> usize {
    u16::from_be_bytes(b[i..i + 2].try_into().unwrap()) as usize
}
fn word(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}
fn wide(b: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(b[i..i + 8].try_into().unwrap())
}
fn check(b: &[u8], magic: u32) -> Result<()> {
    // Reflected CRC-32, zero initial accumulator, checksum bytes set to FF.
    let mut crc = 0u32;
    for (i, &byte) in b.iter().enumerate() {
        crc ^= if (4..8).contains(&i) {
            255
        } else {
            byte as u32
        };
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb88320
            } else {
                crc >> 1
            };
        }
    }
    if word(b, 0) != magic || word(b, 4) != crc {
        return Err(error(DDF_CRC, format!("DDF section {magic:x}")));
    }
    Ok(())
}
fn section(d: &SharedReader, lba: u64, n: u64) -> Result<Vec<u8>> {
    if n == 0 || n > 4096 || lba.checked_add(n).is_none_or(|end| end > d.len() / 512) {
        return Err(error(RAID_BOUNDS, "invalid DDF section extent"));
    }
    d.bytes_at(lba * 512, (n * 512) as usize)
        .ok_or_else(|| error(RAID_READ, "short DDF read"))
}
pub(crate) fn detected(d: &SharedReader) -> bool {
    d.len() >= 512
        && d.bytes_at(d.len() - 512, 4)
            .is_some_and(|s| word(&s, 0) == HEADER)
}
struct Parsed {
    identity: Vec<u8>,
    slot: usize,
    n: usize,
    geometry: Geometry,
    data: SharedReader,
}
fn parse(d: &SharedReader) -> Result<Parsed> {
    if !d.len().is_multiple_of(512) || !detected(d) {
        return Err(error(DDF_HEADER, "no aligned DDF anchor"));
    }
    let last = d.len() / 512 - 1;
    let a = section(d, last, 1)?;
    check(&a, HEADER)?;
    if &a[32..40] != b"01.02.00" || a[112] != 0 || a[49] != 0 || a[8..32].iter().all(|&b| b == 255)
    {
        return Err(error(DDF_HEADER, "unsupported DDF anchor"));
    }
    let primary = wide(&a, 96);
    let secondary = wide(&a, 104);
    let h = section(d, primary, 1)?;
    check(&h, HEADER)?;
    if h[112] != 1
        || h[8..40] != a[8..40]
        || h[96..112] != a[96..112]
        || h[128..256] != a[128..256]
        || h[48] != 0
        || h[49] != 0
    {
        return Err(error(DDF_STATE, "invalid or open primary header"));
    }
    if secondary != u64::MAX {
        let s = section(d, secondary, 1)?;
        check(&s, HEADER)?;
        if s[112] != 2 || s[8..112] != h[8..112] || s[113..256] != h[113..256] {
            return Err(error(DDF_STATE, "DDF headers disagree"));
        }
    }
    let mut ranges = vec![(last, last + 1), (primary, primary + 1)];
    if secondary != u64::MAX {
        ranges.push((secondary, secondary + 1));
    }
    let mut read = |field| -> Result<Vec<u8>> {
        let off = u64::from(word(&h, field));
        let n = u64::from(word(&h, field + 4));
        let mut read_copy = |base: u64| -> Result<Vec<u8>> {
            let lba = base
                .checked_add(off)
                .ok_or_else(|| error(RAID_BOUNDS, "DDF offset overflow"))?;
            let bytes = section(d, lba, n)?;
            if ranges.iter().any(|&(a, b)| lba < b && a < lba + n) {
                return Err(error(RAID_BOUNDS, "overlapping DDF sections"));
            }
            ranges.push((lba, lba + n));
            Ok(bytes)
        };
        let b = read_copy(primary)?;
        if secondary != u64::MAX && read_copy(secondary)? != b {
            return Err(error(DDF_STATE, "DDF configuration copies disagree"));
        }
        Ok(b)
    };
    check(&read(192)?, 0xad111111)?;
    let pd = read(200)?;
    check(&pd, 0x22222222)?;
    let vd = read(208)?;
    check(&vd, 0xdddddddd)?;
    let config = read(216)?;
    let dd = read(224)?;
    check(&dd, 0x33333333)?;
    let size = half(&h, 134) * 512;
    let max = half(&h, 136);
    if half(&vd, 8) != 1
        || size < 512 + max * 12
        || !config.len().is_multiple_of(size)
        || word(&h, 236) != 0
    {
        return Err(error(
            DDF_LAYOUT,
            "multiple volumes, invalid record size or bad block mapping",
        ));
    }
    let mut records = config
        .chunks_exact(size)
        .filter(|r| !r.iter().all(|&b| b == 255));
    let c = records
        .next()
        .ok_or_else(|| error(DDF_LAYOUT, "missing VD record"))?;
    if records.next().is_some() {
        return Err(error(DDF_LAYOUT, "additional configuration record"));
    }
    check(c, 0xeeeeeeee)?;
    let n = half(c, 64);
    if !(3..=64).contains(&n) || n > max || c[67] != 5 || c[69] != 1 || c[70] != 0 || c[66] > 15 {
        return Err(error(DDF_LAYOUT, "unsupported DDF virtual disk geometry"));
    }
    let layout = match c[68] {
        0 => 1,
        2 => 0,
        3 => 2,
        _ => return Err(error(DDF_LAYOUT, "unsupported DDF parity order")),
    };
    let entry = vd[64..]
        .as_chunks::<64>()
        .0
        .iter()
        .map(|r| r.as_slice())
        .find(|e| e[..24] == c[8..32])
        .ok_or_else(|| error(DDF_MAPPING, "missing VD identity"))?;
    if entry[32] != 0 || entry[33] & 3 != 2 || entry[33] & 0xc0 == 0xc0 {
        return Err(error(
            DDF_STATE,
            "virtual disk is not optimal and initialized",
        ));
    }
    let blocks = wide(c, 72);
    if blocks.checked_mul(n as u64 - 1) != Some(wide(c, 80)) || wide(c, 80) > u64::MAX / 512 {
        return Err(error(RAID_GEOMETRY, "DDF length mismatch"));
    }
    let geometry = Geometry {
        level: 5,
        layout,
        chunk_bytes: 512 << c[66],
        logical_bytes: wide(c, 80) * 512,
    };
    let mut refs = BTreeSet::new();
    let mut matched = None;
    for i in 0..n {
        let id = word(c, 512 + i * 4);
        if id == u32::MAX || !refs.insert(id) {
            return Err(error(DDF_MAPPING, "invalid disk reference list"));
        }
        let mut entries = pd[64..]
            .as_chunks::<64>()
            .0
            .iter()
            .map(|r| r.as_slice())
            .filter(|e| word(e, 24) == id);
        let e = entries
            .next()
            .ok_or_else(|| error(DDF_MAPPING, "unknown physical disk"))?;
        if entries.next().is_some() || half(e, 28) & 0x3e != 2 || half(e, 30) != 1 {
            return Err(error(DDF_STATE, "ambiguous or offline physical member"));
        }
        let off = wide(c, 512 + 4 * max + 8 * i);
        let end = off
            .checked_add(blocks)
            .ok_or_else(|| error(RAID_BOUNDS, "DDF LBA overflow"))?;
        if end > wide(e, 32) {
            return Err(error(RAID_BOUNDS, "DDF data outside configured space"));
        }
        if id == word(&dd, 32) {
            if e[..24] != dd[8..32] || end > primary.min(secondary).min(last) {
                return Err(error(DDF_MAPPING, "DDF GUID or data boundary mismatch"));
            }
            matched = Some((i, d.view(off * 512, blocks * 512)));
        }
    }
    let (slot, data) = matched.ok_or_else(|| error(DDF_MAPPING, "physical disk not in map"))?;
    let identity = [&h[8..44], &pd[..], &vd[..], c].concat();
    Ok(Parsed {
        identity,
        slot,
        n,
        geometry,
        data,
    })
}

pub(super) fn describe(d: &SharedReader) -> Result<super::MemberInfo> {
    let member = parse(d)?;
    // The disk group GUID identifies the sole virtual disk supported here.
    Ok(super::MemberInfo {
        id: format!("DDF-{}", super::hex(&member.identity[..24])),
        count: member.n,
        slot: member.slot,
        geometry: member.geometry,
    })
}

/// Assemble one single-VD, 512-byte-sector DDF 1.2 RAID 5 acquisition.
pub fn assemble_ddf(disks: &[SharedReader], policy: Policy) -> Result<Array> {
    let first = parse(
        disks
            .first()
            .ok_or_else(|| error(RAID_INCOMPLETE, "empty DDF set"))?,
    )?;
    let mut slots = vec![None; first.n];
    slots[first.slot] = Some(first.data);
    for disk in &disks[1..] {
        let next = parse(disk)?;
        if next.identity != first.identity || next.geometry != first.geometry {
            return Err(error(RAID_CONFLICT, "DDF configurations disagree"));
        }
        if slots[next.slot].replace(next.data).is_some() {
            return Err(error(RAID_DUPLICATE, "duplicate DDF member"));
        }
    }
    first.geometry.build(slots, policy, None)
}
