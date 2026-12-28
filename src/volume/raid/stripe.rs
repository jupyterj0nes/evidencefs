//! Row mapping and erasure recovery. P is XOR and Q follows Linux RAID6's
//! coefficient order. DDF counts the parity slots when assigning coefficients.
use super::*;
use std::io::{Read, Seek, SeekFrom};

pub(super) fn reader(
    g: Geometry,
    slots: Vec<Option<SharedReader>>,
    width: usize,
    chunk: u64,
) -> SharedReader {
    let len = g.logical_bytes;
    SharedReader::with_len(
        Box::new(Reader {
            g,
            slots,
            width,
            chunk,
            pos: 0,
            cached: None,
        }),
        len,
    )
}

struct Reader {
    g: Geometry,
    slots: Vec<Option<SharedReader>>,
    width: usize,
    chunk: u64,
    pos: u64,
    cached: Option<Row>,
}
struct Row {
    start: u64,
    data: Vec<Vec<u8>>,
}

fn times2(x: u8) -> u8 {
    (x << 1) ^ if x & 128 != 0 { 0x1d } else { 0 }
}
fn mul(mut x: u8, mut y: u8) -> u8 {
    let mut z = 0;
    while y != 0 {
        if y & 1 != 0 {
            z ^= x;
        }
        x = times2(x);
        y >>= 1;
    }
    z
}
fn inverse(x: u8) -> u8 {
    // All coefficients here are nonzero and distinct for at most 64 slots.
    (1..=255)
        .find(|y| mul(*y, x) == 1)
        .expect("nonzero RAID coefficient")
}
fn table(c: u8) -> [u8; 256] {
    std::array::from_fn(|i| mul(i as u8, c))
}

impl Reader {
    fn load(&self, i: usize, offset: u64, buf: &mut [u8]) -> io::Result<bool> {
        if let Some(disk) = &self.slots[i] {
            disk.read_at(offset, buf)
                .map_err(|e| read_error(RAID_READ, format!("slot {i} byte {offset}: {e}")))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn copies(&self, first: usize, count: usize, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut have = false;
        for i in first..first + count {
            if !have {
                have = self.load(i, off, buf)?;
            } else if self.slots[i].is_some() {
                let mut other = vec![0; buf.len()];
                self.load(i, off, &mut other)?;
                if other != buf {
                    return Err(read_error(
                        RAID_MIRROR,
                        format!("slots {first}..={i}, byte {off}"),
                    ));
                }
            }
        }
        if have {
            Ok(())
        } else {
            Err(read_error(
                RAID_REDUNDANCY,
                format!("no copy for slot {first}"),
            ))
        }
    }

    fn positions(&self, row: u64) -> (usize, Option<usize>, Vec<usize>) {
        let n = self.slots.len();
        let layout = if self.g.level == 4 { 5 } else { self.g.layout };
        let turn = (row % n as u64) as usize;
        let p = match layout {
            0 | 2 => n - 1 - turn,
            1 | 3 | 8 => turn,
            4 => 0,
            _ => self.width,
        };
        let q = (self.g.level == 6).then_some((p + 1) % n);
        let first = if matches!(layout, 2 | 3) {
            (q.unwrap_or(p) + 1) % n
        } else {
            0
        };
        let order = (0..n)
            .map(|i| (first + i) % n)
            .filter(|&i| i != p && Some(i) != q)
            .collect();
        (p, q, order)
    }

    /// Cache at most one 64 KiB slice per member. A failed read never installs
    /// a partial row. On intact rows verify parity before exposing any byte.
    fn parity_row(&self, row: u64, start: u64, span: usize) -> io::Result<Row> {
        let (p, q, order) = self.positions(row);
        let mut ps = vec![0; span];
        let mut qs = vec![0; span];
        let have_p = self.load(p, start, &mut ps)?;
        let have_q = if let Some(i) = q {
            self.load(i, start, &mut qs)?
        } else {
            false
        };
        let mut data = vec![vec![0; span]; self.width];
        let mut missing = Vec::new();
        for (i, &slot) in order.iter().enumerate() {
            let exponent = match q {
                Some(_) if self.g.layout == 8 => slot,
                Some(j) => (slot + self.slots.len() - j - 1) % self.slots.len(),
                None => 0,
            };
            let c = (0..exponent).fold(1, |a, _| times2(a));
            if !self.load(slot, start, &mut data[i])? {
                missing.push((i, c));
                continue;
            }
            if have_p {
                for (a, b) in ps.iter_mut().zip(&data[i]) {
                    *a ^= *b;
                }
            }
            if have_q {
                let t = table(c);
                for (a, b) in qs.iter_mut().zip(&data[i]) {
                    *a ^= t[*b as usize];
                }
            }
        }
        let mismatch = || read_error(RAID_PARITY, format!("row {row}, member byte {start}"));
        match missing.as_slice() {
            [] => {
                if ps.iter().any(|&v| v != 0) || qs.iter().any(|&v| v != 0) {
                    return Err(mismatch());
                }
            }
            &[(i, c)] if have_p => {
                if have_q {
                    let t = table(c);
                    if ps.iter().zip(qs).any(|(&a, b)| t[a as usize] != b) {
                        return Err(mismatch());
                    }
                }
                data[i] = ps;
            }
            &[(i, c)] if have_q => {
                let t = table(inverse(c));
                for (a, b) in data[i].iter_mut().zip(qs) {
                    *a = t[b as usize];
                }
            }
            &[(i, a), (j, b)] if have_p && have_q && a != b => {
                let scale = table(inverse(a ^ b));
                let weight = table(b);
                for (k, (x, y)) in ps.into_iter().zip(qs).enumerate() {
                    let v = scale[(y ^ weight[x as usize]) as usize];
                    data[i][k] = v;
                    data[j][k] = v ^ x;
                }
            }
            _ => {
                return Err(read_error(
                    RAID_REDUNDANCY,
                    format!("insufficient parity for row {row}"),
                ))
            }
        }
        Ok(Row { start, data })
    }
}
impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.g.logical_bytes {
            return Ok(0);
        }
        let unit = self.pos / self.chunk;
        let row = unit / self.width as u64;
        let i = (unit % self.width as u64) as usize;
        let within = self.pos % self.chunk;
        let off = row * self.chunk + within;
        let slice = self.chunk.min(65536);
        let at = (within % slice) as usize;
        let len = (buf.len() as u64)
            .min(self.g.logical_bytes - self.pos)
            .min(slice - at as u64) as usize;
        let dst = &mut buf[..len];
        match self.g.level {
            0 => self.copies(i, 1, off, dst)?,
            1 => self.copies(0, self.slots.len(), off, dst)?,
            10 => self.copies(i * 2, 2, off, dst)?,
            _ => {
                let start = off - at as u64;
                if self.cached.as_ref().is_none_or(|r| r.start != start) {
                    self.cached = Some(self.parity_row(row, start, slice as usize)?);
                }
                dst.copy_from_slice(&self.cached.as_ref().unwrap().data[i][at..at + len]);
            }
        }
        self.pos += len as u64;
        Ok(len)
    }
}
impl Seek for Reader {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        self.pos = match p {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
            SeekFrom::End(n) => self.g.logical_bytes.checked_add_signed(n),
        }
        .ok_or_else(|| io::Error::other("RAID seek outside address space"))?;
        Ok(self.pos)
    }
}
