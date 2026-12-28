//! Read a committed dm-thin metadata v2 tree in place, including snapshots.
//! Addresses are metadata pages (4 KiB) and data blocks (pool chunk size).
//! Format references: Linux dm-thin-metadata.c and thin-provisioning-tools.
use super::meta::Segment;
use crate::{fs::ext::crc32c_raw, source::SharedReader};
use std::{
    collections::VecDeque,
    io::{self, Result},
};

const PAGE: u64 = 4096;
const SUPER_SALT: u32 = 160774;
const NODE_SALT: u32 = 121107;
fn u32_at(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}
fn bad(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn checked_page(md: &SharedReader, block: u64, salt: u32) -> Result<Vec<u8>> {
    if block >= md.len() / PAGE {
        return Err(bad("metadata page outside LV"));
    }
    let mut bytes = vec![0; PAGE as usize];
    md.read_at(block * PAGE, &mut bytes)?;
    if u64_at(&bytes, 8) != block || u32_at(&bytes, 0) != (crc32c_raw(&bytes[4..]) ^ salt) {
        return Err(bad("incorrect dm-thin page address or CRC32C"));
    }
    Ok(bytes)
}

struct Node {
    leaf: bool,
    keys: Vec<u64>,
    values: Vec<u64>,
}
impl Node {
    fn parse(page: &[u8], leaf_size: usize) -> Result<Self> {
        let leaf = match u32_at(page, 4) {
            1 => false,
            2 => true,
            _ => return Err(bad("invalid dm-thin node flags")),
        };
        let count = u32_at(page, 16) as usize;
        let capacity = u32_at(page, 20) as usize;
        let stride = u32_at(page, 24) as usize;
        let width = if leaf { leaf_size } else { 8 };
        if stride != width
            || capacity == 0
            || capacity > (page.len() - 32) / (8 + width)
            || count > capacity
            || (count == 0 && !leaf)
        {
            return Err(bad("invalid dm-thin node dimensions"));
        }
        let keys: Vec<_> = (0..count).map(|i| u64_at(page, 32 + 8 * i)).collect();
        if keys.windows(2).any(|p| p[0] >= p[1]) {
            return Err(bad("unordered dm-thin keys"));
        }
        let values = (0..count)
            .map(|i| u64_at(page, 32 + 8 * capacity + stride * i))
            .collect();
        Ok(Self { leaf, keys, values })
    }
}

struct Tree {
    md: SharedReader,
    pages: u64,
    cache: VecDeque<(u64, usize, Node)>,
}
impl Tree {
    fn node(&mut self, block: u64, leaf_size: usize) -> Result<&Node> {
        if block == 0 || block >= self.pages {
            return Err(bad("invalid dm-thin child address"));
        }
        if let Some(i) = self
            .cache
            .iter()
            .position(|(id, size, _)| (*id, *size) == (block, leaf_size))
        {
            return Ok(&self.cache[i].2);
        }
        let node = Node::parse(&checked_page(&self.md, block, NODE_SALT)?, leaf_size)?;
        if self.cache.len() == 32 {
            self.cache.pop_back();
        }
        self.cache.push_front((block, leaf_size, node));
        Ok(&self.cache[0].2)
    }

    /// Missing keys in a valid mapping leaf are zero-filled holes. A bad
    /// child or a corrupt page is an error, never an implicit zero.
    fn lookup(&mut self, mut block: u64, key: u64, leaf_size: usize) -> Result<Option<u64>> {
        let mut lower = 0;
        let mut upper = None;
        for _ in 0..32 {
            let node = self.node(block, leaf_size)?;
            if node.keys.first().is_some_and(|&k| k < lower)
                || node
                    .keys
                    .last()
                    .is_some_and(|&k| upper.is_some_and(|u| k >= u))
            {
                return Err(bad("dm-thin key outside parent range"));
            }
            if node.leaf {
                return Ok(node.keys.binary_search(&key).ok().map(|i| node.values[i]));
            }
            let i = node.keys.partition_point(|&k| k <= key);
            if i == 0 {
                return Ok(None);
            }
            lower = node.keys[i - 1];
            upper = node.keys.get(i).copied().or(upper);
            block = node.values[i - 1];
        }
        Err(bad("cyclic or excessively deep dm-thin tree"))
    }
}

pub(super) struct Thin {
    tree: Tree,
    root: u64,
    data: SharedReader,
    chunk: u64,
    blocks: u64,
}
impl Thin {
    pub fn open(md: SharedReader, data: SharedReader, device: u64, pool: &Segment) -> Result<Self> {
        let s = checked_page(&md, 0, SUPER_SALT)?;
        if u64_at(&s, 32) != 27022010
            || u32_at(&s, 40) != 2
            || u32_at(&s, 4) != 0
            || u32_at(&s, 340) != 8
            || u32_at(&s, 360) != 0
            || u32_at(&s, 352) != 0
            || u32_at(&s, 356) != 0
        {
            return Err(bad("unsupported or unclean dm-thin superblock"));
        }
        if pool.transaction_id != Some(u64_at(&s, 48))
            || pool.chunk_size != u64::from(u32_at(&s, 336))
        {
            return Err(bad("pool transaction or chunk size disagrees with LVM"));
        }
        let chunk = pool.chunk_size * 512;
        let pages = u64_at(&s, 344);
        let blocks = u64_at(&s, 64);
        if pages == 0
            || pages > md.len() / PAGE
            || chunk == 0
            || blocks == 0
            || blocks > data.len() / chunk
        {
            return Err(bad("dm-thin pool outside backing volume"));
        }
        let mut tree = Tree {
            md,
            pages,
            cache: VecDeque::new(),
        };
        tree.lookup(u64_at(&s, 328), device, 24)?
            .ok_or_else(|| bad("thin device missing from details"))?;
        let root = tree
            .lookup(u64_at(&s, 320), device, 8)?
            .ok_or_else(|| bad("thin device has no mapping tree"))?;
        tree.node(root, 8)?;
        Ok(Self {
            tree,
            root,
            data,
            chunk,
            blocks,
        })
    }
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let within = offset % self.chunk;
        let n = buf.len().min((self.chunk - within) as usize);
        match self.tree.lookup(self.root, offset / self.chunk, 8)? {
            None => buf[..n].fill(0),
            Some(value) => {
                let block = value >> 24; // low 24 bits are the mapping time
                if block >= self.blocks {
                    return Err(bad("thin block outside data space"));
                }
                self.data
                    .read_at(block * self.chunk + within, &mut buf[..n])?;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn page(id: u64, kind: u32, key: u64, value: u64) -> Vec<u8> {
        let mut b = vec![0; 4096];
        b[4..8].copy_from_slice(&kind.to_le_bytes());
        b[8..16].copy_from_slice(&id.to_le_bytes());
        b[16..20].copy_from_slice(&1u32.to_le_bytes());
        b[20..24].copy_from_slice(&252u32.to_le_bytes());
        b[24..28].copy_from_slice(&8u32.to_le_bytes());
        b[32..40].copy_from_slice(&key.to_le_bytes());
        b[2048..2056].copy_from_slice(&value.to_le_bytes());
        let crc = crc32c_raw(&b[4..]) ^ NODE_SALT;
        b[0..4].copy_from_slice(&crc.to_le_bytes());
        b
    }
    fn view(leaf: Vec<u8>) -> Thin {
        let md = SharedReader::from_bytes([vec![0; 4096], page(1, 1, 0, 2), leaf].concat());
        let tree = Tree {
            md,
            pages: 3,
            cache: VecDeque::new(),
        };
        Thin {
            tree,
            root: 1,
            data: SharedReader::from_bytes(b"01234567".to_vec()),
            chunk: 4,
            blocks: 2,
        }
    }
    #[test]
    fn only_a_valid_missing_mapping_yields_zeros() {
        let mut thin = view(page(2, 2, 1, (1 << 24) + 9));
        let mut buf = [0xff; 4];
        assert_eq!(thin.read_at(0, &mut buf).unwrap(), 4);
        assert_eq!(buf, [0; 4]);
        assert_eq!(thin.read_at(4, &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"4567");
        assert_eq!(thin.read_at(7, &mut buf).unwrap(), 1);
        assert_eq!(buf[0], b'7');
    }
    #[test]
    fn rejects_corruption_instead_of_inventing_a_sparse_block() {
        let mut corrupt = page(2, 2, 1, 0);
        corrupt[112] ^= 1;
        for leaf in [
            corrupt,
            page(3, 2, 1, 0),
            page(2, 1, 0, 1),
            page(2, 1, 0, 9),
            page(2, 2, 1, 2 << 24),
        ] {
            assert!(view(leaf).read_at(4, &mut [0; 4]).is_err());
        }
    }
}
