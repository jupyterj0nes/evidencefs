//! Read and export a logical acquisition without activating a device.
use crate::{
    source,
    volume::raid::{self, code::*, Policy},
    Error, Result, SharedReader, VolumeGroup,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    path::{Path, PathBuf},
};

fn invalid(s: impl Into<String>) -> Error {
    Error::new(RAID_MANIFEST, s)
}
fn io(e: std::io::Error) -> Error {
    Error::new(RAID_OUTPUT, e.to_string())
}
fn number(v: &Value, key: &str) -> Result<u64> {
    v[key]
        .as_u64()
        .ok_or_else(|| invalid(format!("expected unsigned integer {key}")))
}
fn keys(v: &Value, names: &[&str]) -> Result<()> {
    if v.as_object()
        .is_none_or(|m| m.len() != names.len() || names.iter().any(|k| !m.contains_key(*k)))
    {
        return Err(invalid(format!("required keys {names:?}")));
    }
    Ok(())
}
pub fn controller(path: &Path, policy: Policy) -> Result<raid::Array> {
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(131073).read_to_end(&mut data))
        .map_err(|e| invalid(e.to_string()))?;
    if data.len() > 131072 {
        return Err(invalid("manifest exceeds 128 KiB"));
    }
    let v: Value = serde_json::from_slice(&data).map_err(|e| invalid(e.to_string()))?;
    keys(
        &v,
        &["level", "layout", "chunk_bytes", "logical_bytes", "slots"],
    )?;
    let g = raid::Geometry {
        level: number(&v, "level")?
            .try_into()
            .map_err(|_| invalid("level"))?,
        layout: number(&v, "layout")?
            .try_into()
            .map_err(|_| invalid("layout"))?,
        chunk_bytes: number(&v, "chunk_bytes")?,
        logical_bytes: number(&v, "logical_bytes")?,
    };
    let slots = v["slots"]
        .as_array()
        .filter(|s| (2..=64).contains(&s.len()))
        .ok_or_else(|| invalid("expected 2..64 slots"))?;
    let mut seen = BTreeSet::new();
    let mut views = Vec::new();
    for slot in slots {
        if slot.is_null() {
            views.push(None);
            continue;
        }
        keys(slot, &["file", "offset_bytes"])?;
        let file = slot["file"]
            .as_str()
            .ok_or_else(|| invalid("missing file"))?;
        let p = path.parent().unwrap_or(Path::new(".")).join(file);
        let canonical = p
            .canonicalize()
            .map_err(|e| invalid(format!("{file} {e}")))?;
        if !canonical.is_file() {
            return Err(invalid("expected a member image file"));
        }
        if !seen.insert(canonical) {
            return Err(Error::new(RAID_DUPLICATE, file));
        }
        let offset = number(slot, "offset_bytes")?;
        let disk = source::open_image(&p)?.reader;
        if !offset.is_multiple_of(512) || offset >= disk.len() {
            return Err(Error::new(RAID_BOUNDS, file));
        }
        views.push(Some(disk.at(offset)));
    }
    g.controller(views, policy)
}
pub fn lv_reader(paths: &[PathBuf], name: &str, policy: Policy) -> Result<SharedReader> {
    let mut pvs = Vec::new();
    for path in paths {
        let d = source::open_image(path)?.reader;
        let mut found = false;
        for v in crate::volume::list_volumes(&d) {
            if v.kind == crate::VolumeKind::Lvm {
                pvs.push((v.reader(&d), path.display().to_string()));
                found = true;
            }
        }
        if !found {
            return Err(invalid(format!("no PV in {}", path.display())));
        }
    }
    let groups = VolumeGroup::assemble_with_policy(pvs, policy);
    let mut matching = groups.iter().flat_map(|vg| {
        vg.logical_volumes()
            .iter()
            .filter(move |lv| lv.label() == name)
            .map(move |lv| (vg, lv))
    });
    let (vg, lv) = matching
        .next()
        .ok_or_else(|| invalid(format!("missing or invalid logical volume {name}")))?;
    if matching.next().is_some() {
        return Err(Error::new(RAID_AMBIGUOUS, name));
    }
    if let Some(reason) = vg.unreadable_reason(lv) {
        return Err(Error::new(RAID_INCOMPLETE, reason));
    }
    Ok(vg.reader(lv))
}

/// Stream a hash and optionally an atomic RAW. Never overwrite an existing destination.
pub fn export(
    mut reader: SharedReader,
    output: Option<PathBuf>,
    reference: Option<String>,
) -> Result<(String, u64)> {
    let reference = reference.map(|s| s.to_ascii_lowercase());
    if reference
        .as_ref()
        .is_some_and(|s| s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(invalid("expected 64 hex digits"));
    }
    let mut tmp = if let Some(dest) = &output {
        if dest.symlink_metadata().is_ok() {
            return Err(Error::new(RAID_OUTPUT, "destination already exists"));
        }
        let dir = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Some(tempfile::NamedTempFile::new_in(dir).map_err(io)?)
    } else {
        None
    };
    let mut hash = Sha256::new();
    let mut buf = vec![0; 1 << 20];
    let mut total = 0;
    while total < reader.len() {
        let n = reader
            .read(&mut buf)
            .map_err(|e| Error::new(RAID_READ, e.to_string()))?;
        if n == 0 {
            return Err(Error::new(RAID_READ, "short logical read"));
        }
        hash.update(&buf[..n]);
        if let Some(file) = tmp.as_mut() {
            file.write_all(&buf[..n]).map_err(io)?;
        }
        total += n as u64;
    }
    let digest = format!("{:x}", hash.finalize());
    if reference.as_ref().is_some_and(|s| *s != digest) {
        return Err(Error::new(RAID_DIGEST, format!("actual {digest}")));
    }
    if let (Some(file), Some(dest)) = (tmp, output) {
        file.as_file().sync_all().map_err(io)?;
        file.persist_noclobber(dest).map_err(|e| io(e.error))?;
    }
    Ok((digest, total))
}
