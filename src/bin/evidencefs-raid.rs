//! Stream one logical array to a hash or a new RAW image.
use evidencefs::{
    logical::{self, lv_reader},
    volume::raid::{self, code::RAID_MANIFEST, Policy},
    Error, Result,
};
use std::path::PathBuf;
const HELP:&str="evidencefs-raid [--degraded] [--output new.raw] [--sha256 HEX] [--lv VG/LV | --controller geometry.json] [--] member.raw ...\nDefault: one MD or DDF array. Without --output, only compute the logical hash. Controller manifests supply their own members.";
fn invalid(s: impl Into<String>) -> Error {
    Error::new(RAID_MANIFEST, s)
}
fn run() -> Result<()> {
    let mut paths = Vec::new();
    let (mut output, mut reference, mut config, mut lv) = (None, None, None, None);
    let mut policy = Policy::Complete;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| invalid("missing option value"));
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!("{HELP}");
                return Ok(());
            }
            Some("--degraded") => policy = Policy::Reconstruct,
            Some("--controller") if config.is_none() => config = Some(PathBuf::from(value()?)),
            Some("--lv") if lv.is_none() => {
                lv = Some(value()?.into_string().map_err(|_| invalid("invalid LV"))?)
            }
            Some("--output") if output.is_none() => output = Some(PathBuf::from(value()?)),
            Some("--sha256") if reference.is_none() => {
                let s = value()?
                    .into_string()
                    .map_err(|_| invalid("invalid SHA-256"))?;
                if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(invalid("expected 64 hex digits"));
                }
                reference = Some(s.to_ascii_lowercase());
            }
            Some("--") => {
                paths.extend(args.map(PathBuf::from));
                break;
            }
            Some(s) if s.starts_with('-') => return Err(invalid(HELP)),
            _ => paths.push(PathBuf::from(arg)),
        }
    }
    let reader = match (&config, &lv, paths.is_empty()) {
        (Some(c), None, true) => {
            let a = logical::controller(c, policy)?;
            eprintln!(
                "Controller geometry {:?}, missing {:?}",
                a.geometry, a.missing
            );
            a.reader
        }
        (None, Some(name), false) => lv_reader(&paths, name, policy)?,
        (None, None, false) => {
            let a = raid::open_members(&paths, policy)?;
            eprintln!("Geometry {:?}, missing slots {:?}", a.geometry, a.missing);
            a.reader
        }
        _ => return Err(invalid(HELP)),
    };
    let (digest, total) = logical::export(reader, output, reference)?;
    println!("{digest}  {total} bytes");
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
