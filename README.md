# evidencefs

[![crates.io](https://img.shields.io/crates/v/evidencefs.svg)](https://crates.io/crates/evidencefs) [![docs.rs](https://img.shields.io/docsrs/evidencefs)](https://docs.rs/evidencefs)

One reader for forensic evidence, in pure Rust. A disk image (E01, raw, split raw,
VHD/VHDX, VMDK, QCOW2), a mounted volume, a Volume Shadow Copy, a triage package (KAPE,
Velociraptor, CyLR, UAC, Cortex XDR), a zip or tar archive, or a single file comes in; one
list of **mounts** comes out, each a read-only file system walked, searched and extracted
the same way, with the original timestamps and stable diagnostic codes for everything that
was skipped or decided along the way.

It is the shared evidence layer of [agentc00pr](https://github.com/jupyterj0nes/agentc00pr),
[hivedump](https://github.com/jupyterj0nes/hivedump), [webfoot](https://github.com/jupyterj0nes/webfoot)
and [leaktrail](https://github.com/jupyterj0nes/leaktrail), and the common home of the image
reading that [masstin](https://github.com/jupyterj0nes/masstin), [faramir](https://github.com/jupyterj0nes/faramir),
[caarea](https://github.com/jupyterj0nes/caarea) and [allymacb](https://github.com/jupyterj0nes/allymacb)
each carry today (the VHD, VHDX and VMDK readers and the partition walk are ported from
faramir and masstin).

```rust
use evidencefs::{Evidence, OpenOptions, WalkOptions, WalkStep};

let ev = Evidence::open("disk.E01".as_ref(), &OpenOptions::default())?;
println!("{}", ev.describe());
// disk.E01: image (E01), 59.9 GB (3 segment(s)), host WS01
//   partition 0: NTFS at 0x100000 (99.0 MB, gpt, "System Reserved")
//   partition 1: NTFS at 0x6500000 (59.8 GB, gpt, "Basic data partition")
//   mount partition_1: NTFS "OS" [...] [windows root /]
//   mount partition_1_vss_0: NTFS "OS" [... vss:0:2026-10-29 01:57:43] [windows root /]

for found in ev.find(&["**/config/SYSTEM", "Users/*/NTUSER.DAT", "*.evtx"], &WalkOptions::default())? {
    let mount = &ev.mounts[found.mount];
    let mut out = Vec::new();
    mount.fs.copy_to(&found.entry.path, None, &mut out, None)?;
    println!("{} {} bytes {}", mount.source_path(&found.entry.path), out.len(), found.entry.times.macb());
}
```

## What it reads

| Layer | Formats | Notes |
|---|---|---|
| Images | EWF (E01/Ex01/L01, segments found by name), raw (`.dd/.raw/.img/.bin/.iso`), split raw (`.001`...), VHD fixed and dynamic, VHDX fixed and dynamic, QCOW2 (versions 2 and 3, compressed with deflate or zstd, an overlay with its backing files when they are in the same folder), VMDK (descriptor, monolithic sparse and flat, split, streamOptimized) | The format is decided by extension, then by signature when the extension lies. A raw copy is also known by its content when its name says nothing (a cloud snapshot with no extension) or names a container it is not: a GPT or MBR, an NTFS boot sector, an ext or XFS superblock, an LVM label. Differencing VHD/VHDX and VMDK snapshot deltas are refused with a code that says to merge them. |
| Partitions | MBR with extended partition chains, GPT (primary or backup header, 512 or 4 KB sectors), whole-image volumes, common offsets when the table is gone | Every volume is sniffed by signature: NTFS, BitLocker, ext2/3/4, XFS, btrfs, F2FS, swap, LVM2, LUKS, FAT, exFAT, ReFS, APFS, HFS+. Encrypted and unsupported volumes are listed, never silently dropped. |
| Containers | LVM2 (linear, striped, dm-raid and dm-thin), Volume Shadow Copies (every store of an NTFS volume, each mounted as the volume looked at snapshot time) | See [tested layouts and limits](#multi-disk-acquisitions). The VSS reader comes from [vshadow](https://github.com/jupyterj0nes/vshadow-rs). |
| File systems | NTFS (`$UpCase` lookups, `$STANDARD_INFORMATION` times, alternate data streams, reparse points described), ext2/3/4, XFS, FAT12/16/32 (the EFI system partition, USB sticks, SD cards: long names, created/modified/accessed times as the entry keeps them, deleted entries with their long name and their content when the clusters are still free), exFAT (SDXC cards, USB sticks and external disks: names of any length, times to 10 ms in UTC when the entry records its offset, contiguous files and FAT chains, bytes past the valid data length read as zeros, deleted entry sets read back when the allocation bitmap says their clusters are free), a plain folder, a zip read in place | Symbolic links are listed with their target and never followed. The `$`-metafiles are ordinary entries. |
| Optical images | ISO 9660 primary descriptors and Joliet, 2048-byte blocks, single-volume contiguous files | The reader leaves MACB fields empty and rejects multi-extent or interleaved entries. UDF and Rock Ridge extensions are outside its scope. |
| Archives | zip and tar read in place (a zip locked with one of the passwords evidence usually travels with, `infected`, `malware`, `password`, `cyberdefenders.org`, `velox`, `Velociraptor`, is read with it, the old zip encryption and AES); tar.gz / tgz, tar.bz2 and tar.xz decompressed once, streaming, into a single temporary `.tar` that is read in place and removed with the `Evidence`. No member is ever written to disk on its own (an archive of attacker tooling does not land on the analyst's disk file by file, where an antivirus would quarantine members in the middle of a run). Long names (GNU, PAX), PAX fractional times, hard links (read as their target), symbolic links (listed, never followed), GNU sparse members (holes expanded) | Archives inside folders and archives are opened as nested mounts, two levels deep by default. 7z and RAR are recognised and refused with a code. |
| Triage | KAPE, Velociraptor (`C%3A` decoded), CyLR, UAC, Cortex XDR (the offline collector's package, and the zip of an online triage), generic Windows or Linux trees | The collector and the host name from the package name, the Windows and Linux roots inside (`C/Windows/System32/config`, `etc/hostname`). A Cortex XDR online triage keeps each collector's raw files in a zip of its own, under made-up names, with a manifest of where each was: it gets a mount of its own, `cortex_host`, the package as the tree of the host, every file at the path it had and with the time the triage's own listing has for it (none when the listing does not name it), and the host is named by the `host_name` column of its tables. |
| Deleted files | NTFS: every `$MFT` record not in use that still has a name (path rebuilt through the parent chain, `$OrphanFiles` when it breaks; times, size, alternate streams; content streamed from the old data runs when they are plain). ext3/ext4: names in journal copies of directory blocks and in directory slack that are gone from the live tree, plus previous versions of live files (replaced by rename or rewritten in place) whose old blocks are still free; deletion time from `dtime`. | Listed under the virtual `/$DELETED/<record or inode>/<original path>`, which `metadata`, `copy_to` and `read` accept like any path; `Entry.deleted`, `Entry.recoverable`, `Entry.deleted_at`. A bare `$MFT` file scans too (`fs::mft::scan`), with resident content recoverable. The scan runs one thread per core and the list is the same every time. |
| Changes and names that are gone | NTFS: the change journal (`$Extend/$UsnJrnl:$J`), every record as a `Change` with its path, its time and what happened (created, deleted, renamed, written): the one place that says when a file was deleted, and it outlives the file. The part of the journal that is no longer on the disk is skipped, not read as zeros. And the slack of a directory's index (`$I30`): the names it no longer lists, with the times and size the index had. | `FileSystem::changes(visit, progress)` hands the records over one by one (a journal holds millions); a directory that has been reused since gives a path under `/$OrphanFiles`. `FileSystem::dir_slack(path)` leaves out every name the directory still lists. `cargo run --release --example recovered -- <image>` prints both. |
| Carving | Registry hives, event log chunks (consecutive chunks rebuilt into one `.evtx`), Prefetch (`SCCA` and compressed `MAM`), shell links, SQLite databases, PE executables, PDF, zip (docx, xlsx, jar), JPEG, PNG | Over the whole image or a single file (a memory dump), sector-aligned signatures validated by walking the structure to its real end; one thread per range, results merged by offset so two scans give the same list; `Carved { kind, offset, size, label, complete }`, id `<kind>_<offset hex>`, `carve::read` streams it. Built on [blockcarve](https://github.com/jupyterj0nes/blockcarve). |

## The API in one screen

- `Evidence::open(path, &OpenOptions)` → `Evidence { kind, image, volumes, mounts, triage, single_file }`; `describe()`, `hostname()`, `walk_all()`, `find(&globs)`, `temp_path()`.
- `Mount { label, fs: Box<dyn FileSystem>, source, roots }`; `source_path(path)` gives `partition_0_vss_1/Windows/...`, the prefix the c00pr timelines put in `source_file`.
- `trait FileSystem`: `metadata(path)`, `read_dir(path)` (sorted), `copy_to(path, stream, sink, progress)` (streams any size), `read(path, stream, limit)`, `read_to_string`, `exists`, `kind`, `label`, `size`.
- `Entry { path, name, kind, size, times: Timestamps { created, modified, accessed, changed }, id, streams, link_target, deleted, recoverable, deleted_at }`; `Timestamp` prints as `YYYY-MM-DDTHH:MM:SS.ffffffZ` and converts from FILETIME, Unix, WebKit, Firefox and Cocoa epochs.
- `FileSystem::read_range(path, stream, offset, length)` reads a logical file page up to 1 MiB. The offset is measured in bytes. At EOF it returns an empty page. Beyond EOF it returns EF621. `read_range_cancel` takes an atomic cancellation flag. Sequential formats may need to decode the prefix.
- `FileSystem::layout(&entry, stream)` returns reader-specific fields and file-to-volume ranges when available. `Evidence::partition_start(index)` reports a direct partition offset in the logical image. `Evidence::pv_coordinate(index, offset)` maps a linear or striped LVM volume byte to its PV UUID, relative offset and remaining contiguous length. Stop at that boundary and translate again. Unknown coordinates stay absent for reconstructed layouts. See [the RangeForge page and PV test](tests/explorer_rangeforge.rs).
- `FileSystem::supports_changes()` / `changes(visit, progress)` → `ChangeStats`: each `Change { time, path, name, path_complete, id, sequence, parent, is_dir, reason, offset }` of the file system's journal, with `created()`, `deleted()`, `renamed_from()`, `renamed_to()`, `written()` and `reasons()`; `FileSystem::dir_slack(path)`: the names a directory's index holds and the directory no longer lists.
- `FileSystem::supports_deleted()` / `deleted(progress)`: the deleted entries, each addressable as `/$DELETED/<id>/<path>`; `Evidence::deleted(mount, progress)`, `Evidence::deleted_all(progress)`; `fs::mft::scan` for a bare `$MFT`, `fs::extjournal::recover` for an ext volume.
- `Evidence::carve(&CarveOptions { kinds, threads, max_size, max_items, step }, progress, cancel)` → `(Vec<Carved>, CarveStats)`; `Evidence::carve_read(&item, sink, progress)`; `carve::parse_kinds("hive,evtx,all")`, `Carved::id()` / `parse_id`, `file_name()`.
- `fs::walk(fs, root, &WalkOptions, |entry| WalkStep::{Continue, SkipDir, Stop})` pre-order, names in order, depth and count limits; `fs::find` with `Glob` (`*.evtx`, `**/config/SYSTEM`, `Users/*/NTUSER.DAT`, case-insensitive).
- `extract::extract_file` / `extract_tree`: copies with the original times, Windows-safe names, long-path prefix, alternate data streams as `<name>__<stream>`, progress, a manifest of renamed entries.
- `source::open_image`, `SharedReader` (one image, many consumers, views per partition), `volume::list_volumes`, `volume::vss::list_snapshots`, `volume::lvm::PhysicalVolume`: the layers underneath, usable alone.

When overwrite is disabled, extraction compares an existing file with the source by
length and SHA-256. `ExtractStats.verified` counts matches separately from new files.
A different file (`EF661`) or a short copy (`EF662`) leaves existing data intact.
The destination is published from a temporary file in the same directory after
the full write and synchronization succeed.

Paths are always `/`-separated with a leading `/`, whatever the source used; NTFS, FAT, exFAT, zip and folder lookups ignore case, ext and XFS do not. FAT keeps local time without a zone: its times are given as if UTC (`EF809`). exFAT entries usually carry their UTC offset and are converted; those that do not are given as if UTC (`EF830`).

## RAID images

Use `Evidence::open_raid` for direct access or `cargo run --release --bin evidencefs-raid -- --help` for a logical SHA-256 or verified RAW export. Missing members require an explicit recovery policy. Read the [supported layouts, acquisition limits and examples](docs/raid.md) before choosing a geometry.

## Multi-disk acquisitions

Pass the complete set of disk images from one acquisition to `Evidence::open_images`. Workers that process one disk at a time can share an `LvmSet::scan` and call `Evidence::open_in_set` for each path. The first member in sorted path order owns the LV pass. The other members still contribute their ordinary partitions.

For a selection containing both images and other inputs, construct
`LvmSet::for_inputs` once. Skip a path only when `set.companion(path)` is
true. This identifies a PV-only disk whose logical volumes another reader
already owns. Call `set.open_item(path, &opts)` for the other paths. That
preserves the regular folder, archive and single-file readers. The set
retains the physical readers for the lifetime of the selection.

A linear LV can span several physical volumes. The reader groups physical volumes by VG UUID and uses the segment map with the highest metadata sequence number for every disk. `EF308` identifies stale copies. `EF307` names missing or truncated extents. Affected LVs are left unmounted. Each PV label UUID must match the selected generation, even if a replacement disk reused an alias such as `pv0`. Duplicate PVs and conflicting maps with the same highest sequence number stop assembly. Other complete LVs in the group remain readable.

The read-only mapper was checked against Linux device-mapper on nine ext4 volumes. It handles linear segments across PVs, LVM striping, RAID 0, RAID 1, RAID 5 left-symmetric, RAID 6 zero-restart, RAID 10 near pairs, and dm-thin v2 including internal snapshots. Mirrors must agree on every read. Only unmapped thin chunks are zero-filled. Missing backing devices, invalid metadata and I/O errors cannot substitute for an unmapped chunk.

Ordinary LVM ingestion requires complete synchronized volumes. The [RAID reader and export tool](docs/raid.md) support explicit degraded reconstruction, standalone Linux MD, SNIA DDF 1.2 RAID 5 and known controller geometry. Active reshapes and external thin origins remain unsupported. For the Linux regression, set `EVIDENCEFS_LVM_LAB` to the directory produced by RangeForge's `scripts/fixtures/lvm-linux.sh` and run `cargo test --test lvm_linux -- --ignored --nocapture`. It compares all logical bytes against hashes from Linux, reverses disk order and verifies which volumes are complete for all 31 nonempty subsets of the five disks.

The [local ext4-view correction](vendor/ext4-view/PATCH.md) keeps unwritten extents zero-filled when extracting sparse disk images from ext4.

`volume::lvm::meta` provides the shared LVM2 metadata parser. Consumers with additional recovery logic can inspect PV identities, the committed group generation and segment types without maintaining another parser.

## Timeline origins

For one processor invocation per acquisition, the parent can set
`EVIDENCEFS_ACQUISITION` to the evidence ID. A standalone invocation without it
keeps the existing CSV format and source text. The parent must set this before
starting the process. The child reads it once.

Use `provenance::Location::partition` with the byte offset and optional VSS
catalog index, or `Location::logical` with the LV returned by the reader. A thin
snapshot identifies its parent from the recorded LVM origin. The group UUID
identifies the image set. Keep the member paths and offsets in the case inventory.
`Location::tag` prefixes a native source string. `Origin::parse` returns the
metadata and original source, `Ok(None)` for a legacy field, or an EF code for
unreadable metadata. Treat CSV values as labels. They never authorize file access.

For staged artifacts, `provenance::bind` associates the source with a private
staging path in memory. `lookup` uses the closest binding and withholds a
conflicting one. Bind the actual copied file for overlapping Linux mount points.
Use separate staging roots for separate extractions.

For direct readers, `Evidence::origin_prefix(mount_index)` supplies a shared
prefix for the mounted filesystem. Nested archives inherit an unambiguous
parent. With no acquisition or no known device the result is `None`.
Use `provenance::view_key` to keep matching events from distinct tagged
views apart during deduplication. Use `Origin::parse` to validate fields.
Linux ext and XFS paths preserve literal backslashes in filenames, including
the escape sequences recorded by systemd.

## Diagnostics

Every failure, skip and decision carries a stable code `EF###_NAME` with a help text that says what it means and what to do; [docs/codes.md](docs/codes.md) lists all of them by range (images 000-199, archives 200-249, partitions 250-299, LVM 300-349, VSS 350-399, NTFS 400-449 with `$MFT` records and deleted files at 430-449, ext 450-499 with journal recovery at 458-499, XFS 500-519, ISO 9660 520-523, folders and zips 550-599, walking 600-649, extraction 650-699, triage 700-749, time 750-799, FAT 800-819 and exFAT 820-849, carving 850-869, timeline origins 870-879). Codes are recorded in a per-thread sink (`diag::drain()`, `diag::has(code)`), echoed to stderr unless `diag::set_quiet(true)`, and the tools print them with `--codes` / `--explain`.

## Tests

`cargo test --release` runs the self-contained tests, including synthetic images,
carving, extraction and ISO 9660. The external fixture tests are opt-in. A requested
fixture test fails if the input is missing.

- Run `cargo test --test lab_data -- --ignored faramir_ext4` with the sibling
  faramir checkout or set `EVIDENCEFS_EXT4_FIXTURE` to the compressed fixture.
- For the complete collection, set `EVIDENCEFS_LAB` to its root (default
  `D:\evidence`) and run `cargo test --test lab_data -- --include-ignored`.
  These checks include the lab VHD, VSS, RangeForge disks, deleted entries,
  memory carving, file system histories and triage packages.
- For another capture of LNX01 set `EVIDENCEFS_LNX01_HOST` to the expected
  hostname in `mixed-intake/lnx01.tgz` (default `leo-lnx01`). The single-server
  MFT, journal lifetime and user/service profile tests also run independently
  of checks that require the original multi-host collection and known task.

## Status

0.2 does not support APFS/HFS+, btrfs, XFS deleted files, NTFS `$LogFile` history, live devices or differencing disks. `#![forbid(unsafe_code)]`.

## License

AGPL-3.0-only.
