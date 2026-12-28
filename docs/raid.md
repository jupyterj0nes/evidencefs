# Reading a RAID acquisition

The reader exposes a virtual block device. It never activates an array, updates a member, or repairs parity. Keep the acquisition and any independent reference digests separate from the output. Use copies from the same point in time.

## Supported inputs

| Input | Tested | Boundaries |
|---|---|---|
| Linux MD | 1.0 RAID 1, 1.1 RAID 10 near pairs, 1.2 RAID 0, 4, 5 and 6 | Equal-width data regions, clean superblocks and matching events and roles. No 0.90, multi-zone RAID 0, bitmaps, journal, bad block log, active replacement or reshape |
| SNIA DDF | 1.2, 512-byte sectors, single simple RAID 5 virtual disk | Linux mdadm produced the test members. Physical controllers and proprietary vendor formats remain untested |
| Controller report | Ordered slots, byte offsets and explicit geometry | Requires independent geometry. The mapper cannot infer vendor remaps, write cache state or the correct order from payload bytes |
| LVM2 | Synchronized dm-raid 1, 5 left-symmetric, 6 zero-restart and 10 near pairs | Missing pairs of data and metadata legs can be reconstructed when redundancy permits. External thin origins and reshape remain unsupported |

The MD reader checks the superblock checksum, array UUID, member UUIDs, generation, slot map and physical bounds. The device number indexes the role table. The DDF reader checks CRCs, primary and secondary copies, physical references, GUIDs, data bounds and virtual disk state. The DDF implementation targets the tested single-VD configuration with clean metadata. Firmware-specific variants, Intel IMSM and proprietary PERC, MegaRAID or Smart Array metadata are outside that claim.

## Export or hash a volume

Build with `cargo build --release --bin evidencefs-raid`. The examples assume the binary is on the path. Supplying the members alone streams the logical SHA-256 without writing an image. Input order is arbitrary for MD and DDF. Use one array per invocation. Give partition images if more than one MD member occurs on a single disk.

```sh
evidencefs-raid r5-2.raw r5-0.raw r5-1.raw
evidencefs-raid --degraded --sha256 "$EXPECTED" --output derived.raw r6-4.raw r6-0.raw r6-2.raw
evidencefs-raid --degraded --output virtual.raw d0.raw d2.raw
evidencefs-raid --degraded --lv vgname/r6 --output logical.raw pv0.raw pv2.raw pv4.raw
```

Set `EXPECTED` to an independent 64-digit logical SHA-256. A digest of a physical member cannot verify the virtual disk. Output goes to a temporary file next to the destination. A read error, digest mismatch or existing destination prevents publication. Preserve stdout, stderr and the original manifests. Use the resulting RAW as input to allymacb, CAAREA, masstin or Faramir.

## Explicit controller geometry

Use `evidencefs-raid --controller geometry.json --degraded --sha256 "$EXPECTED" --output derived.raw` when the controller report establishes the geometry. Paths are relative to the manifest. Each array position is a zero-based physical role, starting with slot 0. Use a JSON null for an absent member. Offsets and lengths are in bytes. This example matches the RangeForge RAID 5 sample with the first disk absent.

```json
{
  "level": 5,
  "layout": 2,
  "chunk_bytes": 32768,
  "logical_bytes": 65011712,
  "slots": [
    null,
    {"file": "r5-1.raw", "offset_bytes": 1048576},
    {"file": "r5-2.raw", "offset_bytes": 1048576}
  ]
}
```

For RAID 5 and 6, Linux layouts 0, 1, 2 and 3 mean left asymmetric, right asymmetric, left symmetric and right symmetric respectively. Layouts 4 and 5 use leading or trailing parity. RAID 6 layout 8 uses DDF rotating zero restart. RAID 10 layout 258 uses adjacent mirror pairs. Use layout 0 for RAID 0, 1 and 4 and chunk size 0 for RAID 1. Check the controller's definition of a stripe before converting it to the per-member chunk size. Validation with Linux covers the specific layouts in the table. Maximum width is 64 slots.

## What reconstruction can establish

The default policy requires every member. Explicit reconstruction tolerates loss of all but one RAID 1 copy, up to one member per RAID 10 pair, any one RAID 4 or 5 member, or any two RAID 6 members. RAID 0 needs every member. An unreadable supplied member fails the read. The reader does not guess which side of a disagreeing mirror is correct. The standalone array reader checks available parity on the rows it reads. With all redundancy consumed, another silent error may go undetected. A matching independent logical digest is the strongest check used here.

For Rust clients use `Evidence::open_raid(&paths, &opts, Policy::Complete)` or choose `Policy::Reconstruct` explicitly. Import the policy from `evidencefs::volume::raid`. For lower-level access, `assemble_md`, `assemble_ddf` and `Geometry::controller` return an array with its missing slot list and a seekable reader. `VolumeGroup::assemble_with_policy` handles dm-raid. Regular LVM ingestion retains its complete-volume policy. Diagnostics EF320 through EF349 are listed in [the catalog](codes.md).

## Reproduce

Produce the separate exports with RangeForge's `storage-fixture raid`, `storage-fixture ddf` and `storage-fixture lvm`. Verify each physical manifest in RangeForge, then run the Linux comparison from the evidencefs checkout.

```sh
export EVIDENCEFS_MD_LAB=/path/to/md
export EVIDENCEFS_DDF_LAB=/path/to/ddf
export EVIDENCEFS_LVM_LAB=/path/to/lvm
cargo test --test raid_linux -- --ignored
cargo test --test lvm_linux -- --ignored
```

The tests compare every recoverable logical stream against Linux. They also cover invalid subsets, slot ordering, damaged DDF metadata and direct virtual mounts. The portable tests in `tests/raid.rs` run without external evidence.

Format references include the [Linux MD superblock](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/raid/md_p.h), [Linux RAID mapping and syndrome order](https://github.com/torvalds/linux/blob/v6.12/drivers/md/raid5.c), [SNIA DDF](https://www.snia.org/tech_activities/standards/curr_standards/ddf) and [mdadm DDF implementation](https://github.com/md-raid-utilities/mdadm/blob/main/super-ddf.c).
