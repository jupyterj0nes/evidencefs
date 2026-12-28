# Local change to ext4-view 1.0.0

This directory contains the Rust sources and licenses from the 1.0.0 package on crates.io. The local change is confined to `src/iters/file_blocks/extents_blocks.rs`.

An ext4 extent with ee_len above 32768 represents that many blocks minus 32768, all unwritten. The file iterator yields holes for them. A length of exactly 32768 remains initialized. See [the Linux extent descriptor](https://docs.kernel.org/filesystems/ext4/ifork.html) and the regression in `tests/ext_unwritten.rs` in evidencefs.

Keep this change until the upstream reader passes that regression. A crates.io publication needs a released dependency with the fix, since registry packages cannot depend solely on a local path.
