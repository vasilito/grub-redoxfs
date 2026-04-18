# GRUB RedoxFS Module

Read-only filesystem module for [GRUB](https://www.gnu.org/software/grub/) that provides access to [RedoxFS](https://gitlab.redox-os.org/redox-os/redoxfs) volumes — the default filesystem used by [Redox OS](https://www.redox-os.org/) and Red Bear OS.

## Supported Operations

- Volume probe and mount (header ring scanning for latest generation)
- Directory listing via H-tree index
- File open and read (inline data, block-based, LZ4-compressed)
- Nested path traversal with symlink resolution (bounded to depth 8)
- UUID and mtime metadata
- Seahash integrity verification on every block
- Little-endian conversion for cross-platform correctness

## Scope

This module supports **unencrypted RedoxFS version 8** volumes only.

What it does:
- Read files and directories from a RedoxFS partition
- Follow symlinks, traverse nested paths
- Decompress LZ4-compressed file data blocks transparently

What it does not do:
- Write to the filesystem (GRUB is read-only by design)
- Decrypt encrypted volumes (rejected at mount)
- Handle any RedoxFS version other than 8

## Files

```
src/
  redoxfs.h    — On-disk struct definitions, constants, inline helpers
  redoxfs.c    — Module implementation (mount, tree lookup, dir, file I/O)
  seahash.c    — Seahash v4 hash algorithm (included into redoxfs.c)
tests/
  test_redoxfs.c    — Unit tests with fake disk backend (46 tests)
  validate_image.c  — Real-image validation tool (6 tests)
  Makefile          — Test build rules
```

## Building

### Standalone (for testing)

```bash
make test           # Build and run 46 unit tests
```

### Real-image validation

```bash
cd tests
cc -Wall -Wextra -std=c11 -g -I../src -o validate_image validate_image.c ../src/redoxfs.c
./validate_image <image_path> <partition_offset_sectors>
```

Example against a Red Bear OS build:
```bash
./validate_image /path/to/rbos/build/x86_64/redbear-full/harddrive.img 34816
```

### Inside GRUB

Copy the module files into a GRUB source tree:

```bash
cp src/redoxfs.c  grub-core/fs/redoxfs.c
cp src/redoxfs.h  include/grub/redoxfs.h
cp src/seahash.c  grub-core/fs/seahash.c
```

Register the module in `grub-core/Makefile.core.def`:
```makefile
module = {
  name = redoxfs;
  common = fs/redoxfs.c;
};
```

The module files in the GRUB tree need minor adaptations (include paths, `grub_memcpy`/`grub_memcmp`/`grub_memset` mappings). Verified compiling cleanly against GRUB 2.12 headers.

## Testing

The test suite uses a fake disk backend that simulates on-disk data structures in memory. It covers:

- Header validation (signature, version, hash, encryption detection)
- B-tree traversal (TreePtr resolution, TreeList descent)
- H-tree directory operations (hash-guided lookup, iteration, multi-bucket)
- File I/O (inline data, block-based reads, null records, compressed blocks)
- Path resolution (nested paths, `.`, `..`, symlink following, symlink depth)

Run with `make test`. All 46 tests should pass.

## On-Disk Format Notes

### DirList Layout

The `DirList` struct uses Rust's default `#[repr(Rust)]` layout, not `#[repr(C, packed)]`. The Rust compiler places the large `entry_bytes` field first, followed by `count` and `entry_bytes_len`. This matches the C struct definition:

```c
struct grub_redoxfs_dirlist {
    grub_uint8_t  entry_bytes[4092];    // offset 0
    grub_uint16_t count;                // offset 4092
    grub_uint16_t entry_bytes_len;      // offset 4094
} GRUB_PACKED;
```

If upstream RedoxFS changes the DirList to `#[repr(C, packed)]`, the field order in this module would need to be updated.

### Header Ring

RedoxFS maintains a ring of 256 header copies. Each transaction writes the header to slot `(generation % 256)`. This module scans all 256 slots on mount and selects the one with the highest valid generation, avoiding stale-header hash mismatches.

## License

GPLv3+ (required for GRUB modules). RedoxFS itself is MIT-licensed.
