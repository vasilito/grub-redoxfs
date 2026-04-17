#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include "../src/redoxfs.h"

grub_err_t grub_errno = GRUB_ERR_NONE;
char grub_errmsg[GRUB_MAX_ERRMSG];

#define FAKE_DISK_SIZE (1024 * 1024)

static grub_uint8_t fake_disk[FAKE_DISK_SIZE];

grub_err_t
grub_disk_read (void *disk, grub_disk_addr_t sector,
                grub_off_t offset, grub_size_t size, void *buf)
{
  grub_uint64_t byte_offset;

  (void) disk;
  byte_offset = sector * 512 + offset;
  if (byte_offset + size > FAKE_DISK_SIZE)
    {
      grub_errno = GRUB_ERR_OUT_OF_RANGE;
      return GRUB_ERR_OUT_OF_RANGE;
    }

  memcpy (buf, &fake_disk[byte_offset], size);
  grub_errno = GRUB_ERR_NONE;
  return GRUB_ERR_NONE;
}

static void
write_valid_header (void)
{
  struct grub_redoxfs_header *hdr;
  grub_uint64_t h;
  int i;

  memset (fake_disk, 0, sizeof (fake_disk));
  hdr = (struct grub_redoxfs_header *) fake_disk;
  memcpy (hdr->signature, REDOXFS_SIGNATURE "\0", 8);
  hdr->version = REDOXFS_VERSION;
  hdr->size = FAKE_DISK_SIZE / REDOXFS_BLOCK_SIZE;
  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));

  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
setup_blockptr (struct grub_redoxfs_blockptr *ptr,
                grub_uint64_t block_index,
                const void *block_data)
{
  ptr->addr = (block_index << 8);
  ptr->hash = grub_redoxfs_seahash (block_data, REDOXFS_BLOCK_SIZE);
}

static void
write_minimal_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3;
  struct grub_redoxfs_treelist *l2;
  struct grub_redoxfs_treelist *l1;
  struct grub_redoxfs_treelist *l0;
  struct grub_redoxfs_node *root;
  grub_uint8_t *blk;
  grub_uint64_t h;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE];
  memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE];
  memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE];
  memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE];
  memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE];
  memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root = (struct grub_redoxfs_node *) blk;
  root->mode = REDOXFS_MODE_DIR;
  root->links = 1;

  setup_blockptr (&l0->ptrs[1], 5, root);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static int tests_run;
static int tests_failed;

static void
report_result (const char *name, grub_err_t got, grub_err_t expected)
{
  tests_run++;
  if (got != expected)
    {
      tests_failed++;
      printf ("  [FAIL] %s (expected %d, got %d)\n", name, expected, got);
      return;
    }

  printf ("  [PASS] %s\n", name);
}

static void
test_invalid_signature (void)
{
  struct grub_redoxfs_header *hdr;
  grub_err_t err;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;
  memcpy (hdr->signature, "BadSig\0\0", 8);
  grub_errno = GRUB_ERR_NONE;

  err = grub_redoxfs_probe (fake_disk);
  report_result ("invalid signature probe", err, GRUB_ERR_BAD_FS);
}

static void
test_invalid_version (void)
{
  struct grub_redoxfs_header *hdr;
  grub_err_t err;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;
  hdr->version = 999;
  grub_errno = GRUB_ERR_NONE;

  err = grub_redoxfs_probe (fake_disk);
  report_result ("invalid version probe", err, GRUB_ERR_BAD_FS);
}

static void
test_bad_header_hash (void)
{
  struct grub_redoxfs_header *hdr;
  grub_err_t err;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;
  hdr->hash = 0xDEADBEEFCAFEBABEULL;
  grub_errno = GRUB_ERR_NONE;

  err = grub_redoxfs_probe (fake_disk);
  report_result ("bad header hash probe", err, GRUB_ERR_BAD_FS);
}

static void
test_out_of_range_read (void)
{
  char buf[512];
  grub_err_t err;

  grub_errno = GRUB_ERR_NONE;
  err = grub_disk_read (NULL, (FAKE_DISK_SIZE / 512) + 100, 0, sizeof (buf), buf);
  report_result ("out-of-range block read", err, GRUB_ERR_OUT_OF_RANGE);
}

static void
test_valid_header (void)
{
  grub_err_t err;

  write_valid_header ();
  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_probe (fake_disk);
  report_result ("valid header probe", err, GRUB_ERR_NONE);
}

static void
test_encrypted_volume (void)
{
  struct grub_redoxfs_header *hdr;
  grub_err_t err;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;
  memset (hdr->encrypted_hash, 0xAA, sizeof (hdr->encrypted_hash));
  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_probe (fake_disk);
  report_result ("encrypted volume rejected", err, GRUB_ERR_BAD_FS);
}

static void
test_seahash_test_vector (void)
{
  grub_uint8_t zeros[4072];
  grub_uint64_t h;

  memset (zeros, 0, sizeof (zeros));
  h = grub_redoxfs_seahash (zeros, 4072);
  report_result ("seahash test vector",
                 h == 0xe81ffcb86026ff96ULL ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                 GRUB_ERR_NONE);
}

static void
test_root_treeptr_resolves (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node node;
  grub_err_t err;

  write_minimal_tree ();
  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("root treeptr resolves", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &node);
  grub_redoxfs_unmount (data);
  report_result ("root treeptr resolves", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && (node.mode & REDOXFS_MODE_TYPE) != REDOXFS_MODE_DIR)
    {
      tests_failed++;
      printf ("  [FAIL] root node is not a directory\n");
    }
}

static void
test_null_treeptr (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node node;
  grub_err_t err;
  struct grub_redoxfs_treeptr null_ptr = { .id = 0 };

  write_minimal_tree ();
  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("null treeptr rejected", GRUB_ERR_NONE, GRUB_ERR_BAD_FS);
      return;
    }

  err = grub_redoxfs_read_node (data, &null_ptr, &node);
  grub_redoxfs_unmount (data);
  report_result ("null treeptr rejected", err, GRUB_ERR_BAD_FS);
}

static void
test_bad_tree_checksum (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node node;
  grub_err_t err;
  struct grub_redoxfs_treelist *l3;

  write_minimal_tree ();
  l3 = (struct grub_redoxfs_treelist *) &fake_disk[1 * REDOXFS_BLOCK_SIZE];
  l3->full_flags[0] = 0xFF;

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("bad tree checksum rejected", GRUB_ERR_NONE,
                     GRUB_ERR_BAD_FS);
      return;
    }

  err = grub_redoxfs_read_root (data, &node);
  grub_redoxfs_unmount (data);
  report_result ("bad tree checksum rejected", err, GRUB_ERR_BAD_FS);
}

/* H-tree directory test infrastructure */

struct test_dir_entry {
  grub_uint32_t tree_id;
  const char *name;
};

static void
write_depth0_dir_tree_with (int n_entries, const struct test_dir_entry *entries)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root;
  struct grub_redoxfs_dirlist *dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl = (struct grub_redoxfs_dirlist *) blk;
  dl->count = (grub_uint16_t) n_entries;
  pos = 0;
  for (i = 0; i < n_entries; i++)
    {
      grub_size_t namelen = strlen (entries[i].name);
      memcpy (&dl->entry_bytes[pos], &entries[i].tree_id, 4);
      dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
      memcpy (&dl->entry_bytes[pos + 5], entries[i].name, namelen);
      pos += (grub_uint16_t) (5 + namelen);
    }
  dl->entry_bytes_len = pos;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root = (struct grub_redoxfs_node *) blk;
  root->mode = REDOXFS_MODE_DIR;
  root->links = 1;

  level0 = (struct grub_redoxfs_blockptr *) root->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 6, dl);

  setup_blockptr (&l0->ptrs[1], 5, root);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
write_depth1_dir_tree_with (int n_entries, const struct test_dir_entry *entries)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root;
  struct grub_redoxfs_htreenode *htree_root;
  struct grub_redoxfs_dirlist *dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t max_hash = 0;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl = (struct grub_redoxfs_dirlist *) blk;
  dl->count = (grub_uint16_t) n_entries;
  pos = 0;
  for (i = 0; i < n_entries; i++)
    {
      grub_size_t namelen = strlen (entries[i].name);
      memcpy (&dl->entry_bytes[pos], &entries[i].tree_id, 4);
      dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
      memcpy (&dl->entry_bytes[pos + 5], entries[i].name, namelen);
      pos += (grub_uint16_t) (5 + namelen);
      {
        grub_uint32_t eh = grub_redoxfs_htree_hash (entries[i].name, namelen);
        if (eh > max_hash)
          max_hash = eh;
      }
    }
  dl->entry_bytes_len = pos;

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  htree_root = (struct grub_redoxfs_htreenode *) blk;
  htree_root->ptrs[0].htree_hash = max_hash;
  setup_blockptr (&htree_root->ptrs[0].ptr, 7, dl);

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root = (struct grub_redoxfs_node *) blk;
  root->mode = REDOXFS_MODE_DIR;
  root->links = 1;

  level0 = (struct grub_redoxfs_blockptr *) root->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF1ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 6, htree_root);

  setup_blockptr (&l0->ptrs[1], 5, root);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
write_file_node_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root;
  grub_uint8_t *blk;
  grub_uint64_t h;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root = (struct grub_redoxfs_node *) blk;
  root->mode = REDOXFS_MODE_FILE;
  root->links = 1;

  setup_blockptr (&l0->ptrs[1], 5, root);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

/* H-tree directory tests */

static void
write_inline_file_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *file_node;
  struct grub_redoxfs_dirlist *dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t file_id = 42;
  grub_size_t namelen;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  file_node = (struct grub_redoxfs_node *) blk;
  file_node->mode = REDOXFS_MODE_FILE;
  file_node->links = 1;
  file_node->size = 13;
  file_node->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (file_node->level_data, "Hello, World!", 13);

  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl = (struct grub_redoxfs_dirlist *) blk;
  dl->count = 1;
  namelen = strlen ("hello.txt");
  pos = 0;
  memcpy (&dl->entry_bytes[pos], &file_id, 4);
  dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
  memcpy (&dl->entry_bytes[pos + 5], "hello.txt", namelen);
  pos += (grub_uint16_t) (5 + namelen);
  dl->entry_bytes_len = pos;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 7, dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[file_id], 6, file_node);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
write_block_file_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *file_node;
  struct grub_redoxfs_dirlist *dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t file_id = 42;
  grub_size_t namelen;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  /* File data block at block 8, filled with 0xAB */
  blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  memset (blk, 0xAB, REDOXFS_BLOCK_SIZE);

  /* File node at block 6: record_level=0, one L0 pointer to block 8 */
  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  file_node = (struct grub_redoxfs_node *) blk;
  file_node->mode = REDOXFS_MODE_FILE;
  file_node->links = 1;
  file_node->size = 4096;
  file_node->record_level = 0;
  file_node->flags = 0;

  {
    struct grub_redoxfs_blockptr *flevel0;
    grub_uint8_t *data_blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE];

    flevel0 = (struct grub_redoxfs_blockptr *) file_node->level_data;
    setup_blockptr (&flevel0[0], 8, data_blk);
  }

  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl = (struct grub_redoxfs_dirlist *) blk;
  dl->count = 1;
  namelen = strlen ("data.bin");
  pos = 0;
  memcpy (&dl->entry_bytes[pos], &file_id, 4);
  dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
  memcpy (&dl->entry_bytes[pos + 5], "data.bin", namelen);
  pos += (grub_uint16_t) (5 + namelen);
  dl->entry_bytes_len = pos;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 7, dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[file_id], 6, file_node);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
test_inline_file_read_full (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node file_node;
  char buf[32];
  grub_ssize_t n;
  grub_err_t err;

  write_inline_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("inline file read full", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read full", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "hello.txt", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read full", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &file_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read full", err, GRUB_ERR_NONE);
      return;
    }

  memset (buf, 0, sizeof (buf));
  n = grub_redoxfs_read_file_data (data, &file_node, 0, buf, 13);
  grub_redoxfs_unmount (data);

  report_result ("inline file read full",
                  (n == 13 && memcmp (buf, "Hello, World!", 13) == 0)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_inline_file_read_partial (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node file_node;
  char buf[8];
  grub_ssize_t n;
  grub_err_t err;

  write_inline_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("inline file read partial", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read partial", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "hello.txt", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read partial", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &file_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read partial", err, GRUB_ERR_NONE);
      return;
    }

  memset (buf, 0, sizeof (buf));
  n = grub_redoxfs_read_file_data (data, &file_node, 7, buf, 6);
  grub_redoxfs_unmount (data);

  report_result ("inline file read partial",
                  (n == 6 && memcmp (buf, "World!", 6) == 0)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_empty_file_read (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node file_node;
  char buf[16];
  grub_ssize_t n;
  grub_err_t err;

  write_inline_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("empty file read", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("empty file read", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "hello.txt", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("empty file read", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &file_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("empty file read", err, GRUB_ERR_NONE);
      return;
    }

  file_node.size = 0;
  memset (buf, 0, sizeof (buf));
  n = grub_redoxfs_read_file_data (data, &file_node, 0, buf, 16);
  grub_redoxfs_unmount (data);

  report_result ("empty file read",
                  n == 0 ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_inline_file_read_past_end (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node file_node;
  char buf[32];
  grub_ssize_t n;
  grub_err_t err;

  write_inline_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("inline file read past end", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read past end", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "hello.txt", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read past end", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &file_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("inline file read past end", err, GRUB_ERR_NONE);
      return;
    }

  memset (buf, 0, sizeof (buf));
  n = grub_redoxfs_read_file_data (data, &file_node, 100, buf, 16);
  grub_redoxfs_unmount (data);

  report_result ("inline file read past end",
                  n == 0 ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_block_file_read (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node file_node;
  grub_uint8_t buf[4096];
  grub_uint8_t expected[4096];
  grub_ssize_t n;
  grub_err_t err;
  int ok;

  write_block_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("block file read", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("block file read", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "data.bin", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("block file read", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &file_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("block file read", err, GRUB_ERR_NONE);
      return;
    }

  memset (buf, 0, sizeof (buf));
  memset (expected, 0xAB, sizeof (expected));
  n = grub_redoxfs_read_file_data (data, &file_node, 0, buf, 4096);
  grub_redoxfs_unmount (data);

  ok = (n == 4096 && memcmp (buf, expected, 4096) == 0);
  report_result ("block file read",
                  ok ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_block_file_read_with_offset (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node file_node;
  grub_uint8_t buf[16];
  grub_uint8_t expected[16];
  grub_ssize_t n;
  grub_err_t err;
  int ok;

  write_block_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("block file read offset", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("block file read offset", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "data.bin", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("block file read offset", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &file_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("block file read offset", err, GRUB_ERR_NONE);
      return;
    }

  memset (buf, 0, sizeof (buf));
  memset (expected, 0xAB, sizeof (expected));
  n = grub_redoxfs_read_file_data (data, &file_node, 100, buf, 16);
  grub_redoxfs_unmount (data);

  ok = (n == 16 && memcmp (buf, expected, 16) == 0);
  report_result ("block file read offset",
                  ok ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_null_record_reads_zero (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node file_node;
  grub_uint8_t buf[4096];
  grub_uint8_t expected[4096];
  grub_ssize_t n;
  grub_err_t err;
  int ok;

  write_block_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("null record reads zero", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("null record reads zero", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "data.bin", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("null record reads zero", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &file_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("null record reads zero", err, GRUB_ERR_NONE);
      return;
    }

  file_node.size = 8192;

  memset (buf, 0xFF, sizeof (buf));
  memset (expected, 0, sizeof (expected));
  n = grub_redoxfs_read_file_data (data, &file_node, 4096, buf, 4096);
  grub_redoxfs_unmount (data);

  ok = (n == 4096 && memcmp (buf, expected, 4096) == 0);
  report_result ("null record reads zero",
                  ok ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_compressed_blockptr_rejected (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *file_node;
  struct grub_redoxfs_dirlist *dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t file_id = 42;
  grub_size_t namelen;
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node fnode;
  grub_uint8_t buf[64];
  grub_ssize_t n;
  grub_err_t err;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  file_node = (struct grub_redoxfs_node *) blk;
  file_node->mode = REDOXFS_MODE_FILE;
  file_node->links = 1;
  file_node->size = 64;
  file_node->record_level = 0;
  file_node->flags = 0;

  {
    struct grub_redoxfs_blockptr *flevel0;
    grub_uint8_t *data_blk;

    flevel0 = (struct grub_redoxfs_blockptr *) file_node->level_data;
    data_blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE];
    memset (data_blk, 0, REDOXFS_BLOCK_SIZE);

    setup_blockptr (&flevel0[0], 8, data_blk);
    flevel0[0].addr |= (1ULL << 4);
  }

  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl = (struct grub_redoxfs_dirlist *) blk;
  dl->count = 1;
  namelen = strlen ("comp.bin");
  pos = 0;
  memcpy (&dl->entry_bytes[pos], &file_id, 4);
  dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
  memcpy (&dl->entry_bytes[pos + 5], "comp.bin", namelen);
  pos += (grub_uint16_t) (5 + namelen);
  dl->entry_bytes_len = pos;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 7, dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[file_id], 6, file_node);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("compressed blockptr rejected", GRUB_ERR_BAD_FS, GRUB_ERR_BAD_FS);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("compressed blockptr rejected", err, GRUB_ERR_BAD_FS);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "comp.bin", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("compressed blockptr rejected", err, GRUB_ERR_BAD_FS);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &fnode);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("compressed blockptr rejected", err, GRUB_ERR_BAD_FS);
      return;
    }

  n = grub_redoxfs_read_file_data (data, &fnode, 0, buf, 64);
  grub_redoxfs_unmount (data);

  report_result ("compressed blockptr rejected",
                  n == -1 ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

/* Path traversal and symlink test infrastructure */

static void
write_uuid_in_header (const grub_uint8_t uuid[16])
{
  struct grub_redoxfs_header *hdr;
  grub_uint64_t h;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;
  memcpy (hdr->uuid, uuid, 16);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
write_mtime_tree (grub_uint64_t mtime, grub_uint32_t mtime_nsec)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root;
  grub_uint8_t *blk;
  grub_uint64_t h;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root = (struct grub_redoxfs_node *) blk;
  root->mode = REDOXFS_MODE_DIR;
  root->links = 1;
  root->mtime = mtime;
  root->mtime_nsec = mtime_nsec;

  setup_blockptr (&l0->ptrs[1], 5, root);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
write_symlink_tree (const char *target, grub_size_t target_len)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *link_node;
  struct grub_redoxfs_dirlist *dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t link_id = 50;
  grub_size_t namelen;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  link_node = (struct grub_redoxfs_node *) blk;
  link_node->mode = REDOXFS_MODE_SYMLINK;
  link_node->links = 1;
  link_node->size = target_len;
  link_node->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (link_node->level_data, target, target_len);

  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl = (struct grub_redoxfs_dirlist *) blk;
  dl->count = 1;
  namelen = strlen ("link");
  pos = 0;
  memcpy (&dl->entry_bytes[pos], &link_id, 4);
  dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
  memcpy (&dl->entry_bytes[pos + 5], "link", namelen);
  pos += (grub_uint16_t) (5 + namelen);
  dl->entry_bytes_len = pos;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 7, dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[link_id], 6, link_node);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

/* Path traversal and symlink tests */

static void
test_uuid_format (void)
{
  struct grub_redoxfs_data *data;
  grub_uint8_t test_uuid[16];
  char expected[37];
  grub_err_t err;

  {
    int i;
    for (i = 0; i < 16; i++)
      test_uuid[i] = (grub_uint8_t) (i * 0x11);
  }

  snprintf (expected, sizeof (expected),
            "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff);

  write_uuid_in_header (test_uuid);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("uuid format", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = GRUB_ERR_NONE;
  if (memcmp (data->header.uuid, test_uuid, 16) != 0)
    err = GRUB_ERR_BAD_FS;

  grub_redoxfs_unmount (data);
  report_result ("uuid format", err, GRUB_ERR_NONE);
}

static void
test_mtime_read (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;

  write_mtime_tree (1234567890ULL, 123456789);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("mtime read", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("mtime read", err, GRUB_ERR_NONE);
      return;
    }

  report_result ("mtime read",
                  root.mtime == 1234567890ULL ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
  grub_redoxfs_unmount (data);
}

struct dir_list_entry {
  char name[256];
  int is_dir;
};

struct dir_list_ctx {
  struct dir_list_entry entries[32];
  int count;
};

static int
dir_collect_hook (const char *name, grub_size_t namelen,
                  const struct grub_redoxfs_treeptr *ptr, void *hook_data)
{
  struct dir_list_ctx *ctx = (struct dir_list_ctx *) hook_data;
  (void) ptr;

  if (ctx->count < 32)
    {
      grub_size_t copy_len = namelen;
      if (copy_len >= sizeof (ctx->entries[0].name))
        copy_len = sizeof (ctx->entries[0].name) - 1;
      memcpy (ctx->entries[ctx->count].name, name, copy_len);
      ctx->entries[ctx->count].name[copy_len] = '\0';
      ctx->count++;
    }
  return 0;
}

static void
test_dir_listing (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;
  struct dir_list_ctx dctx;

  memset (&dctx, 0, sizeof (dctx));

  write_inline_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir listing", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir listing", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_iterate (data, &root, dir_collect_hook, &dctx);
  grub_redoxfs_unmount (data);

  report_result ("dir listing", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && dctx.count != 1)
    {
      tests_failed++;
      printf ("  [FAIL] expected 1 entry, got %d\n", dctx.count);
    }
  if (err == GRUB_ERR_NONE && dctx.count >= 1
      && strcmp (dctx.entries[0].name, "hello.txt") != 0)
    {
      tests_failed++;
      printf ("  [FAIL] expected name 'hello.txt', got '%s'\n", dctx.entries[0].name);
    }
}

static void
test_symlink_inline_read (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  struct grub_redoxfs_node link_node;
  char buf[64];
  grub_ssize_t n;
  grub_err_t err;

  write_symlink_tree ("/usr/bin/program", 16);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("symlink inline read", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("symlink inline read", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "link", &result);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("symlink inline read", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_node (data, &result, &link_node);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("symlink inline read", err, GRUB_ERR_NONE);
      return;
    }

  if ((link_node.mode & REDOXFS_MODE_TYPE) != REDOXFS_MODE_SYMLINK)
    {
      grub_redoxfs_unmount (data);
      report_result ("symlink inline read", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  memset (buf, 0, sizeof (buf));
  n = grub_redoxfs_read_file_data (data, &link_node, 0, buf, 16);
  grub_redoxfs_unmount (data);

  report_result ("symlink inline read",
                  (n == 16 && memcmp (buf, "/usr/bin/program", 16) == 0)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
write_nested_dir_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *subdir_node, *file_node;
  struct grub_redoxfs_dirlist *root_dl, *sub_dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t subdir_id = 10;
  grub_uint32_t file_id = 11;
  grub_size_t namelen;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  /* Block 5: root dir containing "subdir" entry */
  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  /* Block 6: subdir node containing "kernel" entry */
  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  subdir_node = (struct grub_redoxfs_node *) blk;
  subdir_node->mode = REDOXFS_MODE_DIR;
  subdir_node->links = 1;

  /* Block 7: file node with inline data */
  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  file_node = (struct grub_redoxfs_node *) blk;
  file_node->mode = REDOXFS_MODE_FILE;
  file_node->links = 1;
  file_node->size = 5;
  file_node->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (file_node->level_data, "hello", 5);

  /* Block 8: root dirlist with "subdir" -> id=10 */
  blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dl = (struct grub_redoxfs_dirlist *) blk;
  root_dl->count = 1;
  namelen = strlen ("subdir");
  pos = 0;
  memcpy (&root_dl->entry_bytes[pos], &subdir_id, 4);
  root_dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
  memcpy (&root_dl->entry_bytes[pos + 5], "subdir", namelen);
  pos += (grub_uint16_t) (5 + namelen);
  root_dl->entry_bytes_len = pos;

  /* Block 9: subdir dirlist with "kernel" -> id=11 */
  blk = &fake_disk[9 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  sub_dl = (struct grub_redoxfs_dirlist *) blk;
  sub_dl->count = 1;
  namelen = strlen ("kernel");
  pos = 0;
  memcpy (&sub_dl->entry_bytes[pos], &file_id, 4);
  sub_dl->entry_bytes[pos + 4] = (grub_uint8_t) namelen;
  memcpy (&sub_dl->entry_bytes[pos + 5], "kernel", namelen);
  pos += (grub_uint16_t) (5 + namelen);
  sub_dl->entry_bytes_len = pos;

  /* Root dir: depth-0 DirList pointing to block 8 */
  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 8, root_dl);

  /* Subdir: depth-0 DirList pointing to block 9 */
  level0 = (struct grub_redoxfs_blockptr *) subdir_node->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 9, sub_dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[subdir_id], 6, subdir_node);
  setup_blockptr (&l0->ptrs[file_id], 7, file_node);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
test_nested_path_lookup (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_nested_dir_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("nested path lookup", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/subdir/kernel", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("nested path lookup",
                  (err == GRUB_ERR_NONE
                   && (result.mode & REDOXFS_MODE_TYPE) == REDOXFS_MODE_FILE
                   && result.size == 5)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_nested_path_not_found (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_nested_dir_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("nested path not found", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/subdir/nonexistent", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("nested path not found",
                  err == GRUB_ERR_FILE_NOT_FOUND ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_nested_path_intermediate_not_dir (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_nested_dir_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("intermediate not dir", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/subdir/kernel/foo", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("intermediate not dir",
                  err == GRUB_ERR_BAD_FS ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
write_symlink_to_file_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *file_node, *link_node;
  struct grub_redoxfs_dirlist *dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t file_id = 10;
  grub_uint32_t link_id = 11;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  file_node = (struct grub_redoxfs_node *) blk;
  file_node->mode = REDOXFS_MODE_FILE;
  file_node->links = 1;
  file_node->size = 4;
  file_node->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (file_node->level_data, "data", 4);

  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  link_node = (struct grub_redoxfs_node *) blk;
  link_node->mode = REDOXFS_MODE_SYMLINK;
  link_node->links = 1;
  link_node->size = 5;
  link_node->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (link_node->level_data, "real", 5);

  blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl = (struct grub_redoxfs_dirlist *) blk;
  dl->count = 2;

  pos = 0;
  memcpy (&dl->entry_bytes[pos], &file_id, 4);
  dl->entry_bytes[pos + 4] = (grub_uint8_t) strlen ("real");
  memcpy (&dl->entry_bytes[pos + 5], "real", strlen ("real"));
  pos += (grub_uint16_t) (5 + strlen ("real"));

  memcpy (&dl->entry_bytes[pos], &link_id, 4);
  dl->entry_bytes[pos + 4] = (grub_uint8_t) strlen ("alias");
  memcpy (&dl->entry_bytes[pos + 5], "alias", strlen ("alias"));
  pos += (grub_uint16_t) (5 + strlen ("alias"));
  dl->entry_bytes_len = pos;

  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 8, dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[file_id], 6, file_node);
  setup_blockptr (&l0->ptrs[link_id], 7, link_node);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
test_symlink_follow_resolution (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_symlink_to_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("symlink follow resolution", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/alias", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("symlink follow resolution",
                  (err == GRUB_ERR_NONE
                   && (result.mode & REDOXFS_MODE_TYPE) == REDOXFS_MODE_FILE
                   && result.size == 4)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_symlink_no_follow (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_symlink_to_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("symlink no follow", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/alias", 0, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("symlink no follow",
                  (err == GRUB_ERR_NONE
                   && (result.mode & REDOXFS_MODE_TYPE) == REDOXFS_MODE_SYMLINK)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_path_lookup_root (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_inline_file_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("path lookup root", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("path lookup root",
                  (err == GRUB_ERR_NONE
                   && (result.mode & REDOXFS_MODE_TYPE) == REDOXFS_MODE_DIR)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
write_symlink_with_trailing_path (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *subdir_node, *file_node, *link_node;
  struct grub_redoxfs_dirlist *root_dl, *sub_dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t subdir_id = 10;
  grub_uint32_t file_id = 11;
  grub_uint32_t link_id = 12;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  /* root dir at block 5 */
  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  /* subdir at block 6 */
  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  subdir_node = (struct grub_redoxfs_node *) blk;
  subdir_node->mode = REDOXFS_MODE_DIR;
  subdir_node->links = 1;

  /* file at block 7 */
  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  file_node = (struct grub_redoxfs_node *) blk;
  file_node->mode = REDOXFS_MODE_FILE;
  file_node->links = 1;
  file_node->size = 7;
  file_node->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (file_node->level_data, "success", 7);

  /* link -> /subdir (absolute) at block 8 */
  blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  link_node = (struct grub_redoxfs_node *) blk;
  link_node->mode = REDOXFS_MODE_SYMLINK;
  link_node->links = 1;
  link_node->size = 7;
  link_node->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (link_node->level_data, "/subdir", 7);

  /* root dirlist: "subdir"(10), "link"(12) at block 9 */
  blk = &fake_disk[9 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dl = (struct grub_redoxfs_dirlist *) blk;
  root_dl->count = 2;
  pos = 0;
  {
    const char *n1 = "subdir";
    grub_size_t n1l = strlen (n1);
    memcpy (&root_dl->entry_bytes[pos], &subdir_id, 4);
    root_dl->entry_bytes[pos + 4] = (grub_uint8_t) n1l;
    memcpy (&root_dl->entry_bytes[pos + 5], n1, n1l);
    pos += (grub_uint16_t) (5 + n1l);
  }
  {
    const char *n2 = "link";
    grub_size_t n2l = strlen (n2);
    memcpy (&root_dl->entry_bytes[pos], &link_id, 4);
    root_dl->entry_bytes[pos + 4] = (grub_uint8_t) n2l;
    memcpy (&root_dl->entry_bytes[pos + 5], n2, n2l);
    pos += (grub_uint16_t) (5 + n2l);
  }
  root_dl->entry_bytes_len = pos;

  /* subdir dirlist: "file"(11) at block 10 */
  blk = &fake_disk[10 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  sub_dl = (struct grub_redoxfs_dirlist *) blk;
  sub_dl->count = 1;
  pos = 0;
  {
    const char *n = "file";
    grub_size_t nl = strlen (n);
    memcpy (&sub_dl->entry_bytes[pos], &file_id, 4);
    sub_dl->entry_bytes[pos + 4] = (grub_uint8_t) nl;
    memcpy (&sub_dl->entry_bytes[pos + 5], n, nl);
    pos += (grub_uint16_t) (5 + nl);
  }
  sub_dl->entry_bytes_len = pos;

  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 9, root_dl);

  level0 = (struct grub_redoxfs_blockptr *) subdir_node->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 10, sub_dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[subdir_id], 6, subdir_node);
  setup_blockptr (&l0->ptrs[file_id], 7, file_node);
  setup_blockptr (&l0->ptrs[link_id], 8, link_node);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
test_symlink_with_trailing_path (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_symlink_with_trailing_path ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("symlink with trailing path", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/link/file", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("symlink with trailing path",
                  (err == GRUB_ERR_NONE
                   && (result.mode & REDOXFS_MODE_TYPE) == REDOXFS_MODE_FILE
                   && result.size == 7)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
write_relative_symlink_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root_dir, *a_dir, *b_dir, *readme, *link;
  struct grub_redoxfs_dirlist *root_dl, *a_dl, *b_dl;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  grub_uint16_t pos;
  grub_uint32_t a_id = 10;
  grub_uint32_t b_id = 11;
  grub_uint32_t readme_id = 12;
  grub_uint32_t link_id = 13;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dir = (struct grub_redoxfs_node *) blk;
  root_dir->mode = REDOXFS_MODE_DIR;
  root_dir->links = 1;

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  a_dir = (struct grub_redoxfs_node *) blk;
  a_dir->mode = REDOXFS_MODE_DIR;
  a_dir->links = 1;

  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  b_dir = (struct grub_redoxfs_node *) blk;
  b_dir->mode = REDOXFS_MODE_DIR;
  b_dir->links = 1;

  blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  readme = (struct grub_redoxfs_node *) blk;
  readme->mode = REDOXFS_MODE_FILE;
  readme->links = 1;
  readme->size = 2;
  readme->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (readme->level_data, "ok", 2);

  blk = &fake_disk[9 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  link = (struct grub_redoxfs_node *) blk;
  link->mode = REDOXFS_MODE_SYMLINK;
  link->links = 1;
  link->size = 11;
  link->flags = REDOXFS_FLAG_INLINE_DATA;
  memcpy (link->level_data, "../b/readme", 11);

  blk = &fake_disk[10 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root_dl = (struct grub_redoxfs_dirlist *) blk;
  root_dl->count = 2;
  pos = 0;
  {
    const char *n1 = "a";
    memcpy (&root_dl->entry_bytes[pos], &a_id, 4);
    root_dl->entry_bytes[pos + 4] = 1;
    memcpy (&root_dl->entry_bytes[pos + 5], n1, 1);
    pos += 6;
  }
  {
    const char *n2 = "b";
    memcpy (&root_dl->entry_bytes[pos], &b_id, 4);
    root_dl->entry_bytes[pos + 4] = 1;
    memcpy (&root_dl->entry_bytes[pos + 5], n2, 1);
    pos += 6;
  }
  root_dl->entry_bytes_len = pos;

  blk = &fake_disk[11 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  a_dl = (struct grub_redoxfs_dirlist *) blk;
  a_dl->count = 1;
  pos = 0;
  {
    const char *n = "link";
    grub_size_t nl = strlen (n);
    memcpy (&a_dl->entry_bytes[pos], &link_id, 4);
    a_dl->entry_bytes[pos + 4] = (grub_uint8_t) nl;
    memcpy (&a_dl->entry_bytes[pos + 5], n, nl);
    pos += (grub_uint16_t) (5 + nl);
  }
  a_dl->entry_bytes_len = pos;

  blk = &fake_disk[12 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  b_dl = (struct grub_redoxfs_dirlist *) blk;
  b_dl->count = 1;
  pos = 0;
  {
    const char *n = "readme";
    grub_size_t nl = strlen (n);
    memcpy (&b_dl->entry_bytes[pos], &readme_id, 4);
    b_dl->entry_bytes[pos + 4] = (grub_uint8_t) nl;
    memcpy (&b_dl->entry_bytes[pos + 5], n, nl);
    pos += (grub_uint16_t) (5 + nl);
  }
  b_dl->entry_bytes_len = pos;

  level0 = (struct grub_redoxfs_blockptr *) root_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 10, root_dl);

  level0 = (struct grub_redoxfs_blockptr *) a_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 11, a_dl);

  level0 = (struct grub_redoxfs_blockptr *) b_dir->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF0ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 12, b_dl);

  setup_blockptr (&l0->ptrs[1], 5, root_dir);
  setup_blockptr (&l0->ptrs[a_id], 6, a_dir);
  setup_blockptr (&l0->ptrs[b_id], 7, b_dir);
  setup_blockptr (&l0->ptrs[readme_id], 8, readme);
  setup_blockptr (&l0->ptrs[link_id], 9, link);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
test_relative_symlink_dotdot (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  write_relative_symlink_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("relative symlink ..", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/a/link", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report_result ("relative symlink ..",
                  (err == GRUB_ERR_NONE
                   && (result.mode & REDOXFS_MODE_TYPE) == REDOXFS_MODE_FILE
                   && result.size == 2)
                    ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                  GRUB_ERR_NONE);
}

static void
test_htree_hash_basic (void)
{
  grub_uint32_t h;
  h = grub_redoxfs_htree_hash ("test", 4);
  grub_errno = GRUB_ERR_NONE;
  report_result ("htree hash basic",
                 (h != 0 && h != 0xFFFFFFFFU) ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                 GRUB_ERR_NONE);
}

static void
test_htree_hash_deterministic (void)
{
  grub_uint32_t h1, h2;
  h1 = grub_redoxfs_htree_hash ("hello", 5);
  h2 = grub_redoxfs_htree_hash ("hello", 5);
  grub_errno = GRUB_ERR_NONE;
  report_result ("htree hash deterministic",
                 h1 == h2 ? GRUB_ERR_NONE : GRUB_ERR_BAD_FS,
                 GRUB_ERR_NONE);
}

static void
test_dir_get_info_depth0 (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  int depth;
  struct grub_redoxfs_blockptr root_ptr;
  grub_err_t err;

  write_depth0_dir_tree_with (0, NULL);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir get info depth0", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir get info depth0", err, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_dir_get_info (&root, &depth, &root_ptr);
  grub_redoxfs_unmount (data);
  report_result ("dir get info depth0", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && depth != 0)
    {
      tests_failed++;
      printf ("  [FAIL] expected depth=0, got depth=%d\n", depth);
    }
}

static void
test_dir_get_info_not_dir (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  int depth;
  struct grub_redoxfs_blockptr root_ptr;
  grub_err_t err;

  write_file_node_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir get info not dir", GRUB_ERR_BAD_FS, GRUB_ERR_BAD_FS);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir get info not dir", err, GRUB_ERR_BAD_FS);
      return;
    }

  err = grub_redoxfs_dir_get_info (&root, &depth, &root_ptr);
  grub_redoxfs_unmount (data);
  report_result ("dir get info not dir", err, GRUB_ERR_BAD_FS);
}

static void
test_dir_lookup_depth0_found (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  grub_err_t err;
  struct test_dir_entry entries[] = {
    {42, "hello"},
    {43, "world"},
  };

  write_depth0_dir_tree_with (2, entries);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir lookup depth0 found", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir lookup depth0 found", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "hello", &result);
  grub_redoxfs_unmount (data);
  report_result ("dir lookup depth0 found", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && result.id != 42)
    {
      tests_failed++;
      printf ("  [FAIL] expected id=42, got id=%u\n", result.id);
    }
}

static void
test_dir_lookup_depth0_not_found (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  grub_err_t err;
  struct test_dir_entry entries[] = {
    {42, "hello"},
  };

  write_depth0_dir_tree_with (1, entries);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir lookup depth0 not found", GRUB_ERR_BAD_FS,
                      GRUB_ERR_FILE_NOT_FOUND);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir lookup depth0 not found", err,
                      GRUB_ERR_FILE_NOT_FOUND);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "missing", &result);
  grub_redoxfs_unmount (data);
  report_result ("dir lookup depth0 not found", err, GRUB_ERR_FILE_NOT_FOUND);
}

static void
test_dir_lookup_empty_dir (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  grub_err_t err;

  write_minimal_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir lookup empty", GRUB_ERR_BAD_FS,
                      GRUB_ERR_FILE_NOT_FOUND);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir lookup empty", err, GRUB_ERR_FILE_NOT_FOUND);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "anything", &result);
  grub_redoxfs_unmount (data);
  report_result ("dir lookup empty", err, GRUB_ERR_FILE_NOT_FOUND);
}

struct iter_count_data {
  int count;
};

static int
iter_count_hook (const char *name, grub_size_t namelen,
                 const struct grub_redoxfs_treeptr *ptr, void *hook_data)
{
  struct iter_count_data *icd = (struct iter_count_data *) hook_data;
  (void) name;
  (void) namelen;
  (void) ptr;
  icd->count++;
  return 0;
}

static void
test_dir_iterate_depth0 (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;
  struct test_dir_entry entries[] = {
    {10, "foo"},
    {20, "bar"},
    {30, "baz"},
  };
  struct iter_count_data icd = {0};

  write_depth0_dir_tree_with (3, entries);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir iterate depth0", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir iterate depth0", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_iterate (data, &root, iter_count_hook, &icd);
  grub_redoxfs_unmount (data);
  report_result ("dir iterate depth0", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && icd.count != 3)
    {
      tests_failed++;
      printf ("  [FAIL] expected 3 entries, got %d\n", icd.count);
    }
}

static void
test_dir_iterate_empty (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;
  struct iter_count_data icd = {0};

  write_minimal_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir iterate empty", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir iterate empty", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_iterate (data, &root, iter_count_hook, &icd);
  grub_redoxfs_unmount (data);
  report_result ("dir iterate empty", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && icd.count != 0)
    {
      tests_failed++;
      printf ("  [FAIL] expected 0 entries, got %d\n", icd.count);
    }
}

static void
test_dir_lookup_depth1 (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  grub_err_t err;
  struct test_dir_entry entries[] = {
    {100, "alpha"},
    {200, "bravo"},
  };

  write_depth1_dir_tree_with (2, entries);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir lookup depth1", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir lookup depth1", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "bravo", &result);
  grub_redoxfs_unmount (data);
  report_result ("dir lookup depth1", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && result.id != 200)
    {
      tests_failed++;
      printf ("  [FAIL] expected id=200, got id=%u\n", result.id);
    }
}

static void
test_dir_iterate_depth1 (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;
  struct test_dir_entry entries[] = {
    {100, "alpha"},
    {200, "bravo"},
    {300, "charlie"},
  };
  struct iter_count_data icd = {0};

  write_depth1_dir_tree_with (3, entries);

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir iterate depth1", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir iterate depth1", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_iterate (data, &root, iter_count_hook, &icd);
  grub_redoxfs_unmount (data);
  report_result ("dir iterate depth1", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && icd.count != 3)
    {
      tests_failed++;
      printf ("  [FAIL] expected 3 entries, got %d\n", icd.count);
    }
}

static void
test_dir_get_info_empty_dir (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  int depth;
  struct grub_redoxfs_blockptr root_ptr;
  grub_err_t err;

  write_minimal_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir get info empty", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir get info empty", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_get_info (&root, &depth, &root_ptr);
  grub_redoxfs_unmount (data);
  report_result ("dir get info empty", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && depth != -1)
    {
      tests_failed++;
      printf ("  [FAIL] expected depth=-1 for empty dir, got depth=%d\n", depth);
    }
}

static void
write_depth1_multi_bucket_tree (void)
{
  struct grub_redoxfs_header *hdr;
  struct grub_redoxfs_treelist *l3, *l2, *l1, *l0;
  struct grub_redoxfs_node *root;
  struct grub_redoxfs_htreenode *htree_root;
  struct grub_redoxfs_dirlist *dl1, *dl2;
  struct grub_redoxfs_blockptr *level0;
  grub_uint8_t *blk;
  grub_uint64_t h;
  int i;

  write_valid_header ();
  hdr = (struct grub_redoxfs_header *) fake_disk;

  blk = &fake_disk[1 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l3 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[2 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l2 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[3 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l1 = (struct grub_redoxfs_treelist *) blk;
  blk = &fake_disk[4 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  l0 = (struct grub_redoxfs_treelist *) blk;

  /* DirList at block 7 with "alpha" (id=10) */
  blk = &fake_disk[7 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl1 = (struct grub_redoxfs_dirlist *) blk;
  {
    grub_uint32_t id = 10;
    dl1->count = 1;
    memcpy (&dl1->entry_bytes[0], &id, 4);
    dl1->entry_bytes[4] = 5;
    memcpy (&dl1->entry_bytes[5], "alpha", 5);
    dl1->entry_bytes_len = 10;
  }

  /* DirList at block 8 with "bravo" (id=20) */
  blk = &fake_disk[8 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  dl2 = (struct grub_redoxfs_dirlist *) blk;
  {
    grub_uint32_t id = 20;
    dl2->count = 1;
    memcpy (&dl2->entry_bytes[0], &id, 4);
    dl2->entry_bytes[4] = 5;
    memcpy (&dl2->entry_bytes[5], "bravo", 5);
    dl2->entry_bytes_len = 10;
  }

  /* HTreeNode root at block 6 with two sorted entries */
  grub_uint32_t hash_alpha = grub_redoxfs_htree_hash ("alpha", 5);
  grub_uint32_t hash_bravo = grub_redoxfs_htree_hash ("bravo", 5);
  grub_uint32_t lo_hash, hi_hash;
  struct grub_redoxfs_dirlist *lo_dl, *hi_dl;

  if (hash_alpha < hash_bravo)
    {
      lo_hash = hash_alpha; lo_dl = dl1;
      hi_hash = hash_bravo; hi_dl = dl2;
    }
  else
    {
      lo_hash = hash_bravo; lo_dl = dl2;
      hi_hash = hash_alpha; hi_dl = dl1;
    }

  blk = &fake_disk[6 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  htree_root = (struct grub_redoxfs_htreenode *) blk;
  htree_root->ptrs[0].htree_hash = lo_hash;
  setup_blockptr (&htree_root->ptrs[0].ptr, lo_dl == dl1 ? 7 : 8, lo_dl);
  htree_root->ptrs[1].htree_hash = hi_hash;
  setup_blockptr (&htree_root->ptrs[1].ptr, hi_dl == dl1 ? 7 : 8, hi_dl);

  /* Root directory at block 5 with depth=1 */
  blk = &fake_disk[5 * REDOXFS_BLOCK_SIZE]; memset (blk, 0, REDOXFS_BLOCK_SIZE);
  root = (struct grub_redoxfs_node *) blk;
  root->mode = REDOXFS_MODE_DIR;
  root->links = 1;

  level0 = (struct grub_redoxfs_blockptr *) root->level_data;
  level0[0].addr = 0xFFFFFFFFFFFFFFF1ULL;
  level0[0].hash = 0xFFFFFFFFFFFFFFFFULL;
  setup_blockptr (&level0[1], 6, htree_root);

  setup_blockptr (&l0->ptrs[1], 5, root);
  setup_blockptr (&l1->ptrs[0], 4, l0);
  setup_blockptr (&l2->ptrs[0], 3, l1);
  setup_blockptr (&l3->ptrs[0], 2, l2);
  setup_blockptr (&hdr->tree, 1, l3);

  hdr->hash = grub_redoxfs_seahash (
    hdr, offsetof (struct grub_redoxfs_header, encrypted_hash));
  h = hdr->hash;
  for (i = 0; i < 8; i++)
    hdr->encrypted_hash[i] = (grub_uint8_t) (h >> (8 * i));
}

static void
test_dir_lookup_depth1_multi_bucket (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  grub_err_t err;

  write_depth1_multi_bucket_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir lookup multi bucket alpha", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir lookup multi bucket alpha", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "alpha", &result);
  grub_redoxfs_unmount (data);
  report_result ("dir lookup multi bucket alpha", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && result.id != 10)
    {
      tests_failed++;
      printf ("  [FAIL] expected id=10, got id=%u\n", result.id);
    }
}

static void
test_dir_lookup_depth1_multi_bucket_second (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  grub_err_t err;

  write_depth1_multi_bucket_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir lookup multi bucket bravo", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir lookup multi bucket bravo", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "bravo", &result);
  grub_redoxfs_unmount (data);
  report_result ("dir lookup multi bucket bravo", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && result.id != 20)
    {
      tests_failed++;
      printf ("  [FAIL] expected id=20, got id=%u\n", result.id);
    }
}

static void
test_dir_lookup_depth1_multi_bucket_not_found (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct grub_redoxfs_treeptr result;
  grub_err_t err;

  write_depth1_multi_bucket_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir lookup multi not found", GRUB_ERR_BAD_FS,
                      GRUB_ERR_FILE_NOT_FOUND);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir lookup multi not found", err, GRUB_ERR_FILE_NOT_FOUND);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_lookup (data, &root, "missing", &result);
  grub_redoxfs_unmount (data);
  report_result ("dir lookup multi not found", err, GRUB_ERR_FILE_NOT_FOUND);
}

static void
test_dir_iterate_depth1_multi_bucket (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;
  struct iter_count_data icd = {0};

  write_depth1_multi_bucket_tree ();

  data = grub_redoxfs_mount (fake_disk);
  if (!data)
    {
      report_result ("dir iterate multi bucket", GRUB_ERR_BAD_FS, GRUB_ERR_NONE);
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report_result ("dir iterate multi bucket", err, GRUB_ERR_NONE);
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_iterate (data, &root, iter_count_hook, &icd);
  grub_redoxfs_unmount (data);
  report_result ("dir iterate multi bucket", err, GRUB_ERR_NONE);
  if (err == GRUB_ERR_NONE && icd.count != 2)
    {
      tests_failed++;
      printf ("  [FAIL] expected 2 entries, got %d\n", icd.count);
    }
}

int
main (void)
{
  printf ("RedoxFS module tests\n");

  test_seahash_test_vector ();
  test_out_of_range_read ();
  test_valid_header ();
  test_invalid_signature ();
  test_invalid_version ();
  test_bad_header_hash ();
  test_encrypted_volume ();
  test_root_treeptr_resolves ();
  test_null_treeptr ();
  test_bad_tree_checksum ();

  test_htree_hash_basic ();
  test_htree_hash_deterministic ();
  test_dir_get_info_depth0 ();
  test_dir_get_info_not_dir ();
  test_dir_lookup_depth0_found ();
  test_dir_lookup_depth0_not_found ();
  test_dir_lookup_empty_dir ();
  test_dir_iterate_depth0 ();
  test_dir_iterate_empty ();
  test_dir_lookup_depth1 ();
  test_dir_iterate_depth1 ();
  test_dir_get_info_empty_dir ();
  test_dir_lookup_depth1_multi_bucket ();
  test_dir_lookup_depth1_multi_bucket_second ();
  test_dir_lookup_depth1_multi_bucket_not_found ();
  test_dir_iterate_depth1_multi_bucket ();

  test_inline_file_read_full ();
  test_inline_file_read_partial ();
  test_empty_file_read ();
  test_inline_file_read_past_end ();
  test_block_file_read ();
  test_block_file_read_with_offset ();
  test_null_record_reads_zero ();
  test_compressed_blockptr_rejected ();

  test_uuid_format ();
  test_mtime_read ();
  test_dir_listing ();
  test_symlink_inline_read ();

  test_nested_path_lookup ();
  test_nested_path_not_found ();
  test_nested_path_intermediate_not_dir ();
  test_symlink_follow_resolution ();
  test_symlink_no_follow ();
  test_path_lookup_root ();
  test_symlink_with_trailing_path ();
  test_relative_symlink_dotdot ();

  printf ("\nSummary: %d run, %d failed\n", tests_run, tests_failed);
  if (tests_failed != 0)
    return EXIT_FAILURE;

  printf ("All tests passed!\n");
  return EXIT_SUCCESS;
}
