/*
 * validate_image.c — Real RedoxFS image validation tool
 *
 * Tests the GRUB RedoxFS module against actual disk images.
 * Partition 3 of harddrive.img is expected to be RedoxFS v8.
 *
 * Build: cc -Wall -Wextra -std=c11 -I../src -o validate_image \
 *         validate_image.c ../src/redoxfs.c
 * Usage: ./validate_image <image> <partition_sector_offset>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../src/redoxfs.h"

grub_err_t grub_errno = GRUB_ERR_NONE;
char grub_errmsg[GRUB_MAX_ERRMSG];

static FILE *g_img;
static grub_uint64_t g_part_offset;

grub_err_t
grub_disk_read (void *disk, grub_disk_addr_t sector,
		grub_off_t offset, grub_size_t size, void *buf)
{
  grub_uint64_t byte_offset;

  (void) disk;
  byte_offset = (g_part_offset + sector) * 512 + offset;

  if (fseek (g_img, (long) byte_offset, SEEK_SET) != 0)
    {
      grub_errno = GRUB_ERR_READ_ERROR;
      return GRUB_ERR_READ_ERROR;
    }

  if (fread (buf, 1, size, g_img) != size)
    {
      grub_errno = GRUB_ERR_READ_ERROR;
      return GRUB_ERR_READ_ERROR;
    }

  grub_errno = GRUB_ERR_NONE;
  return GRUB_ERR_NONE;
}

static int tests_run;
static int tests_failed;

static void
report (const char *name, int pass, const char *detail)
{
  tests_run++;
  if (pass)
    printf ("  [PASS] %s\n", name);
  else
    {
      tests_failed++;
      printf ("  [FAIL] %s%s%s\n", name,
	      detail ? ": " : "", detail ? detail : "");
    }
}

static void
test_probe (void)
{
  struct grub_redoxfs_data *data;
  grub_err_t err;
  struct grub_redoxfs_treelist tl;
  struct grub_redoxfs_blockptr saved;
  grub_err_t tree_err;

  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_probe ((void *) 1);
  report ("probe valid image", err == GRUB_ERR_NONE,
	  err != GRUB_ERR_NONE ? "probe failed" : NULL);

  /* Debug: manually trace tree descent */
  data = grub_redoxfs_mount ((void *) 1);
  if (!data)
    {
      printf ("  (debug: mount failed, skipping tree trace)\n");
      return;
    }

  printf ("  header.tree: addr=0x%016llx hash=0x%016llx\n",
	  (unsigned long long) data->header.tree.addr,
	  (unsigned long long) data->header.tree.hash);

  grub_errno = GRUB_ERR_NONE;
  tree_err = grub_redoxfs_read_block (data, &data->header.tree, &tl);
  printf ("  L0 read_block: err=%d\n", tree_err);

  if (tree_err == GRUB_ERR_NONE)
    {
      saved = tl.ptrs[0];
      printf ("  L0 ptrs[0]: addr=0x%016llx hash=0x%016llx\n",
	      (unsigned long long) saved.addr,
	      (unsigned long long) saved.hash);

      grub_errno = GRUB_ERR_NONE;
      tree_err = grub_redoxfs_read_block (data, &saved, &tl);
      printf ("  L1 read_block: err=%d\n", tree_err);

      if (tree_err == GRUB_ERR_NONE)
	{
	  saved = tl.ptrs[0];
	  printf ("  L1 ptrs[0]: addr=0x%016llx hash=0x%016llx\n",
		  (unsigned long long) saved.addr,
		  (unsigned long long) saved.hash);

	  grub_errno = GRUB_ERR_NONE;
	  tree_err = grub_redoxfs_read_block (data, &saved, &tl);
	  printf ("  L2 read_block: err=%d\n", tree_err);

	  if (tree_err == GRUB_ERR_NONE)
	    {
	      saved = tl.ptrs[0];
	      printf ("  L2 ptrs[0]: addr=0x%016llx hash=0x%016llx\n",
		      (unsigned long long) saved.addr,
		      (unsigned long long) saved.hash);

	      grub_errno = GRUB_ERR_NONE;
	      tree_err = grub_redoxfs_read_block (data, &saved, &tl);
	      printf ("  L3 read_block: err=%d\n", tree_err);

	      if (tree_err == GRUB_ERR_NONE)
		{
		  saved = tl.ptrs[1];
		  printf ("  L3 ptrs[1]: addr=0x%016llx hash=0x%016llx\n",
			  (unsigned long long) saved.addr,
			  (unsigned long long) saved.hash);
		}
	    }
	}
    }

  grub_redoxfs_unmount (data);
}

struct collect_ctx
{
  char names[64][256];
  int count;
};

static int
collect_hook (const char *name, grub_size_t namelen,
	      const struct grub_redoxfs_treeptr *ptr, void *hook_data)
{
  struct collect_ctx *ctx = (struct collect_ctx *) hook_data;
  (void) ptr;

  if (ctx->count < 64)
    {
      grub_size_t copy_len = namelen;
      if (copy_len >= sizeof (ctx->names[0]))
	copy_len = sizeof (ctx->names[0]) - 1;
      memcpy (ctx->names[ctx->count], name, copy_len);
      ctx->names[ctx->count][copy_len] = '\0';
      ctx->count++;
    }
  return 0;
}

static void
test_root_listing (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;

  data = grub_redoxfs_mount ((void *) 1);
  if (!data)
    {
      report ("root directory listing", 0, "mount failed");
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      report ("root directory listing", 0, "read_root failed");
      grub_redoxfs_unmount (data);
      return;
    }

  if ((grub_le_to_cpu16 (root.mode) & REDOXFS_MODE_TYPE) != REDOXFS_MODE_DIR)
    {
      report ("root directory listing", 0, "root is not a directory");
      grub_redoxfs_unmount (data);
      return;
    }

  {
    struct collect_ctx entries;
    int i;

    memset (&entries, 0, sizeof (entries));
    grub_errno = GRUB_ERR_NONE;
    err = grub_redoxfs_dir_iterate (data, &root, collect_hook, &entries);

    if (err != GRUB_ERR_NONE)
      {
	report ("root directory listing", 0, "dir_iterate failed");
      }
    else
      {
	for (i = 0; i < entries.count && i < 30; i++)
	  printf ("         entry: %s\n", entries.names[i]);
	if (entries.count > 30)
	  printf ("         ... (%d more entries)\n", entries.count - 30);

	{
	  char detail[64];
	  snprintf (detail, sizeof (detail), "%d entries found", entries.count);
	  report ("root directory listing", entries.count > 0, detail);
	}
      }
  }

  grub_redoxfs_unmount (data);
}

static void
test_path_lookup_root (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node result;
  grub_err_t err;

  data = grub_redoxfs_mount ((void *) 1);
  if (!data)
    {
      report ("path_lookup /", 0, "mount failed");
      return;
    }

  grub_errno = GRUB_ERR_NONE;
  err = path_lookup (data, "/", 1, 0, &result);
  grub_redoxfs_unmount (data);

  report ("path_lookup /",
	  err == GRUB_ERR_NONE
	  && (grub_le_to_cpu16 (result.mode) & REDOXFS_MODE_TYPE) == REDOXFS_MODE_DIR,
	  err != GRUB_ERR_NONE ? "lookup failed" : NULL);
}

static void
test_read_known_file (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  struct collect_ctx entries;
  grub_err_t err;
  int i;

  data = grub_redoxfs_mount ((void *) 1);
  if (!data)
    {
      report ("read a text file", 0, "mount failed");
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report ("read a text file", 0, "read_root failed");
      return;
    }

  memset (&entries, 0, sizeof (entries));
  grub_errno = GRUB_ERR_NONE;
  err = grub_redoxfs_dir_iterate (data, &root, collect_hook, &entries);
  if (err != GRUB_ERR_NONE)
    {
      grub_redoxfs_unmount (data);
      report ("read a text file", 0, "dir_iterate failed");
      return;
    }

  for (i = 0; i < entries.count; i++)
    {
      struct grub_redoxfs_treeptr entry_ptr;
      struct grub_redoxfs_node entry_node;

      grub_errno = GRUB_ERR_NONE;
      err = grub_redoxfs_dir_lookup (data, &root,
				     entries.names[i], &entry_ptr);
      if (err != GRUB_ERR_NONE)
	continue;

      err = grub_redoxfs_read_node (data, &entry_ptr, &entry_node);
      if (err != GRUB_ERR_NONE)
	continue;

      if ((grub_le_to_cpu16 (entry_node.mode) & REDOXFS_MODE_TYPE) == REDOXFS_MODE_FILE
	  && grub_le_to_cpu64 (entry_node.size) > 0 && grub_le_to_cpu64 (entry_node.size) < 131072)
	{
	  grub_uint64_t entry_size = grub_le_to_cpu64 (entry_node.size);
	  char *buf = malloc ((size_t) entry_size + 1);
	  grub_ssize_t n;

	  if (!buf)
	    continue;

	  n = grub_redoxfs_read_file_data (data, &entry_node, 0,
					   buf, (grub_size_t) entry_size);
	  if (n > 0)
	    {
	      grub_size_t safe_len = (grub_size_t) n;
	      if (safe_len > (size_t) entry_size)
		safe_len = (size_t) entry_size;
	      buf[safe_len] = '\0';

	      printf ("         file: %s (%lld bytes, first 80 chars): %.80s\n",
		      entries.names[i], (long long) n, buf);

	      char detail[300];
	      snprintf (detail, sizeof (detail),
			"read %lld bytes from %s", (long long) n,
			entries.names[i]);
	      report ("read a text file", n > 0, detail);
	      free (buf);
	      grub_redoxfs_unmount (data);
	      return;
	    }
	  free (buf);
	}
    }

  report ("read a text file", 0, "no readable text file found in root");
  grub_redoxfs_unmount (data);
}

static void
test_uuid (void)
{
  struct grub_redoxfs_data *data;

  data = grub_redoxfs_mount ((void *) 1);
  if (!data)
    {
      report ("uuid read", 0, "mount failed");
      return;
    }

  {
    grub_uint8_t *u = data->header.uuid;
    printf ("         uuid: %02x%02x%02x%02x-%02x%02x-%02x%02x"
	    "-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
	    u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
	    u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
  }

  grub_redoxfs_unmount (data);
  report ("uuid read", 1, NULL);
}

static void
test_mtime (void)
{
  struct grub_redoxfs_data *data;
  struct grub_redoxfs_node root;
  grub_err_t err;

  data = grub_redoxfs_mount ((void *) 1);
  if (!data)
    {
      report ("mtime read", 0, "mount failed");
      return;
    }

  err = grub_redoxfs_read_root (data, &root);
  grub_redoxfs_unmount (data);

  if (err != GRUB_ERR_NONE)
    {
      report ("mtime read", 0, "read_root failed");
      return;
    }

  printf ("         mtime: %llu\n", (unsigned long long) root.mtime);
  report ("mtime read", root.mtime > 0, "mtime is zero");
}

static void
test_grub_fs_dir (void)
{
  struct grub_fs *fs = (struct grub_fs *) 0x1;
  (void) fs;
}

int
main (int argc, char **argv)
{
  const char *image_path;
  grub_uint64_t part_offset;

  if (argc < 2)
    {
      fprintf (stderr, "Usage: %s <image> [sector_offset]\n", argv[0]);
      fprintf (stderr, "  Default offset: 34816 (partition 3 of rbos image)\n");
      return 1;
    }

  image_path = argv[1];
  part_offset = 34816;

  if (argc >= 3)
    part_offset = strtoull (argv[2], NULL, 0);

  g_img = fopen (image_path, "rb");
  if (!g_img)
    {
      fprintf (stderr, "Cannot open %s\n", image_path);
      return 1;
    }

  g_part_offset = part_offset;

  printf ("RedoxFS real-image validation: %s (offset %llu sectors)\n\n",
	  image_path, (unsigned long long) part_offset);

  test_probe ();
  test_uuid ();
  test_mtime ();
  test_root_listing ();
  test_path_lookup_root ();
  test_read_known_file ();

  (void) test_grub_fs_dir;

  fclose (g_img);

  printf ("\nSummary: %d run, %d failed\n", tests_run, tests_failed);
  return tests_failed ? 1 : 0;
}
