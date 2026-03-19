/**
 * f2fs_extractor.c
 *
 * A tool to extract and unpack F2FS filesystem images, generating
 * file_contexts and fs_config files compatible with Android's sload.f2fs.
 *
 * Copyright (C) 2024 Google Inc.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <sys/xattr.h>

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <android_config.h>

#include "f2fs.h"
#include "fsck.h"
#include "xattr.h"

/* Define feature_table to satisfy mount.o's extern declaration */
INIT_FEATURE_TABLE;

/* For compatibility with older versions of libuuid */
#ifndef HAVE_UUID_T
typedef unsigned char uuid_t[16];
#endif

/* Command line options */
struct ext_config {
	char *image_path;
	char *output_dir;
	char *file_contexts_path;
	char *fs_config_path;
	char *mount_point;          /* Mount point path (e.g., "/" or "/system") */
	char *prefix_to_strip;
	int debug_level;
};

#define EXTRACT_DBG(dbg_lvl, fmt, ...) \
	do { \
		if (ext_cfg.debug_level >= dbg_lvl) \
			fprintf(stderr, "[%s:%d] " fmt, __func__, __LINE__, ##__VA_ARGS__); \
	} while (0)

/* Global configuration */
static struct ext_config ext_cfg;

/* Statistics */
static uint64_t stat_files_extracted = 0;
static uint64_t stat_dirs_created = 0;
static uint64_t stat_symlinks_created = 0;
static uint64_t stat_hardlinks_created = 0;
static uint64_t stat_errors = 0;

/* Hard link tracking: inode number -> first path seen */
struct hardlink_entry {
	nid_t ino;
	char *path;
	struct hardlink_entry *next;
};

static struct hardlink_entry *hardlink_list = NULL;

/* File context entry */
struct file_context_entry {
	char *path;
	char *context;
	struct file_context_entry *next;
};

static struct file_context_entry *fc_list = NULL;

/* Forward declarations */
static int extract_file(struct f2fs_sb_info *sbi, nid_t ino, const char *path);
static int extract_directory(struct f2fs_sb_info *sbi, nid_t ino, const char *path);
static int extract_inode(struct f2fs_sb_info *sbi, nid_t ino, const char *path, mode_t mode);
static void *read_all_xattrs_wrapper(struct f2fs_sb_info *sbi, struct f2fs_node *inode, u64 *xattr_size);
static int get_selinux_context(void *xattr_addr, u64 xattr_size, char **context);
static int get_capabilities(void *xattr_addr, u64 xattr_size, char **cap_str);
static void normalize_path(char *path);

/**
 * Add a hardlink entry to tracking list
 */
static int add_hardlink_entry(nid_t ino, const char *path)
{
	struct hardlink_entry *entry = calloc(1, sizeof(struct hardlink_entry));
	if (!entry) {
		EXTRACT_DBG(0, "Failed to allocate hardlink entry\n");
		return -ENOMEM;
	}
	entry->ino = ino;
	entry->path = strdup(path);
	if (!entry->path) {
		free(entry);
		return -ENOMEM;
	}
	entry->next = hardlink_list;
	hardlink_list = entry;
	return 0;
}

/**
 * Find hardlink path by inode number
 */
static char *find_hardlink_path(nid_t ino)
{
	struct hardlink_entry *entry = hardlink_list;
	while (entry) {
		if (entry->ino == ino)
			return entry->path;
		entry = entry->next;
	}
	return NULL;
}

/**
 * Free hardlink entries
 */
static void free_hardlink_list(void)
{
	struct hardlink_entry *entry = hardlink_list;
	while (entry) {
		struct hardlink_entry *next = entry->next;
		free(entry->path);
		free(entry);
		entry = next;
	}
	hardlink_list = NULL;
}

/**
 * Add a file context entry
 */
static int add_file_context(const char *path, const char *context)
{
	struct file_context_entry *entry = calloc(1, sizeof(struct file_context_entry));
	if (!entry) {
		EXTRACT_DBG(0, "Failed to allocate file context entry\n");
		return -ENOMEM;
	}
	entry->path = strdup(path);
	entry->context = context ? strdup(context) : NULL;
	if (!entry->path) {
		free(entry);
		return -ENOMEM;
	}
	entry->next = fc_list;
	fc_list = entry;
	return 0;
}

/**
 * Write all file contexts to file
 */
static int write_file_contexts(const char *path)
{
	FILE *fp = fopen(path, "w");
	if (!fp) {
		EXTRACT_DBG(0, "Failed to open %s for writing: %s\n", path, strerror(errno));
		return -errno;
	}

	struct file_context_entry *entry = fc_list;
	while (entry) {
		if (entry->context) {
			fprintf(fp, "%s %s\n", entry->path, entry->context);
		}
		entry = entry->next;
	}

	fclose(fp);
	return 0;
}

/**
 * Free file context entries
 */
static void free_file_context_list(void)
{
	struct file_context_entry *entry = fc_list;
	while (entry) {
		struct file_context_entry *next = entry->next;
		free(entry->path);
		free(entry->context);
		free(entry);
		entry = next;
	}
	fc_list = NULL;
}

/**
 * Write fs_config entry for a file
 */
static int write_fs_config_entry(FILE *fp, const char *path, uid_t uid, gid_t gid,
					mode_t mode, const char *capabilities)
{
	if (!path || !fp)
		return -EINVAL;

	fprintf(fp, " %s %u %u %04o %s\n", path, uid, gid, mode & 07777,
		capabilities ? capabilities : "");
	return 0;
}

/**
 * Normalize path - remove trailing slashes, ensure leading slash
 */
static void normalize_path(char *path)
{
	if (!path)
		return;

	/* Remove trailing slashes */
	size_t len = strlen(path);
	while (len > 1 && path[len - 1] == '/') {
		path[len - 1] = '\0';
		len--;
	}
}

/**
 * Strip prefix from path if it matches
 */
static const char *strip_prefix(const char *path)
{
	if (!ext_cfg.prefix_to_strip || !path)
		return path;

	size_t prefix_len = strlen(ext_cfg.prefix_to_strip);
	size_t path_len = strlen(path);

	if (path_len > prefix_len && strncmp(path, ext_cfg.prefix_to_strip, prefix_len) == 0) {
		return path + prefix_len;
	}
	return path;
}

/**
 * Convert extraction path to mount-point-relative path for file_contexts and fs_config
 *
 * For example:
 *   output_dir = "./system", mount_point = "/system"
 *   extraction_path = "./system/app/Base.apk"
 *   result = "/system/app/Base.apk"
 *
 * Or for system-as-root:
 *   output_dir = "./system", mount_point = "/"
 *   extraction_path = "./system/app/Base.apk"
 *   result = "/app/Base.apk"
 */
static char *get_mount_point_path(const char *extraction_path)
{
	char *result = NULL;

	if (!extraction_path)
		return NULL;

	/* Strip output_dir prefix to get relative path */
	const char *relative_path = extraction_path;
	if (ext_cfg.output_dir) {
		size_t output_dir_len = strlen(ext_cfg.output_dir);
		size_t path_len = strlen(extraction_path);

		if (path_len >= output_dir_len &&
		    strncmp(extraction_path, ext_cfg.output_dir, output_dir_len) == 0) {
			relative_path = extraction_path + output_dir_len;

			/* Skip the separator if output_dir didn't end with / and there's more path */
			if (*relative_path == '/' && output_dir_len > 0 &&
			    ext_cfg.output_dir[output_dir_len - 1] != '/') {
				relative_path++;
			}
		}
	}

	/* Build result: ensure it starts with / */
	if (*relative_path == '/') {
		result = strdup(relative_path);
	} else if (*relative_path == '\0') {
		/* relative_path is empty, means extraction_path == output_dir (root directory) */
		result = strdup("/");
	} else {
		if (asprintf(&result, "/%s", relative_path) == -1)
			return NULL;
	}

	if (!result)
		return NULL;

	/* Prepend mount_point if it's not "/" */
	if (ext_cfg.mount_point && strcmp(ext_cfg.mount_point, "/") != 0) {
		char *with_mount_point = NULL;
		if (asprintf(&with_mount_point, "%s%s", ext_cfg.mount_point, result) == -1) {
			free(result);
			return NULL;
		}
		free(result);
		result = with_mount_point;
	}

	/* Normalize: remove trailing slashes */
	size_t len = strlen(result);
	while (len > 1 && result[len - 1] == '/') {
		result[len - 1] = '\0';
		len--;
	}

	return result;
}

/**
 * Create directory with proper permissions
 */
static int create_extracted_dir(const char *path, mode_t mode, uid_t uid, gid_t gid)
{
	int ret;

	/* Create parent directories as needed */
	char *path_copy = strdup(path);
	if (!path_copy)
		return -ENOMEM;

	char *p = path_copy;
	while (p && *p) {
		char *slash = strchr(p, '/');
		if (slash) {
			*slash = '\0';
			p = slash + 1;
		}

		ret = mkdir(path_copy, 0755);
		if (ret < 0 && errno != EEXIST) {
			EXTRACT_DBG(0, "Failed to create directory %s: %s\n",
				path_copy, strerror(errno));
			free(path_copy);
			return -errno;
		}

		if (!slash)
			break;

		/* Restore the slash and continue to next component */
		*slash = '/';
	}
	free(path_copy);

	/* Set permissions */
	ret = chmod(path, mode);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to chmod %s: %s\n", path, strerror(errno));
	}

	/* Set ownership */
	ret = chown(path, uid, gid);
	if (ret < 0 && errno != EPERM) {
		EXTRACT_DBG(0, "Failed to chown %s: %s\n", path, strerror(errno));
	}

	stat_dirs_created++;
	return 0;
}

/**
 * Create a symbolic link
 */
static int create_extracted_symlink(const char *path, const char *target,
					uid_t uid, gid_t gid)
{
	int ret;

	ret = symlink(target, path);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to create symlink %s -> %s: %s\n",
			path, target, strerror(errno));
		return -errno;
	}

	/* Try to set ownership (may fail due to permissions) */
	ret = lchown(path, uid, gid);
	if (ret < 0 && errno != EPERM) {
		EXTRACT_DBG(0, "Failed to chown symlink %s: %s\n", path, strerror(errno));
	}

	stat_symlinks_created++;
	return 0;
}

/**
 * Create a hard link
 */
static int create_extracted_hardlink(const char *path, const char *target)
{
	int ret;

	ret = link(target, path);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to create hardlink %s -> %s: %s\n",
			path, target, strerror(errno));
		return -errno;
	}

	stat_hardlinks_created++;
	return 0;
}

/**
 * Create a device file (char or block)
 */
static int create_extracted_device(const char *path, mode_t mode, uid_t uid,
					gid_t gid, dev_t dev)
{
	int ret;
	mode_t dev_mode = mode & S_IFMT;

	/* Create the device file */
	ret = mknod(path, dev_mode, dev);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to create device %s: %s\n", path, strerror(errno));
		return -errno;
	}

	/* Set permissions */
	ret = chmod(path, mode & 07777);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to chmod device %s: %s\n", path, strerror(errno));
	}

	/* Set ownership */
	ret = chown(path, uid, gid);
	if (ret < 0 && errno != EPERM) {
		EXTRACT_DBG(0, "Failed to chown device %s: %s\n", path, strerror(errno));
	}

	return 0;
}

/**
 * Create a FIFO
 */
static int create_extracted_fifo(const char *path, mode_t mode, uid_t uid, gid_t gid)
{
	int ret;

	ret = mkfifo(path, mode & 07777);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to create fifo %s: %s\n", path, strerror(errno));
		return -errno;
	}

	/* Set ownership */
	ret = chown(path, uid, gid);
	if (ret < 0 && errno != EPERM) {
		EXTRACT_DBG(0, "Failed to chown fifo %s: %s\n", path, strerror(errno));
	}

	return 0;
}

/**
 * Create a socket
 */
static int create_extracted_socket(const char *path, mode_t mode, uid_t uid, gid_t gid)
{
	int ret;

	/* Sockets are created with mknod using S_IFSOCK */
	ret = mknod(path, mode & S_IFMT, 0);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to create socket %s: %s\n", path, strerror(errno));
		return -errno;
	}

	/* Set permissions */
	ret = chmod(path, mode & 07777);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to chmod socket %s: %s\n", path, strerror(errno));
	}

	/* Set ownership */
	ret = chown(path, uid, gid);
	if (ret < 0 && errno != EPERM) {
		EXTRACT_DBG(0, "Failed to chown socket %s: %s\n", path, strerror(errno));
	}

	return 0;
}

/**
 * Read xattrs from an inode
 * Returns the xattr buffer and stores the size in *xattr_size
 */
static void *read_all_xattrs_wrapper(struct f2fs_sb_info *sbi, struct f2fs_node *inode, u64 *xattr_size)
{
	u64 inline_size;
	nid_t xnid;

	fprintf(stderr, "DEBUG: read_all_xattrs_wrapper: called\n");

	inline_size = inline_xattr_size(&inode->i);
	xnid = le32_to_cpu(inode->i.i_xattr_nid);

	fprintf(stderr, "DEBUG: read_all_xattrs_wrapper: inline_size=%llu, xnid=%u, c.func=%d\n",
		(unsigned long long)inline_size, xnid, c.func);

	/* Reuse the existing xattr reading function from fsck */
	void *result = read_all_xattrs(sbi, inode, false);
	fprintf(stderr, "DEBUG: read_all_xattrs_wrapper: returned %p\n", result);

	/* Calculate actual xattr size: inline + external block if present */
	*xattr_size = inline_size + (xnid ? F2FS_BLKSIZE : 0);
	fprintf(stderr, "DEBUG: read_all_xattrs_wrapper: xattr_size=%llu\n", (unsigned long long)*xattr_size);

	return result;
}

/**
 * Get SELinux context from xattr data
 * Note: xattr_size should be the actual size of the xattr data buffer
 * (inline_size if xnid==0, or inline_size + F2FS_BLKSIZE if xnid!=0)
 */
static int get_selinux_context(void *xattr_addr, u64 xattr_size, char **context)
{
	struct f2fs_xattr_entry *entry;
	void *last_base_addr;
	int len;

	fprintf(stderr, "DEBUG: get_selinux_context: called with xattr_addr=%p, xattr_size=%llu\n",
		xattr_addr, (unsigned long long)xattr_size);

	if (!xattr_addr || !context)
		return -EINVAL;

	*context = NULL;

	struct f2fs_xattr_header *header = XATTR_HDR(xattr_addr);
	fprintf(stderr, "DEBUG: get_selinux_context: header=%p, magic=0x%x\n", header,
		le32_to_cpu(header->h_magic));
	if (le32_to_cpu(header->h_magic) != F2FS_XATTR_MAGIC) {
		fprintf(stderr, "DEBUG: get_selinux_context: bad magic\n");
		return -EINVAL;
	}

	/* Use the actual xattr_size instead of computing from node structure */
	last_base_addr = (void *)xattr_addr + xattr_size;
	fprintf(stderr, "DEBUG: get_selinux_context: last_base_addr=%p\n", last_base_addr);

	list_for_each_xattr(entry, xattr_addr) {
		fprintf(stderr, "DEBUG: get_selinux_context: entry=%p\n", entry);
		if ((void *)(entry) + sizeof(__u32) > last_base_addr ||
				(void *)XATTR_NEXT_ENTRY(entry) > last_base_addr) {
			fprintf(stderr, "DEBUG: get_selinux_context: break due to bounds\n");
			break;
		}

		fprintf(stderr, "DEBUG: get_selinux_context: e_name_index=%d\n", entry->e_name_index);
		if (entry->e_name_index != F2FS_XATTR_INDEX_SECURITY)
			continue;

		len = strlen(XATTR_SELINUX_SUFFIX);
		fprintf(stderr, "DEBUG: get_selinux_context: len=%d, e_name_len=%d\n", len, entry->e_name_len);
		if (entry->e_name_len != len)
			continue;

		if (memcmp(entry->e_name, XATTR_SELINUX_SUFFIX, len) == 0) {
			char *value = entry->e_name + len;
			size_t value_len = le16_to_cpu(entry->e_value_size);
			fprintf(stderr, "DEBUG: get_selinux_context: found, value_len=%zu\n", value_len);
			*context = malloc(value_len + 1);
			if (!*context)
				return -ENOMEM;
			memcpy(*context, value, value_len);
			(*context)[value_len] = '\0';
			return 0;
		}
	}

	fprintf(stderr, "DEBUG: get_selinux_context: not found\n");
	return -ENOENT;
}

/**
 * Get capabilities from xattr data
 * Note: xattr_size should be the actual size of the xattr data buffer
 */
static int get_capabilities(void *xattr_addr, u64 xattr_size, char **cap_str)
{
	struct f2fs_xattr_entry *entry;
	void *last_base_addr;
	int len;

	fprintf(stderr, "DEBUG: get_capabilities: called with xattr_addr=%p, xattr_size=%llu\n",
		xattr_addr, (unsigned long long)xattr_size);

	if (!xattr_addr || !cap_str)
		return -EINVAL;

	*cap_str = NULL;

	struct f2fs_xattr_header *header = XATTR_HDR(xattr_addr);
	fprintf(stderr, "DEBUG: get_capabilities: header=%p\n", header);
	if (le32_to_cpu(header->h_magic) != F2FS_XATTR_MAGIC) {
		fprintf(stderr, "DEBUG: get_capabilities: bad magic\n");
		return -EINVAL;
	}

	/* Use the actual xattr_size instead of computing from node structure */
	last_base_addr = (void *)xattr_addr + xattr_size;
	fprintf(stderr, "DEBUG: get_capabilities: last_base_addr=%p\n", last_base_addr);

	list_for_each_xattr(entry, xattr_addr) {
		fprintf(stderr, "DEBUG: get_capabilities: entry=%p\n", entry);
		if ((void *)(entry) + sizeof(__u32) > last_base_addr ||
				(void *)XATTR_NEXT_ENTRY(entry) > last_base_addr) {
			fprintf(stderr, "DEBUG: get_capabilities: break due to bounds\n");
			break;
		}

		if (entry->e_name_index != F2FS_XATTR_INDEX_SECURITY)
			continue;

		/* The capability xattr name is "capability" */
		len = strlen("capability");
		if (entry->e_name_len != len)
			continue;

		if (memcmp(entry->e_name, "capability", len) == 0) {
			char *value = entry->e_name + len;
			size_t value_len = le16_to_cpu(entry->e_value_size);

			/* Capability format: version (1 byte) + data
			 * We just hex dump it for now as cap_to_text requires libcap
			 */
			if (value_len > 0) {
				/* Skip version byte and hex dump the rest */
				uint32_t cap = 0;
				if (value_len >= 5) {
					/* POSIX capability format: version + data */
					/* For simplicity, just indicate presence */
					*cap_str = strdup("0");
				} else {
					*cap_str = strdup("");
				}
			}
			return 0;
		}
	}

	return -ENOENT;
}

/**
 * Extract inline data from inode
 */
static int extract_inline_data(struct f2fs_sb_info *sbi, struct f2fs_inode *inode,
				const char *path, int fd)
{
	void *inline_addr = (void *)inode + INLINE_DATA_OFFSET;
	size_t inline_size = le64_to_cpu(inode->i_size);

	if (inline_size > 0) {
		ssize_t written = write(fd, inline_addr, inline_size);
		if (written < 0) {
			EXTRACT_DBG(0, "Failed to write inline data to %s: %s\n",
				path, strerror(errno));
			return -errno;
		}
	}

	return 0;
}

/**
 * Extract regular file data
 */
static int extract_file_data(struct f2fs_sb_info *sbi, struct f2fs_node *node_blk,
				nid_t ino, const char *path)
{
	struct f2fs_inode *inode = &node_blk->i;
	int ret = 0;
	int fd = -1;
	u64 file_size = le64_to_cpu(inode->i_size);
	unsigned int addr_per_block;
	unsigned int extra_isize;
	char buf[F2FS_BLKSIZE];

	/* Open output file */
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		EXTRACT_DBG(0, "Failed to open %s for writing: %s\n", path, strerror(errno));
		return -errno;
	}

	/* Check if file has inline data */
	if (inode->i_inline & F2FS_INLINE_DATA) {
		ret = extract_inline_data(sbi, inode, path, fd);
		close(fd);
		return ret;
	}

	/* Handle compressed files */
	if (le32_to_cpu(inode->i_flags) & F2FS_COMPR_FL) {
		EXTRACT_DBG(1, "Compressed file detected: %s\n", path);
		/* TODO: Implement LZ4/LZO decompression */
		/* For now, just copy raw blocks */
	}

	extra_isize = get_extra_isize(node_blk);
	addr_per_block = ADDRS_PER_BLOCK(&node_blk->i);

	/* Read direct address blocks */
	unsigned int i;
	u64 remaining = file_size;

	for (i = 0; i < ADDRS_PER_INODE(inode); i++) {
		block_t blkaddr = le32_to_cpu(inode->i_addr[extra_isize + i]);

		if (remaining == 0)
			break;

		if (blkaddr == NULL_ADDR || blkaddr == NEW_ADDR) {
			memset(buf, 0, F2FS_BLKSIZE);
		} else {
			ret = dev_read_block(buf, blkaddr);
			if (ret < 0) {
				EXTRACT_DBG(0, "Failed to read direct block at %u: %s\n",
					blkaddr, strerror(errno));
				memset(buf, 0, F2FS_BLKSIZE);
			}
		}

		u64 bytes_to_write = remaining < F2FS_BLKSIZE ? remaining : F2FS_BLKSIZE;
		ssize_t written = write(fd, buf, bytes_to_write);
		if (written < 0) {
			EXTRACT_DBG(0, "Failed to write to %s: %s\n", path, strerror(errno));
			ret = -errno;
			close(fd);
			return ret;
		}
		remaining -= bytes_to_write;
	}

	/* Handle indirect node blocks */
	u64 cur_block = ADDRS_PER_INODE(inode);
	if (remaining > 0) {
		/* First level indirect blocks */
		for (i = 0; i < 2 && remaining > 0; i++) {
			nid_t nid = le32_to_cpu(F2FS_INODE_I_NID(inode, i));
			struct f2fs_node *indirect_blk = NULL;
			unsigned int j;

			if (nid == 0) {
				/* Fill zeros for missing indirect block */
				u64 zeros_needed = (u64)addr_per_block * F2FS_BLKSIZE;
				if (zeros_needed > remaining)
					zeros_needed = remaining;
				/* Write zeros */
				memset(buf, 0, F2FS_BLKSIZE);
				while (zeros_needed > 0) {
					u64 chunk = zeros_needed > F2FS_BLKSIZE ? F2FS_BLKSIZE : zeros_needed;
					write(fd, buf, chunk);
					zeros_needed -= chunk;
				}
				remaining -= (u64)addr_per_block * F2FS_BLKSIZE;
				continue;
			}

			indirect_blk = calloc(F2FS_BLKSIZE, 1);
			if (!indirect_blk) {
				ret = -ENOMEM;
				close(fd);
				return ret;
			}

			struct node_info ni_indirect;
			get_node_info(sbi, nid, &ni_indirect);
			ret = dev_read_block(indirect_blk, ni_indirect.blk_addr);
			if (ret < 0) {
				EXTRACT_DBG(0, "Failed to read indirect block nid %u: %s\n",
					nid, strerror(errno));
				free(indirect_blk);
				close(fd);
				return ret;
			}

			for (j = 0; j < addr_per_block && remaining > 0; j++, cur_block++) {
				char buf[F2FS_BLKSIZE];
				block_t blkaddr = le32_to_cpu(indirect_blk->i.i_addr[j]);

				if (blkaddr == NULL_ADDR || blkaddr == NEW_ADDR) {
					memset(buf, 0, F2FS_BLKSIZE);
				} else {
					ret = dev_read_block(buf, blkaddr);
					if (ret < 0) {
						EXTRACT_DBG(0, "Failed to read block at %u: %s\n",
							blkaddr, strerror(errno));
						memset(buf, 0, F2FS_BLKSIZE);
					}
				}

				u64 bytes_to_write = remaining < F2FS_BLKSIZE ? remaining : F2FS_BLKSIZE;
				ssize_t written = write(fd, buf, bytes_to_write);
				if (written < 0) {
					EXTRACT_DBG(0, "Failed to write to %s: %s\n", path, strerror(errno));
					free(indirect_blk);
					close(fd);
					return ret;
				}
				remaining -= bytes_to_write;
			}

			free(indirect_blk);
		}
	}

	/* Handle double indirect blocks if still remaining */
	if (remaining > 0) {
		nid_t nid = le32_to_cpu(F2FS_INODE_I_NID(inode, 2));
		if (nid != 0) {
			struct f2fs_node *indirect_blk = calloc(F2FS_BLKSIZE, 1);
			if (indirect_blk) {
				struct node_info ni_indirect;
				get_node_info(sbi, nid, &ni_indirect);
				ret = dev_read_block(indirect_blk, ni_indirect.blk_addr);
				if (ret >= 0) {
					unsigned int j;
					for (j = 0; j < addr_per_block && remaining > 0; j++) {
						nid_t double_nid = le32_to_cpu(indirect_blk->i.i_addr[j]);
						if (double_nid != 0) {
							struct f2fs_node *double_blk = calloc(F2FS_BLKSIZE, 1);
							if (double_blk) {
								struct node_info ni_double;
								get_node_info(sbi, double_nid, &ni_double);
								ret = dev_read_block(double_blk, ni_double.blk_addr);
								if (ret >= 0) {
									unsigned int k;
									for (k = 0; k < addr_per_block && remaining > 0; k++, cur_block++) {
										char buf[F2FS_BLKSIZE];
										block_t blkaddr = le32_to_cpu(double_blk->i.i_addr[k]);

										if (blkaddr == NULL_ADDR || blkaddr == NEW_ADDR) {
											memset(buf, 0, F2FS_BLKSIZE);
										} else {
											ret = dev_read_block(buf, blkaddr);
											if (ret < 0) {
												memset(buf, 0, F2FS_BLKSIZE);
											}
										}

										u64 bytes_to_write = remaining < F2FS_BLKSIZE ? remaining : F2FS_BLKSIZE;
										write(fd, buf, bytes_to_write);
										remaining -= bytes_to_write;
									}
								}
								free(double_blk);
							}
						} else {
							/* Skip missing double indirect block */
							u64 skip_blocks = (u64)addr_per_block * F2FS_BLKSIZE;
							if (skip_blocks > remaining)
								skip_blocks = remaining;
							remaining -= skip_blocks;
						}
					}
				}
				free(indirect_blk);
			}
		}
	}

	stat_files_extracted++;
	close(fd);
	return ret;
}

/**
 * Extract symbolic link target
 */
static char *extract_symlink_target(struct f2fs_sb_info *sbi, struct f2fs_inode *inode,
					nid_t ino)
{
	char *target = NULL;
	struct f2fs_node *node_blk = NULL;
	struct node_info ni;
	int ret;

	node_blk = calloc(F2FS_BLKSIZE, 1);
	if (!node_blk)
		return NULL;

	get_node_info(sbi, ino, &ni);
	fprintf(stderr, "DEBUG: extract_symlink_target: ino=%u, blk_addr=%u\n", ino, ni.blk_addr);

	ret = dev_read_block(node_blk, ni.blk_addr);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to read symlink inode block for ino %u: %s\n",
			ino, strerror(errno));
		goto out;
	}

	size_t max_len = le32_to_cpu(inode->i_size);
	int extra_isize = get_extra_isize(node_blk);
	fprintf(stderr, "DEBUG: extract_symlink_target: i_size=%zu, extra_isize=%d\n", max_len, extra_isize);

	if (max_len >= F2FS_BLKSIZE)
		max_len = F2FS_BLKSIZE - 1;
	if (max_len == 0)
		max_len = 256;

	target = malloc(max_len + 1);
	if (!target)
		goto out;

	/*
	 * For inline data, the data starts at i_addr[extra_isize + DEF_INLINE_RESERVED_SIZE].
	 * DEF_INLINE_RESERVED_SIZE = 1, so we use i_addr[extra_isize + 1].
	 * This is the same as inline_data_addr() in the kernel code.
	 */
	if (node_blk->i.i_inline & F2FS_INLINE_DATA) {
		int ofs = extra_isize + 1;  /* DEF_INLINE_RESERVED_SIZE = 1 */
		fprintf(stderr, "DEBUG: extract_symlink_target: inline data at i_addr[%d]\n", ofs);
		memcpy(target, &node_blk->i.i_addr[ofs], max_len);
	} else {
		/* Non-inline symlink - target at i_addr[extra_isize] */
		memcpy(target, &node_blk->i.i_addr[extra_isize], max_len);
	}
	target[max_len] = '\0';
	fprintf(stderr, "DEBUG: extract_symlink_target: target='%s'\n", target);

out:
	free(node_blk);
	return target;
}

/**
 * Extract a regular file
 */
static int extract_regular_file(struct f2fs_sb_info *sbi, nid_t ino,
				const char *path, struct f2fs_node *node_blk)
{
	struct f2fs_inode *inode = &node_blk->i;
	int ret;
	uid_t uid = le32_to_cpu(inode->i_uid);
	gid_t gid = le32_to_cpu(inode->i_gid);
	mode_t mode = le16_to_cpu(inode->i_mode);

	/* Create parent directory only (not the file itself) */
	char *path_copy = strdup(path);
	if (!path_copy)
		return -ENOMEM;

	char *last_slash = strrchr(path_copy, '/');
	if (last_slash) {
		*last_slash = '\0';
		ret = create_extracted_dir(path_copy, 0755, 0, 0);
		if (ret < 0) {
			EXTRACT_DBG(0, "Failed to create parent dir for %s\n", path);
			free(path_copy);
			return ret;
		}
	}
	free(path_copy);

	/* Extract data */
	ret = extract_file_data(sbi, node_blk, ino, path);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to extract data for %s\n", path);
		return ret;
	}

	/* Set permissions */
	ret = chmod(path, mode & 07777);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to chmod %s: %s\n", path, strerror(errno));
	}

	/* Set ownership */
	ret = chown(path, uid, gid);
	if (ret < 0 && errno != EPERM) {
		EXTRACT_DBG(0, "Failed to chown %s: %s\n", path, strerror(errno));
	}

	/* Set timestamps */
	struct timespec times[2] = {
		{ .tv_sec = le64_to_cpu(inode->i_atime), .tv_nsec = le32_to_cpu(inode->i_atime_nsec) },
		{ .tv_sec = le64_to_cpu(inode->i_mtime), .tv_nsec = le32_to_cpu(inode->i_mtime_nsec) }
	};
	utimensat(AT_FDCWD, path, times, 0);

	return 0;
}

/**
 * Process a directory entry
 */
static int process_directory_entry(struct f2fs_sb_info *sbi, nid_t dir_ino,
				struct f2fs_dir_entry *dentry, char *filename,
				int name_len, const char *parent_path)
{
	char *name = NULL;
	char *path = NULL;
	int ret = 0;
	nid_t ino = le32_to_cpu(dentry->ino);
	mode_t mode;
	struct f2fs_inode *inode = NULL;
	struct f2fs_node *node_blk = NULL;
	struct node_info ni;
	void *xattr_addr = NULL;
	char *selinux_ctx = NULL;
	char *cap_str = NULL;
	FILE *fc_fp = NULL;

	/* Skip . and .. */
	if (name_len == 1 && filename[0] == '.')
		return 0;
	if (name_len == 2 && filename[0] == '.' && filename[1] == '.')
		return 0;

	fprintf(stderr, "DEBUG: process_directory_entry: name_len=%d, ino=%u\n", name_len, ino);

	/* Allocate name buffer */
	name = malloc(name_len + 1);
	if (!name)
		return -ENOMEM;
	memcpy(name, filename, name_len);
	name[name_len] = '\0';

	fprintf(stderr, "DEBUG: process_directory_entry: name='%s'\n", name);

	/* Build full path */
	ret = asprintf(&path, "%s/%s", parent_path, name);
	if (ret < 0) {
		ret = -ENOMEM;
		goto out;
	}

	fprintf(stderr, "DEBUG: process_directory_entry: path='%s'\n", path);

	EXTRACT_DBG(2, "Processing: %s (ino=%u)\n", path, ino);

	/* Get node info */
	fprintf(stderr, "DEBUG: process_directory_entry: about to call get_node_info\n");
	get_node_info(sbi, ino, &ni);
	fprintf(stderr, "DEBUG: process_directory_entry: ni.ino=%u, ni.blk_addr=%u, ni.version=%u\n",
		ni.ino, ni.blk_addr, ni.version);

	/* Read inode */
	node_blk = calloc(F2FS_BLKSIZE, 1);
	if (!node_blk) {
		ret = -ENOMEM;
		goto out;
	}

	fprintf(stderr, "DEBUG: process_directory_entry: about to read block %u\n", ni.blk_addr);
	ret = dev_read_block(node_blk, ni.blk_addr);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to read inode block for %s: %s\n", path, strerror(errno));
		goto out;
	}
	fprintf(stderr, "DEBUG: process_directory_entry: block read successful\n");

	inode = &node_blk->i;
	mode = le16_to_cpu(inode->i_mode);
	fprintf(stderr, "DEBUG: process_directory_entry: mode=0x%x, i_links=%u\n", mode, le32_to_cpu(inode->i_links));

	/* Read xattrs for SELinux context and capabilities */
	fprintf(stderr, "DEBUG: process_directory_entry: about to read xattrs\n");
	u64 xattr_size = 0;
	xattr_addr = read_all_xattrs_wrapper(sbi, node_blk, &xattr_size);
	if (xattr_addr) {
		get_selinux_context(xattr_addr, xattr_size, &selinux_ctx);
		get_capabilities(xattr_addr, xattr_size, &cap_str);
	}
	fprintf(stderr, "DEBUG: process_directory_entry: xattrs done\n");

	/* Convert extraction path to mount-point-relative path for config files */
	char *config_path = get_mount_point_path(path);
	int is_root_for_system_as_root = 0;

	if (config_path) {
		/* Handle rootfs context for root directory when mount_point is "/" */
		if (strcmp(config_path, "/") == 0 && ext_cfg.mount_point && strcmp(ext_cfg.mount_point, "/") == 0) {
			/* Root directory on system-as-root should have rootfs context */
			free(selinux_ctx);
			selinux_ctx = strdup("u:object_r:rootfs:s0");
			is_root_for_system_as_root = 1;
		}

		/* Add to file contexts list */
		add_file_context(config_path, selinux_ctx);

		/* Write fs_config entry */
		if (ext_cfg.fs_config_path) {
			FILE *fs_fp = fopen(ext_cfg.fs_config_path, "a");
			if (fs_fp) {
				uid_t write_uid = is_root_for_system_as_root ? 0 : le32_to_cpu(inode->i_uid);
				gid_t write_gid = is_root_for_system_as_root ? 0 : le32_to_cpu(inode->i_gid);
				mode_t write_mode = is_root_for_system_as_root ? 0755 : mode;
				write_fs_config_entry(fs_fp, config_path,
					write_uid,
					write_gid,
					write_mode,
					cap_str);
				fclose(fs_fp);
			}
		}
		free(config_path);
	} else {
		/* Fallback: use original path */
		add_file_context(path, selinux_ctx);
		if (ext_cfg.fs_config_path) {
			FILE *fs_fp = fopen(ext_cfg.fs_config_path, "a");
			if (fs_fp) {
				write_fs_config_entry(fs_fp, path,
					le32_to_cpu(inode->i_uid),
					le32_to_cpu(inode->i_gid),
					mode,
					cap_str);
				fclose(fs_fp);
			}
		}
	}

	/* Handle based on file type */
	fprintf(stderr, "DEBUG: process_directory_entry: mode=0x%x, S_ISDIR=%d, S_ISREG=%d\n",
		mode, S_ISDIR(mode), S_ISREG(mode));
	if (S_ISDIR(mode)) {
		fprintf(stderr, "DEBUG: process_directory_entry: calling extract_directory recursively\n");
		ret = extract_directory(sbi, ino, path);
		fprintf(stderr, "DEBUG: process_directory_entry: extract_directory returned %d\n", ret);
	} else if (S_ISREG(mode)) {
		/* Check for hard links */
		u32 links = le32_to_cpu(inode->i_links);
		if (links > 1) {
			char *existing = find_hardlink_path(ino);
			if (existing) {
				/* Create hard link */
				ret = create_extracted_hardlink(path, existing);
				if (ret == 0)
					stat_hardlinks_created++;
			} else {
				/* First occurrence - store path and extract file */
				add_hardlink_entry(ino, path);
				ret = extract_regular_file(sbi, ino, path, node_blk);
			}
		} else {
			ret = extract_regular_file(sbi, ino, path, node_blk);
		}
	} else if (S_ISLNK(mode)) {
		char *target = extract_symlink_target(sbi, inode, ino);
		if (target) {
			ret = create_extracted_symlink(path, target,
				le32_to_cpu(inode->i_uid),
				le32_to_cpu(inode->i_gid));
			free(target);
		}
	} else if (S_ISCHR(mode) || S_ISBLK(mode)) {
		dev_t dev = 0;
		/* Device major/minor stored in inode i_addr */
		/* This is architecture dependent - just use 0 for now */
		ret = create_extracted_device(path, mode,
			le32_to_cpu(inode->i_uid),
			le32_to_cpu(inode->i_gid), dev);
	} else if (S_ISFIFO(mode)) {
		ret = create_extracted_fifo(path, mode,
			le32_to_cpu(inode->i_uid),
			le32_to_cpu(inode->i_gid));
	} else if (S_ISSOCK(mode)) {
		ret = create_extracted_socket(path, mode,
			le32_to_cpu(inode->i_uid),
			le32_to_cpu(inode->i_gid));
	}

	if (ret < 0) {
		stat_errors++;
	}

	fprintf(stderr, "DEBUG: process_directory_entry: returning %d\n", ret);
out:
	fprintf(stderr, "DEBUG: process_directory_entry: cleaning up\n");
	free(name);
	free(path);
	free(node_blk);
	free(xattr_addr);
	free(selinux_ctx);
	free(cap_str);
	fprintf(stderr, "DEBUG: process_directory_entry: done\n");

	return ret;
}

/**
 * Traverse directory dentries (inline or block)
 */
static int traverse_dentries(struct f2fs_sb_info *sbi, nid_t dir_ino,
				const char *dir_path, void *dentry_data,
				int dentry_type)
{
	struct f2fs_dentry_ptr d;
	int i;

	fprintf(stderr, "DEBUG: traverse_dentries called, dentry_type=%d\n", dentry_type);

	if (dentry_type == 0) {
		/* Inline dentry - use node_blk to get proper inline sizes */
		struct f2fs_node *node_blk = (struct f2fs_node *)dentry_data;
		/* For inline dentries, the data starts at i_addr[get_extra_isize(node_blk)].
		 * Note: inline_data_addr() adds DEF_INLINE_RESERVED_SIZE which is meant
		 * for inline file data, not inline dentries. The inline dentry bitmap
		 * is at i_addr[get_extra_isize(node_blk)], not i_addr[get_extra_isize(node_blk) + DEF_INLINE_RESERVED_SIZE].
		 */
		void *inline_dentry_data = (void *)&node_blk->i.i_addr[get_extra_isize(node_blk)];
		fprintf(stderr, "DEBUG: inline dentry, extra_isize=%d\n", get_extra_isize(node_blk));
		make_dentry_ptr(&d, node_blk, inline_dentry_data, 2);
	} else {
		/* Regular dentry block */
		fprintf(stderr, "DEBUG: regular dentry block\n");
		make_dentry_ptr(&d, NULL, dentry_data, 1);
	}

	fprintf(stderr, "DEBUG: make_dentry_ptr done, d.max=%d, d.bitmap=%p, d.dentry=%p\n",
		d.max, (void*)d.bitmap, (void*)d.dentry);

	for (i = 0; i < d.max; i++) {
		if (test_bit_le(i, d.bitmap) == 0)
			continue;

		fprintf(stderr, "DEBUG: processing entry %d\n", i);
		struct f2fs_dir_entry *entry = &d.dentry[i];
		u16 name_len = le16_to_cpu(entry->name_len);
		u32 ino = le32_to_cpu(entry->ino);

		/* Validate entry data before processing */
		if (name_len == 0 || name_len > F2FS_NAME_LEN) {
			fprintf(stderr, "DEBUG: skipping entry %d due to invalid name_len=%u\n", i, name_len);
			continue;
		}
		if (ino == 0 || ino > 0xFFFFFF) {
			fprintf(stderr, "DEBUG: skipping entry %d due to invalid ino=%u\n", i, ino);
			continue;
		}

		fprintf(stderr, "DEBUG: calling process_directory_entry for entry %d\n", i);
		process_directory_entry(sbi, dir_ino, entry, (char *)d.filename[i],
					name_len, dir_path);
	}

	return 0;
}

/**
 * Extract directory contents
 */
static int extract_directory(struct f2fs_sb_info *sbi, nid_t dir_ino,
				const char *path)
{
	struct f2fs_node *node_blk = NULL;
	struct f2fs_inode *inode = NULL;
	struct node_info ni;
	int ret = 0;
	mode_t mode;
	uid_t uid;
	gid_t gid;

	fprintf(stderr, "DEBUG: extract_directory called, dir_ino=%u, path=%s\n", dir_ino, path);
	EXTRACT_DBG(2, "Extracting directory: %s (ino=%u)\n", path, dir_ino);

	/* Create the directory */
	get_node_info(sbi, dir_ino, &ni);
	fprintf(stderr, "DEBUG: get_node_info returned, blk_addr=%u\n", ni.blk_addr);

	node_blk = calloc(F2FS_BLKSIZE, 1);
	if (!node_blk)
		return -ENOMEM;

	fprintf(stderr, "DEBUG: about to read block at addr %u\n", ni.blk_addr);
	ret = dev_read_block(node_blk, ni.blk_addr);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to read directory inode block for %s: %s\n",
			path, strerror(errno));
		goto out;
	}
	fprintf(stderr, "DEBUG: block read successful\n");

	inode = &node_blk->i;
	mode = le16_to_cpu(inode->i_mode);
	uid = le32_to_cpu(inode->i_uid);
	gid = le32_to_cpu(inode->i_gid);

	fprintf(stderr, "DEBUG: inode mode=0x%x, inline=0x%x\n", mode, inode->i_inline);

	/* Create directory with proper permissions */
	ret = create_extracted_dir(path, mode, uid, gid);
	if (ret < 0 && errno != EEXIST) {
		EXTRACT_DBG(0, "Failed to create directory %s: %s\n", path, strerror(errno));
		goto out;
	}
	fprintf(stderr, "DEBUG: directory created or exists\n");

	/* Read directory entries */
	/* First check for inline dentries */
	if (inode->i_inline & F2FS_INLINE_DENTRY) {
		fprintf(stderr, "DEBUG: processing inline dentries\n");
		traverse_dentries(sbi, dir_ino, path, node_blk, 0);
	} else {
		unsigned int i;
		block_t blkaddr;
		char buf[F2FS_BLKSIZE];

		/*
		 * Direct node addresses: i_addr[] layout is:
		 * [0 ... get_extra_isize(node_blk)-1] = extra attributes
		 * [get_extra_isize(node_blk) ... get_extra_isize(node_blk) + ADDRS_PER_INODE - 1] = data blocks
		 */
		for (i = 0; i < ADDRS_PER_INODE(&node_blk->i); i++) {
			blkaddr = le32_to_cpu(node_blk->i.i_addr[get_extra_isize(node_blk) + i]);
			if (blkaddr == NULL_ADDR)
				continue;

			ret = dev_read_block(buf, blkaddr);
			if (ret < 0) {
				EXTRACT_DBG(0, "Failed to read dentry block at %u\n", blkaddr);
				continue;
			}

			traverse_dentries(sbi, dir_ino, path, buf, 1);
		}
	}
	fprintf(stderr, "DEBUG: extract_directory completed\n");

out:
	free(node_blk);
	return ret;
}

/**
 * Extract root filesystem
 */
static int extract_root(struct f2fs_sb_info *sbi)
{
	nid_t root_ino = F2FS_ROOT_INO(sbi);
	struct f2fs_node *node_blk = NULL;
	struct node_info ni;
	char *selinux_ctx = NULL;
	char *cap_str = NULL;
	char *config_path = NULL;
	int ret = 0;
	u64 xattr_size = 0;

	fprintf(stderr, "DEBUG: extract_root called, root_ino=%u\n", root_ino);
	EXTRACT_DBG(1, "Extracting root filesystem from ino %u\n", root_ino);

	/* Create root directory in output */
	create_extracted_dir(ext_cfg.output_dir, 0755, 0, 0);

	/* Read root inode for metadata */
	node_blk = calloc(F2FS_BLKSIZE, 1);
	if (!node_blk) {
		ret = -ENOMEM;
		goto out;
	}

	get_node_info(sbi, root_ino, &ni);
	ret = dev_read_block(node_blk, ni.blk_addr);
	if (ret < 0) {
		EXTRACT_DBG(0, "Failed to read root inode block: %s\n", strerror(errno));
		goto out;
	}

	/* Get SELinux context and capabilities from xattrs */
	void *xattr_addr = read_all_xattrs_wrapper(sbi, node_blk, &xattr_size);
	if (xattr_addr) {
		get_selinux_context(xattr_addr, xattr_size, &selinux_ctx);
		get_capabilities(xattr_addr, xattr_size, &cap_str);
	}

	/* Write root entry to file_contexts and fs_config */
	config_path = get_mount_point_path(ext_cfg.output_dir);
	if (config_path) {
		/* Handle rootfs context for system-as-root */
		if (strcmp(config_path, "/") == 0 && ext_cfg.mount_point &&
		    strcmp(ext_cfg.mount_point, "/") == 0) {
			free(selinux_ctx);
			selinux_ctx = strdup("u:object_r:rootfs:s0");
		}

		/* Write to file_contexts */
		add_file_context(config_path, selinux_ctx);

		/* Write to fs_config */
		if (ext_cfg.fs_config_path) {
			FILE *fs_fp = fopen(ext_cfg.fs_config_path, "a");
			if (fs_fp) {
				if (strcmp(config_path, "/") == 0 && ext_cfg.mount_point &&
				    strcmp(ext_cfg.mount_point, "/") == 0) {
					/* system-as-root: use fixed values */
					write_fs_config_entry(fs_fp, config_path, 0, 0, 0755, cap_str);
				} else {
					/* Regular: use values from inode */
					write_fs_config_entry(fs_fp, config_path,
						le32_to_cpu(node_blk->i.i_uid),
						le32_to_cpu(node_blk->i.i_gid),
						le16_to_cpu(node_blk->i.i_mode),
						cap_str);
				}
				fclose(fs_fp);
			}
		}
		free(config_path);
	}

	/* Extract root directory contents */
	ret = extract_directory(sbi, root_ino, ext_cfg.output_dir);

out:
	free(selinux_ctx);
	free(cap_str);
	free(node_blk);
	return ret;
}

/**
 * Print usage
 */
static void print_usage(const char *prog)
{
	printf("Usage: %s [options] <image_file>\n", prog);
	printf("\nOptions:\n");
	printf("  -o, --output-dir <dir>    Output directory for extracted files (required)\n");
	printf("  -f, --file-contexts <file> Output file for file_contexts (required)\n");
	printf("  -c, --fs-config <file>    Output file for fs_config (required)\n");
	printf("  -m, --mount-point <path>  Mount point path (e.g., / or /system) for config files\n");
	printf("  -p, --prefix <path>       Prefix path to strip from paths in config files\n");
	printf("  -d, --debug <level>       Debug level (default: 0)\n");
	printf("  -V, --version             Show version\n");
	printf("  -h, --help                Show help\n");
	printf("\nExamples:\n");
	printf("  # Extract system-as-root image:\n");
	printf("  %s -o /tmp/system -f file_contexts -c fs_config -m / system.img\n", prog);
	printf("  # Extract regular system partition:\n");
	printf("  %s -o /tmp/system -f file_contexts -c fs_config -m /system system.img\n", prog);
}

/**
 * Print version
 */
static void print_version(void)
{
	printf("f2fs_extractor version %s\n", PACKAGE_VERSION);
}

/**
 * Parse command line arguments
 */
static int parse_args(int argc, char *argv[])
{
	int opt;
	struct option long_options[] = {
		{ "output-dir",      required_argument, 0, 'o' },
		{ "file-contexts",   required_argument, 0, 'f' },
		{ "fs-config",       required_argument, 0, 'c' },
		{ "mount-point",     required_argument, 0, 'm' },
		{ "prefix",          required_argument, 0, 'p' },
		{ "debug",           required_argument, 0, 'd' },
		{ "version",         no_argument,       0, 'V' },
		{ "help",            no_argument,       0, 'h' },
		{ 0, 0, 0, 0 }
	};

	while ((opt = getopt_long(argc, argv, "o:f:c:m:p:d:Vh", long_options, NULL)) != -1) {
		switch (opt) {
		case 'o':
			ext_cfg.output_dir = optarg;
			break;
		case 'f':
			ext_cfg.file_contexts_path = optarg;
			break;
		case 'c':
			ext_cfg.fs_config_path = optarg;
			break;
		case 'm':
			ext_cfg.mount_point = optarg;
			break;
		case 'p':
			ext_cfg.prefix_to_strip = optarg;
			break;
		case 'd':
			ext_cfg.debug_level = atoi(optarg);
			break;
		case 'V':
			print_version();
			exit(0);
		case 'h':
			print_usage(argv[0]);
			exit(0);
		default:
			print_usage(argv[0]);
			return -EINVAL;
		}
	}

	/* Check for required arguments */
	if (!ext_cfg.output_dir || !ext_cfg.file_contexts_path || !ext_cfg.fs_config_path) {
		fprintf(stderr, "Error: --output-dir, --file-contexts, and --fs-config are required\n");
		print_usage(argv[0]);
		return -EINVAL;
	}

	/* Positional argument: image file */
	if (optind >= argc) {
		fprintf(stderr, "Error: Image file argument is required\n");
		print_usage(argv[0]);
		return -EINVAL;
	}

	ext_cfg.image_path = argv[optind];

	return 0;
}

/**
 * Initialize output files
 */
static int init_output_files(void)
{
	/* Truncate/reset file_contexts */
	FILE *fp = fopen(ext_cfg.file_contexts_path, "w");
	if (!fp) {
		EXTRACT_DBG(0, "Failed to create file_contexts file: %s\n", strerror(errno));
		return -errno;
	}
	fclose(fp);

	/* Truncate/reset fs_config with header comment */
	fp = fopen(ext_cfg.fs_config_path, "w");
	if (!fp) {
		EXTRACT_DBG(0, "Failed to create fs_config file: %s\n", strerror(errno));
		return -errno;
	}
	fprintf(fp, "# <path> <uid> <gid> <mode> <capabilities>\n");
	fclose(fp);

	return 0;
}

/**
 * Print extraction statistics
 */
static void print_statistics(void)
{
	printf("\nExtraction Statistics:\n");
	printf("  Files extracted:    %lu\n", (unsigned long)stat_files_extracted);
	printf("  Directories created: %lu\n", (unsigned long)stat_dirs_created);
	printf("  Symlinks created:   %lu\n", (unsigned long)stat_symlinks_created);
	printf("  Hardlinks created:  %lu\n", (unsigned long)stat_hardlinks_created);
	printf("  Errors:             %lu\n", (unsigned long)stat_errors);
}

/**
 * Main entry point
 */
int main(int argc, char *argv[])
{
	struct f2fs_fsck *fsck = NULL;
	struct f2fs_sb_info *sbi = NULL;
	int ret;

	/* Initialize config */
	memset(&ext_cfg, 0, sizeof(ext_cfg));
	ext_cfg.debug_level = 0;

	/* Parse arguments */
	ret = parse_args(argc, argv);
	if (ret < 0)
		return ret ? ret : 1;

	/* Initialize output files */
	ret = init_output_files();
	if (ret < 0) {
		fprintf(stderr, "Failed to initialize output files\n");
		return ret;
	}

	/* Allocate f2fs_fsck structure */
	fsck = calloc(1, sizeof(struct f2fs_fsck));
	if (!fsck) {
		fprintf(stderr, "Failed to allocate f2fs_fsck\n");
		return 1;
	}

	/* Set up sbi pointer and back-pointer */
	sbi = &fsck->sbi;
	sbi->fsck = fsck;

	/* Initialize library configuration */
	f2fs_init_configuration();

	/* Configure device */
	c.devices[0].path = ext_cfg.image_path;
	c.ndevs = 1;
	c.func = DUMP;  /* Use DUMP to skip mount check */
	c.dbg_lv = ext_cfg.debug_level;

	/* Open device and get filesystem info */
	ret = f2fs_get_device_info();
	if (ret < 0) {
		fprintf(stderr, "Failed to get device info for %s: %s\n",
			ext_cfg.image_path, strerror(errno));
		free(fsck);
		return ret;
	}

	ret = f2fs_get_f2fs_info();
	if (ret < 0) {
		fprintf(stderr, "Failed to get F2FS info: %s\n",
			strerror(errno));
		free(fsck);
		return ret;
	}

	/* Mount the filesystem */
	ret = f2fs_do_mount(sbi);
	if (ret < 0) {
		fprintf(stderr, "Failed to mount F2FS image: %s\n",
			strerror(errno));
		free(fsck);
		return ret;
	}

	/* Initialize fsck context for directory traversal */
	fprintf(stderr, "DEBUG: About to call fsck_init\n");
	fsck_init(sbi);
	fprintf(stderr, "DEBUG: fsck_init returned\n");

	EXTRACT_DBG(1, "Starting extraction from %s to %s\n",
		ext_cfg.image_path, ext_cfg.output_dir);

	/* Extract root filesystem */
	ret = extract_root(sbi);
	if (ret < 0) {
		fprintf(stderr, "Failed to extract root filesystem: %s\n",
			strerror(errno));
	}

	/* Write file contexts */
	ret = write_file_contexts(ext_cfg.file_contexts_path);
	if (ret < 0) {
		fprintf(stderr, "Failed to write file_contexts: %s\n",
			strerror(errno));
	}

	/* Cleanup */
	f2fs_do_umount(sbi);

	free_hardlink_list();
	free_file_context_list();
	free(fsck);

	print_statistics();

	return ret < 0 ? 1 : 0;
}
