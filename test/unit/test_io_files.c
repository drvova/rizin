// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Tests of the I/O plugins for files and memory

#include <rz_io.h>
#include "minunit.h"

static char *create_file(const char *prefix, const void *content, size_t size) {
	char *path = NULL;
	int fd = rz_file_mkstemp(prefix, &path);
	if (fd < 0) {
		return NULL;
	}
	close(fd);
	if (!rz_file_dump(path, content, size, false)) {
		RZ_FREE(path);
	}
	return path;
}

static void remove_file(char *path) {
	rz_file_rm(path);
	free(path);
}

static RzIO *new_io(void) {
	RzIO *io = rz_io_new();
	io->ff = true;
	io->Oxff = 0xff;
	return io;
}

static RzIODesc *open_file(RzIO *io, const char *scheme, const char *path, const char *suffix, int perm) {
	char *uri = rz_str_newf("%s%s%s", scheme, path, suffix);
	RzIODesc *desc = rz_io_open_nomap(io, uri, perm, 0);
	free(uri);
	return desc;
}

/// Whether the sparse formats store \p size bytes at \p addr so that they can be read again
static bool roundtrip(const char *scheme, const char *empty_file, ut64 addr, size_t size) {
	ut8 *data = malloc(size);
	ut8 *result = calloc(1, size);
	for (size_t i = 0; i < size; i++) {
		data[i] = i * 7 + 1;
	}
	char *path = create_file("rz_io_roundtrip", empty_file, strlen(empty_file));
	RzIO *io = new_io();
	RzIODesc *desc = open_file(io, scheme, path, "", RZ_PERM_RW);
	bool ok = desc && rz_io_fd_write_at(io, desc->fd, addr, data, size) == size;
	rz_io_free(io);

	io = new_io();
	desc = open_file(io, scheme, path, "", RZ_PERM_R);
	ok = ok && desc && rz_io_desc_size(desc) == addr + size &&
		rz_io_fd_read_at(io, desc->fd, addr, result, size) == size && !memcmp(data, result, size);
	rz_io_free(io);
	remove_file(path);
	free(data);
	free(result);
	return ok;
}

static const char *sparse_files[][2] = {
	{ "ihex://", ":00000001FF\n" },
	{ "srec://", "S9030000FC\n" },
	{ "titxt://", "q\n" },
};

bool test_rz_io_sparse_file_roundtrip(void) {
	const size_t sizes[] = { 1, 2, 15, 16, 17, 63, 64, 65, 66, 128, 129, 4095, 4096, 4097, 65535, 65536, 65537 };
	const ut64 addresses[] = { 0, 1, 0xfff8, 0x10000, 0x12345 };
	for (size_t f = 0; f < RZ_ARRAY_SIZE(sparse_files); f++) {
		for (size_t s = 0; s < RZ_ARRAY_SIZE(sizes); s++) {
			for (size_t a = 0; a < RZ_ARRAY_SIZE(addresses); a++) {
				mu_assert_true(roundtrip(sparse_files[f][0], sparse_files[f][1], addresses[a], sizes[s]), sparse_files[f][0]);
			}
		}
		mu_assert_true(roundtrip(sparse_files[f][0], sparse_files[f][1], 0xffffffff, 1), "last address");
	}
	mu_end;
}

bool test_rz_io_sparse_file_address_limit(void) {
	// The formats have 32-bit addresses.
	for (size_t f = 0; f < RZ_ARRAY_SIZE(sparse_files); f++) {
		const char *content = sparse_files[f][1];
		char *path = create_file("rz_io_limit", content, strlen(content));
		RzIO *io = new_io();
		RzIODesc *desc = open_file(io, sparse_files[f][0], path, "", RZ_PERM_RW);
		mu_assert_notnull(desc, "open");
		mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 0x100000000, (const ut8 *)"A", 1), -1, "write after the last address");
		mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 0xffffffff, (const ut8 *)"AB", 2), -1, "write across the last address");
		mu_assert_false(rz_io_desc_resize(desc, 0x100000001), "resize after the last address");
		mu_assert_eq(rz_io_desc_size(desc), 0, "size");
		char *result = rz_file_slurp(path, NULL);
		mu_assert_streq_free(result, content, "unchanged file");
		rz_io_free(io);
		remove_file(path);
	}
	mu_end;
}

bool test_rz_io_sparse_file_sequential_read(void) {
	const char *files[][2] = {
		{ "ihex://", ":0200000041427B\n:02001000434467\n:00000001FF\n" },
		{ "srec://", "S10500004142"
			     "77\n"
			     "S10500104344"
			     "63\n"
			     "S9030000FC\n" },
		{ "titxt://", "@0000\n41 42\n@0010\n43 44\nq\n" },
	};
	for (size_t f = 0; f < RZ_ARRAY_SIZE(files); f++) {
		char *path = create_file("rz_io_sequential", files[f][1], strlen(files[f][1]));
		RzIO *io = new_io();
		RzIODesc *desc = open_file(io, files[f][0], path, "", RZ_PERM_R);
		mu_assert_notnull(desc, files[f][0]);
		ut8 buf[8];
		mu_assert_eq(rz_io_fd_read_at(io, desc->fd, 0, buf, sizeof(buf)), sizeof(buf), "first read");
		mu_assert_memeq(buf, (const ut8 *)"AB\xff\xff\xff\xff\xff\xff", sizeof(buf), "first read");
		mu_assert_eq(rz_io_fd_read(io, desc->fd, buf, sizeof(buf)), sizeof(buf), "second read");
		mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", sizeof(buf), "second read");
		mu_assert_eq(rz_io_fd_read(io, desc->fd, buf, sizeof(buf)), sizeof(buf), "third read");
		mu_assert_memeq(buf, (const ut8 *)"CD\xff\xff\xff\xff\xff\xff", sizeof(buf), "third read");
		rz_io_free(io);
		remove_file(path);
	}
	mu_end;
}

bool test_rz_io_srec_section_of_maximum_size(void) {
	// 771 contiguous records with 85 bytes are a section of 65535 bytes.
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	for (ut32 address = 0; address < 65535; address += 85) {
		ut8 checksum = 88 + (address & 0xff) + (address >> 8) + (ut8)(85 * 0x5a);
		rz_strbuf_appendf(&sb, "S158%04X", address);
		for (size_t i = 0; i < 85; i++) {
			rz_strbuf_append(&sb, "5A");
		}
		rz_strbuf_appendf(&sb, "%02X\n", (ut8)~checksum);
	}
	rz_strbuf_append(&sb, "S9030000FC\n");
	char *path = create_file("rz_io_srec", rz_strbuf_get(&sb), rz_strbuf_length(&sb));
	rz_strbuf_fini(&sb);
	RzIO *io = new_io();
	RzIODesc *desc = open_file(io, "srec://", path, "", RZ_PERM_R);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_desc_size(desc), 65535, "size");
	ut8 b = 0;
	mu_assert_eq(rz_io_fd_read_at(io, desc->fd, 65534, &b, 1), 1, "read");
	mu_assert_eq(b, 0x5a, "last byte");
	rz_io_free(io);
	remove_file(path);
	mu_end;
}

bool test_rz_io_titxt_without_end(void) {
	const char *files[] = { "@1000\n00 01\n", "@1000\n00\n@2000\n01 ", "@1000 01 02 03\r\n" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(files); i++) {
		char *path = create_file("rz_io_titxt", files[i], strlen(files[i]));
		RzIO *io = new_io();
		mu_assert_null(open_file(io, "titxt://", path, "", RZ_PERM_R), "a file without the end marker is malformed");
		rz_io_free(io);
		remove_file(path);
	}
	mu_end;
}

bool test_rz_io_null(void) {
	RzIO *io = new_io();
	RzIODesc *desc = rz_io_open_nomap(io, "null://8", RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_desc_size(desc), 8, "size");
	ut8 buf[16];
	memset(buf, 0xaa, sizeof(buf));
	mu_assert_eq(rz_io_fd_read_at(io, desc->fd, 0, buf, sizeof(buf)), 8, "read is limited by the size");
	mu_assert_eq(buf[7], 0, "last byte");
	mu_assert_eq(buf[8], 0xaa, "byte after the end");
	mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 0, buf, 6), 6, "write");
	mu_assert_eq(rz_io_fd_write(io, desc->fd, buf, 6), 2, "partial write");
	mu_assert_eq(rz_io_fd_seek(io, desc->fd, 0, RZ_IO_SEEK_CUR), 8, "offset after a partial write");

	mu_assert_true(rz_io_desc_resize(desc, 4), "shrink");
	mu_assert_eq(rz_io_fd_seek(io, desc->fd, 0, RZ_IO_SEEK_CUR), 4, "the offset moves to the new end");
	mu_assert_true(rz_io_desc_resize(desc, 32), "grow");
	mu_assert_eq(rz_io_desc_size(desc), 32, "size after growing");
	mu_assert_true(rz_io_desc_resize(desc, 0), "resize to 0");
	mu_assert_eq(rz_io_desc_size(desc), 0, "size after resize to 0");
	memset(buf, 0xaa, sizeof(buf));
	mu_assert_eq(rz_io_fd_read(io, desc->fd, buf, 1), 0, "nothing to read");
	mu_assert_eq(buf[0], 0xaa, "untouched");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_malloc_size(void) {
	RzIO *io = new_io();
	mu_assert_null(rz_io_open_nomap(io, "malloc://0", RZ_PERM_RW, 0), "no bytes");
	mu_assert_null(rz_io_open_nomap(io, "malloc://0x80000000", RZ_PERM_RW, 0), "too many bytes");
	mu_assert_null(rz_io_open_nomap(io, "malloc://0x100000001", RZ_PERM_RW, 0), "the size must not be truncated");
	mu_assert_null(rz_io_open_nomap(io, "hex://xyz", RZ_PERM_RW, 0), "invalid hex string");
	RzIODesc *desc = rz_io_open_nomap(io, "hex://414243", RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "hex");
	mu_assert_eq(rz_io_desc_size(desc), 3, "size");
	rz_io_free(io);
	mu_end;
}

bool test_rz_io_gzip(void) {
	RzIO *io = new_io();
	// These must fail without touching memory after the end of the URI.
	char *uri = rz_str_dup("gzip://");
	mu_assert_null(rz_io_open_nomap(io, uri, RZ_PERM_R, 0), "no path");
	free(uri);
	mu_assert_null(rz_io_open_nomap(io, "gzip:///nonexistent/file.gz", RZ_PERM_R, 0), "no file");
	char *path = create_file("rz_io_gzip", "", 0);
	mu_assert_null(open_file(io, "gzip://", path, "", RZ_PERM_R), "empty file");
	remove_file(path);

	ut8 data[100];
	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = i;
	}
	int consumed, packed_size;
	ut8 *packed = rz_deflatew(data, sizeof(data), &consumed, &packed_size, 15 + 16);
	mu_assert_notnull(packed, "deflate");
	path = create_file("rz_io_gzip", packed, packed_size);
	free(packed);
	RzIODesc *desc = open_file(io, "gzip://", path, "", RZ_PERM_RW);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_desc_size(desc), sizeof(data), "size");
	ut8 buf[60];
	mu_assert_eq(rz_io_fd_read_at(io, desc->fd, 0, buf, sizeof(buf)), sizeof(buf), "first read");
	mu_assert_memeq(buf, data, sizeof(buf), "first read");
	mu_assert_eq(rz_io_fd_read(io, desc->fd, buf, sizeof(buf)), 40, "second read");
	mu_assert_memeq(buf, data + 60, 40, "second read");
	mu_assert_eq(buf[40], 0xff, "after the end");
	mu_assert_false(rz_io_desc_resize(desc, 0x100000001), "the size must not be truncated");
	mu_assert_eq(rz_io_desc_size(desc), sizeof(data), "size after a failed resize");
	rz_io_free(io);
	remove_file(path);
	mu_end;
}

bool test_rz_io_sparse(void) {
	RzIO *io = new_io();
	RzIODesc *desc = rz_io_open_nomap(io, "sparse://4", RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_desc_size(desc), 4, "size");
	mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 0x1000, (const ut8 *)"ab", 2), 2, "write");
	mu_assert_eq(rz_io_fd_write(io, desc->fd, (const ut8 *)"cd", 2), 2, "second write");
	ut8 buf[6];
	mu_assert_eq(rz_io_fd_read_at(io, desc->fd, 0xfff, buf, sizeof(buf)), sizeof(buf), "read");
	mu_assert_memeq(buf, (const ut8 *)"\xff"
					  "abcd\xff",
		sizeof(buf), "read");
	// The buffer must be released with its chunks.
	rz_io_free(io);
	mu_end;
}

/// ZIP archive with the stored files "a" ("hello") and \p name ("world")
static ut8 *create_zip(const char *name, size_t *size) {
	RzBuffer *b = rz_buf_new_with_bytes(NULL, 0);
	const char *names[] = { "a", name };
	const char *contents[] = { "hello", "world" };
	const ut32 crcs[] = { 0x3610a686, 0x3a771143 };
	ut32 offsets[2];
	for (size_t i = 0; i < 2; i++) {
		offsets[i] = rz_buf_size(b);
		ut8 header[30] = { 'P', 'K', 3, 4, 10 };
		rz_write_le32(header + 14, crcs[i]);
		rz_write_le32(header + 18, 5);
		rz_write_le32(header + 22, 5);
		rz_write_le16(header + 26, strlen(names[i]));
		rz_buf_append_bytes(b, header, sizeof(header));
		rz_buf_append_bytes(b, (const ut8 *)names[i], strlen(names[i]));
		rz_buf_append_bytes(b, (const ut8 *)contents[i], 5);
	}
	const ut32 directory = rz_buf_size(b);
	for (size_t i = 0; i < 2; i++) {
		ut8 header[46] = { 'P', 'K', 1, 2, 10, 0, 10 };
		rz_write_le32(header + 16, crcs[i]);
		rz_write_le32(header + 20, 5);
		rz_write_le32(header + 24, 5);
		rz_write_le16(header + 28, strlen(names[i]));
		rz_write_le32(header + 42, offsets[i]);
		rz_buf_append_bytes(b, header, sizeof(header));
		rz_buf_append_bytes(b, (const ut8 *)names[i], strlen(names[i]));
	}
	ut8 end[22] = { 'P', 'K', 5, 6 };
	rz_write_le16(end + 8, 2);
	rz_write_le16(end + 10, 2);
	rz_write_le32(end + 12, rz_buf_size(b) - directory);
	rz_write_le32(end + 16, directory);
	rz_buf_append_bytes(b, end, sizeof(end));
	*size = rz_buf_size(b);
	ut8 *result = malloc(*size);
	rz_buf_read_at(b, 0, result, *size);
	rz_buf_free(b);
	return result;
}

static char *create_zip_file(const char *name) {
	size_t size;
	ut8 *zip = create_zip(name, &size);
	char *path = create_file("rz_io_zip", zip, size);
	free(zip);
	return path;
}

static bool zip_contains(const char *path, const char *entry, const char *expect) {
	RzIO *io = new_io();
	RzIODesc *desc = open_file(io, "zip://", path, entry, RZ_PERM_R);
	const size_t size = strlen(expect);
	ut8 buf[32] = { 0 };
	bool ok = desc && rz_io_desc_size(desc) == size && rz_io_fd_read_at(io, desc->fd, 0, buf, sizeof(buf)) == size && !memcmp(buf, expect, size);
	rz_io_free(io);
	return ok;
}

bool test_rz_io_zip_write(void) {
	char *path = create_zip_file("b");
	mu_assert_true(zip_contains(path, "//a", "hello"), "first file");
	mu_assert_true(zip_contains(path, "//b", "world"), "second file");
	mu_assert_true(zip_contains(path, "::1", "world"), "second file by index");

	RzIO *io = new_io();
	RzIODesc *desc = open_file(io, "zip://", path, "//b", RZ_PERM_RW);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 1, (const ut8 *)"ORLDS", 5), 5, "write");
	mu_assert_eq(rz_io_desc_size(desc), 6, "size");
	mu_assert_true(zip_contains(path, "//b", "wORLDS"), "the write is stored immediately");
	mu_assert_true(rz_io_desc_resize(desc, 3), "resize");
	mu_assert_true(zip_contains(path, "//b", "wOR"), "the size is stored immediately");
	mu_assert_false(rz_io_desc_resize(desc, 0x100000000), "the size must not be truncated");
	mu_assert_eq(rz_io_desc_size(desc), 3, "size after a failed resize");
	rz_io_free(io);
	mu_assert_true(zip_contains(path, "//a", "hello"), "the other file is unchanged");
	mu_assert_true(zip_contains(path, "//b", "wOR"), "stored after closing");

	// new file
	io = new_io();
	desc = open_file(io, "zip://", path, "//c", RZ_PERM_RW);
	mu_assert_notnull(desc, "open a new file");
	mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 0, (const ut8 *)"new", 3), 3, "write");
	mu_assert_eq(rz_io_fd_write(io, desc->fd, (const ut8 *)"er", 2), 2, "second write");
	rz_io_free(io);
	mu_assert_true(zip_contains(path, "//c", "newer"), "new file");
	mu_assert_true(zip_contains(path, "::2", "newer"), "new file by index");
	remove_file(path);
	mu_end;
}

bool test_rz_io_zip_write_failure(void) {
	char *directory = create_file("rz_io_zip", "", 0);
	rz_file_rm(directory);
	mu_assert_true(rz_sys_mkdir(directory), "create the directory");
	char *path = rz_file_path_join(directory, "new.zip");
	RzIO *io = new_io();
	RzIODesc *desc = open_file(io, "zip://", path, "//a", RZ_PERM_RW);
	mu_assert_notnull(desc, "open");
	mu_assert_true(rz_file_rm(directory), "remove the directory");
	rz_io_fd_write_at(io, desc->fd, 0, (const ut8 *)"abc", 3);
	mu_assert_false(rz_file_exists(path), "the archive cannot be written");
	// The next write must still add the file.
	mu_assert_true(rz_sys_mkdir(directory), "create the directory again");
	mu_assert_eq(rz_io_fd_write_at(io, desc->fd, 3, (const ut8 *)"def", 3), 3, "write");
	mu_assert_true(zip_contains(path, "//a", "abcdef"), "stored file");
	rz_io_free(io);
	remove_file(path);
	remove_file(directory);
	mu_end;
}

bool test_rz_io_zip_read_only(void) {
	char *path = create_zip_file("b");
	size_t size, new_size;
	char *before = rz_file_slurp(path, &size);
	RzIO *io = new_io();
	RzIODesc *desc = open_file(io, "zip://", path, "//b", RZ_PERM_R);
	mu_assert_notnull(desc, "open");
	mu_assert_false(rz_io_desc_resize(desc, 2), "resize");
	rz_io_free(io);
	char *after = rz_file_slurp(path, &new_size);
	mu_assert_eq(new_size, size, "size of the archive");
	mu_assert_memeq((const ut8 *)after, (const ut8 *)before, size, "the archive is unchanged");
	free(before);
	free(after);
	remove_file(path);
	mu_end;
}

static int count_printf(void *user, const char *fmt, ...) {
	(*(int *)user)++;
	return 0;
}

bool test_rz_io_zip_many(void) {
	// The second file has no name.
	char *path = create_zip_file("");
	RzIO *io = new_io();
	char *uri = rz_str_newf("zipall://%s", path);
	RzList *descs = rz_io_open_many(io, uri, RZ_PERM_R, 0);
	mu_assert_notnull(descs, "open");
	mu_assert_eq(rz_list_length(descs), 2, "files");
	RzIODesc *desc = rz_list_get_n(descs, 0);
	mu_assert_eq(rz_io_desc_size(desc), 5, "size");
	rz_list_free(descs);
	free(uri);

	// without a file name, the names are listed
	int lines = 0;
	io->cb_printf = count_printf;
	io->cb_printf_user = &lines;
	mu_assert_null(open_file(io, "zip://", path, "", RZ_PERM_R), "list");
	mu_assert_eq(lines, 2, "listed files");
	rz_io_free(io);
	remove_file(path);
	mu_end;
}

#define AR_ENTRY(name, mode, size) name "0           0     0     " mode size "`\n"

bool test_rz_io_ar(void) {
	const char *archive = "!<arch>\n" AR_ENTRY("a.o/            ", "100644  ", "8         ") "abcdefgh" AR_ENTRY("b.o/            ", "100644  ", "8         ") "ABCDEFGH";
	char *path = create_file("rz_io_ar", archive, strlen(archive));
	RzIO *io = new_io();
	RzIODesc *a = open_file(io, "ar://", path, "//a.o", RZ_PERM_R);
	RzIODesc *b = open_file(io, "ar://", path, "//b.o", RZ_PERM_R);
	mu_assert_notnull(a, "open a.o");
	mu_assert_notnull(b, "open b.o");
	mu_assert_eq(rz_io_desc_size(a), 8, "size");

	// Each file has its own offset.
	ut8 buf[4];
	mu_assert_eq(rz_io_fd_seek(io, a->fd, 1, RZ_IO_SEEK_SET), 1, "seek a.o");
	mu_assert_eq(rz_io_fd_seek(io, b->fd, 5, RZ_IO_SEEK_SET), 5, "seek b.o");
	mu_assert_eq(rz_io_fd_read(io, a->fd, buf, 2), 2, "read a.o");
	mu_assert_memeq(buf, (const ut8 *)"bc", 2, "read a.o");
	mu_assert_eq(rz_io_fd_read(io, b->fd, buf, 4), 3, "read b.o");
	mu_assert_memeq(buf, (const ut8 *)"FGH", 3, "read b.o");
	mu_assert_eq(rz_io_fd_read(io, a->fd, buf, 2), 2, "read a.o again");
	mu_assert_memeq(buf, (const ut8 *)"de", 2, "read a.o again");
	rz_io_free(io);

	// Reading at the current offset of RzIO
	io = new_io();
	mu_assert_notnull(open_file(io, "ar://", path, "//a.o", RZ_PERM_R), "open");
	io->va = false;
	mu_assert_true(rz_io_read(io, buf, 2), "read");
	mu_assert_memeq(buf, (const ut8 *)"ab", 2, "read");
	mu_assert_true(rz_io_read(io, buf, 2), "read again");
	mu_assert_memeq(buf, (const ut8 *)"cd", 2, "read again");
	rz_io_free(io);
	remove_file(path);
	mu_end;
}

bool test_rz_io_ar_malformed(void) {
	const char *archives[] = {
		// Sizes which go back to the same header
		"!<arch>\n" AR_ENTRY("a.o/            ", "100644  ", "-60       ") "abcdefgh",
		"!<arch>\n" AR_ENTRY("/               ", "100644  ", "-60       ") "abcdefgh",
		// size + 1 is 0
		"!<arch>\n" AR_ENTRY("//              ", "100644  ", "-1        ") "abcdefghabcdefghabcdefghabcdefgh",
		"!<arch>\n" AR_ENTRY("//              ", "100644  ", "9999999999") "abcdefgh",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(archives); i++) {
		char *path = create_file("rz_io_ar", archives[i], strlen(archives[i]));
		RzIO *io = new_io();
		mu_assert_null(open_file(io, "ar://", path, "//b.o", RZ_PERM_R), "open");
		char *uri = rz_str_newf("ar://%s", path);
		RzList *descs = rz_io_open_many(io, uri, RZ_PERM_R, 0);
		mu_assert_eq(rz_list_length(descs), 0, "open many");
		rz_list_free(descs);
		free(uri);
		rz_io_free(io);
		remove_file(path);
	}
	// Many symbol tables must not exhaust the stack.
	const size_t count = 200000;
	const char *entry = AR_ENTRY("/               ", "100644  ", "0         ");
	const size_t entry_size = strlen(entry);
	char *archive = malloc(8 + count * entry_size);
	memcpy(archive, "!<arch>\n", 8);
	for (size_t i = 0; i < count; i++) {
		memcpy(archive + 8 + i * entry_size, entry, entry_size);
	}
	char *path = create_file("rz_io_ar", archive, 8 + count * entry_size);
	free(archive);
	RzIO *io = new_io();
	mu_assert_null(open_file(io, "ar://", path, "//b.o", RZ_PERM_R), "open");
	rz_io_free(io);
	remove_file(path);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_rz_io_sparse_file_roundtrip);
	mu_run_test(test_rz_io_sparse_file_address_limit);
	mu_run_test(test_rz_io_sparse_file_sequential_read);
	mu_run_test(test_rz_io_srec_section_of_maximum_size);
	mu_run_test(test_rz_io_titxt_without_end);
	mu_run_test(test_rz_io_null);
	mu_run_test(test_rz_io_malloc_size);
	mu_run_test(test_rz_io_gzip);
	mu_run_test(test_rz_io_sparse);
	mu_run_test(test_rz_io_zip_write);
	mu_run_test(test_rz_io_zip_write_failure);
	mu_run_test(test_rz_io_zip_read_only);
	mu_run_test(test_rz_io_zip_many);
	mu_run_test(test_rz_io_ar);
	mu_run_test(test_rz_io_ar_malformed);
	return tests_passed != tests_run;
}

mu_main(all_tests)
