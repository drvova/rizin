// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/dmp/dmp64.h"

/**
 * \file
 * Small generated crash dumps of the Windows kernel.
 */

#define DATA         sizeof(dmp64_header)
#define MACHINE_X64  0x8664
#define BMP_HEADER   rz_offsetof(dmp_bmp_header, Bitmap)
#define DRIVER_COUNT 2

static ut8 *new_dump(size_t size, ut32 type) {
	ut8 *data = calloc(1, size);
	memcpy(data, DMP64_MAGIC, 8);
	rz_write_le32(data + rz_offsetof(dmp64_header, MajorVersion), 15);
	rz_write_le32(data + rz_offsetof(dmp64_header, MinorVersion), 19041);
	rz_write_le64(data + rz_offsetof(dmp64_header, DirectoryTableBase), 0x1ad000);
	rz_write_le32(data + rz_offsetof(dmp64_header, MachineImageType), MACHINE_X64);
	rz_write_le32(data + rz_offsetof(dmp64_header, BugCheckCode), IRQL_NOT_LESS_OR_EQUAL);
	rz_write_le64(data + rz_offsetof(dmp64_header, KdDebuggerDataBlock), 0xfffff80012340000);
	rz_write_le32(data + rz_offsetof(dmp64_header, DumpType), type);
	rz_write_le32(data + rz_offsetof(dmp64_header, ProductType), MDMP_VER_NT_SERVER);
	return data;
}

static RzBinFile *open_buffer(RzBin *bin, RzBuffer *buf) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = "dmp64";
	opt.filename = "file.dmp";
	return rz_bin_open_buf(bin, buf, &opt);
}

/** \brief Open the dump and release its data. */
static RzBinFile *open_dump(RzBin *bin, ut8 *data, size_t size) {
	RzBuffer *buf = rz_buf_new_with_pointers(data, size, true);
	RzBinFile *bf = open_buffer(bin, buf);
	rz_buf_free(buf);
	return bf;
}

static bool check_map(RzBinFile *bf, size_t index, ut64 vaddr, ut64 paddr, ut64 size) {
	RzBinMap *map = rz_pvector_at(bf->o->maps, index);
	mu_assert_eq(map->vaddr, vaddr, "address of the map");
	mu_assert_eq(map->paddr, paddr, "offset of the map");
	mu_assert_eq(map->psize, size, "size of the map");
	mu_assert_eq(map->vsize, size, "size of the map in memory");
	mu_assert_eq(map->perm, RZ_PERM_R, "permissions of the map");
	return true;
}

static bool test_header(void) {
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_dump(bin, new_dump(DATA, DMP_DUMPTYPE_HEADER), DATA);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->arch, "x86", "architecture");
	mu_assert_streq(bf->o->info->machine, "AMD64", "machine");
	mu_assert_streq(bf->o->info->os, "Windows NT Server 15.19041", "system");
	mu_assert_eq(rz_pvector_len(bf->o->fields), 18, "fields");
	RzBinField *field = rz_pvector_at(bf->o->fields, 8);
	mu_assert_streq(field->name, "BugCheckCode", "name of the field");
	mu_assert_streq(field->comment, "IRQL_NOT_LESS_OR_EQUAL", "comment of the field");
	char *registers = bf->o->plugin->regstate(bf);
	mu_assert_eq(strlen(registers), DMP_CONTEXT_RECORD_SIZE_64 * 2, "registers");
	free(registers);
	mu_assert_eq(bf->o->plugin->file_type(bf), RZ_BIN_TYPE_CORE, "type of the file");
	mu_assert_null(open_dump(bin, new_dump(DATA, DMP_DUMPTYPE_HEADER), DATA - 1), "truncated header");
	rz_bin_free(bin);
	mu_end;
}

static void put_run(ut8 *data, size_t index, ut64 page, ut64 count) {
	ut8 *run = data + rz_offsetof(dmp64_header, PhysicalMemoryBlock) + rz_offsetof(dmp64_p_memory_desc, Run) + index * sizeof(dmp_p_memory_run);
	rz_write_le64(run, page);
	rz_write_le64(run + 8, count);
	rz_write_le32(data + rz_offsetof(dmp64_header, PhysicalMemoryBlock), index + 1);
}

static bool test_memory_runs(void) {
	const size_t size = DATA + 5 * DMP_PAGE_SIZE;
	RzBin *bin = rz_bin_new();
	ut8 *data = new_dump(size, DMP_DUMPTYPE_FULL);
	rz_write_le64(data + rz_offsetof(dmp64_header, PhysicalMemoryBlock) + rz_offsetof(dmp64_p_memory_desc, NumberOfPages), 5);
	put_run(data, 0, 1, 2);
	put_run(data, 1, 0x100, 0);
	put_run(data, 2, 0x100000, 3);
	RzBinFile *bf = open_dump(bin, data, size);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 2, "maps");
	mu_assert_true(check_map(bf, 0, 0x1000, DATA, 2 * DMP_PAGE_SIZE), "first run");
	mu_assert_true(check_map(bf, 1, 0x100000000, DATA + 2 * DMP_PAGE_SIZE, 3 * DMP_PAGE_SIZE), "third run");
	rz_bin_free(bin);
	mu_end;
}

/** Runs with more pages than the file, and with sizes and addresses which do not fit into 64 bits. */
static bool test_invalid_memory_runs(void) {
	const size_t size = DATA + DMP_PAGE_SIZE;
	const dmp_p_memory_run runs[] = {
		{ 1, 0x1000 },
		{ 1, 1ULL << 52 },
		{ 1, UT64_MAX },
		{ 1ULL << 52, 1 },
	};
	RzBin *bin = rz_bin_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(runs); i++) {
		ut8 *data = new_dump(size, DMP_DUMPTYPE_FULL);
		put_run(data, 0, runs[i].BasePage, runs[i].PageCount);
		mu_assert_null(open_dump(bin, data, size), "refused");
	}
	// More runs than the header can have
	ut8 *data = new_dump(size, DMP_DUMPTYPE_FULL);
	rz_write_le32(data + rz_offsetof(dmp64_header, PhysicalMemoryBlock), (DMP_PHYSICAL_MEMORY_BLOCK_SIZE - 0x10) / 0x10 + 1);
	mu_assert_null(open_dump(bin, data, size), "refused");
	// The descriptor is not used
	data = new_dump(size, DMP_DUMPTYPE_FULL);
	memcpy(data + rz_offsetof(dmp64_header, PhysicalMemoryBlock), DMP_UNUSED_MAGIC, 4);
	mu_assert_null(open_dump(bin, data, size), "refused");
	rz_bin_free(bin);
	mu_end;
}

static bool test_bitmap(void) {
	// The last byte of the bitmap has bits of 3 pages and there is nothing behind it
	const size_t pages = 0x83;
	const size_t size = DATA + BMP_HEADER + pages / 8 + 1;
	RzBin *bin = rz_bin_new();
	ut8 *data = new_dump(size, DMP_DUMPTYPE_BITMAPKERNEL);
	ut8 *header = data + DATA;
	memcpy(header, DMP_BMP_MAGIC, 8);
	rz_write_le64(header + rz_offsetof(dmp_bmp_header, FirstPage), 0x4000);
	rz_write_le64(header + rz_offsetof(dmp_bmp_header, TotalPresentPages), 6);
	rz_write_le64(header + rz_offsetof(dmp_bmp_header, Pages), pages);
	header[BMP_HEADER] = 0x82;
	header[BMP_HEADER + 1] = 0x03;
	header[BMP_HEADER + pages / 8] = 0x06;
	RzBinFile *bf = open_dump(bin, data, size);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 3, "maps");
	mu_assert_true(check_map(bf, 0, 0x1000, 0x4000, DMP_PAGE_SIZE), "first map");
	mu_assert_true(check_map(bf, 1, 0x7000, 0x5000, 3 * DMP_PAGE_SIZE), "second map");
	mu_assert_true(check_map(bf, 2, 0x81000, 0x8000, 2 * DMP_PAGE_SIZE), "third map");
	rz_bin_free(bin);
	mu_end;
}

static bool test_invalid_bitmap(void) {
	const size_t size = DATA + BMP_HEADER + 0x20;
	const struct {
		const char *magic;
		ut64 present, pages;
		bool valid;
	} cases[] = {
		{ DMP_BMP_FULL_MAGIC, 0, 0, true },
		{ DMP_BMP_FULL_MAGIC, 0, 0x100, true },
		{ DMP_BMP_FULL_MAGIC, 1, 0x100, false },
		{ DMP_BMP_FULL_MAGIC, 0, 0x101, false },
		{ DMP_BMP_FULL_MAGIC, 0, UT64_MAX, false },
		{ "ABCDEFGH", 0, 0x100, false },
	};
	RzBin *bin = rz_bin_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 *data = new_dump(size, DMP_DUMPTYPE_BITMAPFULL);
		ut8 *header = data + DATA;
		memcpy(header, cases[i].magic, 8);
		rz_write_le64(header + rz_offsetof(dmp_bmp_header, TotalPresentPages), cases[i].present);
		rz_write_le64(header + rz_offsetof(dmp_bmp_header, Pages), cases[i].pages);
		RzBinFile *bf = open_dump(bin, data, size);
		mu_assert_eq(bf != NULL, cases[i].valid, "opened");
	}
	rz_bin_free(bin);
	mu_end;
}

#define TRIAGE_DRIVERS (DATA + 0x100)
#define TRIAGE_BLOCKS  (DATA + 0x400)
#define TRIAGE_NAMES   (DATA + 0x500)
#define TRIAGE_SIZE    (DATA + 0x600)

static ut8 *new_triage(ut32 drivers, ut32 blocks) {
	ut8 *data = new_dump(TRIAGE_SIZE, DMP_DUMPTYPE_TRIAGE);
	ut8 *header = data + DATA;
	rz_write_le32(header + rz_offsetof(dmp64_triage, DriverListOffset), TRIAGE_DRIVERS);
	rz_write_le32(header + rz_offsetof(dmp64_triage, DriverCount), drivers);
	rz_write_le32(header + rz_offsetof(dmp64_triage, DataBlocksOffset), TRIAGE_BLOCKS);
	rz_write_le32(header + rz_offsetof(dmp64_triage, DataBlocksCount), blocks);
	rz_write_le32(header + rz_offsetof(dmp64_triage, DebuggerDataOffset), 0x1234);
	rz_write_le32(header + rz_offsetof(dmp64_triage, DebuggerDataSize), 0x360);
	for (size_t i = 0; i < DRIVER_COUNT; i++) {
		ut8 *driver = data + TRIAGE_DRIVERS + i * sizeof(dmp_driver_entry64);
		rz_write_le32(driver, TRIAGE_NAMES + i * 0x40);
		ut8 *entry = driver + rz_offsetof(dmp_driver_entry64, LdrEntry);
		rz_write_le64(entry + rz_offsetof(dmp_kldr_data_table_entry64, DllBase), 0xfffff80000000000 + i * 0x100000);
		rz_write_le32(entry + rz_offsetof(dmp_kldr_data_table_entry64, SizeOfImage), 0x1000 * (i + 1));
		rz_write_le32(entry + rz_offsetof(dmp_kldr_data_table_entry64, TimeDateStamp), 0x5f000000 + i);
		const char *name = i ? "hal.dll" : "ntoskrnl.exe";
		rz_write_le32(data + TRIAGE_NAMES + i * 0x40, strlen(name));
		for (size_t j = 0; name[j]; j++) {
			rz_write_le16(data + TRIAGE_NAMES + i * 0x40 + 4 + j * 2, name[j]);
		}
	}
	rz_write_le64(data + TRIAGE_BLOCKS, 0xffffe00000000000);
	rz_write_le32(data + TRIAGE_BLOCKS + 8, 0x2100);
	rz_write_le32(data + TRIAGE_BLOCKS + 12, 0x80);
	return data;
}

static bool test_triage(void) {
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_dump(bin, new_triage(DRIVER_COUNT, 1), TRIAGE_SIZE);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 2, "maps");
	mu_assert_true(check_map(bf, 0, 0xffffe00000000000, 0x2100, 0x80), "block of data");
	mu_assert_true(check_map(bf, 1, 0xfffff80012340000, 0x1234, 0x360), "data of the debugger");
	mu_assert_eq(rz_pvector_len(bf->o->libs), DRIVER_COUNT, "drivers");
	mu_assert_streq(rz_pvector_at(bf->o->libs, 0), "ntoskrnl.exe", "name of the first driver");
	mu_assert_streq(rz_pvector_at(bf->o->libs, 1), "hal.dll", "name of the second driver");
	struct rz_bin_dmp64_obj_t *obj = bf->o->bin_obj;
	dmp_driver_desc *driver = rz_list_get_n(obj->drivers, 1);
	mu_assert_eq(driver->base, 0xfffff80000100000, "address of the driver");
	mu_assert_eq(driver->size, 0x2000, "size of the driver");
	mu_assert_eq(driver->timestamp, 0x5f000001, "time stamp of the driver");
	mu_assert_eq(rz_pvector_len(bf->o->fields), 18 + 29, "fields");
	rz_bin_free(bin);
	mu_end;
}

/** Counts which are larger than the file. */
static bool test_triage_with_huge_counts(void) {
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_dump(bin, new_triage(0, 200000), TRIAGE_SIZE);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), 0x200 / sizeof(dmp64_triage_datablock) + 1, "maps");
	mu_assert_null(open_dump(bin, new_triage(UT32_MAX, 0), TRIAGE_SIZE), "list of drivers behind the end");
	rz_bin_free(bin);
	mu_end;
}

static bool test_triage_with_long_name(void) {
	RzBin *bin = rz_bin_new();
	ut8 *data = new_triage(DRIVER_COUNT, 1);
	rz_write_le32(data + TRIAGE_NAMES + 0x40, 1025);
	mu_assert_null(open_dump(bin, data, TRIAGE_SIZE), "refused");
	mu_assert_null(open_dump(bin, new_triage(DRIVER_COUNT, 1), DATA + sizeof(dmp64_triage) - 1), "truncated header");
	rz_bin_free(bin);
	mu_end;
}

typedef struct {
	const ut8 *data;
	ut64 size, readable, position;
} PartialData;

static bool partial_init(RzBuffer *buf, const void *user) {
	buf->priv = (void *)user;
	return true;
}

static bool partial_fini(RzBuffer *buf) {
	return true;
}

static ut64 partial_size(RzBuffer *buf) {
	return ((PartialData *)buf->priv)->size;
}

static st64 partial_read(RzBuffer *buf, ut8 *output, ut64 size) {
	PartialData *partial = buf->priv;
	if (partial->position >= partial->readable) {
		return -1;
	}
	size = RZ_MIN(size, partial->readable - partial->position);
	memcpy(output, partial->data + partial->position, size);
	partial->position += size;
	return size;
}

static st64 partial_seek(RzBuffer *buf, st64 offset, int whence) {
	PartialData *partial = buf->priv;
	partial->position = rz_seek_offset(partial->position, partial->size, offset, whence);
	return partial->position;
}

/** The end of the file can not be read, for example because its disk is damaged. */
static bool test_unreadable_triage_header(void) {
	const RzBufferMethods methods = {
		.init = partial_init,
		.fini = partial_fini,
		.get_size = partial_size,
		.read = partial_read,
		.seek = partial_seek,
	};
	const ut64 readable[] = { DATA, DATA + sizeof(dmp64_triage) - 1 };
	RzBin *bin = rz_bin_new();
	ut8 *data = new_triage(0, 0);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(readable); i++) {
		PartialData partial = { data, TRIAGE_SIZE, readable[i], 0 };
		RzBuffer *buf = rz_buf_new_with_methods(&methods, &partial, RZ_BUFFER_CUSTOM);
		mu_assert_null(open_buffer(bin, buf), "refused");
		rz_buf_free(buf);
	}
	free(data);
	rz_bin_free(bin);
	mu_end;
}

/** Reads behind the end of a sparse overlay succeed, so the counts are not limited by them. */
static bool test_counts_of_overlay(void) {
	RzBin *bin = rz_bin_new();
	RzBuffer *bytes = rz_buf_new_with_pointers(new_triage(0, 100000), TRIAGE_SIZE, true);
	RzBuffer *overlay = rz_buf_new_sparse_overlay(bytes, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	RzBinFile *bf = open_buffer(bin, overlay);
	rz_buf_free(overlay);
	rz_buf_free(bytes);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->maps), (TRIAGE_SIZE - TRIAGE_BLOCKS) / sizeof(dmp64_triage_datablock) + 1, "blocks before the end of the file and the one of the debugger");

	bytes = rz_buf_new_with_pointers(new_triage(100000, 0), TRIAGE_SIZE, true);
	overlay = rz_buf_new_sparse_overlay(bytes, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	mu_assert_null(open_buffer(bin, overlay), "drivers behind the end of the file");
	rz_buf_free(overlay);
	rz_buf_free(bytes);
	rz_bin_free(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_header);
	mu_run_test(test_memory_runs);
	mu_run_test(test_invalid_memory_runs);
	mu_run_test(test_bitmap);
	mu_run_test(test_invalid_bitmap);
	mu_run_test(test_triage);
	mu_run_test(test_triage_with_huge_counts);
	mu_run_test(test_triage_with_long_name);
	mu_run_test(test_unreadable_triage_header);
	mu_run_test(test_counts_of_overlay);
	return tests_passed != tests_run;
}

mu_main(all_tests)
