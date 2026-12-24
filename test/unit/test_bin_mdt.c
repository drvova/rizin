// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/mdt/mdt.h"

/**
 * \file
 * Small generated firmware images for the peripheral image loader of Qualcomm:
 * an ELF header with segments, whose contents are in files next to it.
 */

#define SEGMENTS    6
#define HEADER_SIZE (sizeof(Elf32_Ehdr) + SEGMENTS * sizeof(Elf32_Phdr))
#define ENTRY       0x1040

enum {
	SEGMENT_LAYOUT,
	SEGMENT_SIGNATURE,
	SEGMENT_CODE,
	SEGMENT_ELF,
	SEGMENT_ZERO,
	SEGMENT_WITHOUT_FILE,
};

typedef struct {
	char *path; ///< Without the extension
	ut8 header[HEADER_SIZE];
	RzBin *bin;
} Firmware;

static void put_segment(Firmware *firmware, size_t index, ut32 vaddr, ut32 paddr, ut32 filesz, ut32 memsz, ut32 flags) {
	ut8 *segment = firmware->header + sizeof(Elf32_Ehdr) + index * sizeof(Elf32_Phdr);
	rz_write_le32(segment + rz_offsetof(Elf32_Phdr, p_type), PT_LOAD);
	rz_write_le32(segment + rz_offsetof(Elf32_Phdr, p_vaddr), vaddr);
	rz_write_le32(segment + rz_offsetof(Elf32_Phdr, p_paddr), paddr);
	rz_write_le32(segment + rz_offsetof(Elf32_Phdr, p_filesz), filesz);
	rz_write_le32(segment + rz_offsetof(Elf32_Phdr, p_memsz), memsz);
	rz_write_le32(segment + rz_offsetof(Elf32_Phdr, p_flags), flags);
}

static char *segment_path(Firmware *firmware, size_t index) {
	return rz_str_newf("%s.b%02" PFMTSZu, firmware->path, index);
}

static bool write_segment(Firmware *firmware, size_t index, const void *data, size_t size) {
	char *path = segment_path(firmware, index);
	bool ok = rz_file_dump(path, data, size, false);
	free(path);
	return ok;
}

static bool new_firmware(Firmware *firmware) {
	memset(firmware, 0, sizeof(*firmware));
	firmware->path = rz_file_temp("mdt");
	firmware->bin = rz_bin_new();
	memcpy(firmware->header, "\x7f"
				 "ELF\x01\x01\x01",
		7);
	rz_write_le16(firmware->header + rz_offsetof(Elf32_Ehdr, e_type), ET_EXEC);
	rz_write_le16(firmware->header + rz_offsetof(Elf32_Ehdr, e_machine), EM_ARM);
	rz_write_le32(firmware->header + rz_offsetof(Elf32_Ehdr, e_version), 1);
	rz_write_le32(firmware->header + rz_offsetof(Elf32_Ehdr, e_entry), ENTRY);
	rz_write_le32(firmware->header + rz_offsetof(Elf32_Ehdr, e_phoff), sizeof(Elf32_Ehdr));
	rz_write_le16(firmware->header + rz_offsetof(Elf32_Ehdr, e_ehsize), sizeof(Elf32_Ehdr));
	rz_write_le16(firmware->header + rz_offsetof(Elf32_Ehdr, e_phentsize), sizeof(Elf32_Phdr));
	rz_write_le16(firmware->header + rz_offsetof(Elf32_Ehdr, e_phnum), SEGMENTS);
	put_segment(firmware, SEGMENT_LAYOUT, 0, 0, HEADER_SIZE, 0, QCOM_MDT_TYPE_LAYOUT);
	put_segment(firmware, SEGMENT_SIGNATURE, 0xc0100000, 0x3000, sizeof(SblHeader), 0x1000, QCOM_MDT_TYPE_SIGNATURE);
	put_segment(firmware, SEGMENT_CODE, 0xc0000000, 0x1000, 0x80, 0x100, QCOM_MDT_RELOCATABLE | PF_R | PF_X);
	put_segment(firmware, SEGMENT_ELF, 0xc0200000, 0x5000, HEADER_SIZE, 0x1000, PF_R);
	put_segment(firmware, SEGMENT_ZERO, 0xc0300000, 0x6000, 0, 0x2000, PF_R | PF_W);
	put_segment(firmware, SEGMENT_WITHOUT_FILE, 0xc0400000, 0x8000, 0x10, 0x10, PF_R);
	ut8 data[0x80] = { 0 };
	rz_write_le32(data, RZ_MBN_kMbnImageMba);
	rz_write_le32(data + rz_offsetof(SblHeader, sign_sz), 0x123);
	return write_segment(firmware, SEGMENT_LAYOUT, firmware->header, HEADER_SIZE) &&
		write_segment(firmware, SEGMENT_SIGNATURE, data, sizeof(SblHeader)) &&
		write_segment(firmware, SEGMENT_CODE, data, sizeof(data)) &&
		write_segment(firmware, SEGMENT_ELF, firmware->header, HEADER_SIZE);
}

static RzBinFile *open_firmware(Firmware *firmware, const char *extension) {
	char *path = rz_str_newf("%s%s", firmware->path, extension);
	RzBuffer *buf = rz_buf_new_with_bytes(firmware->header, HEADER_SIZE);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = "mdt";
	opt.filename = path;
	RzBinFile *bf = rz_bin_open_buf(firmware->bin, buf, &opt);
	rz_buf_free(buf);
	free(path);
	return bf;
}

static void free_firmware(Firmware *firmware) {
	rz_bin_free(firmware->bin);
	for (size_t i = 0; i < SEGMENTS; i++) {
		char *path = segment_path(firmware, i);
		if (rz_file_exists(path)) {
			rz_file_rm(path);
		}
		free(path);
	}
	free(firmware->path);
}

static bool check_structure(RzBinFile *bf, const char *expected) {
	RzStructuredData *structure = bf->o->plugin->bin_structure(bf);
	mu_assert_notnull(structure, "structure");
	char *text = rz_structured_data_to_json(structure);
	mu_assert_notnull(strstr(text, expected), "content of the structure");
	free(text);
	rz_structured_data_free(structure);
	return true;
}

static bool test_segments(void) {
	Firmware firmware;
	mu_assert_true(new_firmware(&firmware), "files");
	const char *name = rz_file_basename(firmware.path);
	RzBinFile *bf = open_firmware(&firmware, ".mdt");
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->arch, "arm", "architecture");
	mu_assert_eq(bf->o->info->bits, 32, "bits");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->vaddr, 0xc0000040, "address of the entry");
	mu_assert_eq(entry->paddr, 0x40, "offset of the entry");
	mu_assert_eq(rz_pvector_len(bf->o->vfiles), SEGMENTS - 1, "virtual files");
	const ut64 sizes[] = { HEADER_SIZE, sizeof(SblHeader), 0x80, HEADER_SIZE, 0x2000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		RzBinVirtualFile *file = rz_pvector_at(bf->o->vfiles, i);
		char *expected = rz_str_newf("%s.b%02" PFMTSZu, name, i);
		mu_assert_streq(file->name, expected, "name of the file");
		free(expected);
		mu_assert_eq(rz_buf_size(file->buf), sizes[i], "size of the file");
	}
	RzBinMap *map = rz_pvector_at(bf->o->maps, 2);
	mu_assert_eq(map->vaddr, 0xc0000000, "address of the code");
	mu_assert_eq(map->psize, 0x80, "size of the code");
	mu_assert_eq(map->vsize, 0x100, "size of the code in memory");
	mu_assert_eq(map->perm, RZ_PERM_RX, "permissions of the code");
	mu_assert_true(check_structure(bf, "\"format\":\"mbn signature\",\"content\":{\"mbn\":{\"image\":{\"name\":\"kMbnImageMba\",\"id\":31}"), "signature");
	mu_assert_true(check_structure(bf, "\"sign_sz\":291"), "signature");
	free_firmware(&firmware);
	mu_end;
}

/** The file of the signature ends before the header is complete. */
static bool test_truncated_signature(void) {
	Firmware firmware;
	mu_assert_true(new_firmware(&firmware), "files");
	mu_assert_true(write_segment(&firmware, SEGMENT_SIGNATURE, "short", 5), "file");
	RzBinFile *bf = open_firmware(&firmware, ".mdt");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->vfiles), SEGMENTS - 1, "virtual files");
	mu_assert_true(check_structure(bf, "\"format\":\"mbn signature\"}"), "signature without content");
	free_firmware(&firmware);
	mu_end;
}

/** Segments whose files do not match with the header are left out. */
static bool test_invalid_segments(void) {
	Firmware firmware;
	mu_assert_true(new_firmware(&firmware), "files");
	mu_assert_true(write_segment(&firmware, SEGMENT_ELF, firmware.header, 20), "truncated ELF file");
	mu_assert_true(write_segment(&firmware, SEGMENT_ZERO, "data", 4), "file of an empty segment");
	RzBinFile *bf = open_firmware(&firmware, ".mdt");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->vfiles), 3, "virtual files");
	free_firmware(&firmware);
	mu_end;
}

/** The end of the physical memory of the segment does not fit into 32 bits. */
static bool test_entry_at_end_of_memory(void) {
	Firmware firmware;
	mu_assert_true(new_firmware(&firmware), "files");
	put_segment(&firmware, SEGMENT_CODE, 0xc0000000, 0xfffff000, 0x80, 0x1000, PF_R | PF_X);
	rz_write_le32(firmware.header + rz_offsetof(Elf32_Ehdr, e_entry), 0xfffff040);
	RzBinFile *bf = open_firmware(&firmware, ".mdt");
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->vaddr, 0xc0000040, "address of the entry");
	mu_assert_eq(entry->paddr, 0x40, "offset of the entry");
	free_firmware(&firmware);
	mu_end;
}

static bool test_not_supported(void) {
	Firmware firmware;
	mu_assert_true(new_firmware(&firmware), "files");
	mu_assert_null(open_firmware(&firmware, ".elf"), "wrong extension");
	put_segment(&firmware, SEGMENT_LAYOUT, 0, 0, HEADER_SIZE, 0, PF_R);
	mu_assert_null(open_firmware(&firmware, ".mdt"), "first segment is not the layout");
	free_firmware(&firmware);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_segments);
	mu_run_test(test_truncated_signature);
	mu_run_test(test_invalid_segments);
	mu_run_test(test_entry_at_end_of_memory);
	mu_run_test(test_not_supported);
	return tests_passed != tests_run;
}

mu_main(all_tests)
