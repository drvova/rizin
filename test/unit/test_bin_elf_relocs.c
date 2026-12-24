// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "../../librz/bin/format/elf/glibc_elf.h"
#include "../../librz/bin/format/elf/elf.h"
#include "minunit.h"

/*
 * The tests build relocatable files in memory, load them with patched relocations
 * and compare the bytes at the place. The files look like this:
 *
 * 0x0100 .text, contains the place
 * 0x0200 .symtab, one symbol
 * 0x0280 .strtab
 * 0x0300 .rela.text
 * 0x0380 .rela.got
 * 0x0400 section headers
 * 0x2000 .got, the entry of the symbol is at offset 8
 */
#define BASE      0x08000000ull
#define TEXT      0x100
#define TEXT_SIZE 0x40
#define SYMTAB    0x200
#define STRTAB    0x280
#define RELA_TEXT 0x300
#define RELA_GOT  0x380
#define SHDRS     0x400
#define GOT       0x2000
#define GOT_ENTRY 8
#define FILE_SIZE 0x2040
#define PLACE     (BASE + TEXT)

typedef struct {
	const char *name;
	ut16 machine;
	bool is_64;
	bool big_endian;
	ut32 type;
	ut64 S;
	st64 A;
	const char *before; ///< bytes at the place
	const char *after; ///< expected bytes
} RelocCase;

typedef struct {
	ut8 *data;
	bool is_64;
	bool big_endian;
} Image;

static ut64 put(const Image *image, ut64 at, ut64 value, size_t size) {
	rz_write_ble(image->data + at, value, image->big_endian, size * 8);
	return at + size;
}

/// Writes a value which has the size of an address.
static ut64 put_word(const Image *image, ut64 at, ut64 value) {
	return put(image, at, value, image->is_64 ? 8 : 4);
}

static void put_section(const Image *image, ut32 index, ut32 name, ut32 type, ut64 offset, ut64 size, ut32 link, ut32 info, ut64 entry_size) {
	ut64 at = SHDRS + index * (image->is_64 ? 64 : 40);
	at = put(image, at, name, 4);
	at = put(image, at, type, 4);
	at = put_word(image, at, SHF_ALLOC); // flags
	at = put_word(image, at, 0); // address
	at = put_word(image, at, offset);
	at = put_word(image, at, size);
	at = put(image, at, link, 4);
	at = put(image, at, info, 4);
	at = put_word(image, at, 1); // alignment
	put_word(image, at, entry_size);
}

static void put_rela(const Image *image, ut64 at, ut64 offset, ut32 type, st64 addend) {
	at = put_word(image, at, offset);
	at = put_word(image, at, image->is_64 ? (1ull << 32) | type : (1u << 8) | type);
	put_word(image, at, (ut64)addend);
}

typedef struct {
	ut64 offset; ///< of the place in .text
	ut8 symbol_type;
	bool got; ///< whether the symbol has an entry in the GOT
} Layout;

/**
 * \brief Builds the file for a case.
 * \param got_type The type of the relocation of the GOT entry.
 */
static RzBuffer *build(const RelocCase *c, const Layout *layout, ut32 got_type) {
	Image image = { .data = calloc(1, FILE_SIZE), .is_64 = c->is_64, .big_endian = c->big_endian };
	if (!image.data) {
		return NULL;
	}
	memcpy(image.data, ELFMAG, SELFMAG);
	image.data[EI_CLASS] = c->is_64 ? ELFCLASS64 : ELFCLASS32;
	image.data[EI_DATA] = c->big_endian ? ELFDATA2MSB : ELFDATA2LSB;
	image.data[EI_VERSION] = EV_CURRENT;
	ut64 at = EI_NIDENT;
	at = put(&image, at, ET_REL, 2);
	at = put(&image, at, c->machine, 2);
	at = put(&image, at, EV_CURRENT, 4);
	at = put_word(&image, at, 0); // entry
	at = put_word(&image, at, 0); // program headers
	at = put_word(&image, at, SHDRS);
	at = put(&image, at, 0, 4); // flags
	at = put(&image, at, c->is_64 ? 64 : 52, 2);
	at = put(&image, at, 0, 2);
	at = put(&image, at, 0, 2);
	at = put(&image, at, c->is_64 ? 64 : 40, 2);
	at = put(&image, at, layout->got ? 7 : 5, 2);
	put(&image, at, 3, 2);

	static const char names[] = "\0.text\0.symtab\0.strtab\0.rela.text\0.got\0.rela.got\0target";
	memcpy(image.data + STRTAB, names, sizeof(names));
	const ut32 sym_size = c->is_64 ? 24 : 16;
	const ut32 rela_size = c->is_64 ? 24 : 12;
	put_section(&image, 1, 1, SHT_PROGBITS, TEXT, TEXT_SIZE, 0, 0, 0);
	put_section(&image, 2, 7, SHT_SYMTAB, SYMTAB, 2 * sym_size, 3, 1, sym_size);
	put_section(&image, 3, 15, SHT_STRTAB, STRTAB, sizeof(names), 0, 0, 0);
	put_section(&image, 4, 23, SHT_RELA, RELA_TEXT, rela_size, 2, 1, rela_size);
	put_section(&image, 5, 34, SHT_PROGBITS, GOT, 0x40, 0, 0, 0);
	put_section(&image, 6, 39, SHT_RELA, RELA_GOT, rela_size, 2, 5, rela_size);

	at = put(&image, SYMTAB + sym_size, 49, 4);
	const ut8 info = ELF32_ST_INFO(STB_GLOBAL, layout->symbol_type);
	if (c->is_64) {
		at = put(&image, at, info, 1);
		at = put(&image, at, 0, 1);
		at = put(&image, at, SHN_ABS, 2);
		at = put(&image, at, c->S, 8);
		put(&image, at, 4, 8);
	} else {
		at = put(&image, at, c->S, 4);
		at = put(&image, at, 4, 4);
		at = put(&image, at, info, 1);
		at = put(&image, at, 0, 1);
		put(&image, at, SHN_ABS, 2);
	}
	put_rela(&image, RELA_TEXT, layout->offset, c->type, c->A);
	if (layout->got) {
		put_rela(&image, RELA_GOT, GOT_ENTRY, got_type, 0);
	}
	ut8 before[16];
	int len = rz_hex_str2bin(c->before, before);
	if (len > 0 && layout->offset < TEXT_SIZE) {
		memcpy(image.data + TEXT + layout->offset, before, len);
	}
	return rz_buf_new_with_pointers(image.data, FILE_SIZE, true);
}

static RzBinFile *load(RzBin *bin, RzBuffer *buf) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, true);
	opt.filename = "relocs.o";
	return rz_bin_open_buf(bin, buf, &opt);
}

/// Loads the file of a case and returns the hex string of the bytes at the place, or NULL.
static char *patched_bytes(const RelocCase *c, const Layout *layout, ut32 got_type) {
	RzBuffer *buf = build(c, layout, got_type);
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = buf && bin ? load(bin, buf) : NULL;
	RzBinVirtualFile *vf = bf && bf->o ? rz_bin_object_get_virtual_file(bf->o, "patched") : NULL;
	char *result = NULL;
	ut8 bytes[16];
	size_t len = strlen(c->after) / 2;
	if (vf && rz_buf_read_at(vf->buf, TEXT + layout->offset, bytes, len) == len) {
		result = rz_hex_bin2strdup(bytes, len);
	}
	rz_bin_free(bin);
	rz_buf_free(buf);
	return result;
}

static bool check_cases(const RelocCase *cases, size_t count, const Layout *layout, ut32 got_type) {
	bool ok = true;
	for (size_t i = 0; i < count; i++) {
		char *bytes = patched_bytes(&cases[i], layout, got_type);
		if (!bytes || strcmp(bytes, cases[i].after)) {
			printf("%s: expected %s, got %s\n", cases[i].name, cases[i].after, bytes ? bytes : "(null)");
			ok = false;
		}
		free(bytes);
	}
	return ok;
}

#define X86_64_CASE(T)  "R_X86_64_" #T, EM_X86_64, true, false, R_X86_64_##T
#define X86_32_CASE(T)  "R_386_" #T, EM_386, false, false, R_386_##T
#define A64_CASE(T)     "R_AARCH64_" #T, EM_AARCH64, true, false, R_AARCH64_##T
#define A64_BE_CASE(T)  "R_AARCH64_" #T " (be)", EM_AARCH64, true, true, R_AARCH64_##T
#define A64_P32_CASE(T) "R_AARCH64_P32_" #T, EM_AARCH64, false, false, R_AARCH64_P32_##T
#define ARM_CASE(T)     "R_ARM_" #T, EM_ARM, false, false, R_ARM_##T
#define ARM_BE_CASE(T)  "R_ARM_" #T " (be)", EM_ARM, false, true, R_ARM_##T
#define RISCV_CASE(T)   "R_RISCV_" #T, EM_RISCV, true, false, R_RISCV_##T
#define PPC64_CASE(T)   "R_PPC64_" #T, EM_PPC64, true, true, R_PPC64_##T
#define PPC64LE_CASE(T) "R_PPC64_" #T " (le)", EM_PPC64, true, false, R_PPC64_##T
#define MIPS_CASE(T)    "R_MIPS_" #T, EM_MIPS, false, true, R_MIPS_##T
#define SPARC_CASE(T)   "R_SPARC_" #T, EM_SPARC, false, true, R_SPARC_##T
#define SPARC64_CASE(T) "R_SPARC_" #T " (v9)", EM_SPARCV9, true, true, R_SPARC_##T
#define AVR_CASE(T)     "R_AVR_" #T, EM_AVR, false, false, R_AVR_##T
#define ALPHA_CASE(T)   "R_ALPHA_" #T, EM_ALPHA, true, false, R_ALPHA_##T

// Values of the formulas in the ABI documents of the CPUs. The place is at 0x08000100.
static const RelocCase abi_cases[] = {
	{ X86_64_CASE(64), 0x1122334455667788, 0x10, "0000000000000000aa", "9877665544332211aa" },
	{ X86_64_CASE(PC32), 0x08001000, -4, "e800000000aa", "fc0e000000aa" },
	{ X86_64_CASE(32), 0x12345678, 1, "00000000aa", "79563412aa" },
	{ X86_64_CASE(32S), -4ull, 1, "00000000aa", "fdffffffaa" },
	{ X86_64_CASE(16), 0x1234, 1, "0000aaaa", "3512aaaa" },
	{ X86_64_CASE(8), 0x12, 1, "00aaaa", "13aaaa" },
	{ X86_64_CASE(PC64), 0x08000080, 0, "0000000000000000aa", "80ffffffffffffffaa" },
	{ X86_32_CASE(32), 0x12345678, 1, "00000000aa", "79563412aa" },
	{ X86_32_CASE(PC32), 0x08001000, -4, "00000000aa", "fc0e0000aa" },

	{ A64_CASE(ABS64), 0x1122334455667788, 0x10, "0000000000000000aa", "9877665544332211aa" },
	{ A64_CASE(ABS32), 0x12345678, 1, "00000000aa", "79563412aa" },
	{ A64_CASE(ABS16), 0x1234, 1, "0000aa", "3512aa" },
	{ A64_CASE(PREL32), 0x08001000, 4, "00000000aa", "040f0000aa" },
	{ A64_BE_CASE(CALL26), 0x08001000, 0, "00000094", "c0030094" },
	{ A64_CASE(ADR_PREL_LO21), 0x08001000, 0, "00000010", "00780010" },
	{ A64_CASE(ADR_PREL_PG_HI21), 0x08003456, 0, "00000090", "000000f0" },
	{ A64_CASE(ADD_ABS_LO12_NC), 0x08003456, 0, "00000091", "00581191" },
	{ A64_CASE(CALL26), 0x08001000, 0, "00000094", "c0030094" },
	{ A64_CASE(JUMP26), 0x08000000, 0, "00000014", "c0ffff17" },
	{ A64_CASE(CONDBR19), 0x08001000, 0, "00000054", "00780054" },
	{ A64_CASE(TSTBR14), 0x08001000, 0, "00000036", "00780036" },

	{ ARM_CASE(ABS32), 0x12345678, 1, "00000000aa", "79563412aa" },
	{ ARM_BE_CASE(ABS32), 0x12345678, 1, "00000000aa", "12345679aa" },
	{ ARM_CASE(REL32), 0x08001000, 0, "00000000aa", "000f0000aa" },
	{ ARM_CASE(CALL), 0x08001000, -8, "000000eb", "be0300eb" },
	{ ARM_CASE(MOVW_ABS_NC), 0x12345678, 0, "000000e3", "780605e3" },
	{ ARM_CASE(MOVT_ABS), 0x12345678, 0, "000040e3", "340241e3" },
	{ ARM_CASE(THM_CALL), 0x08001000, -4, "00f000f8", "00f07eff" },

	{ RISCV_CASE(64), 0x1122334455667788, 0x10, "0000000000000000aa", "9877665544332211aa" },
	{ RISCV_CASE(32), 0x12345678, 1, "00000000aa", "79563412aa" },
	{ RISCV_CASE(HI20), 0x12345fff, 0, "37050000", "37653412" },
	{ RISCV_CASE(LO12_I), 0x12345fff, 0, "13050500", "1305f5ff" },
	{ RISCV_CASE(LO12_S), 0x12345fff, 0, "2320a500", "a32fa5fe" },
	{ RISCV_CASE(JAL), 0x08001000, 0, "6f000000", "6f001070" },
	{ RISCV_CASE(BRANCH), 0x08000a00, 0, "6300b500", "e300b510" },

	{ PPC64_CASE(ADDR64), 0x1122334455667788, 0x10, "0000000000000000aa", "1122334455667798aa" },
	{ PPC64_CASE(REL24), 0x08001000, 0, "48000001", "48000f01" },
	{ PPC64_CASE(ADDR16_LO), 0x12348000, 0, "0000aa", "8000aa" },
	{ PPC64_CASE(ADDR16_HI), 0x12348000, 0, "0000aa", "1234aa" },
	{ PPC64_CASE(ADDR16_HA), 0x12348000, 0, "0000aa", "1235aa" },
	{ PPC64LE_CASE(REL14), 0x08001000, 0, "00008241", "000f8241" },

	{ MIPS_CASE(32), 0x12345678, 1, "00000000aa", "12345679aa" },
	{ MIPS_CASE(26), 0x08001000, 0, "0c000000", "0e000400" },
	{ MIPS_CASE(HI16), 0x12348000, 0, "3c040000", "3c041235" },
	{ MIPS_CASE(LO16), 0x12348000, 0, "24840000", "24848000" },

	{ SPARC_CASE(32), 0x12345678, 1, "00000000aa", "12345679aa" },
	{ SPARC_CASE(WDISP30), 0x08001000, 0, "40000000", "400003c0" },
	{ SPARC_CASE(WDISP22), 0x08001000, 0, "10800000", "108003c0" },
	{ SPARC_CASE(HI22), 0x12345678, 0, "03000000", "03048d15" },
	{ SPARC_CASE(LO10), 0x12345678, 0, "82106000", "82106278" },
	{ SPARC64_CASE(64), 0x1122334455667788, 0x10, "0000000000000000", "1122334455667798" },

	{ AVR_CASE(LO8_LDI), 0x1234, 0, "80e0", "84e3" },
	{ AVR_CASE(HI8_LDI), 0x1234, 0, "80e0", "82e1" },
	{ AVR_CASE(LO8_LDI_NEG), 0x1234, 0, "80e0", "8cec" },
	{ AVR_CASE(16), 0x1234, 0, "0000aa", "3412aa" },
	{ AVR_CASE(16_PM), 0x1234, 0, "0000aa", "1a09aa" },
	{ AVR_CASE(13_PCREL), 0x08000200, 0, "00c0", "7fc0" },
	{ AVR_CASE(7_PCREL), 0x08000110, 0, "09f0", "39f0" },
	{ ALPHA_CASE(REFQUAD), 0x1122334455667788, 0x10, "0000000000000000aa", "9877665544332211aa" },
};

static bool test_abi_values(void) {
	const Layout layout = { .offset = 0 };
	mu_assert_true(check_cases(abi_cases, RZ_ARRAY_SIZE(abi_cases), &layout, 0), "values of the ABI");
	mu_end;
}

static bool test_unaligned_place(void) {
	const Layout layout = { .offset = 3 };
	static const RelocCase cases[] = {
		{ X86_64_CASE(64), 0x1122334455667788, 0x10, "0000000000000000aa", "9877665544332211aa" },
		{ PPC64_CASE(ADDR64), 0x1122334455667788, 0x10, "0000000000000000aa", "1122334455667798aa" },
		{ SPARC_CASE(UA32), 0x12345678, 1, "00000000aa", "12345679aa" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "unaligned places");
	mu_end;
}

/// The immediate of a load or store is the offset in the page divided by the size of the access.
static bool test_aarch64_load_store_lo12(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ A64_CASE(LDST8_ABS_LO12_NC), 0x08003456, 0, "00004039", "00585139" },
		{ A64_CASE(LDST16_ABS_LO12_NC), 0x08003456, 0, "00004079", "00ac4879" },
		{ A64_CASE(LDST32_ABS_LO12_NC), 0x08003454, 0, "000040b9", "005444b9" },
		{ A64_CASE(LDST64_ABS_LO12_NC), 0x08003458, 0, "000040f9", "002c42f9" },
		{ A64_CASE(LDST128_ABS_LO12_NC), 0x08003450, 0, "0000c03d", "0014c13d" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "loads and stores");
	mu_end;
}

/// The instructions of big endian AArch64 are little endian, its data is not.
static bool test_aarch64_data(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ A64_BE_CASE(ABS64), 0x1122334455667788, 0x10, "0000000000000000aa", "1122334455667798aa" },
		{ A64_BE_CASE(ABS32), 0x12345678, 1, "00000000aa", "12345679aa" },
		{ A64_BE_CASE(ABS16), 0x1234, 1, "0000aa", "1235aa" },
		{ A64_BE_CASE(PREL32), 0x08001000, 4, "00000000aa", "00000f04aa" },
		{ A64_P32_CASE(GLOB_DAT), 0x12345678, 0, "00000000aabbccdd", "78563412aabbccdd" },
		{ A64_P32_CASE(JUMP_SLOT), 0x12345678, 0, "00000000aabbccdd", "78563412aabbccdd" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "data");
	mu_end;
}

/// The entry of the symbol is at 0x08002008.
static bool test_aarch64_got(void) {
	const Layout with_got = { .offset = 0, .got = true };
	static const RelocCase cases[] = {
		{ A64_CASE(ADR_GOT_PAGE), 0x08003456, 0, "00000090", "000000d0" },
		{ A64_CASE(LD64_GOT_LO12_NC), 0x08003456, 0, "000040f9", "000440f9" },
		{ A64_CASE(GOT_LD_PREL19), 0x08003456, 0, "00000058", "40f80058" },
		{ A64_CASE(LD64_GOTPAGE_LO15), 0x08003456, 0, "000040f9", "000440f9" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &with_got, R_AARCH64_GLOB_DAT), "with entry in the GOT");
	mu_end;
}

/// Nothing is patched if the symbol has no entry.
static bool test_missing_got_entry(void) {
	const Layout without_got = { .offset = 0 };
	static const RelocCase cases_without[] = {
		{ A64_CASE(ADR_GOT_PAGE), 0x08003456, 0, "00000090", "00000090" },
		{ A64_CASE(LD64_GOT_LO12_NC), 0x08003456, 0, "000040f9", "000040f9" },
		{ A64_CASE(LD64_GOTPAGE_LO15), 0x08003456, 0, "000040f9", "000040f9" },
		{ ARM_CASE(GOT_BREL), 0x08003456, 0, "00000000", "00000000" },
		{ ARM_CASE(GOT_PREL), 0x08003456, 0, "00000000", "00000000" },
		{ RISCV_CASE(GOT_HI20), 0x08003456, 0, "17050000", "17050000" },
		{ SPARC_CASE(GOT13), 0x08003456, 0, "d005e000", "d005e000" },
	};
	mu_assert_true(check_cases(cases_without, RZ_ARRAY_SIZE(cases_without), &without_got, 0), "without entry in the GOT");
	mu_end;
}

static bool test_arm_thumb_got(void) {
	const Layout with_got = { .offset = 0, .got = true };
	static const RelocCase cases[] = {
		// ldr.w r0, [r9, #8]
		{ ARM_CASE(THM_GOT_BREL12), 0x08003456, 0, "d9f80000", "d9f80800" },
		{ ARM_BE_CASE(THM_GOT_BREL12), 0x08003456, 0, "f8d90000", "f8d90008" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &with_got, R_ARM_GLOB_DAT), "GOT_BREL12");
	mu_end;
}

static bool test_arm_branch_future(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase branch_futures[] = {
		{ ARM_CASE(THM_BF16), PLACE + 0xabc6, 0, "60f001e0", "6af0e3ed" },
		{ ARM_CASE(THM_BF12), PLACE + 0x1bc6, 0, "e0f001e0", "e1f0e3ed" },
		{ ARM_CASE(THM_BF18), PLACE + 0x2abc6, 0, "00f001e0", "2af0e3ed" },
	};
	mu_assert_true(check_cases(branch_futures, RZ_ARRAY_SIZE(branch_futures), &layout, 0), "branch futures");
	mu_end;
}

/// The part of an address which does not fit into the offset of a load must not change the opcode.
static bool test_arm_group_offset(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ ARM_CASE(LDR_PC_G0), PLACE + 0x7234, 0, "00009fe5", "34029fe5" },
		{ ARM_CASE(LDC_PC_G0), PLACE + 0x7234, 0, "00009fed", "8d009fed" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "offsets of loads");
	mu_end;
}

static bool test_sparc_small_fields(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ SPARC_CASE(8), 0x12, 1, "00aabbcc", "13aabbcc" },
		{ SPARC_CASE(16), 0x1234, 1, "0000bbcc", "1235bbcc" },
		{ SPARC_CASE(UA16), 0x1234, 1, "0000bbcc", "1235bbcc" },
		{ SPARC_CASE(DISP8), PLACE + 0x12, 0, "00aabbcc", "12aabbcc" },
		{ SPARC_CASE(DISP16), PLACE + 0x1234, 0, "0000bbcc", "1234bbcc" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "8 and 16 bit fields");
	mu_end;
}

static bool test_sparc64(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ SPARC64_CASE(GLOB_DAT), 0x1122334455667788, 0, "0000000000000000", "1122334455667788" },
		// The old value of the field is not a part of the new one.
		{ SPARC64_CASE(64), 0x1122334455667788, 0, "ffffffffffffffff", "1122334455667788" },
		// or %g1, %lo(target) + 0x10, %g1
		{ "R_SPARC_OLO10", EM_SPARCV9, true, true, R_SPARC_OLO10 | (0x10 << 8), 0x12345678, 0, "82106000", "82106288" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "SPARC V9");
	mu_end;
}

/// The displacements of these branches have their upper 2 bits apart from the others.
static bool test_sparc_split_displacement(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		// brz %g1
		{ SPARC64_CASE(WDISP16), PLACE + 0x1b6d4, 0, "02c84000", "02d86db5" },
		{ SPARC64_CASE(WDISP16), PLACE - 4, 0, "02c84000", "02f87fff" },
		// cwbe %g1, %g1
		{ SPARC64_CASE(WDISP10), PLACE + 0x69c, 0, "12c04001", "12c854e1" },
		{ SPARC64_CASE(WDISP10), PLACE - 4, 0, "12c04001", "12d85fe1" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "split displacements");
	mu_end;
}

/// The offset of R_SPARC_REGISTER is the number of a register, so there is no place to patch.
static bool test_sparc_register(void) {
	const Layout layout = { .offset = 2 };
	static const RelocCase cases[] = {
		{ SPARC64_CASE(REGISTER), 0x12345678, 0, "aabbccddeeff0011", "aabbccddeeff0011" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "REGISTER");
	mu_end;
}

static bool test_ppc64_rel14_big_endian(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ PPC64_CASE(REL14), 0x08001000, 0, "41820000", "41820f00" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "REL14");
	mu_end;
}

static bool test_avr_fields(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ AVR_CASE(8), 0x12, 0, "00aabbcc", "12aabbcc" },
		{ AVR_CASE(8_LO8), 0x123456, 0, "00aabbcc", "56aabbcc" },
		{ AVR_CASE(8_HI8), 0x123456, 0, "00aabbcc", "34aabbcc" },
		{ AVR_CASE(8_HLO8), 0x123456, 0, "00aabbcc", "12aabbcc" },
		// call 0x1234, call 0x3f1234: 22 bits of the address of the word
		{ AVR_CASE(CALL), 0x1234, 0, "0e940000", "0e941a09" },
		{ AVR_CASE(CALL), 0x7e2468, 0, "0e940000", "ff953412" },
		// The byte is taken of the halved address.
		{ AVR_CASE(LO8_LDI_PM), 0x1302, 0, "80e0", "81e8" },
		{ AVR_CASE(HI8_LDI_PM), 0x11302, 0, "80e0", "89e8" },
		{ AVR_CASE(LO8_LDI_GS), 0x1302, 0, "80e0", "81e8" },
		// The old immediate is not a part of the new one.
		{ AVR_CASE(LO8_LDI), 0x1234, 0, "8fef", "84e3" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "AVR");
	mu_end;
}

static bool test_riscv_rvc_lui(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		// The upper part is rounded as the lower one is signed.
		{ RISCV_CASE(RVC_LUI), 0x1800, 0, "0165", "0965" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "RVC_LUI");
	mu_end;
}

static bool test_alpha_srel(void) {
	const Layout layout = { .offset = 0 };
	static const RelocCase cases[] = {
		{ ALPHA_CASE(SREL16), PLACE + 0x1234, 0, "0000aabb", "3412aabb" },
		{ ALPHA_CASE(SREL32), 0x08001000, 0, "00000000", "000f0000" },
	};
	mu_assert_true(check_cases(cases, RZ_ARRAY_SIZE(cases), &layout, 0), "SREL");
	mu_end;
}

/// A field outside or at the end of the file is not patched and does not make the patched file larger.
static bool test_place_outside_of_file(void) {
	static const ut64 offsets[] = { FILE_SIZE - TEXT - 2, FILE_SIZE - TEXT, FILE_SIZE, 0x7000000, 1ull << 32, UT64_MAX - TEXT };
	static const RelocCase c = { SPARC64_CASE(32), 0x12345678, 0, "", "" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(offsets); i++) {
		const Layout layout = { .offset = offsets[i] };
		RzBuffer *buf = build(&c, &layout, 0);
		mu_assert_notnull(buf, "buffer");
		RzBin *bin = rz_bin_new();
		RzBinFile *bf = load(bin, buf);
		mu_assert_notnull(bf, "file");
		RzBinVirtualFile *vf = rz_bin_object_get_virtual_file(bf->o, "patched");
		mu_assert_notnull(vf, "patched file");
		mu_assert_eq(rz_buf_size(vf->buf), FILE_SIZE, "size of the patched file");
		// The lower 32 bits of the offset 1 << 32 are those of the start of .text.
		ut32 word = 1;
		mu_assert_true(rz_buf_read_be32_at(vf->buf, TEXT, &word), "read .text");
		mu_assert_eq(word, 0, "start of .text");
		rz_bin_free(bin);
		rz_buf_free(buf);
	}
	mu_end;
}

typedef struct {
	RelocCase c;
	st64 addend;
	const char *print_name;
	ut64 size;
} ConversionCase;

static bool check_conversion(const ConversionCase *cc, const Layout *layout) {
	RzBuffer *buf = build(&cc->c, layout, 0);
	mu_assert_notnull(buf, "buffer");
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = load(bin, buf);
	mu_assert_notnull(bf, "file");
	RzBinRelocStorage *relocs = bf->o->relocs;
	mu_assert_notnull(relocs, "relocations");
	mu_assert_eq(relocs->relocs_count, 1, "count of the relocations");
	RzBinReloc *reloc = relocs->relocs[0];
	mu_assert_streq(reloc->print_name, cc->print_name, "name");
	mu_assert_eq(reloc->addend, cc->addend, cc->c.name);
	mu_assert_eq(reloc->type, cc->size, "size");
	mu_assert_eq(reloc->vaddr, PLACE, "address");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_conversion(void) {
	const Layout layout = { .offset = 0, .symbol_type = STT_FUNC };
	static const ConversionCase cases[] = {
		{ { X86_64_CASE(64), 0x1000, 0x10, "", "" }, 0x10, "R_X86_64_64", 64 },
		{ { X86_64_CASE(PC32), 0x1000, -4, "", "" }, -4 - (st64)PLACE, "R_X86_64_PC32", 32 },
		// The sum of the addend and the negative place wraps.
		{ { X86_64_CASE(PC64), 0x1000, ST64_MIN, "", "" }, (st64)(0x8000000000000000ull - PLACE), "R_X86_64_PC64", 64 },
		{ { ARM_CASE(ABS32), 0x1001, 0, "", "" }, 1, "R_ARM_ABS32", 32 },
		// Only the lowest group has the Thumb bit.
		{ { ARM_CASE(THM_ALU_ABS_G0_NC), 0x1001, 0, "", "" }, 1, "R_ARM_THM_ALU_ABS_G0_NC", 16 },
		{ { ARM_CASE(THM_ALU_ABS_G1_NC), 0x1001, 0, "", "" }, 0, "R_ARM_THM_ALU_ABS_G1_NC", 16 },
		{ { ARM_CASE(THM_ALU_ABS_G2_NC), 0x1001, 0, "", "" }, 0, "R_ARM_THM_ALU_ABS_G2_NC", 16 },
		{ { ARM_CASE(THM_ALU_ABS_G3), 0x1001, 0, "", "" }, 0, "R_ARM_THM_ALU_ABS_G3", 16 },
		{ { SPARC64_CASE(64), 0x1000, 8, "", "" }, 8, "R_SPARC_64", 64 },
		{ { SPARC64_CASE(GLOB_DAT), 0x1000, 0, "", "" }, 0, "R_SPARC_GLOB_DAT", 64 },
		{ { SPARC64_CASE(UA64), 0x1000, 0, "", "" }, 0, "R_SPARC_UA64", 64 },
		{ { SPARC_CASE(GLOB_DAT), 0x1000, 0, "", "" }, 0, "R_SPARC_GLOB_DAT", 32 },
		{ { SPARC_CASE(UA16), 0x1000, 0, "", "" }, 0, "R_SPARC_UA16", 16 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		if (!check_conversion(&cases[i], &layout)) {
			return false;
		}
	}
	mu_end;
}

/// Plugins in C which use the relocations need this layout, whatever language the module is written in.
static bool test_layout(void) {
	mu_assert_eq(sizeof(RzBinElfReloc), 104, "size");
	mu_assert_eq(offsetof(RzBinElfReloc, sym), 0, "sym");
	mu_assert_eq(offsetof(RzBinElfReloc, type), 8, "type");
	mu_assert_eq(offsetof(RzBinElfReloc, mode), 16, "mode");
	mu_assert_eq(offsetof(RzBinElfReloc, addend), 24, "addend");
	mu_assert_eq(offsetof(RzBinElfReloc, offset), 32, "offset");
	mu_assert_eq(offsetof(RzBinElfReloc, paddr), 40, "paddr");
	mu_assert_eq(offsetof(RzBinElfReloc, vaddr), 48, "vaddr");
	mu_assert_eq(offsetof(RzBinElfReloc, target_vaddr), 56, "target_vaddr");
	mu_assert_eq(offsetof(RzBinElfReloc, section), 64, "section");
	mu_assert_eq(offsetof(RzBinElfReloc, info), 72, "info");
	mu_assert_eq(offsetof(RzBinElfReloc, sto), 80, "sto");
	mu_assert_eq(offsetof(RzBinElfReloc, sparc_secondary_addend), 88, "sparc_secondary_addend");
	mu_assert_eq(offsetof(RzBinElfReloc, thumb), 96, "thumb");
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_layout);
	mu_run_test(test_abi_values);
	mu_run_test(test_unaligned_place);
	mu_run_test(test_aarch64_load_store_lo12);
	mu_run_test(test_aarch64_data);
	mu_run_test(test_aarch64_got);
	mu_run_test(test_missing_got_entry);
	mu_run_test(test_arm_thumb_got);
	mu_run_test(test_arm_branch_future);
	mu_run_test(test_arm_group_offset);
	mu_run_test(test_sparc_small_fields);
	mu_run_test(test_sparc64);
	mu_run_test(test_sparc_split_displacement);
	mu_run_test(test_sparc_register);
	mu_run_test(test_ppc64_rel14_big_endian);
	mu_run_test(test_avr_fields);
	mu_run_test(test_riscv_rvc_lui);
	mu_run_test(test_alpha_srel);
	mu_run_test(test_place_outside_of_file);
	mu_run_test(test_conversion);
	return tests_passed != tests_run;
}

mu_main(all_tests)
