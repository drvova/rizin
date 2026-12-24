// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Checks the layouts and values which librz/bin/odin/elf_abi.odin mirrors, here
 * for 32 bit. test_elf64_layout.c includes this file for 64 bit.
 */

#include "librz/bin/format/elf/elf_dynamic.h"
#include "librz/bin/format/elf/elf_strtab.h"
#include "minunit.h"

#if __linux__ && UINTPTR_MAX == UINT64_MAX

#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)

static bool test_elf_class_layout(void) {
#if RZ_BIN_ELF64
	check_size(Elf_(Ehdr), 64);
	check_offset(Elf_(Ehdr), e_entry, 24);
	check_offset(Elf_(Ehdr), e_flags, 48);
	check_offset(Elf_(Ehdr), e_shstrndx, 62);
	check_size(Elf_(Shdr), 64);
	check_offset(Elf_(Shdr), sh_link, 40);
	check_size(Elf_(Phdr), 56);
	check_offset(Elf_(Phdr), p_align, 48);
	check_size(Elf_(Sym), 24);
	check_offset(Elf_(Sym), st_value, 8);
	check_size(Elf_(Rel), 16);
	check_size(Elf_(Rela), 24);
	check_size(RzBinElfSegment, 64);
	check_offset(RzBinElfSegment, is_valid, 56);
	check_size(RzBinElfNoteFile, 32);
	check_offset(RzBinElfNoteFile, file, 24);
	check_size(RzBinElfNote, 40);
	check_offset(RzBinElfNote, file, 8);
	check_size(RzElfCtx, 64);
	check_offset(RzElfCtx, plt_got, 32);
	check_offset(RzElfCtx, parisc_import_stubs, 56);
	check_offset(ELFOBJ, reloc_targets_map_base, 24);
	check_offset(ELFOBJ, bits, 52);
	check_offset(ELFOBJ, ehdr, 72);
	check_offset(ELFOBJ, elfctx, 136);
	check_offset(ELFOBJ, got_sym_id_off, 216);
	check_size(ELFOBJ, 224);
#else
	check_size(Elf_(Ehdr), 52);
	check_offset(Elf_(Ehdr), e_entry, 24);
	check_offset(Elf_(Ehdr), e_flags, 36);
	check_offset(Elf_(Ehdr), e_shstrndx, 50);
	check_size(Elf_(Shdr), 40);
	check_offset(Elf_(Shdr), sh_link, 24);
	check_size(Elf_(Phdr), 32);
	check_offset(Elf_(Phdr), p_flags, 24);
	check_size(Elf_(Sym), 16);
	check_offset(Elf_(Sym), st_shndx, 14);
	check_size(Elf_(Rel), 8);
	check_size(Elf_(Rela), 12);
	check_size(RzBinElfSegment, 36);
	check_offset(RzBinElfSegment, is_valid, 32);
	check_size(RzBinElfNoteFile, 24);
	check_offset(RzBinElfNoteFile, file, 16);
	check_size(RzBinElfNote, 32);
	check_offset(RzBinElfNote, file, 8);
	check_size(RzElfCtx, 48);
	check_offset(RzElfCtx, plt_got, 16);
	check_offset(RzElfCtx, parisc_import_stubs, 40);
	check_offset(ELFOBJ, reloc_targets_map_base, 24);
	check_offset(ELFOBJ, bits, 52);
	check_offset(ELFOBJ, ehdr, 72);
	check_offset(ELFOBJ, elfctx, 128);
	check_offset(ELFOBJ, got_sym_id_off, 208);
	check_size(ELFOBJ, 216);
#endif
	mu_end;
}

static bool test_elf_common_layout(void) {
	check_size(Elf_(Verdef), 20);
	check_size(Elf_(Verdaux), 8);
	check_size(Elf_(Verneed), 16);
	check_size(Elf_(Vernaux), 16);
	check_size(Elf_(Nhdr), 12);
	check_size(struct gnu_hash_table, 16);
	check_size(struct elf_hash_table, 8);
	check_size(RzBinElfPrStatusLayout, 32);
	check_offset(RzBinElfPrStatusLayout, sp_size, 16);
	check_offset(RzBinElfPrStatusLayout, sp_offset, 24);
	check_size(RzBinElfSection, 64);
	check_offset(RzBinElfSection, align, 16);
	check_offset(RzBinElfSection, name, 48);
	check_offset(RzBinElfSection, is_valid, 56);
	check_size(RzBinElfSymbol, 56);
	check_offset(RzBinElfSymbol, bind, 32);
	check_offset(RzBinElfSymbol, name, 48);
	check_size(RzBinElfReloc, 104);
	check_offset(RzBinElfReloc, mode, 16);
	check_offset(RzBinElfReloc, section, 64);
	check_offset(RzBinElfReloc, info, 72);
	check_offset(RzBinElfReloc, thumb, 96);
	check_size(RzBinElfNotePrStatus, 16);
	check_size(RzBinElfStrtab, 16);
	check_offset(RzBinElfDtDynamic, dt_needed, 8);
	check_size(RzBinElfDtDynamic, 8 + sizeof(RzVector));
	mu_end;
}

static bool test_elf_constants(void) {
	mu_assert_eq(EM_PARISC, 15, "EM_PARISC");
	mu_assert_eq(EM_AARCH64, 183, "EM_AARCH64");
	mu_assert_eq(EM_VIDEOCORE4, 200, "EM_VIDEOCORE4");
	mu_assert_eq(PT_GNU_RELRO, 0x6474e552, "PT_GNU_RELRO");
	mu_assert_eq(PT_OPENBSD_NOBTCFI, 0x65a3dbe8, "PT_OPENBSD_NOBTCFI");
	mu_assert_eq(PT_MIPS_ABIFLAGS, 0x70000003, "PT_MIPS_ABIFLAGS");
	mu_assert_eq(SHT_GNU_versym, 0x6fffffff, "SHT_GNU_versym");
	mu_assert_eq(SHT_RISCV_ATTRIBUTES, 0x70000003, "SHT_RISCV_ATTRIBUTES");
	mu_assert_eq(DT_VERNEEDNUM, 0x6fffffff, "DT_VERNEEDNUM");
	mu_assert_eq(DT_FLAGS_1, 0x6ffffffb, "DT_FLAGS_1");
	mu_assert_eq(NT_FILE, 0x46494c45, "NT_FILE");
	mu_assert_eq(EF_MIPS_ARCH_64R6, 0xa0000000, "EF_MIPS_ARCH_64R6");
	mu_assert_eq(EFA_PARISC_2_0, 0x214, "EFA_PARISC_2_0");
	mu_assert_eq(R_AARCH64_JUMP_SLOT, 0x402, "R_AARCH64_JUMP_SLOT");
	mu_assert_eq(R_PARISC_IPLT, 129, "R_PARISC_IPLT");
	mu_assert_eq(R_X86_64_JUMP_SLOT, 7, "R_X86_64_JUMP_SLOT");
	mu_assert_eq(R_HEX_JMP_SLOT, 34, "R_HEX_JMP_SLOT");
	mu_assert_eq(RZ_BIN_ELF_SECTION_TYPE_PLT, 0x90000000, "RZ_BIN_ELF_SECTION_TYPE_PLT");
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_elf_class_layout);
	mu_run_test(test_elf_common_layout);
	mu_run_test(test_elf_constants);
	return tests_passed != tests_run;
}

#else

static int all_tests(void) {
	return 0;
}

#endif

mu_main(all_tests)
