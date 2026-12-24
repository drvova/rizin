// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Checks the layouts and values which librz/bin/odin/abi.odin mirrors.
 */

#include <rz_bin.h>
#include "librz/bin/i/private.h"
#include "librz/bin/format/dmp/dmp64.h"
#include "minunit.h"

#if __linux__ && UINTPTR_MAX == UINT64_MAX

#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)

static bool test_bin_layout(void) {
	check_offset(RzBinStringSearchOpt, min_length, 8);
	check_offset(RzBinStringSearchOpt, check_ascii_freq, 40);
	check_offset(RzBinStringSearchOpt, user_unprintable, 48);
	check_offset(RzBinStringSearchOpt, string_encoding, 56);
	check_offset(RzBinStringSearchOpt, mode, 60);
	check_size(RzBinStringSearchOpt, 64);
	check_offset(RzBinAddr, type, 32);
	check_offset(RzBinAddr, bits, 36);
	check_size(RzBinAddr, 40);
	check_offset(RzBinHash, from, 24);
	check_offset(RzBinHash, buf, 40);
	check_offset(RzBinHash, cmd, 72);
	check_size(RzBinHash, 80);
	check_offset(RzBinFileHash, hex, 8);
	check_size(RzBinFileHash, 16);
	check_offset(RzBinInfo, lang, 112);
	check_offset(RzBinInfo, file_hashes, 128);
	check_offset(RzBinInfo, bits, 136);
	check_offset(RzBinInfo, has_va, 140);
	check_offset(RzBinInfo, has_nobtcfi, 150);
	check_offset(RzBinInfo, sanitizers, 152);
	check_offset(RzBinInfo, big_endian, 156);
	check_offset(RzBinInfo, actual_checksum, 160);
	check_offset(RzBinInfo, pe_overlay, 176);
	check_offset(RzBinInfo, dbg_info, 184);
	check_offset(RzBinInfo, sum, 192);
	check_offset(RzBinInfo, baddr, 432);
	check_offset(RzBinInfo, extra_dict, 456);
	check_size(RzBinInfo, 464);
	check_offset(RzBinObjectLoadOptions, baseaddr, 8);
	check_offset(RzBinObjectLoadOptions, loadaddr, 16);
	check_offset(RzBinObjectLoadOptions, patch_relocs, 24);
	check_offset(RzBinObjectLoadOptions, elf_checks_segments, 28);
	check_size(RzBinObjectLoadOptions, 32);
	check_offset(RzBinStrDb, virt, 16);
	check_size(RzBinStrDb, 24);
	check_offset(RzBinObject, baddr_shift, 32);
	check_offset(RzBinObject, vfiles, 64);
	check_offset(RzBinObject, sections, 80);
	check_offset(RzBinObject, import_name_symbols, 120);
	check_offset(RzBinObject, relocs, 152);
	check_offset(RzBinObject, classes, 168);
	check_offset(RzBinObject, vaddr_to_class_method, 200);
	check_offset(RzBinObject, lines, 208);
	check_offset(RzBinObject, regstate, 224);
	check_offset(RzBinObject, info, 232);
	check_offset(RzBinObject, binsym, 248);
	check_offset(RzBinObject, plugin, 280);
	check_offset(RzBinObject, lang, 288);
	check_offset(RzBinObject, kv, 296);
	check_offset(RzBinObject, bin_obj, 304);
	check_size(RzBinObject, 312);
	check_offset(RzBinFile, fd, 8);
	check_offset(RzBinFile, size, 12);
	check_offset(RzBinFile, id, 16);
	check_offset(RzBinFile, buf, 24);
	check_offset(RzBinFile, o, 40);
	check_offset(RzBinFile, loadaddr, 56);
	check_offset(RzBinFile, curxtr, 72);
	check_offset(RzBinFile, xtr_data, 80);
	check_offset(RzBinFile, sdb, 88);
	check_offset(RzBinFile, rbin, 96);
	check_size(RzBinFile, 104);
	check_offset(RzBinFileOptions, baddr, 8);
	check_offset(RzBinFileOptions, plugname, 32);
	check_size(RzBinFileOptions, 40);
	// RzIOBind has two members less in a build without ptrace().
	const size_t without_ptrace = HAVE_PTRACE ? 0 : 2 * sizeof(void *);
	check_offset(RzBin, cur, 8);
	check_offset(RzBin, user, 24);
	check_offset(RzBin, event, 32);
	check_offset(RzBin, sdb, 56);
	check_offset(RzBin, plugins, 72);
	check_offset(RzBin, binfiles, 88);
	check_offset(RzBin, cb_printf, 104);
	check_offset(RzBin, iob, 120);
	check_offset(RzBin, consb, 408 - without_ptrace);
	check_offset(RzBin, force, 456 - without_ptrace);
	check_offset(RzBin, want_dbginfo, 468 - without_ptrace);
	check_offset(RzBin, filter, 472 - without_ptrace);
	check_offset(RzBin, strfilter, 476 - without_ptrace);
	check_offset(RzBin, strpurge, 480 - without_ptrace);
	check_offset(RzBin, filter_rules, 504 - without_ptrace);
	check_offset(RzBin, verbose, 512 - without_ptrace);
	check_offset(RzBin, constpool, 520 - without_ptrace);
	check_offset(RzBin, is_reloc_patched, 528 - without_ptrace);
	check_offset(RzBin, demangler, 536 - without_ptrace);
	check_offset(RzBin, hash, 544 - without_ptrace);
	check_offset(RzBin, str_search_cfg, 560 - without_ptrace);
	check_size(RzBin, 624 - without_ptrace);
	check_offset(RzBinXtrMetadata, libname, 16);
	check_offset(RzBinXtrMetadata, big_endian, 40);
	check_offset(RzBinXtrMetadata, xtr_type, 48);
	check_size(RzBinXtrMetadata, 56);
	check_offset(RzBinXtrData, size, 16);
	check_offset(RzBinXtrData, obj_opts, 32);
	check_offset(RzBinXtrData, file_count, 64);
	check_offset(RzBinXtrData, loaded, 68);
	check_offset(RzBinXtrData, metadata, 72);
	check_size(RzBinXtrData, 80);
	check_offset(RzBinXtrPlugin, check_buffer, 40);
	check_offset(RzBinXtrPlugin, extractall_from_buffer, 72);
	check_offset(RzBinXtrPlugin, load, 96);
	check_offset(RzBinXtrPlugin, free_xtr, 120);
	check_size(RzBinXtrPlugin, 128);
	check_offset(RzBinArchOptions, bits, 8);
	check_size(RzBinArchOptions, 16);
	check_offset(RzBinTrycatch, filter, 32);
	check_size(RzBinTrycatch, 40);
	check_offset(RzBinPlugin, get_sdb, 40);
	check_offset(RzBinPlugin, load_buffer, 48);
	check_offset(RzBinPlugin, check_buffer, 80);
	check_offset(RzBinPlugin, baddr, 96);
	check_offset(RzBinPlugin, virtual_files, 112);
	check_offset(RzBinPlugin, binsym, 128);
	check_offset(RzBinPlugin, sections, 144);
	check_offset(RzBinPlugin, lines, 152);
	check_offset(RzBinPlugin, symbols, 160);
	check_offset(RzBinPlugin, strings, 176);
	check_offset(RzBinPlugin, info, 184);
	check_offset(RzBinPlugin, relocs, 216);
	check_offset(RzBinPlugin, classes, 232);
	check_offset(RzBinPlugin, patch_relocs, 248);
	check_offset(RzBinPlugin, resources, 264);
	check_offset(RzBinPlugin, signature, 272);
	check_offset(RzBinPlugin, get_offset, 296);
	check_offset(RzBinPlugin, section_type_to_string, 320);
	check_offset(RzBinPlugin, create, 336);
	check_offset(RzBinPlugin, demangle, 344);
	check_offset(RzBinPlugin, regstate, 352);
	check_offset(RzBinPlugin, file_type, 360);
	check_offset(RzBinPlugin, strfilter, 368);
	check_offset(RzBinPlugin, user, 376);
	check_size(RzBinPlugin, 384);
	check_offset(RzBinVirtualFile, buf, 8);
	check_offset(RzBinVirtualFile, buf_owned, 16);
	check_size(RzBinVirtualFile, 24);
	check_offset(RzBinMap, vaddr, 16);
	check_offset(RzBinMap, name, 32);
	check_offset(RzBinMap, perm, 40);
	check_offset(RzBinMap, vfile_name, 48);
	check_size(RzBinMap, 56);
	check_offset(RzBinSectionLayout, count, 16);
	check_size(RzBinSectionLayout, 24);
	check_offset(RzBinSection, vaddr, 24);
	check_offset(RzBinSection, perm, 40);
	check_offset(RzBinSection, align, 48);
	check_offset(RzBinSection, arch, 56);
	check_offset(RzBinSection, flags, 72);
	check_offset(RzBinSection, layout, 80);
	check_offset(RzBinSection, bits, 104);
	check_offset(RzBinSection, has_strings, 108);
	check_offset(RzBinSection, is_segment, 110);
	check_size(RzBinSection, 112);
	check_offset(RzBinSectionMap, sections, 8);
	check_size(RzBinSectionMap, 64);
	check_offset(RzBinClass, visibility, 16);
	check_offset(RzBinClass, addr, 32);
	check_offset(RzBinClass, methods, 40);
	check_offset(RzBinClass, fields, 48);
	check_size(RzBinClass, 56);
	check_offset(RzBinSymbol, classname, 24);
	check_offset(RzBinSymbol, type, 48);
	check_offset(RzBinSymbol, is_imported, 64);
	check_offset(RzBinSymbol, visibility_str, 72);
	check_offset(RzBinSymbol, vaddr, 80);
	check_offset(RzBinSymbol, paddr, 88);
	check_offset(RzBinSymbol, size, 96);
	check_offset(RzBinSymbol, bits, 108);
	check_offset(RzBinSymbol, method_flags, 112);
	check_offset(RzBinSymbol, dup_count, 120);
	check_size(RzBinSymbol, 128);
	check_offset(RzBinImport, libname, 16);
	check_offset(RzBinImport, type, 32);
	check_offset(RzBinImport, classname, 40);
	check_offset(RzBinImport, ordinal, 56);
	check_offset(RzBinImport, visibility, 60);
	check_size(RzBinImport, 64);
	check_offset(RzBinReloc, symbol, 8);
	check_offset(RzBinReloc, addend, 24);
	check_offset(RzBinReloc, vaddr, 32);
	check_offset(RzBinReloc, target_vaddr, 48);
	check_offset(RzBinReloc, visibility, 64);
	check_offset(RzBinReloc, additive, 68);
	check_offset(RzBinReloc, print_name, 72);
	check_offset(RzBinReloc, is_ifunc, 80);
	check_offset(RzBinReloc, reloc_base, 84);
	check_size(RzBinReloc, 88);
	check_offset(RzBinRelocStorage, relocs_free, 16);
	check_offset(RzBinRelocStorage, target_relocs, 24);
	check_offset(RzBinRelocStorage, target_relocs_count, 32);
	check_size(RzBinRelocStorage, 40);
	check_offset(RzBinString, paddr, 16);
	check_offset(RzBinString, size, 24);
	check_offset(RzBinString, length, 28);
	check_offset(RzBinString, type, 32);
	check_size(RzBinString, 40);
	check_offset(RzBinField, size, 16);
	check_offset(RzBinField, name, 24);
	check_offset(RzBinField, format, 48);
	check_offset(RzBinField, format_named, 56);
	check_offset(RzBinField, flags, 64);
	check_size(RzBinField, 72);
	check_offset(RzBinClassField, name, 16);
	check_offset(RzBinClassField, visibility, 48);
	check_offset(RzBinClassField, visibility_str, 56);
	check_offset(RzBinClassField, flags, 64);
	check_size(RzBinClassField, 72);
	check_offset(RzBinMem, addr, 8);
	check_offset(RzBinMem, size, 16);
	check_offset(RzBinMem, perms, 20);
	check_offset(RzBinMem, mirrors, 24);
	check_size(RzBinMem, 32);
	check_offset(RzBinResource, time, 16);
	check_offset(RzBinResource, size, 40);
	check_offset(RzBinResource, language, 56);
	check_size(RzBinResource, 64);
	check_offset(RzBinBind, get_sections, 24);
	check_offset(RzBinBind, demangle, 40);
	check_offset(RzBinBind, visibility, 64);
	check_size(RzBinBind, 72);
	check_offset(RzBinOptions, obj_opts, 8);
	check_offset(RzBinOptions, sz, 40);
	check_offset(RzBinOptions, fd, 52);
	check_offset(RzBinOptions, filename, 56);
	check_size(RzBinOptions, 64);
	check_size(RzEventBinFileDel, 8);
	check_offset(RzBinSourceLineSample, line, 8);
	check_offset(RzBinSourceLineSample, column, 12);
	check_offset(RzBinSourceLineSample, file, 16);
	check_size(RzBinSourceLineSample, 24);
	check_offset(RzBinSourceLineInfo, filename_pool, 16);
	check_size(RzBinSourceLineInfo, 24);
	check_offset(RzBinSourceLineInfoBuilder, filename_pool, 56);
	check_size(RzBinSourceLineInfoBuilder, 64);
	check_offset(RzBinSourceLineCacheItem, line_by_ln, 16);
	check_size(RzBinSourceLineCacheItem, 24);
	check_size(RzBinSourceLineCache, 8);
	check_size(RzDebugInfoOption, 16);
	mu_end;
}

static bool test_debug_info_option_flags(void) {
	RzDebugInfoOption option = { 0 };
	ut8 *flags = (ut8 *)&option + sizeof(option.cache);
	option.enable = true;
	mu_assert_eq(*flags, 1, "enable");
	option.file = true;
	mu_assert_eq(*flags, 3, "file");
	option.abspath = true;
	mu_assert_eq(*flags, 7, "abspath");
	option.lines = true;
	mu_assert_eq(*flags, 15, "lines");
	mu_end;
}

/** \brief The object which the debugger reads and the records of kernel dumps, see dmp_abi.odin. */
static bool test_dmp_layout(void) {
	check_offset(dmp64_header, MajorVersion, 8);
	check_offset(dmp64_header, DirectoryTableBase, 0x10);
	check_offset(dmp64_header, MachineImageType, 0x30);
	check_offset(dmp64_header, BugCheckCode, 0x38);
	check_offset(dmp64_header, BugCheckParameter1, 0x40);
	check_offset(dmp64_header, KdDebuggerDataBlock, 0x80);
	check_offset(dmp64_header, PhysicalMemoryBlock, 0x88);
	check_offset(dmp64_header, ContextRecord, 0x348);
	check_offset(dmp64_header, Exception, 0xf00);
	check_offset(dmp64_header, DumpType, 0xf98);
	check_offset(dmp64_header, SystemUpTime, 0x1030);
	check_offset(dmp64_header, SuiteMask, 0x1044);
	check_size(dmp64_header, 0x2000);
	check_offset(dmp64_p_memory_desc, NumberOfPages, 8);
	check_offset(dmp64_p_memory_desc, Run, 16);
	check_size(dmp_p_memory_run, 16);
	check_offset(dmp_bmp_header, FirstPage, 32);
	check_offset(dmp_bmp_header, Bitmap, 0x38);
	check_offset(dmp64_triage, TopOfStack, 72);
	check_offset(dmp64_triage, ArchitectureSpecific, 80);
	check_offset(dmp64_triage, DataPageAddress, 96);
	check_offset(dmp64_triage, DataBlocksCount, 124);
	check_size(dmp64_triage, 128);
	check_offset(dmp64_triage_datablock, offset, 8);
	check_size(dmp64_triage_datablock, 16);
	check_offset(dmp_driver_entry64, LdrEntry, 8);
	check_offset(dmp_driver_entry64, LdrEntry.DllBase, 56);
	check_offset(dmp_driver_entry64, LdrEntry.SizeOfImage, 72);
	check_offset(dmp_driver_entry64, LdrEntry.TimeDateStamp, 136);
	check_size(dmp_driver_entry64, 144);
	check_offset(dmp_page_desc, size, 16);
	check_size(dmp_page_desc, 24);
	check_offset(dmp_driver_desc, base, 16);
	check_size(dmp_driver_desc, 24);
	check_offset(struct rz_bin_dmp64_obj_t, triage64_header, 16);
	check_offset(struct rz_bin_dmp64_obj_t, bitmap, 32);
	check_offset(struct rz_bin_dmp64_obj_t, dtb, 40);
	check_offset(struct rz_bin_dmp64_obj_t, pages, 48);
	check_offset(struct rz_bin_dmp64_obj_t, datablocks, 56);
	check_offset(struct rz_bin_dmp64_obj_t, drivers, 64);
	check_offset(struct rz_bin_dmp64_obj_t, b, 72);
	check_offset(struct rz_bin_dmp64_obj_t, size, 80);
	check_offset(struct rz_bin_dmp64_obj_t, kv, 88);
	check_size(struct rz_bin_dmp64_obj_t, 96);
	mu_end;
}

static bool test_bin_values(void) {
	mu_assert_eq(RZ_EVENT_BIN_FILE_DEL, 14, "RZ_EVENT_BIN_FILE_DEL");
	mu_assert_eq(RZ_EVENT_BIN_OBJECT_REPLACED, 15, "RZ_EVENT_BIN_OBJECT_REPLACED");
	mu_assert_eq(RZ_BIN_SPECIAL_SYMBOL_LAST, 4, "RZ_BIN_SPECIAL_SYMBOL_LAST");
	mu_assert_eq(RZ_BIN_LANGUAGE_NIM, 1 << 13, "RZ_BIN_LANGUAGE_NIM");
	mu_assert_eq(RZ_BIN_LANGUAGE_BLOCKS, ST32_MIN, "RZ_BIN_LANGUAGE_BLOCKS");
	mu_assert_eq(RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY, 2, "RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY");
	mu_assert_eq(RZ_RELOC_BASE_UNKNOWN, -1, "RZ_RELOC_BASE_UNKNOWN");
	mu_assert_eq(RZ_RELOC_BASE_SYMBOL_SIZE, 5, "RZ_RELOC_BASE_SYMBOL_SIZE");
	mu_assert_eq(sizeof(RzBinLanguage), sizeof(int), "size of RzBinLanguage");
	mu_assert_eq(sizeof(RzBinRelocType), sizeof(int), "size of RzBinRelocType");
	mu_assert_eq(sizeof(RzRelocBase), sizeof(int), "size of RzRelocBase");
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_bin_layout);
	mu_run_test(test_debug_info_option_flags);
	mu_run_test(test_dmp_layout);
	mu_run_test(test_bin_values);
	return tests_passed != tests_run;
}

#else

static bool all_tests(void) {
	return tests_passed != tests_run;
}

#endif

mu_main(all_tests)
