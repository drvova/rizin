// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the information about a binary to the configuration, the flags and
// the analysis of the core.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_bin_apply_omf_debug :: proc(core: ^Core, file: ^binary.Bin_File) -> c.bool ---
}

// Mirrors RZ_SDB_TYPES.
@(private = "file")
TYPES_DIRECTORY :: #config(RZ_SDB, "share/rizin") + "/types"

// Mirrors the bits of RZ_CORE_BIN_ACC_*.
Bin_Information_Kind :: enum u32 {
	Strings          = 0,
	Info             = 1,
	Main             = 2,
	Entries          = 3,
	Relocs           = 4,
	Imports          = 5,
	Symbols          = 6,
	Sections         = 7,
	Fields           = 8,
	Libs             = 9,
	Classes          = 10,
	Dwarf            = 11,
	Size             = 12,
	Pdb              = 13,
	Memory           = 14,
	Exports          = 15,
	Version_Info     = 16,
	Signature        = 17,
	Raw_Strings      = 18,
	Header           = 19,
	Resources        = 20,
	Init_Fini        = 21,
	Segments         = 22,
	Basefind         = 23,
	Luac_Debug       = 24,
	Trycatch         = 29,
	Sections_Mapping = 30,
	Maps             = 31,
}

Bin_Information :: bit_set[Bin_Information_Kind;u32]

// Mirrors RZ_CORE_BIN_ACC_OMF_DEBUG, which shares its bits with others.
@(private = "file")
OMF_DEBUG :: Bin_Information{.Fields, .Dwarf}

// Mirrors RZ_CORE_BIN_ACC_ALL.
@(private = "file")
ALL_INFORMATION :: Bin_Information {
	.Strings,
	.Info,
	.Main,
	.Entries,
	.Relocs,
	.Imports,
	.Symbols,
	.Sections,
	.Fields,
	.Libs,
	.Classes,
	.Dwarf,
	.Memory,
	.Resources,
	.Segments,
	.Luac_Debug,
	.Maps,
}

#assert(transmute(u32)OMF_DEBUG == 0x900)
#assert(transmute(u32)ALL_INFORMATION == 0x81504fff)

// Which address of an item of a binary to use.
@(private)
Bin_Addressing :: enum {
	// The offset in the file
	Physical,
	// The virtual address, moved to the current base address
	Virtual,
	// The virtual address as it is in the file
	Without_Base,
}

@(private)
bin_address :: proc "contextless" (
	object: ^binary.Bin_Object,
	physical, virtual: u64,
	addressing: Bin_Addressing,
) -> u64 {
	switch addressing {
	case .Virtual:
		return binary.rz_bin_object_get_vaddr(object, physical, virtual)
	case .Without_Base:
		return virtual
	case .Physical:
	}
	return physical
}

@(private)
bin_address_is_valid :: proc "contextless" (physical, virtual: u64, addressing: Bin_Addressing) -> bool {
	return (physical if addressing == .Physical else virtual) != max(u64)
}

@(private)
bin_addressing :: #force_inline proc "contextless" (is_virtual: bool) -> Bin_Addressing {
	return .Virtual if is_virtual else .Physical
}

// The kind of address which the core shows for the binary.
@(private)
bin_shown_addressing :: proc "contextless" (core: ^Core) -> Bin_Addressing {
	return bin_addressing(core.io.va != 0 || core.bin.is_debugger != 0)
}

// The information about a loaded file, or nil.
@(private)
bin_file_info :: #force_inline proc "contextless" (file: ^binary.Bin_File) -> ^binary.Bin_Info {
	return file.o.info if file != nil && file.o != nil else nil
}

@(export)
rz_core_bin_options_init :: proc "c" (
	core: ^Core,
	options: ^binary.Bin_Options,
	fd: c.int,
	base, address: u64,
) {
	if !util.precondition(core != nil && options != nil) {
		return
	}
	settings := core.config
	binary.rz_bin_options_init(options, fd, base, address, config.rz_config_get_b(settings, "bin.relocs"))
	options.obj_opts.elf_load_sections = config.rz_config_get_b(settings, "elf.load.sections")
	options.obj_opts.elf_checks_sections = config.rz_config_get_b(settings, "elf.checks.sections")
	options.obj_opts.elf_checks_segments = config.rz_config_get_b(settings, "elf.checks.segments")
	options.obj_opts.big_endian = config.rz_config_get_b(settings, "cfg.bigendian")
}

@(export)
rz_core_bin_apply_info :: proc "c" (core: ^Core, file: ^binary.Bin_File, mask: Bin_Information) -> c.bool {
	if !util.precondition(core != nil && file != nil && mask != {}) {
		return false
	}
	info := bin_file_info(file)
	if info == nil {
		return false
	}
	is_virtual := info.has_va
	if .Strings in mask {
		rz_core_bin_apply_strings(core, file)
	}
	if .Info in mask {
		rz_core_bin_apply_config(core, file)
	}
	if .Main in mask {
		rz_core_bin_apply_main(core, file, is_virtual)
	}
	if .Dwarf in mask {
		rz_core_bin_apply_dwarf(core, file)
		rz_core_bin_apply_stabs(core, file)
	}
	if .Luac_Debug in mask {
		arch.rz_core_bin_apply_luac_debug((^arch.Core)(core), file)
	}
	if mask & OMF_DEBUG != {} {
		rz_core_bin_apply_omf_debug(core, file)
	}
	if .Entries in mask {
		rz_core_bin_apply_entry(core, file, is_virtual)
	}
	if .Maps in mask {
		rz_core_bin_apply_maps(core, file, is_virtual)
	}
	if .Sections in mask {
		rz_core_bin_apply_sections(core, file, is_virtual)
	}
	if .Relocs in mask && config.rz_config_get_b(core.config, "bin.relocs") {
		rz_core_bin_apply_relocs(core, file, is_virtual)
	}
	if .Imports in mask {
		rz_core_bin_apply_imports(core, file, is_virtual)
	}
	if .Symbols in mask {
		rz_core_bin_apply_symbols(core, file, is_virtual)
	}
	if .Classes in mask {
		rz_core_bin_apply_classes(core, file)
	}
	if .Resources in mask {
		rz_core_bin_apply_resources(core, file)
	}
	return true
}

@(export)
rz_core_bin_apply_all_info :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	info := bin_file_info(file)
	if info == nil {
		return false
	}
	name := info.arch
	base := binary.rz_bin_get_baddr(core.bin)
	settings := core.config
	config.rz_config_set_i(settings, "bin.baddr", base)
	util.sdb_num_add(core.sdb, "orig_baddr", base)
	core.dbg.bp.baddr = base
	config.rz_config_set(settings, "asm.arch", name)
	config.rz_config_set_i(settings, "asm.bits", u64(u16(info.bits)))
	if info.cpu != nil {
		config.rz_config_set(settings, "asm.cpu", info.cpu)
	}
	config.rz_config_set(settings, "analysis.arch", name)
	config.rz_config_set(settings, "analysis.cpu", name if util.str_is_empty(info.cpu) else info.cpu)
	arch.rz_asm_use(core.rasm, name)

	rz_core_bin_apply_info(core, file, ALL_INFORMATION)
	rz_core_bin_set_cur(core, file)
	return true
}

@(private = "file")
load_formats :: proc "contextless" (core: ^Core, types_directory: cstring) {
	path := cstring(util.rz_file_path_join(types_directory, "spec.sdb"))
	defer util.free(rawptr(path))
	if path == nil || !util.rz_file_exists(path) {
		return
	}
	formats := util.sdb_new(nil, path, 0)
	util.sdb_merge(arch.rz_analysis_get_sdb_formats(core.analysis), formats)
	util.sdb_close(formats)
	util.sdb_free(formats)
}

@(private = "file")
set_if_known :: proc "contextless" (settings: ^config.Config, name, value: cstring) {
	if !util.str_is_empty(value) {
		config.rz_config_set(settings, name, value)
	}
}

@(export)
rz_core_bin_apply_config :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	info := bin_file_info(file)
	if info == nil {
		return false
	}
	settings := core.config
	is_pe := info.rclass != nil && info.rclass == "pe"
	config.rz_config_set(settings, "file.type", text_or_empty(info.rclass))
	config.rz_config_set(settings, "bin.lang", text_or_empty(info.lang))
	config.rz_config_set(settings, "analysis.cpp.abi", "msvc" if is_pe else "itanium")
	set_if_known(settings, "asm.os", info.os)
	if !util.str_is_empty(info.arch) {
		config.rz_config_set(settings, "asm.arch", info.arch)
		config.rz_config_set_i(settings, "asm.bits", u64(info.bits))
	}
	set_if_known(settings, "asm.cpu", info.cpu)
	set_if_known(settings, "asm.features", info.features)
	if !util.str_is_empty(info.arch) {
		endian: u32 = arch.SYSTEM_ENDIAN_BIG if info.big_endian else arch.SYSTEM_ENDIAN_LITTLE
		if arch.rz_asm_support_endianness(core.rasm, endian) {
			config.rz_config_set_b(settings, "cfg.bigendian", info.big_endian)
		}
	}
	config.rz_config_set_b(settings, "asm.debuginfo", info.dbg_info & binary.BIN_DBG_STRIPPED == 0)

	rz_core_analysis_type_init(core)
	rz_core_analysis_cc_init(core)
	if info.default_cc != nil && arch.rz_analysis_cc_exist(core.analysis, info.default_cc) {
		config.rz_config_set(settings, "analysis.cc", info.default_cc)
	}

	directory := cstring(util.rz_path_system(core.sys_path, TYPES_DIRECTORY))
	if directory == nil {
		return false
	}
	defer util.free(rawptr(directory))
	load_formats(core, directory)
	return true
}

@(export)
rz_core_bin_apply_main :: proc "c" (core: ^Core, file: ^binary.Bin_File, is_virtual: c.bool) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	if file.o == nil {
		return false
	}
	entry := binary.rz_bin_object_get_special_symbol(file.o, .Main)
	if entry == nil {
		return false
	}
	address := binary.rz_bin_object_addr_with_base(file.o, entry.vaddr) if is_virtual else entry.paddr
	util.rz_spaces_push(&core.flags.spaces, "symbols")
	defer util.rz_spaces_pop(&core.flags.spaces)
	flag.rz_flag_set(core.flags, "main", address, core.blocksize)
	return true
}

@(export)
rz_core_bin_apply_entry :: proc "c" (core: ^Core, file: ^binary.Bin_File, is_virtual: c.bool) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	object := file.o
	if object == nil {
		return false
	}
	addressing := bin_addressing(is_virtual)
	entries := binary.elements(object.entries, binary.Bin_Addr)
	util.rz_spaces_push(&core.flags.spaces, "symbols")
	Counters :: struct {
		others, init, fini, preinit: c.int,
	}
	counters: Counters
	for entry in entries {
		if !bin_address_is_valid(entry.paddr, entry.vaddr, addressing) {
			continue
		}
		format: cstring = "entry%d"
		counter := &counters.others
		is_table_entry := true
		#partial switch binary.Bin_Entry_Type(entry.type) {
		case .Init:
			format, counter = "entry.init%d", &counters.init
		case .Fini:
			format, counter = "entry.fini%d", &counters.fini
		case .Preinit:
			format, counter = "entry.preinit%d", &counters.preinit
		case:
			is_table_entry = false
		}
		name: [32]u8
		util.snprintf(&name[0], len(name), format, counter^)
		counter^ += 1
		flag.rz_flag_set(
			core.flags,
			cstring(&name[0]),
			bin_address(object, entry.paddr, entry.vaddr, addressing),
			1,
		)
		if is_table_entry && entry.hpaddr != 0 && entry.hvaddr != 0 {
			pointer := bin_address(object, entry.hpaddr, entry.hvaddr, addressing)
			if pointer != max(u64) {
				arch.rz_meta_set(core.analysis, .Data, pointer, u64(entry.bits / 8), nil)
			}
		}
	}
	util.rz_spaces_pop(&core.flags.spaces)
	if len(entries) != 0 {
		last := entries[len(entries) - 1]
		rz_core_seek(core, bin_address(object, last.paddr, last.vaddr, addressing), false)
	}
	return true
}
