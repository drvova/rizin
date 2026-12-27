// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the relocations and the imports of a binary: names of the
// relocations as flags, and their addresses as data.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RZ_SDB_FORMAT. It has the names of functions which Windows
// libraries export by ordinal.
@(private = "file")
LIBRARY_NAMES_DIRECTORY :: #config(RZ_SDB, "share/rizin") + "/format"

@(private = "file")
ORDINAL_PREFIX :: "Ordinal_"

@(private = "file")
TARGET_PREFIX :: "reloc.target"

@(private = "file")
Reloc_Loader :: struct {
	core:           ^Core,
	object:         ^binary.Bin_Object,
	should_demangle: bool,
	// Whether the real names of flags have no prefix, at a relocation and at
	// its target
	is_plain:        bool,
	is_plain_target: bool,
	// Names by ordinal of the library which was used last, nil if unknown
	library:        cstring,
	library_names:  ^util.Sdb,
}

// Whether to mark the address of a relocation as data of this size.
@(private = "file")
data_size :: proc "contextless" (core: ^Core, address: u64, bits: u64) -> (size: u64, ok: bool) {
	size = u64(c.int(bits) / 8)
	if c.int(size) <= 0 {
		return 0, false
	}
	mapped := io.rz_io_map_get(core.io, address)
	return size, mapped != nil && mapped.perm & io.PERM_X == 0
}

@(private = "file")
names_library :: proc "contextless" (reloc: ^binary.Bin_Reloc) -> cstring {
	if reloc.import_ != nil && reloc.import_.libname != nil {
		return reloc.import_.libname
	}
	return reloc.symbol.libname if reloc.symbol != nil else nil
}

@(private = "file")
target_name :: proc "contextless" (reloc: ^binary.Bin_Reloc, should_demangle: bool) -> cstring {
	if import_ := reloc.import_; import_ != nil {
		if should_demangle && !util.str_is_empty(import_.dname) {
			return import_.dname
		}
		if !util.str_is_empty(import_.name) {
			return import_.name
		}
	}
	if symbol := reloc.symbol; symbol != nil {
		if should_demangle && !util.str_is_empty(symbol.dname) {
			return symbol.dname
		}
		if !util.str_is_empty(symbol.name) {
			return symbol.name
		}
	}
	return nil
}

// Returns the name with the library it belongs to, which is owned by the
// caller, or nil if nothing is known about the target.
@(private)
bin_reloc_name :: proc "contextless" (reloc: ^binary.Bin_Reloc, should_demangle: bool) -> cstring {
	library := names_library(reloc)
	separator: cstring = "_" if library != nil else ""
	library = text_or_empty(library)
	if name := target_name(reloc, should_demangle); name != nil {
		return util.rz_str_newf("%s%s%s", library, separator, name)
	}
	if reloc.is_ifunc {
		// The addend is the address of the function which selects the target.
		return util.rz_str_newf("%s%sifunc_%llx", library, separator, reloc.addend)
	}
	return nil
}

// In bytes, or 0 for the other values which some plugins use.
@(private = "file")
written_size :: proc "contextless" (type: binary.Bin_Reloc_Type) -> u32 {
	#partial switch type {
	case .Bits_8, .Bits_16, .Bits_24, .Bits_32, .Bits_64:
		return u32(type) / 8
	}
	return 0
}

@(private = "file")
set_reloc_flag :: proc "contextless" (
	loader: ^Reloc_Loader,
	reloc: ^binary.Bin_Reloc,
	kind: cstring,
	address: u64,
) {
	core := loader.core
	name := bin_reloc_name(reloc, loader.should_demangle)
	if name == nil {
		return
	}
	defer util.free(rawptr(name))
	bin_prefix := core.bin.prefix
	separator: cstring = "." if bin_prefix != nil else ""
	bin_prefix = text_or_empty(bin_prefix)

	flag_name := util.rz_str_newf("%s%s%s.%s", bin_prefix, separator, kind, name)
	defer util.free(rawptr(flag_name))
	util.rz_name_filter(([^]u8)(flag_name), 0, true)
	if existing := flag.rz_flag_get(core.flags, flag_name); existing != nil && existing.offset == address {
		// Many relocations can have the same target.
		return
	}
	item := flag.rz_flag_set_next(core.flags, flag_name, address, written_size(reloc.type))
	if item == nil {
		return
	}
	if loader.is_plain || loader.is_plain_target && kind == TARGET_PREFIX {
		flag.rz_flag_item_set_realname(core.flags, item, name)
		return
	}
	// The flag has a number at its end if the name was used already.
	suffix: cstring = "" if item.name == flag_name else cstring(libc.strrchr(([^]u8)(item.name), '.'))
	real_name := util.rz_str_newf("%s%s%s.%s%s", bin_prefix, separator, kind, name, suffix)
	defer util.free(rawptr(real_name))
	flag.rz_flag_item_set_realname(core.flags, item, real_name)
}

@(private = "file")
open_library_names :: proc "contextless" (core: ^Core, library: cstring) -> (names: ^util.Sdb, ok: bool) {
	local := util.rz_str_newf("%s.sdb", library)
	defer util.free(rawptr(local))
	if util.rz_file_exists(local) {
		return util.sdb_new(nil, local, 0), true
	}
	directory := cstring(util.rz_path_system(core.sys_path, LIBRARY_NAMES_DIRECTORY))
	if directory == nil {
		return nil, false
	}
	defer util.free(rawptr(directory))
	path := util.rz_str_newf("%s/dll/%s.sdb", directory, library)
	defer util.free(rawptr(path))
	return util.sdb_new(nil, path, 0) if util.rz_file_exists(path) else nil, true
}

// Replaces "Ordinal_<number>" by the name of the function in a library.
@(private = "file")
resolve_ordinal :: proc "contextless" (loader: ^Reloc_Loader, import_: ^binary.Bin_Import) -> (ok: bool) {
	core, library := loader.core, import_.libname
	util.rz_str_case(([^]u8)(library), false)
	if text := util.str_slice(library); len(text) > 4 && string(text[len(text) - 4:]) == ".dll" {
		text[len(text) - 4] = 0
	}
	if loader.library == nil || loader.library != library {
		util.sdb_free(loader.library_names)
		util.free(rawptr(loader.library))
		loader.library_names = nil
		loader.library = cstring(util.rz_str_dup(library))
		loader.library_names = open_library_names(core, library) or_return
	}
	if loader.library_names == nil {
		return true
	}
	// The names are counted from 0.
	ordinal := libc.atoi(cstring(([^]u8)(import_.name)[len(ORDINAL_PREFIX):])) - 1
	key: [16]u8
	util.snprintf(&key[0], len(key), "%d", ordinal)
	name := util.sdb_const_get(loader.library_names, cstring(&key[0]))
	if util.str_is_empty(name) {
		return true
	}
	util.free(rawptr(import_.name))
	prefix := core.bin.prefix
	import_.name = util.rz_str_newf("%s.%s", prefix, name) if prefix != nil else cstring(util.rz_str_dup(name))
	return true
}

@(private = "file")
apply_reloc :: proc "contextless" (loader: ^Reloc_Loader, reloc: ^binary.Bin_Reloc, address: u64) {
	import_ := reloc.import_
	if import_ != nil &&
	   import_.name != nil &&
	   import_.libname != nil &&
	   util.rz_str_startswith(import_.name, ORDINAL_PREFIX) {
		if !resolve_ordinal(loader, import_) {
			return
		}
		analysis := loader.core.analysis
		arch.rz_analysis_hint_set_size(analysis, reloc.vaddr, 4)
		arch.rz_meta_set(analysis, .Data, reloc.vaddr, 4, nil)
	}
	set_reloc_flag(loader, reloc, "reloc", address)
	if binary.reloc_has_target(reloc) {
		set_reloc_flag(loader, reloc, TARGET_PREFIX, reloc.target_vaddr)
	}
}

@(export)
rz_core_bin_apply_relocs :: proc "c" (core: ^Core, file: ^binary.Bin_File, _: c.bool) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	object := file.o
	if object == nil {
		return false
	}
	relocs := binary.rz_bin_object_patch_relocs(file, object)
	if relocs == nil {
		relocs = object.relocs
	}
	if relocs == nil {
		return false
	}
	util.rz_spaces_push(&core.flags.spaces, "relocs")
	defer util.rz_spaces_pop(&core.flags.spaces)

	loader := Reloc_Loader {
		core            = core,
		object          = object,
		should_demangle = bool(config.rz_config_get_b(core.config, "bin.demangle")),
	}
	defer util.sdb_free(loader.library_names)
	defer util.free(rawptr(loader.library))
	current := binary.rz_bin_cur(core.bin)
	plugin := binary.rz_bin_file_cur_plugin(current)
	loader.is_plain = plugin == nil || plugin.file_type == nil
	loader.is_plain_target = !loader.is_plain && plugin.file_type(current) == .Rel

	for reloc in relocs.relocs[:relocs.relocs_count] {
		// Sections have their own flags, and the names of files are of no use.
		if reloc.vaddr == max(u64) || is_section_symbol(reloc.symbol) || is_file_symbol(reloc.symbol) {
			continue
		}
		address := bin_address(object, reloc.paddr, reloc.vaddr, .Virtual)
		apply_reloc(&loader, reloc, address)
		if size, ok := data_size(core, address, binary.rz_bin_reloc_size(reloc)); ok {
			arch.rz_meta_set(core.analysis, .Data, address, size, nil)
		}
		if !binary.reloc_has_target(reloc) || object.info == nil {
			continue
		}
		if size, ok := data_size(core, reloc.target_vaddr, u64(object.info.bits)); ok {
			arch.rz_meta_set(core.analysis, .Data, reloc.target_vaddr, size, nil)
		}
	}
	return true
}

// Marks the pointers in the import tables of Windows as data.
@(export)
rz_core_bin_apply_imports :: proc "c" (core: ^Core, file: ^binary.Bin_File, is_virtual: c.bool) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	info := bin_file_info(file)
	if info == nil || info.bits < 8 {
		return false
	}
	addressing := bin_addressing(is_virtual)
	for import_ in binary.elements(file.o.imports, binary.Bin_Import) {
		if import_.libname == nil || util.strstr(import_.libname, ".dll") == nil {
			continue
		}
		symbol := binary.rz_bin_object_get_symbol_of_import(file.o, import_)
		if symbol == nil || !bin_address_is_valid(symbol.paddr, symbol.vaddr, addressing) {
			continue
		}
		address := bin_address(file.o, symbol.paddr, symbol.vaddr, addressing)
		arch.rz_meta_set(core.analysis, .Data, address, u64(info.bits / 8), nil)
	}
	return true
}
