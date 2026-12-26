// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the symbols and the classes of a binary: flags with their names, and
// hints for the instruction set of ARM code.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
Symbol_Loader :: struct {
	core:            ^Core,
	object:          ^binary.Bin_Object,
	addressing:      Bin_Addressing,
	should_demangle: bool,
	// Whether to guess the instruction set of a symbol of ARM from its address
	guesses_thumb:   bool,
}

@(private = "file")
has_type :: #force_inline proc "contextless" (symbol: ^binary.Bin_Symbol, type: cstring) -> bool {
	return symbol.type != nil && symbol.type == type
}

@(private)
is_section_symbol :: proc "contextless" (symbol: ^binary.Bin_Symbol) -> bool {
	return symbol != nil && util.str_is_empty(symbol.name) && has_type(symbol, binary.BIN_TYPE_SECTION_STR)
}

@(private)
is_file_symbol :: proc "contextless" (symbol: ^binary.Bin_Symbol) -> bool {
	return symbol != nil && has_type(symbol, binary.BIN_TYPE_FILE_STR)
}

@(private = "file")
is_special_symbol :: #force_inline proc "contextless" (symbol: ^binary.Bin_Symbol) -> bool {
	return has_type(symbol, binary.BIN_TYPE_SPECIAL_SYM_STR)
}

@(private = "file")
flag_prefix :: proc "contextless" (symbol: ^binary.Bin_Symbol) -> cstring {
	switch {
	case has_type(symbol, binary.BIN_TYPE_NOTYPE_STR):
		return "loc.imp" if symbol.is_imported else "loc"
	case has_type(symbol, binary.BIN_TYPE_OBJECT_STR):
		return "obj.imp" if symbol.is_imported else "obj"
	}
	return "sym.imp" if symbol.is_imported else "sym"
}

@(private = "file")
filter_flag_name :: proc "contextless" (name: cstring) -> cstring {
	util.rz_name_filter(([^]u8)(name), -1, true)
	return name
}

@(private = "file")
symbol_flag_name :: proc "contextless" (symbol: ^binary.Bin_Symbol, name: cstring) -> cstring {
	if name == nil {
		return nil
	}
	separator: cstring = "_" if symbol.libname != nil else ""
	return filter_flag_name(
		util.rz_str_newf("%s.%s%s%s", flag_prefix(symbol), text_or_empty(symbol.libname), separator, name),
	)
}

@(export)
rz_core_sym_name_init :: proc "c" (names: ^Symbol_Names, symbol: ^binary.Bin_Symbol, should_demangle: c.bool) {
	if !util.precondition(names != nil && symbol != nil && symbol.name != nil) {
		return
	}
	import_prefix: cstring = "imp." if symbol.is_imported else ""
	name := symbol.dname if should_demangle && symbol.dname != nil else symbol.name
	names^ = {
		name     = util.rz_str_newf("%s%s", import_prefix, name),
		libname  = cstring(util.rz_str_dup(symbol.libname)),
		nameflag = symbol_flag_name(symbol, symbol.name),
		demflag  = symbol_flag_name(symbol, symbol.dname),
	}
	if !util.str_is_empty(symbol.classname) {
		names.classname = cstring(util.rz_str_dup(symbol.classname))
		names.classflag = filter_flag_name(util.rz_str_newf("sym.%s.%s", symbol.classname, names.name))
		names.methname = util.rz_str_newf("%s::%s", symbol.classname, name)
		names.methflag = filter_flag_name(util.rz_str_newf("sym.%s.%s", symbol.classname, name))
	}
	if symbol.dname != nil {
		names.demname = util.rz_str_newf("%s%s", import_prefix, symbol.dname)
	}
	options := util.Escape_Options {
		esc_bslash     = true,
		keep_printable = true,
	}
	shown := names.demname if should_demangle && names.demname != nil else names.name
	names.symbolname = cstring(util.rz_str_escape_utf8(shown, &options))
}

@(export)
rz_core_sym_name_fini :: proc "c" (names: ^Symbol_Names) {
	if names == nil {
		return
	}
	for text in ([]cstring {
			names.name,
			names.symbolname,
			names.libname,
			names.nameflag,
			names.demname,
			names.demflag,
			names.classname,
			names.classflag,
			names.methname,
			names.methflag,
		}) {
		util.free(rawptr(text))
	}
	names^ = {
		pfx = names.pfx,
	}
}

// Mapping symbols of ELF files mark where a region of code of an instruction
// set or of data starts: "$<kind>" or "$<kind>.<anything>", see "Mapping
// symbols" in the ELF ABI for the Arm architecture. Returns 0 for others.
@(private = "file")
mapping_symbol_kind :: proc "contextless" (name: cstring) -> u8 {
	text := util.str_slice(name)
	return text[1] if len(text) == 2 && text[0] == '$' || len(text) > 2 && text[0] == '$' && text[2] == '.' else 0
}

@(private = "file")
apply_mapping_symbol :: proc "contextless" (loader: ^Symbol_Loader, symbol: ^binary.Bin_Symbol) {
	core := loader.core
	bits: c.int
	switch mapping_symbol_kind(symbol.name) {
	case 'a':
		bits = 32
	case 'x':
		bits = 64
	case 't':
		bits = 16
	case 'd':
		// Data in the middle of code would make the code less readable.
		return
	case:
		if core.bin.verbose {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Special symbol %s not handled\n", symbol.name)
		}
		return
	}
	address := bin_address(loader.object, symbol.paddr, symbol.vaddr, loader.addressing)
	arch.rz_analysis_hint_set_bits(core.analysis, address, bits)
}

// Without mapping symbols, code at an odd address is Thumb code.
@(private = "file")
guess_arm_bits :: proc "contextless" (loader: ^Symbol_Loader, physical, virtual: u64, item_bits: c.int) {
	if loader.object.info.bits > 32 {
		return
	}
	bits: c.int
	switch {
	case physical & 1 != 0 || item_bits == 16:
		bits = 16
	case item_bits == 32:
		bits = 32
	case:
		return
	}
	address := bin_address(loader.object, physical, virtual, loader.addressing)
	arch.rz_analysis_hint_set_bits(loader.core.analysis, address, bits)
}

@(private = "file")
symbol_flag_space :: proc "contextless" (symbol: ^binary.Bin_Symbol) -> cstring {
	switch {
	case bool(symbol.is_imported):
		return "imports"
	case has_type(symbol, binary.BIN_TYPE_SECTION_STR):
		return "symbols.sections"
	}
	return "symbols"
}

@(private = "file")
with_bin_prefix :: proc "contextless" (core: ^Core, name: cstring) -> cstring {
	prefix := core.bin.prefix
	return util.rz_str_newf("%s.%s", prefix, name) if prefix != nil else cstring(util.rz_str_dup(name))
}

@(private = "file")
set_method_flag :: proc "contextless" (core: ^Core, names: ^Symbol_Names, address: u64, size: u32) {
	item := flag.rz_flag_get(core.flags, names.methflag)
	if item == nil {
		name := with_bin_prefix(core, names.methflag)
		defer util.free(rawptr(name))
		flag.rz_flag_set(core.flags, name, address, size)
		return
	}
	flag.rz_flag_item_set_realname(core.flags, item, names.methname)
	if item.offset == address {
		flag.rz_flag_unset(core.flags, item)
	}
}

// Returns false if the same symbol is there already.
@(private = "file")
set_symbol_flag :: proc "contextless" (
	core: ^Core,
	names: ^Symbol_Names,
	symbol: ^binary.Bin_Symbol,
	address: u64,
) -> bool {
	base := names.demflag if names.demflag != nil else names.nameflag
	name := with_bin_prefix(core, base)
	defer util.free(rawptr(name))
	if existing := flag.rz_flag_get(core.flags, name); existing != nil {
		if existing.offset == address {
			return false
		}
		unique := util.rz_str_newf("%s_0x%llx", name, symbol.vaddr)
		util.free(rawptr(name))
		name = unique
	}
	item := flag.rz_flag_set(core.flags, name, address, symbol.size)
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: cannot set flag with name '%s'\n", name)
		return true
	}
	flag.rz_flag_item_set_realname(core.flags, item, names.demname if names.demname != nil else symbol.name)
	item.demangled = names.demname != nil
	return true
}

@(private = "file")
apply_symbol :: proc "contextless" (loader: ^Symbol_Loader, symbol: ^binary.Bin_Symbol) {
	// Sections have their own flags, and the names of files are of no use.
	// Special symbols are applied at the end.
	if is_section_symbol(symbol) || is_file_symbol(symbol) || is_special_symbol(symbol) {
		return
	}
	core := loader.core
	address := bin_address(loader.object, symbol.paddr, symbol.vaddr, loader.addressing)
	names: Symbol_Names
	rz_core_sym_name_init(&names, symbol, c.bool(loader.should_demangle))
	defer rz_core_sym_name_fini(&names)
	if loader.guesses_thumb {
		guess_arm_bits(loader, symbol.paddr, symbol.vaddr, symbol.bits)
	}
	util.rz_spaces_push(&core.flags.spaces, symbol_flag_space(symbol))
	defer util.rz_spaces_pop(&core.flags.spaces)
	if names.classname != nil {
		set_method_flag(core, &names, address, symbol.size)
	} else if !set_symbol_flag(core, &names, symbol, address) {
		return
	}
	if names.demname != nil {
		arch.rz_meta_set(core.analysis, .Comment, address, u64(max(symbol.size, 1)), names.demname)
	}
}

@(private = "file")
is_applicable :: proc "contextless" (symbol: ^binary.Bin_Symbol, addressing: Bin_Addressing) -> bool {
	return symbol.name != nil && bin_address_is_valid(symbol.paddr, symbol.vaddr, addressing)
}

@(export)
rz_core_bin_apply_symbols :: proc "c" (core: ^Core, file: ^binary.Bin_File, is_virtual: c.bool) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	info := bin_file_info(file)
	if info == nil {
		return false
	}
	is_arm := info.arch != nil && bool(util.rz_str_startswith(info.arch, "arm"))
	loader := Symbol_Loader {
		core            = core,
		object          = file.o,
		addressing      = bin_addressing(is_virtual),
		should_demangle = bool(config.rz_config_get_b(core.config, "bin.demangle")),
		guesses_thumb   = is_arm,
	}
	meta_spaces := arch.rz_analysis_get_meta_spaces(core.analysis)
	util.rz_spaces_push(meta_spaces, "bin")
	defer util.rz_spaces_pop(meta_spaces)
	util.rz_spaces_push(&core.flags.spaces, "symbols")
	defer util.rz_spaces_pop(&core.flags.spaces)

	symbols: []^binary.Bin_Symbol
	if object := binary.rz_bin_cur_object(core.bin); object != nil {
		symbols = binary.elements(binary.rz_bin_object_get_symbols(object), binary.Bin_Symbol)
	}
	if is_arm {
		// Files with mapping symbols can have Thumb code at even addresses.
		for symbol in symbols {
			if symbol.name != nil && is_special_symbol(symbol) {
				loader.guesses_thumb = false
				break
			}
		}
	}
	for symbol in symbols {
		if is_applicable(symbol, loader.addressing) {
			apply_symbol(&loader, symbol)
		}
	}
	if !is_arm {
		return true
	}
	for entry in binary.elements(file.o.entries, binary.Bin_Addr) {
		guess_arm_bits(&loader, entry.paddr, entry.vaddr, entry.bits)
	}
	// Mapping symbols replace the guesses for the entry points.
	for symbol in symbols {
		if is_applicable(symbol, loader.addressing) && is_special_symbol(symbol) {
			apply_mapping_symbol(&loader, symbol)
		}
	}
	return true
}

@(export)
rz_core_bin_apply_classes :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	if file.o == nil || file.o.classes == nil || !config.rz_config_get_b(core.config, "bin.classes") {
		return false
	}
	util.rz_spaces_push(&core.flags.spaces, "classes")
	defer util.rz_spaces_pop(&core.flags.spaces)
	for class in binary.elements(file.o.classes, binary.Bin_Class) {
		if class == nil || util.str_is_empty(class.name) {
			continue
		}
		name := util.rz_str_newf("class.%s", class.name)
		defer util.free(rawptr(name))
		util.rz_name_filter(([^]u8)(name), 0, true)
		flag.rz_flag_set(core.flags, name, class.addr, 1)
		if class.methods == nil {
			continue
		}
		for node := class.methods.head; node != nil; node = node.next {
			method := (^binary.Bin_Symbol)(node.val)
			method_name := rz_core_bin_method_build_flag_name(class, method)
			if method_name == nil {
				continue
			}
			defer util.free(rawptr(method_name))
			flag.rz_flag_set(core.flags, method_name, method.vaddr, 1)
		}
	}
	return true
}
