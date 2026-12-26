// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints symbols, exports and imports of a binary.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

// Whether an item covers the address. Items without a size have only one.
@(private)
bin_range_contains :: proc "contextless" (start, size, address: u64) -> bool {
	return address == start if size == 0 else start <= address && address <= start + size - 1
}

@(private = "file")
or_none :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else "NONE"
}

@(export)
rz_core_sym_is_export :: proc "c" (symbol: ^binary.Bin_Symbol) -> c.bool {
	if !util.precondition(symbol != nil) {
		return false
	}
	return !symbol.is_imported && symbol.bind != nil && symbol.bind == binary.BIN_BIND_GLOBAL_STR
}

@(private = "file")
symbol_matches :: proc "contextless" (filter: ^Bin_Filter, symbol: ^binary.Bin_Symbol, address: u64) -> bool {
	if filter == nil {
		return true
	}
	size := u64(symbol.size)
	if filter.offset != max(u64) &&
	   !bin_range_contains(symbol.paddr, size, filter.offset) &&
	   !bin_range_contains(address, size, filter.offset) {
		return false
	}
	return filter.name == nil || symbol.name == filter.name
}

@(private = "file")
symbol_to_json :: proc "contextless" (
	pj: ^util.Pj,
	symbol: ^binary.Bin_Symbol,
	names: ^Symbol_Names,
	address: u64,
) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", names.symbolname)
	if names.demname != nil {
		util.pj_ks(pj, "demname", names.demname)
	}
	util.pj_ks(pj, "flagname", names.nameflag)
	util.pj_ks(pj, "realname", symbol.name)
	util.pj_ki(pj, "ordinal", c.int(symbol.ordinal))
	util.pj_ks(pj, "bind", symbol.bind)
	util.pj_kn(pj, "size", u64(symbol.size))
	util.pj_ks(pj, "type", symbol.type)
	if address != max(u64) {
		util.pj_kn(pj, "vaddr", address)
	}
	if symbol.paddr != max(u64) {
		util.pj_kn(pj, "paddr", symbol.paddr)
	}
	util.pj_kb(pj, "is_imported", symbol.is_imported)
	util.pj_ks(pj, "lib", text_or_empty(symbol.libname))
	util.pj_end(pj)
}

@(private = "file")
print_symbol :: proc "contextless" (
	core: ^Core,
	symbol: ^binary.Bin_Symbol,
	names: ^Symbol_Names,
	address: u64,
	state: ^Command_Output,
) {
	#partial switch state.mode {
	case .Quiet:
		if address == max(u64) {
			cons.rz_cons_strcat(core.cons, "----------")
		} else {
			cons.rz_cons_printf(core.cons, "0x%08llx", address)
		}
		cons.rz_cons_printf(
			core.cons,
			" %u %s%s%s\n",
			symbol.size,
			text_or_empty(symbol.libname),
			cstring(" " if names.libname != nil else ""),
			names.symbolname,
		)
	case .Quietest:
		cons.rz_cons_printf(core.cons, "%s\n", names.symbolname)
	case .Json:
		symbol_to_json(state.d.pj, symbol, names, address)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"dXXssnss",
			symbol.ordinal,
			symbol.paddr,
			address,
			or_none(symbol.bind),
			or_none(symbol.type),
			u64(symbol.size),
			text_or_empty(symbol.libname),
			names.symbolname if names.symbolname != nil else "(null)",
		)
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
print_symbols :: proc "contextless" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	filter: ^Bin_Filter,
	only_exports: bool,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	addressing := bin_shown_addressing(core)
	should_demangle := config.rz_config_get_b(core.config, "bin.demangle")
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"dXXssnss",
		cstring("nth"),
		cstring("paddr"),
		cstring("vaddr"),
		cstring("bind"),
		cstring("type"),
		cstring("size"),
		cstring("lib"),
		cstring("name"),
	)
	for symbol in binary.elements(binary.rz_bin_object_get_symbols(file.o), binary.Bin_Symbol) {
		if symbol.name == nil || only_exports && !rz_core_sym_is_export(symbol) {
			continue
		}
		address := bin_address(file.o, symbol.paddr, symbol.vaddr, addressing)
		if !symbol_matches(filter, symbol, address) {
			continue
		}
		names: Symbol_Names
		rz_core_sym_name_init(&names, symbol, should_demangle)
		defer rz_core_sym_name_fini(&names)
		print_symbol(core, symbol, &names, address, state)
	}
	return true
}

@(export)
rz_core_bin_symbols_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	filter: ^Bin_Filter,
) -> c.bool {
	return print_symbols(core, file, state, filter, false)
}

@(export)
rz_core_bin_exports_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	filter: ^Bin_Filter,
) -> c.bool {
	return print_symbols(core, file, state, filter, true)
}

@(export)
rz_core_bin_cur_symbol_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	return print_symbols(core, file, state, &Bin_Filter{offset = core.offset}, false)
}

@(export)
rz_core_bin_cur_export_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	return print_symbols(core, file, state, &Bin_Filter{offset = core.offset}, true)
}

@(private = "file")
import_to_json :: proc "contextless" (pj: ^util.Pj, import_: ^binary.Bin_Import, name: cstring, address: u64) {
	util.pj_o(pj)
	util.pj_ki(pj, "ordinal", c.int(import_.ordinal))
	if import_.bind != nil {
		util.pj_ks(pj, "bind", import_.bind)
	}
	if import_.type != nil {
		util.pj_ks(pj, "type", import_.type)
	}
	if !util.str_is_empty(import_.classname) {
		util.pj_ks(pj, "classname", import_.classname)
		util.pj_ks(pj, "descriptor", import_.descriptor)
	}
	util.pj_ks(pj, "name", name)
	if import_.dname != nil {
		util.pj_ks(pj, "dname", import_.dname)
	}
	if import_.libname != nil {
		util.pj_ks(pj, "libname", import_.libname)
	}
	if address != max(u64) {
		util.pj_kn(pj, "plt", address)
	}
	util.pj_end(pj)
}

@(private = "file")
print_import :: proc "contextless" (
	core: ^Core,
	import_: ^binary.Bin_Import,
	name: cstring,
	address: u64,
	state: ^Command_Output,
) {
	library := text_or_empty(import_.libname)
	#partial switch state.mode {
	case .Quiet:
		separator: cstring = " " if import_.libname != nil else ""
		cons.rz_cons_printf(core.cons, "%s%s%s\n", library, separator, name)
	case .Quietest:
		cons.rz_cons_println(core.cons, name)
	case .Json:
		import_to_json(state.d.pj, import_, name, address)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"nXssss",
			u64(import_.ordinal),
			address,
			or_none(import_.bind),
			or_none(import_.type),
			library,
			name,
		)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_bin_imports_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	filter: ^Bin_Filter,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	addressing := bin_shown_addressing(core)
	should_demangle := config.rz_config_get_b(core.config, "bin.demangle")
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"nXssss",
		cstring("nth"),
		cstring("vaddr"),
		cstring("bind"),
		cstring("type"),
		cstring("lib"),
		cstring("name"),
	)
	for import_ in binary.elements(binary.rz_bin_object_get_imports(file.o), binary.Bin_Import) {
		if import_.name == nil {
			continue
		}
		address := max(u64)
		if symbol := binary.rz_bin_object_get_symbol_of_import(file.o, import_); symbol != nil {
			address = bin_address(file.o, symbol.paddr, symbol.vaddr, addressing)
		}
		if filter != nil {
			if filter.offset != max(u64) && filter.offset != address ||
			   filter.name != nil && filter.name != import_.name {
				continue
			}
		}
		name := import_.dname if should_demangle && import_.dname != nil else import_.name
		prefixed: cstring
		defer util.free(rawptr(prefixed))
		if core.bin.prefix != nil {
			prefixed = util.rz_str_newf("%s.%s", core.bin.prefix, name)
			name = prefixed
		}
		print_import(core, import_, name, address, state)
	}
	return true
}
