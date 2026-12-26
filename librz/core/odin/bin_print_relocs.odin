// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the relocations of a binary.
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

@(private = "file")
reloc_type_name :: proc "contextless" (reloc: ^binary.Bin_Reloc) -> cstring {
	if !util.str_is_empty(reloc.print_name) {
		return reloc.print_name
	}
	switch reloc.type {
	case .Bits_8:
		return "ADD_8" if reloc.additive else "SET_8"
	case .Bits_16:
		return "ADD_16" if reloc.additive else "SET_16"
	case .Bits_24:
		return "ADD_24" if reloc.additive else "SET_24"
	case .Bits_32:
		return "ADD_32" if reloc.additive else "SET_32"
	case .Bits_64:
		return "ADD_64" if reloc.additive else "SET_64"
	case .None:
	}
	return "UNKNOWN"
}

@(private = "file")
append_base :: proc "contextless" (buffer: ^util.String_Buffer, base: binary.Bin_Reloc_Base, name: cstring) {
	switch base {
	case .Got_Symbol:
		util.rz_strbuf_appendf(buffer, "%s@got", name)
	case .Got:
		util.rz_strbuf_append(buffer, "GOT")
	case .Base:
		util.rz_strbuf_append(buffer, "BASE")
	case .Plt_Symbol:
		util.rz_strbuf_appendf(buffer, "%s@plt", name)
	case .Symbol_Size:
		util.rz_strbuf_appendf(buffer, "sizeof(%s)", name)
	case .Symbol, .Unknown:
		util.rz_strbuf_append(buffer, name)
	case:
		util.rz_strbuf_append(buffer, name)
	}
}

// The expression whose value is written, for example "printf@got + 0x00000004".
@(private = "file")
append_expression :: proc "contextless" (
	buffer: ^util.String_Buffer,
	reloc: ^binary.Bin_Reloc,
	name: cstring,
) {
	append_base(buffer, reloc.reloc_base, name)
	has_target := reloc.import_ != nil || reloc.symbol != nil
	switch {
	case reloc.addend < 0:
		util.rz_strbuf_appendf(buffer, " - 0x%08llx", -reloc.addend)
	case reloc.addend > 0:
		if has_target && !util.rz_strbuf_is_empty(buffer) {
			util.rz_strbuf_append(buffer, " +")
		}
		util.rz_strbuf_appendf(buffer, " 0x%08llx", reloc.addend)
	}
	if reloc.is_ifunc {
		util.rz_strbuf_append(buffer, " (ifunc)")
	}
}

@(private = "file")
add_row :: proc "contextless" (
	table: ^util.Table,
	reloc: ^binary.Bin_Reloc,
	name: cstring,
	address: u64,
	shows_targets: bool,
) {
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	append_expression(&buffer, reloc, name)
	expression := cstring(util.rz_strbuf_get(&buffer))
	type := reloc_type_name(reloc)
	if shows_targets {
		util.rz_table_add_rowf(table, "XXXss", address, reloc.paddr, reloc.target_vaddr, type, expression)
	} else {
		util.rz_table_add_rowf(table, "XXss", address, reloc.paddr, type, expression)
	}
}

// The first text which is not empty, or nil.
@(private = "file")
first_text :: proc "contextless" (a, b: cstring) -> cstring {
	if !util.str_is_empty(a) {
		return a
	}
	return nil if util.str_is_empty(b) else b
}

@(private = "file")
reloc_to_json :: proc "contextless" (pj: ^util.Pj, reloc: ^binary.Bin_Reloc) {
	import_name, import_dname, symbol_name, symbol_dname: cstring
	if reloc.import_ != nil {
		import_name, import_dname = reloc.import_.name, reloc.import_.dname
	}
	if reloc.symbol != nil {
		symbol_name, symbol_dname = reloc.symbol.name, reloc.symbol.dname
	}
	util.pj_o(pj)
	if name := first_text(import_name, symbol_name); name != nil {
		util.pj_ks(pj, "name", name)
	}
	if name := first_text(import_dname, symbol_dname); name != nil {
		util.pj_ks(pj, "demangled", name)
	}
	util.pj_ks(pj, "type", reloc_type_name(reloc))
	util.pj_kn(pj, "vaddr", reloc.vaddr)
	util.pj_kn(pj, "paddr", reloc.paddr)
	if binary.reloc_has_target(reloc) {
		util.pj_kn(pj, "target_vaddr", reloc.target_vaddr)
	}
	if reloc.symbol != nil {
		util.pj_kn(pj, "sym_va", reloc.symbol.vaddr)
	}
	util.pj_kb(pj, "is_ifunc", reloc.is_ifunc)
	util.pj_end(pj)
}

@(export)
rz_core_bin_relocs_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	should_demangle := bool(config.rz_config_get_b(core.config, "bin.demangle"))
	relocs := binary.rz_bin_object_patch_relocs(file, file.o)
	if relocs == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Could not get relocations for current bin file.\n")
		return false
	}
	shows_targets := relocs.target_relocs_count != 0
	if shows_targets {
		rz_cmd_state_output_set_columnsf(
			state,
			"XXXss",
			cstring("vaddr"),
			cstring("paddr"),
			cstring("target"),
			cstring("type"),
			cstring("name"),
		)
	} else {
		rz_cmd_state_output_set_columnsf(
			state,
			"XXss",
			cstring("vaddr"),
			cstring("paddr"),
			cstring("type"),
			cstring("name"),
		)
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	for reloc in relocs.relocs[:relocs.relocs_count] {
		if state.mode == .Json {
			reloc_to_json(state.d.pj, reloc)
			continue
		}
		address := bin_address(file.o, reloc.paddr, reloc.vaddr, .Virtual)
		owned_name := bin_reloc_name(reloc, should_demangle)
		defer util.free(rawptr(owned_name))
		name := text_or_empty(owned_name)
		#partial switch state.mode {
		case .Quiet:
			cons.rz_cons_printf(core.cons, "0x%08llx  %s\n", address, name)
		case .Table:
			add_row(state.d.t, reloc, name, address, shows_targets)
		case:
			util.warn_if_reached()
		}
	}
	return true
}
