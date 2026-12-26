// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// Loads the types and symbols of PDB files into the core and prints them.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import demangler "rz:demangler/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
}

// Base address of a PDB file which belongs to no loaded file.
@(private = "file")
NO_BASE :: max(u64)

@(private = "file")
Symbol_Printer :: struct {
	buffer: ^util.String_Buffer,
	base:   u64,
	state:  ^Command_Output,
}

@(private = "file")
Symbol_Loader :: struct {
	core: ^Core,
	base: u64,
	// Name of the PDB file without its extension
	file: cstring,
}

@(private = "file")
symbol_address :: proc "contextless" (
	pdb: ^binary.Pdb,
	offset: ^binary.Pdb_Section_Offset,
	base: u64,
) -> (
	address: u64,
	ok: bool,
) {
	address = binary.rz_bin_pdb_to_rva(pdb, offset)
	if address == max(u64) {
		return 0, false
	}
	return address if base == NO_BASE else address + base, true
}

// Sections are counted from 1.
@(private = "file")
section_by_index :: proc "contextless" (stream: ^binary.Pdb_Pe_Stream, index: u16) -> ^binary.Pdb_Section_Header {
	if index == 0 {
		return nil
	}
	return (^binary.Pdb_Section_Header)(util.rz_list_get_n(stream.section_headers, c.uint(index) - 1))
}

// The caller owns the result.
@(private = "file")
demangled_name :: proc "contextless" (name: [^]u8, flags: demangler.Demangler_Flags) -> cstring {
	demangled := demangler.rz_demangler_msvc(cstring(name), flags)
	return demangled if demangled != nil else cstring(util.rz_str_dup(cstring(name)))
}

@(private = "file")
print_types_as_code :: proc "contextless" (console: ^cons.Cons, typedb: ^types.Type_DB, list: ^util.List) {
	buffer := util.rz_strbuf_new(nil)
	defer util.rz_strbuf_free(buffer)
	for node := list.head; node != nil; node = node.next {
		text := types.rz_type_db_base_type_as_pretty_string(
			typedb,
			(^types.Base_Type)(node.val),
			{.Multiline, .End_Newline},
			1,
		)
		util.rz_strbuf_append(buffer, text)
		util.free(rawptr(text))
	}
	cons.rz_cons_strcat(console, cstring(util.rz_strbuf_get(buffer)))
}

@(private = "file")
type_to_json :: proc "contextless" (pj: ^util.Pj, key: cstring, typedb: ^types.Type_DB, type: ^types.Type) {
	text := types.rz_type_as_string(typedb, type)
	util.pj_ks(pj, key, text)
	util.free(rawptr(text))
}

@(private = "file")
members_to_json :: proc "contextless" (
	pj: ^util.Pj,
	typedb: ^types.Type_DB,
	kind: cstring,
	type: ^types.Base_Type,
) {
	util.pj_o(pj)
	util.pj_ks(pj, "type", kind)
	util.pj_ks(pj, "name", type.name)
	util.pj_kn(pj, "size", type.size)
	util.pj_ka(pj, "members")
	for &member in ([^]types.Member)(type.members.a)[:type.members.len] {
		util.pj_o(pj)
		type_to_json(pj, "member_type", typedb, member.type)
		util.pj_ks(pj, "member_name", member.name)
		util.pj_kn(pj, "offset", u64(member.offset))
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
enum_to_json :: proc "contextless" (pj: ^util.Pj, typedb: ^types.Type_DB, type: ^types.Base_Type) {
	util.pj_o(pj)
	util.pj_ks(pj, "type", "enum")
	util.pj_ks(pj, "name", type.name)
	type_to_json(pj, "base_type", typedb, type.type)
	util.pj_ka(pj, "cases")
	for &enum_case in ([^]types.Enum_Case)(type.cases.a)[:type.cases.len] {
		util.pj_o(pj)
		util.pj_ks(pj, "enum_name", enum_case.name)
		util.pj_kn(pj, "enum_val", u64(enum_case.val))
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
print_types_as_json :: proc "contextless" (pj: ^util.Pj, typedb: ^types.Type_DB, list: ^util.List) {
	util.pj_o(pj)
	util.pj_ka(pj, "types")
	for node := list.head; node != nil; node = node.next {
		type := (^types.Base_Type)(node.val)
		switch type.kind {
		case .Struct:
			members_to_json(pj, typedb, "structure", type)
		case .Union:
			members_to_json(pj, typedb, "union", type)
		case .Enum:
			enum_to_json(pj, typedb, type)
		case .Typedef, .Atomic:
		}
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
print_types :: proc "contextless" (core: ^Core, pdb: ^binary.Pdb, state: ^Command_Output) {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	if pdb.tpi == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: there is no tpi stream in current pdb\n")
		return
	}
	if !util.precondition(pdb.tpi.print_type != nil) {
		return
	}
	#partial switch state.mode {
	case .Standard:
		print_types_as_code(core.cons, typedb, pdb.tpi.print_type)
	case .Json:
		print_types_as_json(state.d.pj, typedb, pdb.tpi.print_type)
	}
}

@(private = "file")
print_public_symbol :: proc "c" (pdb: ^binary.Pdb, symbol: ^binary.Pdb_Symbol, user: rawptr) -> c.bool {
	if symbol.kind != .Public {
		return true
	}
	printer := (^Symbol_Printer)(user)
	public := (^binary.Pdb_Public_Symbol)(symbol.data)
	section := section_by_index(pdb.pe, public.offset.section_index)
	if section == nil {
		return true
	}
	address, ok := symbol_address(pdb, &public.offset, printer.base)
	if !ok {
		return true
	}
	name := demangled_name(public.name, .Base)
	defer util.free(rawptr(name))
	#partial switch printer.state.mode {
	case .Json:
		// A name with the full length has no terminator.
		section_name := util.rz_str_ndup(&section.name[0], len(section.name))
		defer util.free(rawptr(section_name))
		pj := printer.state.d.pj
		util.pj_o(pj)
		util.pj_kn(pj, "address", address)
		util.pj_kN(pj, "symtype", i64(symbol.raw_kind))
		util.pj_ks(pj, "section_name", section_name)
		util.pj_ks(pj, "gdata_name", name)
		util.pj_end(pj)
	case .Standard:
		util.rz_strbuf_appendf(
			printer.buffer,
			"0x%08llx  %d  %.*s  %s\n",
			address,
			c.int(symbol.raw_kind),
			c.int(len(section.name)),
			cstring(&section.name[0]),
			name,
		)
	}
	return true
}

// Returns the public symbols as text, which is owned by the caller, or nil
// without section headers. The analysis of the Windows heap uses the JSON.
@(export)
rz_core_bin_pdb_gvars_as_string :: proc "c" (pdb: ^binary.Pdb, base: u64, state: ^Command_Output) -> cstring {
	if !util.precondition(pdb != nil && state != nil) {
		return nil
	}
	if pdb.pe == nil {
		return nil
	}
	is_json := state.mode == .Json
	pj := state.d.pj
	if is_json {
		util.pj_o(pj)
		util.pj_ka(pj, "gvars")
	}
	printer := Symbol_Printer {
		buffer = util.rz_strbuf_new(nil),
		base   = base,
		state  = state,
	}
	binary.rz_pdb_all_symbols_foreach(pdb, print_public_symbol, &printer)
	if is_json {
		util.pj_end(pj)
		util.pj_end(pj)
		util.rz_strbuf_append(printer.buffer, cstring(util.pj_string(pj)))
	}
	return cstring(util.rz_strbuf_drain(printer.buffer))
}

@(private = "file")
load_public_symbol :: proc "contextless" (
	loader: ^Symbol_Loader,
	pdb: ^binary.Pdb,
	symbol: ^binary.Pdb_Public_Symbol,
) {
	if util.str_is_empty(cstring(symbol.name)) {
		return
	}
	address, ok := symbol_address(pdb, &symbol.offset, loader.base)
	if !ok {
		return
	}
	core := loader.core
	name := demangled_name(symbol.name, demangler.rz_demangler_get_flags(core.bin.demangler))
	defer util.free(rawptr(name))
	filtered := util.rz_name_filter2(name, true)
	defer util.free(filtered)
	flag_name := util.rz_str_newf("pdb.%s.%s", loader.file, cstring(filtered))
	defer util.free(rawptr(flag_name))
	if item := flag.rz_flag_set(core.flags, flag_name, address, 0); item != nil {
		flag.rz_flag_item_set_realname(core.flags, item, name)
	}
}

@(private = "file")
load_data_symbol :: proc "contextless" (
	loader: ^Symbol_Loader,
	pdb: ^binary.Pdb,
	symbol: ^binary.Pdb_Data_Symbol,
) {
	name := cstring(symbol.name)
	if util.str_is_empty(name) {
		return
	}
	address, ok := symbol_address(pdb, &symbol.offset, loader.base)
	if !ok {
		return
	}
	analysis := loader.core.analysis
	existing := arch.rz_analysis_var_global_get_byaddr_in(analysis, address)
	if existing == nil {
		existing = arch.rz_analysis_var_global_get_byname(analysis, name)
	}
	if existing != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"global variable %s at 0x%llx already exists.\n",
			existing.name,
			existing.addr,
		)
		return
	}
	pdb_type := binary.rz_bin_pdb_get_type_by_index(pdb.tpi, symbol.type_index)
	if pdb_type == nil {
		return
	}
	type := arch.rz_type_db_pdb_parse(arch.rz_analysis_get_type_db(analysis), pdb.tpi, pdb_type)
	if type != nil {
		arch.rz_analysis_var_global_create(analysis, name, type, address)
	}
}

@(private = "file")
load_symbol :: proc "c" (pdb: ^binary.Pdb, symbol: ^binary.Pdb_Symbol, user: rawptr) -> c.bool {
	if symbol != nil {
		loader := (^Symbol_Loader)(user)
		switch symbol.kind {
		case .Public:
			load_public_symbol(loader, pdb, (^binary.Pdb_Public_Symbol)(symbol.data))
		case .Data:
			load_data_symbol(loader, pdb, (^binary.Pdb_Data_Symbol)(symbol.data))
		}
	}
	return true
}

// Some functions, for example virtual methods which are only used through a
// vtable, are never found by following calls. The analysis names the function
// after the flag of the symbol, therefore all flags have to exist before.
@(private = "file")
analyze_public_function :: proc "c" (pdb: ^binary.Pdb, symbol: ^binary.Pdb_Symbol, user: rawptr) -> c.bool {
	if symbol == nil || symbol.kind != .Public {
		return true
	}
	public := (^binary.Pdb_Public_Symbol)(symbol.data)
	if public == nil || !public.function || util.str_is_empty(cstring(public.name)) {
		return true
	}
	loader := (^Symbol_Loader)(user)
	core := loader.core
	address, ok := symbol_address(pdb, &public.offset, loader.base)
	// Without the binary of the PDB file there is no code to analyze.
	if !ok || !io.rz_io_is_valid_offset(core.io, address, io.PERM_X) {
		return true
	}
	if arch.rz_analysis_get_function_at(core.analysis, address) == nil {
		depth := c.int(config.rz_config_get_i(core.config, "analysis.depth"))
		rz_core_analysis_fcn(core, address, max(u64), c.int(arch.Xref_Type.Null), depth)
	}
	return true
}

@(private = "file")
load_symbols :: proc "contextless" (core: ^Core, pdb: ^binary.Pdb, file: cstring) {
	if pdb.pe == nil || pdb.global_symbols == nil {
		return
	}
	base := binary.rz_bin_get_baddr(core.bin)
	if base == 0 || base == NO_BASE {
		base = config.rz_config_get_i(core.config, "bin.baddr")
		warn_about_missing_base()
	}
	name := util.rz_str_replace(([^]u8)(util.rz_str_dup(file)), ".pdb", "", 0)
	defer util.free(name)
	loader := Symbol_Loader {
		core = core,
		base = base,
		file = cstring(name),
	}
	util.rz_spaces_push(&core.flags.spaces, "symbols")
	binary.rz_pdb_all_symbols_foreach(pdb, load_symbol, &loader)
	util.rz_spaces_pop(&core.flags.spaces)
	binary.rz_pdb_all_symbols_foreach(pdb, analyze_public_function, &loader)
}

@(private = "file")
warn_about_missing_base :: proc "contextless" () {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"core: cannot find base address, flags will probably be misplaced\n",
	)
}

// Loads the types and symbols of the file. The caller owns the result, which is
// nil if the file cannot be parsed.
@(export)
rz_core_pdb_load_info :: proc "c" (core: ^Core, file: cstring) -> ^binary.Pdb {
	if !util.precondition(core != nil && file != nil) {
		return nil
	}
	pdb := binary.rz_bin_pdb_parse_from_file(file)
	if pdb == nil {
		return nil
	}
	arch.rz_type_db_pdb_load(arch.rz_analysis_get_type_db(core.analysis), pdb)
	load_symbols(core, pdb, util.rz_file_basename(file))
	return pdb
}

@(private = "file")
print_modules_as_json :: proc "contextless" (pj: ^util.Pj, modules: []^binary.Pdb_Dbi_Module) {
	util.pj_o(pj)
	util.pj_ka(pj, "modules")
	for module in modules {
		util.pj_o(pj)
		util.pj_ks(pj, "module_name", cstring(module.module_name))
		util.pj_ks(pj, "object_file_name", cstring(module.object_file_name))
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
print_modules :: proc "contextless" (console: ^cons.Cons, pdb: ^binary.Pdb, state: ^Command_Output) {
	if pdb.dbi == nil || pdb.dbi.modules == nil {
		return
	}
	modules := binary.elements(pdb.dbi.modules, binary.Pdb_Dbi_Module)
	#partial switch state.mode {
	case .Json:
		print_modules_as_json(state.d.pj, modules)
	case .Standard:
		cons.rz_cons_println(console, "modules:")
		for module in modules {
			cons.rz_cons_println(console, cstring(module.module_name))
		}
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_pdb_info_print :: proc "c" (
	core: ^Core,
	typedb: ^types.Type_DB,
	pdb: ^binary.Pdb,
	state: ^Command_Output,
) {
	if !util.precondition(typedb != nil && pdb != nil && state != nil) {
		return
	}
	base := config.rz_config_get_i(core.config, "bin.baddr")
	file := core.bin.cur
	if file != nil && file.o != nil && file.o.opts.baseaddr != 0 {
		base = file.o.opts.baseaddr
	} else {
		warn_about_missing_base()
	}
	rz_cmd_state_output_array_start(state)
	print_modules(core.cons, pdb, state)
	print_types(core, pdb, state)
	// The JSON of the symbols is already part of the output.
	symbols := rz_core_bin_pdb_gvars_as_string(pdb, base, state)
	if symbols != nil && state.mode == .Standard {
		cons.rz_cons_strcat(core.cons, symbols)
	}
	util.free(rawptr(symbols))
	rz_cmd_state_output_array_end(state)
}
