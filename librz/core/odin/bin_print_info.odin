// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints general information about a binary and about the file it is in.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
	rz_cmd_state_output_set_color_selector :: proc(
		state: ^Command_Output,
		selector: util.Table_Color_Selector,
		user: rawptr,
	) ---
}

@(private = "file")
UNKNOWN :: "N/A"

@(private = "file")
Sanitizer :: struct {
	flag: u32,
	name: cstring,
}

@(rodata, private = "file")
sanitizers := []Sanitizer {
	{binary.BIN_SANITIZER_UBSAN, "ubsan"},
	{binary.BIN_SANITIZER_ASAN, "asan"},
	{binary.BIN_SANITIZER_TSAN, "tsan"},
	{binary.BIN_SANITIZER_MSAN, "msan"},
}

// Rows of a table or members of an object in JSON. Unknown values are shown in
// the table and left out in JSON.
@(private = "file")
Field_Writer :: struct {
	is_json: bool,
	pj:      ^util.Pj,
	table:   ^util.Table,
}

@(private = "file")
is_digits :: proc "contextless" (text: cstring) -> bool {
	for character in util.str_slice(text) {
		if character < '0' || character > '9' {
			return false
		}
	}
	return !util.str_is_empty(text)
}

@(private = "file")
value_color :: proc "c" (
	value, column: cstring,
	index: c.size_t,
	_: util.Table_Column_Type,
	user: rawptr,
) -> cstring {
	if column == nil || value == nil {
		return nil
	}
	palette := &(^Core)(user).cons.current.pal
	switch {
	case value == UNKNOWN:
		return palette.invalid
	case bool(util.rz_str_startswith(value, "0x")):
		return palette.offset
	case is_digits(value):
		return palette.num
	case bool(util.rz_str_is_true(value)):
		return palette.graph_true
	case bool(util.rz_str_is_false(value)):
		return palette.graph_false
	case value == "BE":
		return palette.ai_seq
	case value == "LE":
		return palette.ai_write
	}
	return palette.diff_match if index != 0 else palette.label
}

@(private = "file")
or_unknown :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return UNKNOWN if util.str_is_empty(text) else text
}

@(private = "file")
write_text :: proc "contextless" (writer: Field_Writer, name, value: cstring) {
	if writer.is_json {
		if !util.str_is_empty(value) {
			util.pj_ks(writer.pj, name, value)
		}
	} else {
		util.rz_table_add_rowf(writer.table, "ss", name, or_unknown(value))
	}
}

// JSON has these also if they are empty, but not without a value.
@(private = "file")
write_optional :: proc "contextless" (writer: Field_Writer, name, value: cstring) {
	if writer.is_json {
		if value != nil {
			util.pj_ks(writer.pj, name, value)
		}
	} else {
		util.rz_table_add_rowf(writer.table, "ss", name, or_unknown(value))
	}
}

// Writes the value if there is one, whatever the output is.
@(private = "file")
write_existing :: proc "contextless" (writer: Field_Writer, name, value: cstring) {
	switch {
	case value == nil:
	case writer.is_json:
		util.pj_ks(writer.pj, name, value)
	case:
		util.rz_table_add_rowf(writer.table, "ss", name, value)
	}
}

@(private = "file")
write_address :: proc "contextless" (writer: Field_Writer, name: cstring, value: u64) {
	if writer.is_json {
		util.pj_kn(writer.pj, name, value)
	} else {
		util.rz_table_add_rowf(writer.table, "sX", name, value)
	}
}

@(private = "file")
write_number :: proc "contextless" (writer: Field_Writer, name: cstring, value: c.int) {
	if writer.is_json {
		util.pj_ki(writer.pj, name, value)
	} else {
		util.rz_table_add_rowf(writer.table, "sd", name, value)
	}
}

@(private = "file")
write_bool :: proc "contextless" (writer: Field_Writer, name: cstring, value: bool) {
	if writer.is_json {
		util.pj_kb(writer.pj, name, c.bool(value))
	} else {
		util.rz_table_add_rowf(writer.table, "ss", name, util.rz_str_bool(c.int(value)))
	}
}

@(private = "file")
write_if_true :: proc "contextless" (writer: Field_Writer, name: cstring, value: c.bool) {
	if value {
		write_bool(writer, name, true)
	}
}

// Writes a property of the architecture, unless its plugin does not know it.
@(private = "file")
write_architecture :: proc "contextless" (
	writer: Field_Writer,
	name: cstring,
	analysis: ^arch.Analysis,
	query: arch.Analysis_Info_Type,
) {
	if value := arch.rz_analysis_archinfo(analysis, query); value != -1 {
		write_number(writer, name, value)
	}
}

@(private = "file")
write_database_text :: proc "contextless" (
	writer: Field_Writer,
	name: cstring,
	database: ^util.Sdb,
	key: cstring,
) {
	write_existing(writer, name, util.sdb_const_get(database, key))
}

@(private = "file")
write_sanitizers :: proc "contextless" (writer: Field_Writer, used: u32) {
	if used == 0 {
		return
	}
	if writer.is_json {
		util.pj_ka(writer.pj, "sanitizers")
		for sanitizer in sanitizers {
			if used & sanitizer.flag != 0 {
				util.pj_s(writer.pj, sanitizer.name)
			}
		}
		if used == binary.BIN_SANITIZER_GENERIC {
			util.pj_s(writer.pj, "generic")
		}
		util.pj_end(writer.pj)
		return
	}
	names: util.String_Buffer
	util.rz_strbuf_init(&names)
	defer util.rz_strbuf_fini(&names)
	for sanitizer in sanitizers {
		if used & sanitizer.flag == 0 {
			continue
		}
		if !util.rz_strbuf_is_empty(&names) {
			util.rz_strbuf_append(&names, ",")
		}
		util.rz_strbuf_append(&names, sanitizer.name)
	}
	if util.rz_strbuf_is_empty(&names) {
		util.rz_strbuf_append(&names, "generic")
	}
	util.rz_table_add_rowf(writer.table, "ss", cstring("sanitizers"), cstring(util.rz_strbuf_get(&names)))
}

@(private = "file")
write_digests :: proc "contextless" (writer: Field_Writer, info: ^binary.Bin_Info) {
	for &digest in info.sum {
		if digest.type == nil {
			break
		}
		text := cstring(util.rz_hex_bin2strdup(&digest.buf[0], digest.len))
		defer util.free(rawptr(text))
		if writer.is_json {
			util.pj_ko(writer.pj, digest.type)
			util.pj_ks(writer.pj, "hex", text_or_empty(text))
			util.pj_end(writer.pj)
		} else {
			util.rz_table_add_rowf(writer.table, "ss", digest.type, text)
		}
	}
}

@(private = "file")
write_extra :: proc "c" (user: rawptr, name, value: cstring) -> c.bool {
	write_existing((^Field_Writer)(user)^, name, value)
	return true
}

@(export)
rz_core_bin_get_compile_time :: proc "c" (file: ^binary.Bin_File) -> cstring {
	if !util.precondition(file != nil && file.sdb != nil) {
		return nil
	}
	database := util.sdb_ns(file.sdb, "info", 0)
	return util.sdb_const_get(database, "image_file_header.TimeDateStamp_string") if database != nil else nil
}

@(private = "file")
has_code :: proc "contextless" (object: ^binary.Bin_Object) -> bool {
	if object.info != nil && object.info.arch != nil || binary.vector_length(object.entries) > 0 {
		return true
	}
	for section in binary.elements(object.sections, binary.Bin_Section) {
		if section.perm & io.PERM_X != 0 {
			return true
		}
	}
	return false
}

@(private = "file")
shown_bits :: proc "contextless" (core: ^Core, file: ^binary.Bin_File, info: ^binary.Bin_Info) -> c.int {
	plugin := binary.rz_bin_file_cur_plugin(file)
	if plugin != nil && plugin.name != nil && plugin.name == "any" {
		return c.int(config.rz_config_get_i(core.config, "asm.bits"))
	}
	return info.bits
}

@(private = "file")
write_overlay :: proc "contextless" (writer: Field_Writer, info: ^binary.Bin_Info, database: ^util.Sdb) {
	write_bool(writer, "overlay", bool(info.pe_overlay))
	if info.pe_overlay {
		write_address(writer, "overlay_offset", util.sdb_num_get(database, "pe_overlay.offset"))
		write_address(writer, "overlay_size", util.sdb_num_get(database, "pe_overlay.size"))
	}
}

@(private = "file")
write_protections :: proc "contextless" (
	writer: Field_Writer,
	core: ^Core,
	object: ^binary.Bin_Object,
	info: ^binary.Bin_Info,
) {
	write_bool(writer, "stripped", info.dbg_info & binary.BIN_DBG_STRIPPED != 0)
	write_bool(writer, "havecode", has_code(object))
	write_bool(writer, "va", bool(info.has_va))
	write_bool(writer, "static", binary.rz_bin_is_static(core.bin) != 0)
	write_bool(writer, "linenum", info.dbg_info & binary.BIN_DBG_LINENUMS != 0)
	write_bool(writer, "lsyms", info.dbg_info & binary.BIN_DBG_SYMS != 0)
	write_bool(writer, "canary", bool(info.has_canary))
	write_bool(writer, "pie", bool(info.has_pie))
	write_bool(writer, "relrocs", info.dbg_info & binary.BIN_DBG_RELOCS != 0)
	write_bool(writer, "nx", bool(info.has_nx))
	write_if_true(writer, "encrypted", info.is_encrypted)
	write_if_true(writer, "signed", info.is_signed)
	if !writer.is_json {
		write_if_true(writer, "nobtcfi", info.has_nobtcfi)
	}
	write_if_true(writer, "objc_arc", info.has_objc_arc)
	write_if_true(writer, "ptr_auth", info.has_ptr_auth)
	write_if_true(writer, "fortify_source", info.has_fortify_source)
	write_if_true(writer, "retguard", info.has_retguard)
	if writer.is_json {
		write_if_true(writer, "nobtcfi", info.has_nobtcfi)
	}
}

@(private = "file")
write_info :: proc "contextless" (
	writer: Field_Writer,
	core: ^Core,
	file: ^binary.Bin_File,
	info: ^binary.Bin_Info,
) {
	analysis, object := core.analysis, file.o
	is_pe := info.rclass != nil && info.rclass == "pe"
	is_minidump := info.rclass != nil && info.rclass == "mdmp"
	write_text(writer, "arch", info.arch)
	write_text(writer, "cpu", info.cpu)
	write_text(writer, "features", info.features)
	write_address(writer, "baddr", binary.rz_bin_get_baddr(core.bin))
	write_address(writer, "binsz", binary.rz_bin_get_size(core.bin))
	write_text(writer, "bintype", info.rclass)
	write_number(writer, "bits", shown_bits(core, file, info))
	write_text(writer, "class", info.bclass)
	// The checksum of the content, below is the one from the header
	write_existing(writer, "cmp.csum", info.actual_checksum)
	write_existing(writer, "compiled", rz_core_bin_get_compile_time(file))
	write_optional(writer, "compiler", info.compiler)
	write_optional(writer, "dbg_file", info.debug_file_name)
	write_text(writer, "endian", "BE" if info.big_endian else "LE")
	if is_minidump {
		write_database_text(writer, "flags", file.sdb, "mdmp.flags")
	}
	write_optional(writer, "hdr.csum", info.claimed_checksum)
	write_optional(writer, "guid", info.guid)
	write_optional(writer, "intrp", info.intrp)
	write_address(writer, "laddr", binary.rz_bin_get_laddr(core.bin))
	write_text(writer, "lang", info.lang)
	write_text(writer, "machine", info.machine)
	write_architecture(writer, "maxopsz", analysis, .Max_Op_Size)
	write_architecture(writer, "minopsz", analysis, .Min_Op_Size)
	write_text(writer, "os", info.os)
	if is_pe {
		write_overlay(writer, info, object.kv)
	}
	write_optional(writer, "cc", info.default_cc)
	write_architecture(writer, "pcalign", analysis, .Text_Align)
	write_database_text(writer, "relro", object.kv, "elf.relro")
	write_optional(writer, "rpath", info.rpath)
	if is_minidump {
		if count := c.int(util.sdb_num_get(file.sdb, "mdmp.streams")); count != -1 {
			write_number(writer, "streams", count)
		}
	}
	if writer.is_json {
		write_text(writer, "subsys", info.subsystem)
	} else {
		util.rz_table_add_rowf(writer.table, "ss", cstring("subsys"), info.subsystem)
	}
	write_protections(writer, core, object, info)
	write_sanitizers(writer, info.sanitizers)
	write_digests(writer, info)
	if info.extra_dict != nil {
		writer := writer
		util.ht_ss_foreach(info.extra_dict, write_extra, &writer)
	}
}

@(private = "file")
print_quiet_info :: proc "contextless" (core: ^Core, file: ^binary.Bin_File, info: ^binary.Bin_Info) {
	Property :: struct {
		name:  cstring,
		query: arch.Analysis_Info_Type,
	}
	console := core.cons
	cons.rz_cons_printf(console, "arch %s\n", info.arch)
	cons.rz_cons_printf(console, "cpu %s\n", or_unknown(info.cpu))
	cons.rz_cons_printf(console, "features %s\n", or_unknown(info.features))
	cons.rz_cons_printf(console, "bits %d\n", shown_bits(core, file, info))
	cons.rz_cons_printf(console, "os %s\n", info.os)
	cons.rz_cons_printf(console, "endian %s\n", cstring("big" if info.big_endian else "little"))
	for property in ([3]Property{{"minopsz", .Min_Op_Size}, {"maxopsz", .Max_Op_Size}, {"pcalign", .Text_Align}}) {
		if value := arch.rz_analysis_archinfo(core.analysis, property.query); value != -1 {
			cons.rz_cons_printf(console, "%s %d\n", property.name, value)
		}
	}
}

@(export)
rz_core_bin_info_print :: proc "c" (core: ^Core, file: ^binary.Bin_File, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	object := binary.rz_bin_cur_object(core.bin)
	info := binary.rz_bin_object_get_info(object) if object != nil else nil
	if file == nil || file.o == nil || info == nil {
		return false
	}
	rz_cmd_state_output_set_columnsf(state, "ss", cstring("field"), cstring("value"))
	if core.cons.current.color_mode != c.int(cons.Color_Mode.Disabled) {
		rz_cmd_state_output_set_color_selector(state, value_color, core)
	}
	#partial switch state.mode {
	case .Quiet:
		print_quiet_info(core, file, info)
	case .Json:
		util.pj_o(state.d.pj)
		write_info({is_json = true, pj = state.d.pj}, core, file, info)
		util.pj_end(state.d.pj)
	case .Table:
		util.rz_table_show_header(state.d.t, false)
		write_info({table = state.d.t}, core, file, info)
	case:
		util.warn_if_reached()
	}
	return true
}

@(private = "file")
file_name :: proc "contextless" (info: ^binary.Bin_Info, descriptor: ^io.Descriptor) -> cstring {
	if info != nil && info.file != nil {
		return info.file
	}
	if descriptor == nil {
		return ""
	}
	return descriptor.name if descriptor.name != nil else text_or_empty(descriptor.uri)
}

// The size of a file which has one, and the same as text.
@(private = "file")
file_size :: proc "contextless" (descriptor: ^io.Descriptor) -> (size: u64, text: [8]u8, ok: bool) {
	size = io.rz_io_desc_size(descriptor)
	if size == max(u64) {
		return
	}
	util.rz_num_units(&text[0], len(text), size)
	return size, text, true
}

@(private = "file")
file_to_json :: proc "contextless" (
	core: ^Core,
	file: ^binary.Bin_File,
	descriptor: ^io.Descriptor,
	name, escaped: cstring,
	pj: ^util.Pj,
) {
	util.pj_o(pj)
	if len(name) == len(escaped) {
		util.pj_ks(pj, "file", name)
	} else {
		util.pj_kr(pj, "file", ([^]u8)(name), len(name))
	}
	if descriptor != nil {
		util.pj_ki(pj, "fd", descriptor.fd)
		if size, text, ok := file_size(descriptor); ok {
			util.pj_kn(pj, "size", size)
			util.pj_ks(pj, "humansz", cstring(&text[0]))
		}
		util.pj_kb(pj, "iorw", c.bool(is_writable(core, descriptor)))
		util.pj_ks(pj, "mode", util.rz_str_rwx_i(descriptor.perm & 0o7))
		if !util.str_is_empty(descriptor.referer) {
			util.pj_ks(pj, "referer", descriptor.referer)
		}
	}
	util.pj_ki(pj, "block", c.int(core.blocksize))
	if file != nil {
		if file.curxtr != nil {
			util.pj_ks(pj, "packet", file.curxtr.name)
		}
		if plugin := binary.rz_bin_file_cur_plugin(file); plugin != nil {
			util.pj_ks(pj, "format", plugin.name)
		}
	}
	util.pj_end(pj)
}

@(private = "file")
is_writable :: proc "contextless" (core: ^Core, descriptor: ^io.Descriptor) -> bool {
	return config.rz_config_get_i(core.config, "io.cache") != 0 || descriptor.perm & io.PERM_W != 0
}

@(private = "file")
add_file_rows :: proc "contextless" (
	core: ^Core,
	file: ^binary.Bin_File,
	descriptor: ^io.Descriptor,
	escaped: cstring,
	info: ^binary.Bin_Info,
	table: ^util.Table,
) {
	writer := Field_Writer {
		table = table,
	}
	util.rz_table_show_header(table, false)
	if descriptor != nil {
		write_number(writer, "fd", descriptor.fd)
	}
	write_existing(writer, "file", escaped)
	if descriptor != nil {
		if size, text, ok := file_size(descriptor); ok {
			util.rz_table_add_rowf(table, "sx", cstring("size"), size)
			write_existing(writer, "humansz", cstring(&text[0]))
		}
		write_existing(writer, "mode", util.rz_str_rwx_i(descriptor.perm & 0o7))
	}
	if plugin := binary.rz_bin_file_cur_plugin(file); plugin != nil {
		write_existing(writer, "format", plugin.name)
	}
	if descriptor != nil {
		write_bool(writer, "iorw", is_writable(core, descriptor))
	}
	util.rz_table_add_rowf(table, "sx", cstring("block"), u64(core.blocksize))
	if file != nil && file.curxtr != nil {
		write_existing(writer, "packet", file.curxtr.name)
	}
	if descriptor != nil && !util.str_is_empty(descriptor.referer) {
		write_existing(writer, "referer", descriptor.referer)
	}
	if info != nil {
		util.rz_table_add_rowf(table, "ss", cstring("type"), info.type)
	}
}

@(export)
rz_core_file_info_print :: proc "c" (core: ^Core, file: ^binary.Bin_File, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && core.file != nil && state != nil) {
		return false
	}
	object := binary.rz_bin_cur_object(core.bin)
	info := binary.rz_bin_object_get_info(object) if object != nil else nil
	descriptor := io.rz_io_desc_get(core.io, io.rz_io_fd_get_current(core.io))
	name := file_name(info, descriptor)
	options := util.Escape_Options {
		keep_printable = true,
	}
	escaped := cstring(util.rz_str_escape_utf8(name, &options))
	defer util.free(rawptr(escaped))
	rz_cmd_state_output_set_columnsf(state, "ss", cstring("field"), cstring("value"))
	#partial switch state.mode {
	case .Quiet:
		// The rows have no meaning without their names.
	case .Json:
		file_to_json(core, file, descriptor, name, escaped, state.d.pj)
	case .Table:
		add_file_rows(core, file, descriptor, escaped, info, state.d.t)
	case:
		util.warn_if_reached()
	}
	return true
}
