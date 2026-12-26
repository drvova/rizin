// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the sections and the segments of a binary, and calculates digests of
// their content.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

// Returns the digests of a part of the file by the names of their algorithms,
// or nil if there is not enough memory. Unknown algorithms are left out.
@(export)
rz_core_bin_create_digests :: proc "c" (
	core: ^Core,
	offset, size: u64,
	algorithms: ^util.List,
) -> ^util.HtSS {
	if !util.precondition(size != 0 && algorithms != nil) {
		return nil
	}
	digests := util.ht_ss_new(.Duplicate, .Own)
	if algorithms.head == nil {
		return digests
	}
	content := ([^]u8)(util.malloc(c.size_t(size)))
	if content == nil {
		util.ht_ss_free(digests)
		return nil
	}
	defer util.free(content)
	io.rz_io_pread_at(core.io, offset, content, c.size_t(size))
	for node := algorithms.head; node != nil; node = node.next {
		algorithm := cstring(node.val)
		digest := hash.rz_hash_cfg_calculate_small_block_string(core.hash, algorithm, content, size, nil, false)
		if digest != nil && !util.ht_ss_insert(digests, algorithm, digest) {
			// The algorithm was requested twice.
			util.free(rawptr(digest))
		}
	}
	return digests
}

// Returns nil without algorithms, for an empty part or if it is too large.
@(private)
bin_optional_digests :: proc "contextless" (
	core: ^Core,
	offset, size: u64,
	algorithms: ^util.List,
) -> ^util.HtSS {
	return rz_core_bin_create_digests(core, offset, size, algorithms) if algorithms != nil && size > 0 else nil
}

@(private)
bin_add_digest_columns :: proc "contextless" (core: ^Core, state: ^Command_Output, algorithms: ^util.List) {
	if algorithms == nil {
		return
	}
	for node := algorithms.head; node != nil; node = node.next {
		if plugin := hash.rz_hash_plugin_by_name(core.hash, cstring(node.val)); plugin != nil {
			rz_cmd_state_output_set_columnsf(state, "s", plugin.name)
		}
	}
}

@(private)
bin_add_digest_cells :: proc "contextless" (table: ^util.Table, digests: ^util.HtSS, algorithms: ^util.List) {
	if digests == nil {
		return
	}
	for node := algorithms.head; node != nil; node = node.next {
		if digest := util.ht_ss_find(digests, cstring(node.val), nil); digest != nil {
			util.rz_table_add_row_columnsf(table, "s", digest)
		}
	}
}

@(private = "file")
section_address :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	section: ^binary.Bin_Section,
) -> u64 {
	addressing := bin_shown_addressing(core)
	if addressing == .Virtual && section.perm & io.PERM_R == 0 {
		addressing = .Without_Base
	}
	return bin_address(object, section.paddr, section.vaddr, addressing)
}

@(private = "file")
section_matches :: proc "contextless" (filter: ^Bin_Filter, section: ^binary.Bin_Section) -> bool {
	if filter == nil {
		return true
	}
	if filter.offset != max(u64) &&
	   !bin_range_contains(section.vaddr, section.vsize, filter.offset) &&
	   !bin_range_contains(section.paddr, section.size, filter.offset) {
		return false
	}
	return filter.name == nil || section.name == nil || section.name == filter.name
}

@(private = "file")
digest_to_json :: proc "c" (user: rawptr, algorithm, digest: cstring) -> c.bool {
	util.pj_ks((^util.Pj)(user), algorithm, digest)
	return true
}

// Only sections have a type and flags, segments do not.
@(private = "file")
section_details_to_json :: proc "contextless" (bin: ^binary.Bin, section: ^binary.Bin_Section, pj: ^util.Pj) {
	if type := binary.rz_bin_section_type_to_string(bin, section.type); type != nil {
		defer util.free(rawptr(type))
		util.pj_ks(pj, "type", type)
	}
	flags := binary.rz_bin_section_flag_to_list(bin, section.flags)
	defer util.rz_list_free(flags)
	if flags == nil || flags.head == nil {
		return
	}
	util.pj_ka(pj, "flags")
	for node := flags.head; node != nil; node = node.next {
		util.pj_s(pj, cstring(node.val))
	}
	util.pj_end(pj)
}

@(private = "file")
section_to_json :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	section: ^binary.Bin_Section,
	algorithms: ^util.List,
	pj: ^util.Pj,
) {
	permissions := section_permissions(section.perm)
	util.pj_o(pj)
	util.pj_ks(pj, "name", section.name)
	util.pj_kn(pj, "size", section.size)
	util.pj_kn(pj, "vsize", section.vsize)
	util.pj_ks(pj, "perm", cstring(&permissions[0]))
	if !section.is_segment {
		section_details_to_json(core.bin, section, pj)
	}
	util.pj_kn(pj, "paddr", section.paddr)
	util.pj_kn(pj, "vaddr", section_address(core, object, section))
	if section.align > 1 {
		util.pj_kn(pj, "align", section.align)
	}
	if digests := bin_optional_digests(core, section.paddr, section.size, algorithms); digests != nil {
		util.ht_ss_foreach(digests, digest_to_json, pj)
		util.ht_ss_free(digests)
	}
	util.pj_end(pj)
}

@(private = "file")
add_section_details :: proc "contextless" (
	bin: ^binary.Bin,
	section: ^binary.Bin_Section,
	table: ^util.Table,
) {
	type := binary.rz_bin_section_type_to_string(bin, section.type)
	defer util.free(rawptr(type))
	flags: [^]u8
	defer util.free(flags)
	if list := binary.rz_bin_section_flag_to_list(bin, section.flags); list != nil {
		flags = util.rz_str_list_join(list, ",")
		util.rz_list_free(list)
	}
	util.rz_table_add_row_columnsf(table, "ss", type, cstring(flags))
}

// Returns false if the digests can't be calculated.
@(private = "file")
add_section_row :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	section: ^binary.Bin_Section,
	algorithms: ^util.List,
	table: ^util.Table,
) -> bool {
	permissions := section_permissions(section.perm)
	prefix := core.bin.prefix
	prefixed := util.rz_str_newf("%s.%s", prefix, section.name) if prefix != nil else nil
	defer util.free(rawptr(prefixed))
	util.rz_table_add_rowf(
		table,
		"XxXxxss",
		section.paddr,
		section.size,
		section_address(core, object, section),
		section.vsize,
		section.align,
		cstring(&permissions[0]),
		prefixed if prefixed != nil else section.name,
	)
	if !section.is_segment {
		add_section_details(core.bin, section, table)
	}
	digests := bin_optional_digests(core, section.paddr, section.size, algorithms)
	defer util.ht_ss_free(digests)
	bin_add_digest_cells(table, digests, algorithms)
	return digests != nil || algorithms == nil || section.size == 0
}

@(private = "file")
print_section :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	section: ^binary.Bin_Section,
	algorithms: ^util.List,
	state: ^Command_Output,
) -> bool {
	#partial switch state.mode {
	case .Json:
		section_to_json(core, object, section, algorithms, state.d.pj)
	case .Table:
		return add_section_row(core, object, section, algorithms, state.d.t)
	case:
		util.warn_if_reached()
	}
	return true
}

@(private = "file")
print_sections :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	sections: ^util.Pointer_Vector,
	filter: ^Bin_Filter,
	algorithms: ^util.List,
	state: ^Command_Output,
) -> bool {
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"XxXxxssss",
		cstring("paddr"),
		cstring("size"),
		cstring("vaddr"),
		cstring("vsize"),
		cstring("align"),
		cstring("perm"),
		cstring("name"),
		cstring("type"),
		cstring("flags"),
	)
	bin_add_digest_columns(core, state, algorithms)
	is_complete := true
	for section in binary.elements(sections, binary.Bin_Section) {
		if section_matches(filter, section) && !print_section(core, object, section, algorithms, state) {
			is_complete = false
		}
	}
	return is_complete
}

@(export)
rz_core_bin_sections_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	filter: ^Bin_Filter,
	algorithms: ^util.List,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	sections := binary.rz_bin_object_get_sections(file.o)
	if sections == nil {
		return false
	}
	defer util.rz_pvector_free(sections)
	if state.mode != .Quiet {
		return c.bool(print_sections(core, file.o, sections, filter, algorithms, state))
	}
	// The quiet output is a table with fewer columns.
	table := util.rz_table_new()
	defer util.rz_table_free(table)
	table_state := Command_Output {
		mode = .Table,
	}
	table_state.d.t = table
	is_complete := print_sections(core, file.o, sections, filter, algorithms, &table_state)
	util.rz_table_query(table, "vaddr/cols/vsize/perm/name")
	if text := util.rz_table_tostring(table); text != nil {
		defer util.free(text)
		cons.rz_cons_strcat(core.cons, cstring(text))
	}
	return c.bool(is_complete)
}

@(export)
rz_core_bin_cur_section_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	algorithms: ^util.List,
) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	return rz_core_bin_sections_print(core, file, state, &Bin_Filter{offset = core.offset}, algorithms)
}

@(export)
rz_core_bin_segments_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	filter: ^Bin_Filter,
	algorithms: ^util.List,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	segments := binary.rz_bin_object_get_segments(file.o)
	if segments == nil {
		return false
	}
	defer util.rz_pvector_free(segments)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"XxXxxss",
		cstring("paddr"),
		cstring("size"),
		cstring("vaddr"),
		cstring("vsize"),
		cstring("align"),
		cstring("perm"),
		cstring("name"),
	)
	bin_add_digest_columns(core, state, algorithms)
	for segment in binary.elements(segments, binary.Bin_Section) {
		if section_matches(filter, segment) {
			print_section(core, file.o, segment, algorithms, state)
		}
	}
	return true
}

@(export)
rz_core_bin_cur_segment_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	algorithms: ^util.List,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && state != nil) {
		return false
	}
	return rz_core_bin_segments_print(core, file, state, &Bin_Filter{offset = core.offset}, algorithms)
}

// Prints which sections each segment contains, as a table.
@(export)
rz_core_bin_sections_mapping_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	if state.mode != .Table {
		util.warn_if_reached()
		return false
	}
	maps := binary.rz_bin_object_sections_mapping_list(file.o)
	if maps == nil {
		return false
	}
	defer util.rz_vector_free(maps)
	rz_cmd_state_output_set_columnsf(state, "ss", cstring("Segment"), cstring("Sections"))
	table := state.d.t
	for &mapping in ([^]binary.Bin_Section_Map)(maps.a)[:maps.len] {
		names: util.String_Buffer
		util.rz_strbuf_init(&names)
		defer util.rz_strbuf_fini(&names)
		for section, index in binary.elements(&mapping.sections, binary.Bin_Section) {
			if index != 0 {
				util.rz_strbuf_append(&names, " ")
			}
			util.rz_strbuf_append(&names, section.name)
		}
		util.rz_table_add_rowf(table, "s", mapping.segment.name)
		util.rz_table_add_row_columnsf(table, "s", cstring(util.rz_strbuf_get(&names)))
	}
	return true
}
