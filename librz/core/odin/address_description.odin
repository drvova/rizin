// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Describes addresses by functions, flags and source lines, for example "main+0x10".
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

// Limit of the distance to a flag if max_flag_delta is negative
@(private = "file")
DEFAULT_MAX_FLAG_DELTA :: 8192

@(private = "file")
DEFAULT_OPTIONS :: Address_Options {
	show_offset     = true,
	prefer_function = true,
	show_flag       = true,
	use_decimal     = true,
}

@(export)
rz_core_addr_options_new :: proc "c" () -> ^Address_Options {
	options := (^Address_Options)(util.calloc(1, size_of(Address_Options)))
	if options != nil {
		options^ = DEFAULT_OPTIONS
	}
	return options
}

@(export)
rz_core_addr_options_free :: proc "c" (options: ^Address_Options) {
	util.free(options)
}

@(export)
rz_core_addr_free :: proc "c" (description: ^Address_Description) {
	if description == nil {
		return
	}
	util.free(rawptr(description.name))
	util.free(rawptr(description.fcn_name))
	util.free(rawptr(description.flag_name))
	util.free(rawptr(description.source_file))
	util.free(description)
}

@(private = "file")
is_flag_too_far :: proc "contextless" (delta, limit: i64) -> bool {
	if limit == 0 {
		return false
	}
	return delta < 0 || delta >= (limit if limit > 0 else DEFAULT_MAX_FLAG_DELTA)
}

// The describe_by_* procedures return false only if the memory is exhausted. It is not an error if
// they do not find anything.
@(private = "file")
describe_by_flag :: proc "contextless" (
	flags: ^flag.Flag,
	description: ^Address_Description,
	options: ^Address_Options,
) -> bool {
	if !options.show_flag || flags == nil {
		return true
	}
	item := flag.rz_flag_get_at(flags, description.addr, true)
	if item == nil {
		return true
	}
	delta := i64(description.addr - item.offset)
	if is_flag_too_far(delta, options.max_flag_delta) {
		return true
	}
	name := item.realname if options.use_realnames && item.realname != nil else item.name
	if util.str_is_empty(name) {
		return true
	}
	description.flag_name = util.rz_str_dup(name)
	if description.flag_name == nil {
		return false
	}
	description.flag_offset = item.offset
	description.flag_delta = delta
	return true
}

@(private = "file")
describe_by_function :: proc "contextless" (
	analysis: ^arch.Analysis,
	description: ^Address_Description,
	options: ^Address_Options,
) -> bool {
	if !options.prefer_function || analysis == nil {
		return true
	}
	function := arch.rz_analysis_get_fcn_in(analysis, description.addr, 0)
	if function == nil {
		function = arch.rz_analysis_get_function_at(analysis, description.addr)
	}
	if function == nil || util.str_is_empty(function.name) {
		return true
	}
	description.fcn_name = util.rz_str_dup(function.name)
	if description.fcn_name == nil {
		return false
	}
	description.fcn_addr = function.addr
	description.fcn_delta = i64(description.addr - function.addr)
	return true
}

@(private = "file")
describe_by_source :: proc "contextless" (
	file: ^binary.Bin_File,
	description: ^Address_Description,
	options: ^Address_Options,
) -> bool {
	if !options.show_source_info || file == nil || file.o == nil || file.o.lines == nil {
		return true
	}
	sample := binary.rz_bin_source_line_info_get_first_at(file.o.lines, description.addr)
	if sample == nil || binary.source_line_sample_is_closing(sample) {
		return true
	}
	if sample.file != nil {
		description.source_file = util.rz_str_dup(sample.file)
		if description.source_file == nil {
			return false
		}
	}
	description.source_line = sample.line
	description.source_column = sample.column
	return true
}

// options is nil for the default. The result is released with rz_core_addr_free().
@(export)
rz_core_addr_describe :: proc "c" (core: ^Core, addr: u64, options: ^Address_Options) -> ^Address_Description {
	if !util.precondition(core != nil) {
		return nil
	}
	default_options := DEFAULT_OPTIONS
	options := options if options != nil else &default_options
	description := (^Address_Description)(util.calloc(1, size_of(Address_Description)))
	if description == nil {
		return nil
	}
	description.addr = addr
	if !describe_by_function(core.analysis, description, options) ||
	   !describe_by_flag(core.flags, description, options) ||
	   !describe_by_source(binary.rz_bin_cur(core.bin), description, options) {
		rz_core_addr_free(description)
		return nil
	}
	return description
}

@(private = "file")
append_distance :: proc "contextless" (
	buffer: ^util.String_Buffer,
	name: cstring,
	delta: i64,
	options: ^Address_Options,
) {
	if delta == 0 {
		util.rz_strbuf_append(buffer, name)
		return
	}
	sign := cstring("+") if delta > 0 else "-"
	if options.use_spaces_around_delta {
		sign = " + " if delta > 0 else " - "
	}
	distance := u64(delta) if delta > 0 else -u64(delta)
	format := cstring("%s%s%llu") if options.use_decimal else "%s%s0x%llx"
	util.rz_strbuf_appendf(buffer, format, name, sign, distance)
}

@(private = "file")
append_source :: proc "contextless" (buffer: ^util.String_Buffer, description: ^Address_Description) {
	file, line, column := description.source_file, description.source_line, description.source_column
	switch {
	case line == 0:
		util.rz_strbuf_appendf(buffer, " (%s)", file)
	case column == 0:
		util.rz_strbuf_appendf(buffer, " (%s:%u)", file, line)
	case:
		util.rz_strbuf_appendf(buffer, " (%s:%u:%u)", file, line, column)
	}
}

// Returns the function or the flag with the distance, or the address without both. The caller
// owns the result.
@(export)
rz_core_addr_to_string :: proc "c" (description: ^Address_Description, options: ^Address_Options) -> cstring {
	if !util.precondition(description != nil) {
		return nil
	}
	default_options := DEFAULT_OPTIONS
	options := options if options != nil else &default_options
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	if options.prefer_function && !util.str_is_empty(description.fcn_name) {
		append_distance(&buffer, description.fcn_name, description.fcn_delta, options)
	} else if options.show_flag && !util.str_is_empty(description.flag_name) {
		append_distance(&buffer, description.flag_name, description.flag_delta, options)
	} else if options.show_offset {
		util.rz_strbuf_appendf(&buffer, "0x%llx", description.addr)
	}
	if options.show_source_info && description.source_file != nil {
		append_source(&buffer, description)
	}
	return cstring(util.rz_strbuf_drain_nofree(&buffer))
}

@(export)
rz_core_addr_describe_string :: proc "c" (core: ^Core, addr: u64, options: ^Address_Options) -> cstring {
	if !util.precondition(core != nil) {
		return nil
	}
	description := rz_core_addr_describe(core, addr, options)
	if description == nil {
		return nil
	}
	defer rz_core_addr_free(description)
	return rz_core_addr_to_string(description, options)
}

@(export)
rz_core_addr_get_name_delta :: proc "c" (core: ^Core, addr: u64) -> cstring {
	if !util.precondition(core != nil) {
		return nil
	}
	return rz_core_addr_describe_string(core, addr, nil)
}

@(export)
rz_core_addr_describe_with_function :: proc "c" (core: ^Core, addr: u64) -> ^Address_Description {
	if !util.precondition(core != nil) {
		return nil
	}
	return rz_core_addr_describe(core, addr, nil)
}

@(export)
rz_core_addr_describe_with_source :: proc "c" (core: ^Core, addr: u64) -> ^Address_Description {
	if !util.precondition(core != nil) {
		return nil
	}
	options := DEFAULT_OPTIONS
	options.show_source_info = true
	return rz_core_addr_describe(core, addr, &options)
}

// Formats an address for the column of the offsets in the disassembly. printer may be nil.
@(export)
rz_core_addr_format_for_display :: proc "c" (
	printer: ^util.Print,
	addr: u64,
	options: ^Address_Options,
) -> cstring {
	format := cstring("0x%08llx")
	if options == nil || options.use_decimal {
		format = "%llu"
	} else if printer != nil && printer.wide_offsets {
		format = "0x%016llx"
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	util.rz_strbuf_appendf(&buffer, format, addr)
	return cstring(util.rz_strbuf_drain_nofree(&buffer))
}

// Appends an object with everything which is known about the address.
@(export)
rz_core_addr_to_pj :: proc "c" (
	pj: ^util.Pj,
	description: ^Address_Description,
	options: ^Address_Options,
) {
	if !util.precondition(pj != nil && description != nil) {
		return
	}
	util.pj_o(pj)
	util.pj_kn(pj, "addr", description.addr)
	if !util.str_is_empty(description.fcn_name) {
		util.pj_ks(pj, "fcn_name", description.fcn_name)
		util.pj_kn(pj, "fcn_addr", description.fcn_addr)
		util.pj_kN(pj, "fcn_delta", description.fcn_delta)
	}
	if !util.str_is_empty(description.flag_name) {
		util.pj_ks(pj, "flag_name", description.flag_name)
		util.pj_kn(pj, "flag_offset", description.flag_offset)
		util.pj_kN(pj, "flag_delta", description.flag_delta)
	}
	if !util.str_is_empty(description.source_file) {
		util.pj_ks(pj, "source_file", description.source_file)
		if description.source_line > 0 {
			util.pj_kn(pj, "source_line", u64(description.source_line))
		}
		if description.source_column > 0 {
			util.pj_kn(pj, "source_column", u64(description.source_column))
		}
	}
	name := rz_core_addr_to_string(description, options)
	if name != nil {
		util.pj_ks(pj, "name_delta", name)
		util.free(rawptr(name))
	}
	util.pj_end(pj)
}

@(export)
rz_core_addr_describe_pj :: proc "c" (core: ^Core, pj: ^util.Pj, addr: u64, options: ^Address_Options) {
	if !util.precondition(core != nil && pj != nil) {
		return
	}
	description := rz_core_addr_describe(core, addr, options)
	if description == nil {
		util.pj_o(pj)
		util.pj_kn(pj, "addr", addr)
		util.pj_end(pj)
		return
	}
	rz_core_addr_to_pj(pj, description, options)
	rz_core_addr_free(description)
}

// Gets the name and the distance for asm.reloff. The caller owns the name. Both results are
// optional.
@(export)
rz_core_addr_get_reloff_info :: proc "c" (
	core: ^Core,
	addr: u64,
	prefer_function, use_flags: c.bool,
	out_name: ^cstring,
	out_delta: ^i64,
) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	if out_name != nil {
		out_name^ = nil
	}
	if out_delta != nil {
		out_delta^ = 0
	}
	options := Address_Options {
		prefer_function = prefer_function,
		show_flag       = use_flags,
		use_decimal     = true,
	}
	description := rz_core_addr_describe(core, addr, &options)
	if description == nil {
		return false
	}
	defer rz_core_addr_free(description)
	name, delta := description.fcn_name, description.fcn_delta
	if name == nil {
		name, delta = description.flag_name, description.flag_delta
	}
	if name == nil {
		return false
	}
	if out_name != nil {
		out_name^ = util.rz_str_dup(name)
	}
	if out_delta != nil {
		out_delta^ = delta
	}
	return true
}

// Returns nil if the address does not belong to a function. The caller owns the result.
@(export)
rz_core_addr_get_function_offset :: proc "c" (core: ^Core, addr: u64) -> cstring {
	if !util.precondition(core != nil) {
		return nil
	}
	options := Address_Options {
		prefer_function = true,
		use_decimal     = true,
	}
	description := rz_core_addr_describe(core, addr, &options)
	if description == nil {
		return nil
	}
	defer rz_core_addr_free(description)
	return rz_core_addr_to_string(description, &options) if description.fcn_name != nil else nil
}

@(private = "file")
flag_distance :: proc "contextless" (flags: ^flag.Flag, addr: u64, options: Address_Options) -> cstring {
	options := options
	options.show_flag = true
	options.use_decimal = true
	description := (^Address_Description)(util.calloc(1, size_of(Address_Description)))
	if description == nil {
		return nil
	}
	defer rz_core_addr_free(description)
	description.addr = addr
	if !describe_by_flag(flags, description, &options) || description.flag_name == nil {
		return nil
	}
	return rz_core_addr_to_string(description, &options)
}

// Returns nil if there is no flag close to the address. The caller owns the result.
@(export)
rz_core_addr_get_flag_offset :: proc "c" (flags: ^flag.Flag, addr: u64) -> cstring {
	if !util.precondition(flags != nil) {
		return nil
	}
	return flag_distance(flags, addr, {max_flag_delta = -1})
}

// Like rz_core_addr_get_flag_offset(), but with spaces and without a limit of the distance.
@(export)
rz_core_addr_get_flag_offset_prompt :: proc "c" (flags: ^flag.Flag, addr: u64) -> cstring {
	if !util.precondition(flags != nil) {
		return nil
	}
	return flag_distance(flags, addr, {use_spaces_around_delta = true})
}
