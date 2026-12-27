// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ix for lines and files of source code.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// ok only tells whether a file is open, which can have no source lines.
@(private = "file")
source_lines :: proc "contextless" (core: ^Core) -> (lines: ^binary.Bin_Source_Line_Info, ok: bool) {
	file := core.bin.cur
	if file == nil || file.o == nil {
		cons.rz_cons_printf(core.cons, "No file loaded.\n")
		return nil, false
	}
	if file.o.lines == nil {
		cons.rz_cons_printf(core.cons, "No source info available.\n")
	}
	return file.o.lines, true
}

@(export)
rz_cmd_info_sourcelines_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	lines, ok := source_lines(core)
	if lines != nil {
		rz_core_bin_print_source_line_info(core, lines, state)
	}
	return data_status(ok)
}

@(export)
rz_cmd_info_sourcelines_here_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	lines, ok := source_lines(core)
	if lines == nil {
		return data_status(ok)
	}
	rz_cmd_state_output_array_start(state)
	sample := binary.rz_bin_source_line_info_get_first_at(lines, core.offset)
	for sample != nil {
		rz_core_bin_print_source_line_sample(core, sample, state)
		sample = binary.rz_bin_source_line_info_get_next(lines, sample)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(private = "file")
append_name :: proc "c" (names: rawptr, name: cstring, _: rawptr) -> c.bool {
	if copy := rawptr(util.rz_str_dup(name)); copy != nil {
		util.rz_vector_push(&(^util.Pointer_Vector)(names).v, &copy)
	}
	return true
}

@(private = "file")
compare_names :: proc "c" (a, b, user: rawptr) -> c.int {
	return libc.strcmp(cstring(a), cstring(b))
}

// Prints the names of all source files in order.
@(export)
rz_cmd_info_source_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	lines, ok := source_lines(core)
	if lines == nil {
		return data_status(ok)
	}
	files := util.ht_sp_new(.Duplicate, nil, nil)
	if files == nil {
		return .Error
	}
	for sample in lines.samples[:lines.samples_count] {
		if sample.line != 0 && sample.file != nil {
			util.ht_sp_insert(files, sample.file, nil)
		}
	}
	names: util.Pointer_Vector
	util.rz_pvector_init(&names, util.free)
	defer util.rz_pvector_fini(&names)
	util.ht_sp_foreach(files, append_name, &names)
	util.ht_sp_free(files)
	util.rz_pvector_sort(&names, compare_names, nil)

	if state.mode == .Json {
		util.pj_a(state.d.pj)
		for name in util.pointers(&names) {
			util.pj_s(state.d.pj, cstring(name))
		}
		util.pj_end(state.d.pj)
		return .Ok
	}
	cons.rz_cons_printf(core.cons, "[Source file]\n")
	for name in util.pointers(&names) {
		cons.rz_cons_printf(core.cons, "%s\n", cstring(name))
	}
	return .Ok
}
