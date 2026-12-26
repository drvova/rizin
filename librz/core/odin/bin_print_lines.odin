// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the source lines of a binary, and all of its DWARF information.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
}

@(private = "file")
sample_to_json :: proc "contextless" (core: ^Core, sample: ^binary.Bin_Source_Line_Sample, pj: ^util.Pj) {
	util.pj_o(pj)
	if sample.file != nil {
		path := cstring(util.rz_str_escape_utf8_for_json(sample.file, -1))
		defer util.free(rawptr(path))
		name := path
		if config.rz_config_get_i(core.config, "dir.dwarf.abspath") == 0 {
			if slash := util.rz_str_lchr(path, '/'); slash != nil {
				name = cstring(([^]u8)(slash)[1:])
			}
		}
		util.pj_ks(pj, "file", name)
	}
	util.pj_kn(pj, "line", u64(sample.line))
	if sample.column != 0 {
		util.pj_kn(pj, "column", u64(sample.column))
	}
	util.pj_kn(pj, "addr", sample.address)
	util.pj_end(pj)
}

@(export)
rz_core_bin_print_source_line_sample :: proc "c" (
	core: ^Core,
	sample: ^binary.Bin_Source_Line_Sample,
	state: ^Command_Output,
) {
	if !util.precondition(core != nil && sample != nil && state != nil) {
		return
	}
	if state.mode == .Json {
		sample_to_json(core, sample, state.d.pj)
		return
	}
	path: [^]u8
	defer util.free(path)
	if sample.file != nil {
		options := util.Escape_Options {
			dot_nl            = true,
			esc_bslash        = true,
			esc_double_quotes = true,
			keep_printable    = true,
		}
		path = util.rz_str_escape_utf8(sample.file, &options)
	}
	cons.rz_cons_printf(
		core.cons,
		"0x%08llx\t%s\t%u\t%u\n",
		sample.address,
		cstring(path) if path != nil else "-",
		sample.line,
		sample.column,
	)
}

@(export)
rz_core_bin_print_source_line_info :: proc "c" (
	core: ^Core,
	info: ^binary.Bin_Source_Line_Info,
	state: ^Command_Output,
) {
	if !util.precondition(core != nil && info != nil && state != nil) {
		return
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for &sample in info.samples[:info.samples_count] {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		rz_core_bin_print_source_line_sample(core, &sample, state)
	}
}

@(export)
rz_core_bin_dwarf_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && state != nil) {
		return false
	}
	if config.rz_config_get_i(core.config, "bin.dbginfo") == 0 || file.o == nil {
		return false
	}
	// The analysis has the information if it was applied.
	debug_info := arch.rz_analysis_get_debug_info(core.analysis) if core.analysis != nil else nil
	dwarf := debug_info.dw if debug_info != nil else nil
	is_loaded := dwarf == nil
	if is_loaded {
		dwarf = bin_load_dwarf(core, file)
	}
	if dwarf == nil {
		return false
	}
	defer if is_loaded {
		binary.rz_bin_dwarf_free(dwarf)
	}
	if state.mode == .Standard {
		text: util.String_Buffer
		util.rz_strbuf_init(&text)
		defer util.rz_strbuf_fini(&text)
		binary.rz_bin_dwarf_dump(dwarf, &text)
		cons.rz_cons_strcat(core.cons, cstring(util.rz_strbuf_get(&text)))
	}
	if line := binary.dwarf_line(dwarf); line != nil && line.lines != nil {
		rz_core_bin_print_source_line_info(core, line.lines, state)
	}
	return true
}
