// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which search references to an address (/r).
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Prints a reference with its instruction, as an object if json is not nil and else as a line.
@(private = "file")
print_reference :: proc "contextless" (core: ^Core, xref: ^arch.Xref, json: ^util.Pj) {
	function := arch.rz_analysis_get_fcn_in(core.analysis, xref.from, 0)
	// The target replaces a pc-relative operand, as in axt
	instruction := rz_core_disasm_instruction(core, xref.from, xref.to, function, false)
	defer util.free(rawptr(instruction))
	code := text_or_empty(instruction)
	type := arch.rz_analysis_xrefs_type_tostring(xref.type)
	comment := arch.rz_meta_get_string(core.analysis, .Comment, xref.from)
	first_line: cstring
	defer util.free(rawptr(first_line))
	if comment != nil {
		if end := libc.strchr(comment, '\n'); end != nil {
			first_line = util.rz_str_ndup(([^]u8)(comment), int(uintptr(end) - uintptr(rawptr(comment))))
			comment = first_line
		}
	}

	if json != nil {
		util.pj_o(json)
		util.pj_kn(json, "from", xref.from)
		util.pj_kn(json, "to", xref.to)
		util.pj_ks(json, "type", type)
		if function != nil {
			util.pj_ks(json, "fcn_name", function.name)
			util.pj_kn(json, "fcn_addr", function.addr)
		}
		util.pj_ks(json, "disasm", code)
		if comment != nil {
			util.pj_ks(json, "comment", comment)
		}
		util.pj_end(json)
		return
	}
	name := function.name if function != nil else "(nofunc)"
	if comment != nil {
		cons.rz_cons_printf(core.cons, "%s; %s 0x%llx [%s] %s\n", name, comment, xref.from, type, code)
	} else {
		cons.rz_cons_printf(core.cons, "%s 0x%llx [%s] %s\n", name, xref.from, type, code)
	}
}

// Runs a command at the address of a hit.
@(private)
run_hit_command :: proc "contextless" (core: ^Core, addr: u64, command: cstring) {
	here := core.offset
	rz_core_seek(core, addr, true)
	rz_core_cmd(core, command, 0)
	rz_core_seek(core, here, true)
}

// Prints the known references to the address which are in the range from <= x < to.
@(private)
print_references_in :: proc "contextless" (core: ^Core, addr, from, to: u64, json: ^util.Pj, hit_command: cstring) {
	xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, addr)
	if xrefs == nil {
		return
	}
	node := xrefs.head
	for xref in next_list_value(&node, ^arch.Xref) {
		if xref.from < from || to <= xref.from {
			continue
		}
		print_reference(core, xref, json)
		if !util.str_is_empty(hit_command) {
			run_hit_command(core, xref.from, hit_command)
		}
	}
	util.rz_list_free(xrefs)
}

@(private = "file")
compare_sources :: proc "c" (a, b, user: rawptr) -> c.int {
	first, second := (^arch.Xref)(a).from, (^arch.Xref)(b).from
	return c.int(first > second) - c.int(first < second)
}

// Adds the references in the search range to hits.
@(private = "file")
collect_references :: proc "contextless" (core: ^Core, target: u64, kind: c.int, hits: ^util.List) -> bool {
	boundaries := rz_core_setup_io_search_parameters(core, nil)
	if boundaries == nil {
		return false
	}
	defer util.rz_list_free(boundaries)
	max_hits := config.rz_config_get_i(core.config, "search.maxhits")
	node := boundaries.head
	for mapping in next_list_value(&node, ^io.Map) {
		found := u64(hits.length)
		if (max_hits != 0 && found >= max_hits) || util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		remaining := max_hits - found if max_hits != 0 else 0
		from, to := mapping.interval.addr, io.interval_end(mapping.interval)
		if rz_core_analysis_search_refs(core, from, to, target, kind, remaining, hits) < 0 {
			return false
		}
	}
	// The ranges of the maps can overlap
	util.rz_list_sort(hits, compare_sources, nil)
	util.rz_list_sorted_uniq(hits, compare_sources, nil)
	return true
}

// Searches references of a kind, which is a letter as rz_core_analysis_search_refs() takes it, to
// the address in argv[1] or to any one. They are added to the analysis.
@(private = "file")
search_references :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
	kind: c.int,
) -> Command_Status {
	target := max(u64)
	if argc > 1 {
		target = util.rz_num_math_ut64(core.num, argv[1])
		if target == 0 {
			report_error("core: Cannot find null references.\n")
			return .Error
		}
	}
	if !enter_search(core) {
		return .Error
	}
	defer leave_search(core)
	hits := arch.rz_analysis_xref_list_new()
	defer util.rz_list_free(hits)
	if hits == nil || !collect_references(core, target, kind, hits) {
		return .Error
	}

	// The command can change the configuration
	hit_command := util.rz_str_dup(config.rz_config_get(core.config, "cmd.hit"))
	defer util.free(rawptr(hit_command))
	rz_cmd_state_output_array_start(state)
	node := hits.head
	for xref in next_list_value(&node, ^arch.Xref) {
		print_reference(core, xref, state.d.pj if state.mode == .Json else nil)
		if !util.str_is_empty(hit_command) {
			run_hit_command(core, xref.from, hit_command)
		}
	}
	rz_cmd_state_output_array_end(state)
	core.num.value = u64(hits.length)
	return .Ok
}

// "/ra"
@(export)
rz_cmd_search_reference_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_references(core, argc, argv, state, 0)
}

// "/rc"
@(export)
rz_cmd_search_reference_call_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_references(core, argc, argv, state, 'c')
}

// "/rr"
@(export)
rz_cmd_search_reference_read_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_references(core, argc, argv, state, 'r')
}

// "/rw"
@(export)
rz_cmd_search_reference_write_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_references(core, argc, argv, state, 'w')
}

// "/rx"
@(export)
rz_cmd_search_reference_execute_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_references(core, argc, argv, state, 'x')
}
