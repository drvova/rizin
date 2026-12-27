// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which search gadgets of the three kinds and show their details (/R).
package rz_core

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(private = "file")
pattern_of :: proc "contextless" (argc: c.int, argv: [^]cstring) -> cstring {
	return argv[1] if argc > 1 else ""
}

// Searches the pattern in the text of the instructions.
@(private = "file")
search_text :: proc "contextless" (
	core: ^Core,
	type: Gadget_Type,
	pattern: cstring,
	is_regex: bool,
	requests: Gadget_Requests,
	state: ^Command_Output,
) -> Command_Status {
	if pattern == nil {
		return .Error
	}
	search := rz_core_gadget_search_context_new(core, type, pattern, is_regex, requests, {}, state)
	status := rz_core_gadget_search(core, search)
	rz_core_gadget_search_context_free(search)
	return status
}

// Shows the found gadgets which the pattern selects.
@(private = "file")
show_details :: proc "contextless" (
	core: ^Core,
	type: Gadget_Type,
	pattern: cstring,
	requests: Gadget_Requests,
	details: Gadget_Details,
	state: ^Command_Output,
) -> Command_Status {
	if pattern == nil {
		return .Error
	}
	search := rz_core_gadget_search_context_new(core, type, pattern, false, requests, details, state)
	status := rz_core_gadget_info(core, search)
	rz_core_gadget_search_context_free(search)
	return status
}

@(private = "file")
search_constraints :: proc "contextless" (
	core: ^Core,
	type: Gadget_Type,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	constraints := rz_core_gadget_constraint_map_parse(core, argc, argv)
	if constraints == nil {
		return .Error
	}
	if constraints.v.len == 0 {
		util.rz_pvector_free(constraints)
		return .Invalid
	}
	search := rz_core_gadget_search_context_new(core, type, nil, false, {.Print, .Analyze}, {}, state)
	if search == nil {
		util.rz_pvector_free(constraints)
		return .Error
	}
	search.constraints = constraints
	status := rz_core_gadget_search(core, search)
	rz_core_gadget_search_context_free(search)
	return status
}

@(export)
rz_cmd_search_rop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_text(core, .Rop, pattern_of(argc, argv), true, {.Print}, state)
}

@(export)
rz_cmd_search_cop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_text(core, .Cop, pattern_of(argc, argv), true, {.Print}, state)
}

@(export)
rz_cmd_search_jop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_text(core, .Jop, pattern_of(argc, argv), true, {.Print}, state)
}

@(export)
rz_cmd_detail_rop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_text(core, .Rop, pattern_of(argc, argv), false, {.Print_Detail, .Analyze}, state)
}

@(export)
rz_cmd_detail_cop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_text(core, .Cop, pattern_of(argc, argv), false, {.Print_Detail, .Analyze}, state)
}

@(export)
rz_cmd_detail_jop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_text(core, .Jop, pattern_of(argc, argv), false, {.Print_Detail, .Analyze}, state)
}

@(export)
rz_cmd_query_rop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_constraints(core, .Rop, argc, argv, state)
}

@(export)
rz_cmd_query_cop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_constraints(core, .Cop, argc, argv, state)
}

@(export)
rz_cmd_query_jop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_constraints(core, .Jop, argc, argv, state)
}

@(export)
rz_cmd_info_rop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Rop, pattern_of(argc, argv), {.Print}, {}, state)
}

@(export)
rz_cmd_info_cop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Cop, pattern_of(argc, argv), {.Print}, {}, state)
}

@(export)
rz_cmd_info_jop_gadget_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Jop, pattern_of(argc, argv), {.Print}, {}, state)
}

@(export)
rz_cmd_rop_search_stack_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Rop, argv[1], {.Print_Detail, .Analyze}, {.Stack}, state)
}

@(export)
rz_cmd_cop_search_stack_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Cop, argv[1], {.Print_Detail, .Analyze}, {.Stack}, state)
}

@(export)
rz_cmd_jop_search_stack_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Jop, argv[1], {.Print_Detail, .Analyze}, {.Stack}, state)
}

@(export)
rz_cmd_rop_gadget_search_size_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Rop, argv[1], {.Print_Detail, .Analyze}, {.Size}, state)
}

@(export)
rz_cmd_cop_gadget_search_size_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Cop, argv[1], {.Print_Detail, .Analyze}, {.Size}, state)
}

@(export)
rz_cmd_jop_gadget_search_size_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return show_details(core, .Jop, argv[1], {.Print_Detail, .Analyze}, {.Size}, state)
}

@(export)
rz_cmd_clear_rop_gadget_cache_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_analysis_set_gadget_cache(core.analysis, nil, c.uint(Gadget_Type.Rop))
	return .Ok
}

@(export)
rz_cmd_clear_cop_gadget_cache_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_analysis_set_gadget_cache(core.analysis, nil, c.uint(Gadget_Type.Cop))
	return .Ok
}

@(export)
rz_cmd_clear_jop_gadget_cache_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_analysis_set_gadget_cache(core.analysis, nil, c.uint(Gadget_Type.Jop))
	return .Ok
}
