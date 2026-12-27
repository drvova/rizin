// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only
// The commands aa: the analysis of the whole program.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import sign "rz:sign/odin"
import util "rz:util/odin"

@(export)
rz_analyze_simple_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_perform_auto_analysis(core, .Simple)
	return .Ok
}

@(export)
rz_analyze_everything_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_perform_auto_analysis(core, .Deep)
	return .Ok
}

@(export)
rz_analyze_everything_experimental_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_perform_auto_analysis(core, .Experimental)
	return .Ok
}

@(export)
rz_analyze_all_function_calls_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_calls(core, false)
	return .Ok
}

@(export)
rz_analyze_all_function_calls_to_imports_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_calls(core, true)
	return .Ok
}

@(export)
rz_analyze_all_data_references_to_code_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	list := arch.rz_analysis_xrefs_get_from(core.analysis, max(u64))
	for node := first_node(list); node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type == .Data && io.rz_io_is_valid_offset(core.io, xref.to, 0) {
			rz_core_analysis_fcn(core, xref.from, xref.to, c.int(arch.Xref_Type.Null), 1)
		}
	}
	util.rz_list_free(list)
	return .Ok
}

@(export)
rz_analyze_all_functions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	old := config.rz_config_get_b(core.config, "analysis.hasnext")
	config.rz_config_set_b(core.config, "analysis.hasnext", true)
	rz_core_cmd0(core, "afr @@c:isq")
	config.rz_config_set_b(core.config, "analysis.hasnext", old)
	return .Ok
}

@(export)
rz_analyze_all_functions_esil_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_cmd0(core, "aef @@F")
	return .Ok
}

@(export)
rz_analyze_all_consecutive_functions_in_section_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	offset := core.offset
	maps := rz_core_get_boundaries_select(core, "analysis.from", "analysis.to", "analysis.in")
	if maps == nil {
		log_failure(
			"Cannot get boundaries when analysis.in=%s.\n",
			config.rz_config_get(core.config, "analysis.in"),
		)
		return .Error
	}
	old := config.rz_config_get_b(core.config, "analysis.hasnext")
	for node := first_node(maps); node != nil; node = node.next {
		rz_core_seek(core, (^io.Map)(node.val).interval.addr, true)
		config.rz_config_set_b(core.config, "analysis.hasnext", true)
		rz_core_analysis_function_add(core, nil, core.offset, true)
		config.rz_config_set_b(core.config, "analysis.hasnext", old)
	}
	util.rz_list_free(maps)
	rz_core_seek(core, offset, true)
	return .Ok
}

@(export)
rz_analyze_recursively_all_function_types_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_analysis_types_propagation(core))
}

@(export)
rz_apply_signatures_from_sigdb_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	filter := argv[1] if argc == 2 else nil
	return status_of(rz_core_analysis_sigdb_apply(core, nil, filter))
}

// The keys are the columns of the table.
@(private = "file")
put_signatures :: proc "contextless" (core: ^Core, pj: ^util.Pj) {
	list := rz_core_analysis_sigdb_list(core, true)
	util.pj_a(pj)
	for node := first_node(list); node != nil; node = node.next {
		entry := (^sign.Signature_Entry)(node.val)
		util.pj_o(pj)
		util.pj_ks(pj, "bin", text_or_empty(entry.bin_name))
		util.pj_ks(pj, "arch", text_or_empty(entry.arch_name))
		util.pj_kn(pj, "bits", u64(entry.arch_bits))
		util.pj_ks(pj, "name", text_or_empty(entry.base_name))
		util.pj_kn(pj, "modules", u64(entry.n_modules))
		util.pj_ks(pj, "details", text_or_empty(entry.details))
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.rz_list_free(list)
}

@(export)
rz_list_signatures_in_sigdb_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	#partial switch state.mode {
	case .Table:
		rz_core_analysis_sigdb_print(core, state.d.t)
	case .Json:
		put_signatures(core, state.d.pj)
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

@(private = "file")
Analysis_Count :: struct {
	// The labels of the text are aligned.
	label, key: cstring,
	value:      i64,
}

// Prints how much the analysis found.
@(export)
rz_print_analysis_details_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	code_size := i64(rz_core_analysis_code_count(core))
	coverage := i64(rz_core_analysis_coverage_count(core))
	counts := [?]Analysis_Count {
		{"functions:  ", "fcns", i64(arch.rz_analysis_function_list_size(core.analysis))},
		{"xrefs:      ", "xrefs", i64(arch.rz_analysis_xrefs_count(core.analysis))},
		{"calls:      ", "calls", i64(rz_core_analysis_calls_count(core))},
		{"strings:    ", "strings", i64(flag.rz_flag_count(core.flags, "str.*"))},
		{"symbols:    ", "symbols", i64(flag.rz_flag_count(core.flags, "sym.*"))},
		{"imports:    ", "imports", i64(flag.rz_flag_count(core.flags, "sym.imp.*"))},
		{"signatures: ", "signatures", i64(flag.rz_flag_count(core.flags, "flirt.*"))},
		// The spelling is a part of the format.
		{"coverage:   ", "covrage", coverage},
		{"code size:  ", "codesz", code_size},
	}
	percentage := f64(coverage) * 100 / f64(code_size) if code_size > 0 else 0
	#partial switch state.mode {
	case .Standard:
		for count in counts {
			cons.rz_cons_printf(core.cons, "%s %lld\n", count.label, count.value)
		}
		cons.rz_cons_printf(core.cons, "percentage: %.2f%% (coverage on code size)\n", percentage)
	case .Json:
		util.pj_o(state.d.pj)
		for count in counts {
			util.pj_ki(state.d.pj, count.key, c.int(count.value))
		}
		util.pj_ki(state.d.pj, "percent", c.int(percentage))
		util.pj_end(state.d.pj)
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

@(export)
rz_analyze_all_unresolved_jumps_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_resolve_jumps(core)
	return .Ok
}

@(export)
rz_recover_all_golang_functions_strings_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !rz_core_analysis_recover_golang_functions(core) {
		log_failure("cannot recover golang functions.\n")
		return .Error
	}
	// The strings of Go are always UTF-8, see https://go.dev/blog/strings
	settings := core.config
	reloads := config.rz_config_get_b(settings, "str.search.reload")
	config.rz_config_set_b(settings, "str.search.reload", false)
	encoding := util.rz_str_dup(config.rz_config_get(settings, "str.encoding"))
	config.rz_config_set(settings, "str.encoding", "utf8")
	rz_core_analysis_resolve_golang_strings(core)
	config.rz_config_set(settings, "str.encoding", encoding)
	config.rz_config_set_b(settings, "str.search.reload", reloads)
	util.free(rawptr(encoding))
	return .Ok
}

@(export)
rz_analyze_all_objc_references_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_analysis_objc_refs(core, false))
}

@(export)
rz_analyze_all_objc_stubs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_objc_stubs(core)
	return .Ok
}

@(export)
rz_autoname_all_functions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_autoname_all_fcns(core)
	return .Ok
}

@(export)
rz_autoname_all_functions_noreturn_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_analysis_propagate_noreturn(core, max(u64))
	return .Ok
}

@(export)
rz_analyze_all_preludes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_search_preludes(core, true)
	return .Ok
}

@(export)
rz_analyze_xrefs_section_bytes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	size := c.size_t(evaluate_argument(core, argc, argv, 1, 0))
	return status_of(rz_core_analysis_refs(core, size))
}

@(private = "file")
collect_offset :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	return util.rz_vector_push((^util.Vector)(user), &item.offset) != nil
}

// Analyzes the functions at all flags whose name matches. The analysis adds and removes flags, so
// that their offsets are collected before.
@(private = "file")
analyze_functions_at_flags :: proc "contextless" (core: ^Core, pattern: cstring) {
	is_recursive := config.rz_config_get_b(core.config, "analysis.calls")
	offsets: util.Vector
	util.rz_vector_init(&offsets, size_of(u64), nil, nil)
	flag.rz_flag_foreach_glob(core.flags, pattern, collect_offset, &offsets)
	for offset in vector_elements(&offsets, u64) {
		rz_core_analysis_function_add(core, nil, offset, is_recursive)
	}
	util.rz_vector_fini(&offsets)
}

@(private = "file")
current_object :: proc "contextless" (core: ^Core) -> ^binary.Bin_Object {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		log_failure("Cannot get current bin object\n")
	}
	return object
}

@(export)
rz_analyze_symbols_entries_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	is_recursive := config.rz_config_get_b(core.config, "analysis.calls")
	object := current_object(core)
	if object == nil {
		return .Error
	}
	for item in vector_pointers(binary.rz_bin_object_get_symbols(object)) {
		addr := (^binary.Bin_Symbol)(item).vaddr
		rz_core_analysis_function_add(core, nil, addr, is_recursive)
	}
	analyze_functions_at_flags(core, "entry")
	return .Ok
}

@(export)
rz_analyze_symbols_entries_flags_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	analyze_functions_at_flags(core, "sym.")
	analyze_functions_at_flags(core, "entry")
	return .Ok
}

// Gives the global variables which a function uses a type. Without an argument for all functions.
@(export)
rz_analyze_function_linked_offsets_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	addr := evaluate_argument(core, argc, argv, 1, max(u64))
	if addr != max(u64) {
		function := arch.rz_analysis_get_function_at(core.analysis, addr)
		if function == nil {
			log_failure("Cannot find function '%s'\n", argv[1])
			return .Error
		}
		rz_core_global_vars_propagate_types(core, function)
		return .Ok
	}
	functions := arch.rz_analysis_function_list(core.analysis)
	if list_is_empty(functions) {
		log_failure("Couldn't find any functions\n")
		return .Error
	}
	for node := first_node(functions); node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		rz_core_global_vars_propagate_types(core, (^arch.Analysis_Function)(node.val))
	}
	return .Ok
}

@(export)
rz_analyze_value_to_maps_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_analysis_value_pointers(core, state.mode)
	return .Ok
}

@(export)
rz_analysis_devirtualize_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	object := current_object(core)
	if object == nil {
		return .Error
	}
	#partial switch object.lang {
	case .Cxx:
		rz_core_analysis_devirtualize_cxx_methods(core)
	case .Dlang:
		rz_core_analysis_devirtualize_dlang_methods(core)
	case .Objc, .Swift:
		rz_core_analysis_devirtualize_objc_methods(core)
	case .Rust:
		rz_core_analysis_devirtualize_rust_methods(core)
	case:
		log_failure(
			"Devirtualization is only supported for C++, D, Objective-C, and Rust binaries.\n",
		)
	}
	return .Ok
}
