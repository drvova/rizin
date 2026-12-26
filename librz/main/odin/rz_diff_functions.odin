// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: the functions of two files which match each other.
package rz_main

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_free :: proc(core: ^core.Core) ---
	rz_core_theme_load :: proc(core: ^core.Core, name: cstring) -> c.bool ---
	rz_core_analysis_function_add :: proc(core: ^core.Core, name: cstring, address: u64, recursively: c.bool) -> c.bool ---
}

@(private = "file")
report_progress :: proc "c" (left, matches: c.size_t, user: rawptr) -> c.bool {
	state := (^core.Core)(user)
	cons.rz_cons_clear_line(state.cons, libc.stderr)
	libc.fprintf(libc.stderr, "rz-diff: to check %zu | matches %zu\r", left, matches)
	return !util.rz_interrupt_is_breaked(state.intr)
}

@(private = "file")
check_interrupt :: proc "c" (_, _: c.size_t, user: rawptr) -> c.bool {
	return !util.rz_interrupt_is_breaked((^core.Core)(user).intr)
}

diff_match_options :: proc "contextless" (a, b: ^core.Core, is_verbose: bool) -> arch.Analysis_Match_Opt {
	return {
		analysis_a = a.analysis,
		analysis_b = b.analysis,
		callback = report_progress if is_verbose else check_interrupt,
		user = a,
	}
}

// Similarity is from 0 to 1.
similarity_name :: proc "contextless" (similarity: f64) -> cstring {
	switch {
	case similarity >= 1:
		return "COMPLETE"
	case similarity >= arch.SIMILARITY_THRESHOLD:
		return "PARTIAL"
	}
	return "UNLIKE"
}

// The order of the addresses of matches, in which 0 is equal to everything.
compare_match_addresses :: proc "contextless" (a, b: u64) -> c.int {
	return c.int(a > b) - c.int(a < b) if a != 0 && b != 0 else 0
}

@(private = "file")
compare_pairs :: proc "c" (value, other, _: rawptr) -> c.int {
	a := (^arch.Analysis_Function)((^arch.Analysis_Match_Pair)(value).pair_a)
	b := (^arch.Analysis_Function)((^arch.Analysis_Match_Pair)(other).pair_a)
	return compare_match_addresses(a.addr, b.addr)
}

// Where the matches go. Only one of the two is not nil.
@(private = "file")
Output :: struct {
	json:     ^util.Pj,
	table:    ^util.Table,
	// The table has no names.
	is_bare:  bool,
}

@(private = "file")
print_function_json :: proc "contextless" (json: ^util.Pj, key: cstring, function: ^arch.Analysis_Function) {
	if function == nil {
		util.pj_knull(json, key)
		return
	}
	util.pj_ko(json, key)
	util.pj_ks(json, "name", function.name)
	util.pj_kn(json, "addr", function.addr)
	util.pj_kn(json, "size", arch.rz_analysis_function_realsize(function))
	util.pj_end(json)
}

@(private = "file")
print_match_json :: proc "contextless" (json: ^util.Pj, a, b: ^arch.Analysis_Function, similarity: f64) {
	util.pj_o(json)
	util.pj_kd(json, "similarity", similarity)
	util.pj_ks(json, "type", similarity_name(similarity))
	print_function_json(json, "original", a)
	print_function_json(json, "modified", b)
	util.pj_end(json)
}

@(private = "file")
add_match_row :: proc "contextless" (output: ^Output, a, b: ^arch.Analysis_Function, similarity: f64) {
	Cells :: struct {
		name:          cstring,
		size, address: u64,
	}
	cells_of :: proc "contextless" (function: ^arch.Analysis_Function) -> Cells {
		if function == nil {
			return {"", 0, max(u64)}
		}
		return {function.name, arch.rz_analysis_function_realsize(function), function.addr}
	}
	cells_a, cells_b := cells_of(a), cells_of(b)

	score: [128]u8
	is_unlike := similarity > 0 && similarity < arch.SIMILARITY_THRESHOLD
	libc.snprintf(&score[0], len(score), "%.4f" if is_unlike else "%.6f", similarity)
	type := similarity_name(similarity)

	if output.is_bare {
		util.rz_table_add_rowf(
			output.table,
			"nXssXn",
			cells_a.size,
			cells_a.address,
			type,
			cstring(&score[0]),
			cells_b.address,
			cells_b.size,
		)
		return
	}
	util.rz_table_add_rowf(
		output.table,
		"snXssXns",
		cells_a.name,
		cells_a.size,
		cells_a.address,
		type,
		cstring(&score[0]),
		cells_b.address,
		cells_b.size,
		cells_b.name,
	)
}

// One of the functions is nil if it has no match. The type of the first one decides whether
// the match is shown.
@(private = "file")
add_match :: proc "contextless" (output: ^Output, a, b: ^arch.Analysis_Function, similarity: f64) {
	type := a.type if a != nil else b.type
	if type != arch.FCN_TYPE_FCN && type != arch.FCN_TYPE_SYM {
		return
	}
	if output.json != nil {
		print_match_json(output.json, a, b, similarity)
	} else {
		add_match_row(output, a, b, similarity)
	}
}

@(private = "file")
add_matches :: proc "contextless" (output: ^Output, result: ^arch.Analysis_Match_Result) {
	for node := result.matches.head; node != nil; node = node.next {
		pair := (^arch.Analysis_Match_Pair)(node.val)
		add_match(
			output,
			(^arch.Analysis_Function)(pair.pair_a),
			(^arch.Analysis_Function)(pair.pair_b),
			pair.similarity,
		)
	}
	for node := result.unmatch_a.head; node != nil; node = node.next {
		add_match(output, (^arch.Analysis_Function)(node.val), nil, 0)
	}
	for node := result.unmatch_b.head; node != nil; node = node.next {
		add_match(output, nil, (^arch.Analysis_Function)(node.val), 0)
	}
}

@(private = "file")
cell_color :: proc "c" (
	value, column: cstring,
	_: c.size_t,
	_: util.Table_Column_Type,
	user: rawptr,
) -> cstring {
	if column == nil || value == nil {
		return nil
	}
	palette := &(^cons.Context)(user).pal
	switch column {
	case "type":
		switch value {
		case "COMPLETE":
			return palette.diff_match
		case "PARTIAL":
			return palette.diff_unmatch
		}
		return palette.diff_unknown
	case "similarity":
		return palette.cjmp
	case "size0", "size1":
		return palette.num
	case "addr0", "addr1":
		return palette.offset
	}
	return palette.label
}

// The option is on for one of the files.
@(private = "file")
has_option :: proc "contextless" (a, b: ^core.Core, name: cstring) -> bool {
	return bool(config.rz_config_get_b(a.config, name) || config.rz_config_get_b(b.config, name))
}

@(private = "file")
new_table :: proc "contextless" (is_bare: bool) -> ^util.Table {
	table := util.rz_table_new()
	if table == nil {
		log_tool_error("rz-diff: cannot allocate table structure for function matching\n")
		return nil
	}
	if is_bare {
		util.rz_table_set_columnsf(
			table,
			"nXssXn",
			cstring("size0"),
			cstring("addr0"),
			cstring("type"),
			cstring("similarity"),
			cstring("addr1"),
			cstring("size1"),
		)
	} else {
		util.rz_table_set_columnsf(
			table,
			"snXssXns",
			cstring("name0"),
			cstring("size0"),
			cstring("addr0"),
			cstring("type"),
			cstring("similarity"),
			cstring("addr1"),
			cstring("size1"),
			cstring("name1"),
		)
	}
	return table
}

@(private = "file")
print_table :: proc "contextless" (a, b: ^core.Core, table: ^util.Table, is_quiet: bool) {
	if config.rz_config_get_i(a.config, "scr.color") > 0 || config.rz_config_get_i(b.config, "scr.color") > 0 {
		util.rz_table_set_color_selector(table, cell_color, a.cons.current)
	}
	if a.cons.use_utf8_curvy {
		util.rz_table_set_char_mode(table, .UTF8_Curvy)
	} else if a.cons.use_utf8 {
		util.rz_table_set_char_mode(table, .UTF8)
	}

	text: [^]u8
	if is_quiet {
		util.rz_table_align(table, 0, .Right)
		util.rz_table_show_header(table, false)
		text = util.rz_table_tosimplestring(table)
	} else {
		text = util.rz_table_tofancystring(table)
	}
	defer util.free(text)
	cons.rz_cons_printf(a.cons, "%s", text)
}

// The function at the address or flag, or all functions if it is nil. The functions are
// borrowed.
@(private = "file")
functions_to_match :: proc "contextless" (state: ^core.Core, address: cstring) -> ^util.List {
	if util.str_is_empty(address) {
		return util.rz_list_clone(arch.rz_analysis_function_list(state.analysis))
	}
	function := arch.rz_analysis_get_function_at(state.analysis, util.rz_num_get(state.num, address))
	if function == nil {
		log_tool_error("rz-diff: failed to find %s in file0.\n", address)
		return nil
	}
	functions := util.rz_list_new()
	util.rz_list_append(functions, function)
	return functions
}

// Prints all pairs of similar functions, and then those without a match.
@(private = "file")
match_functions :: proc "contextless" (options: ^Diff_Options, a, b: ^core.Core) {
	functions_a := functions_to_match(a, options.inputs[0])
	if functions_a == nil {
		return
	}
	defer util.rz_list_free(functions_a)
	if functions_a.length == 0 {
		log_tool_error("rz-diff: No functions found in file0.\n")
		return
	}
	functions_b := util.rz_list_clone(arch.rz_analysis_function_list(b.analysis))
	defer util.rz_list_free(functions_b)
	if functions_b.length == 0 {
		log_tool_error("rz-diff: No functions found in file1.\n")
		return
	}

	match_options := diff_match_options(a, b, options.is_verbose)
	result := arch.rz_analysis_match_functions(functions_a, functions_b, &match_options)
	if result == nil {
		log_tool_error("rz-diff: cannot perform matching functions search\n")
		return
	}
	defer arch.rz_analysis_match_result_free(result)
	util.rz_list_sort(result.matches, compare_pairs, nil)
	util.rz_list_sort(result.unmatch_a, arch.rz_analysis_get_column_sort(a.analysis), nil)
	util.rz_list_sort(result.unmatch_b, arch.rz_analysis_get_column_sort(b.analysis), nil)

	if options.mode == .JSON {
		output := Output {
			json = util.pj_new(),
		}
		if output.json == nil {
			log_tool_error("rz-diff: cannot allocate json structure for function matching\n")
			return
		}
		defer util.pj_free(output.json)
		util.pj_a(output.json)
		add_matches(&output, result)
		util.pj_end(output.json)
		cons.rz_cons_printf(a.cons, "%s\n", util.pj_string(output.json))
	} else {
		output := Output {
			is_bare = has_option(a, b, "diff.bare"),
		}
		output.table = new_table(output.is_bare)
		if output.table == nil {
			return
		}
		defer util.rz_table_free(output.table)
		add_matches(&output, result)
		print_table(a, b, output.table, options.mode == .Quiet)
	}
	cons.rz_cons_flush(a.cons)
}

// text is a number or the name of a flag.
@(private = "file")
address_of :: proc "contextless" (state: ^core.Core, text: cstring) -> (address: u64, ok: bool) {
	if util.rz_num_is_valid_input(nil, text) != 0 {
		return util.rz_num_get_input_value(nil, text), true
	}
	if item := flag.rz_flag_get(state.flags, text); item != nil {
		return item.offset, true
	}
	log_tool_error("rz-diff: error, cannot convert '%s' into an offset\n", text)
	return
}

@(private = "file")
add_functions :: proc "contextless" (options: ^Diff_Options, states: [2]^core.Core, addresses: [2]u64) -> bool {
	recursively := config.rz_config_get_i(states[0].config, "analysis.calls") != 0
	for state, i in states {
		if !rz_core_analysis_function_add(state, nil, addresses[i], c.bool(recursively)) {
			log_tool_error(
				"rz-diff: error, cannot find function at '%s' in '%s' \n",
				options.inputs[i],
				options.files[i],
			)
			return false
		}
	}
	return true
}

// Compares all functions or the graphs of two functions.
diff_functions :: proc "contextless" (options: ^Diff_Options) -> bool {
	states: [2]^core.Core
	defer for state in states {
		rz_core_free(state)
	}
	for path, i in options.files {
		states[i] = open_core(options, path) or_return
	}
	addresses: [2]u64
	if options.type == .Graphs {
		for state, i in states {
			addresses[i] = address_of(state, options.inputs[i]) or_return
		}
	}

	if options.type == .Functions || options.analyze_all {
		for state, i in states {
			analyze_core(options, state, options.files[i]) or_return
		}
	} else {
		add_functions(options, states, addresses) or_return
	}
	if options.is_verbose {
		libc.fprintf(libc.stderr, "rz-diff: start diffing.\n")
	}
	if options.type == .Graphs {
		diff_graphs(options, states, addresses)
		return true
	}
	if options.colors {
		rz_core_theme_load(states[0], options.theme if options.theme != nil else "default")
	}
	match_functions(options, states[0], states[1])
	return true
}
