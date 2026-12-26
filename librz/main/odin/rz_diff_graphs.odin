// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: the graphs of two functions, with the differences of their basic blocks.
package rz_main

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import diff "rz:diff/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_print_disasm :: proc(state: ^core.Core, address: u64, data: [^]u8, length, line_count: c.int, output: rawptr, options: ^core.Disassembly_Options) -> c.int ---
}

// The colors of the edges of a block which only jumps, and of those of a condition.
@(private = "file")
JUMP_COLOR :: "#0037da"
@(private = "file")
TRUE_COLOR :: "#13a10e"
@(private = "file")
FALSE_COLOR :: "#c50f1f"

@(private = "file")
Pair :: struct {
	states:    [2]^core.Core,
	functions: [2]^arch.Analysis_Function,
	result:    ^arch.Analysis_Match_Result,
}

// All of these are off for the instructions of a block.
@(rodata, private = "file")
DISASSEMBLY_OPTIONS := [?]cstring {
	"scr.color",
	"scr.utf8",
	"asm.offset",
	"asm.lines",
	"asm.cmt.right",
	"asm.lines.fcn",
	"asm.bytes",
	"asm.comments",
}

@(private = "file")
hold_disassembly_options :: proc "contextless" (settings: ^config.Config) -> ^config.Hold {
	names := &DISASSEMBLY_OPTIONS
	hold := config.rz_config_hold_new2(
		settings,
		names[0],
		names[1],
		names[2],
		names[3],
		names[4],
		names[5],
		names[6],
		names[7],
		cstring(nil),
	)
	if hold != nil {
		for name in names {
			config.rz_config_set_i(settings, name, 0)
		}
	}
	return hold
}

// The instructions as text, or nil. Free the result with util.free().
@(private = "file")
disassemble :: proc "contextless" (state: ^core.Core, address: u64) -> [^]u8 {
	hold := hold_disassembly_options(state.config)
	if hold == nil {
		return nil
	}
	defer {
		config.rz_config_hold_restore(hold)
		config.rz_config_hold_free(hold)
	}

	cons.rz_cons_push(state.cons)
	defer {
		cons.rz_cons_pop(state.cons)
		cons.rz_cons_echo(state.cons, nil)
	}
	block := arch.rz_analysis_find_most_relevant_block_in(state.analysis, address)
	if block == nil {
		log_tool_error("Cannot find function at 0x%08llx\n", address)
		return nil
	}
	data := ([^]u8)(libc.malloc(c.size_t(block.size) + 1))
	if data == nil {
		log_tool_error("Cannot allocate buffer\n")
		return nil
	}
	defer util.free(data)
	io.rz_io_read_at_mapped(state.io, block.addr, data, c.size_t(block.size))
	options := core.Disassembly_Options {
		cbytes = 2,
	}
	rz_core_print_disasm(state, block.addr, data, c.int(block.size), 9999, nil, &options)
	cons.rz_cons_filter(state.cons)
	return ([^]u8)(util.rz_str_dup(core.text_or_empty(cstring(cons.rz_cons_get_buffer(state.cons)))))
}

// The name, or the address in buffer.
@(private = "file")
name_of :: proc "contextless" (function: ^arch.Analysis_Function, buffer: ^[32]u8) -> cstring {
	if function.name != nil {
		return function.name
	}
	libc.snprintf(&buffer[0], len(buffer), "0x%08llx", function.addr)
	return cstring(&buffer[0])
}

// The instructions of the first block of a match. If the second one is similar, this is a
// diff of both, unless they have the same text: a different address of a call can be hidden
// by the name of its target.
@(private = "file")
disassemble_match :: proc "contextless" (pair: ^Pair, match: ^arch.Analysis_Match_Pair) -> [^]u8 {
	text := disassemble(pair.states[0], (^arch.Analysis_Block)(match.pair_a).addr)
	if text == nil || match.similarity < arch.SIMILARITY_THRESHOLD {
		return text
	}
	other := disassemble(pair.states[1], (^arch.Analysis_Block)(match.pair_b).addr)
	defer util.free(other)
	if other == nil || cstring(text) == cstring(other) {
		return text
	}
	difference := diff.rz_diff_lines_new(cstring(text), cstring(other), nil)
	defer diff.rz_diff_free(difference)
	buffers: [2][32]u8
	merged := diff.rz_diff_unified_text(
		difference,
		name_of(pair.functions[0], &buffers[0]),
		name_of(pair.functions[1], &buffers[1]),
		false,
		false,
	)
	if merged == nil {
		return text
	}
	util.free(text)
	return merged
}

@(private = "file")
config_or :: proc "contextless" (state: ^core.Core, name, default: cstring) -> cstring {
	value := config.rz_config_get(state.config, name)
	return default if util.str_is_empty(value) else value
}

@(private = "file")
graph_font :: proc "contextless" (state: ^core.Core) -> cstring {
	return config_or(state, "graph.font", "Courier")
}

@(private = "file")
print_dot_header :: proc "contextless" (state: ^core.Core) {
	cons.rz_cons_printf(
		state.cons,
		"digraph code {\n" +
		"\tgraph [bgcolor=azure fontsize=8 fontname=\"%s\" %s];\n" +
		"\tnode [%s];\n" +
		"\tedge [%s];\n",
		graph_font(state),
		config_or(state, "graph.gv.spline", "splines=\"ortho\""),
		config_or(state, "graph.gv.node", "fillcolor=gray style=filled shape=box"),
		config_or(state, "graph.gv.edge", "arrowhead=\"normal\""),
	)
}

// Frees text. Returns false if it is nil.
@(private = "file")
print_dot_node :: proc "contextless" (pair: ^Pair, address: u64, color: cstring, text: [^]u8) -> bool {
	if text == nil {
		return false
	}
	state := pair.states[0]
	util.rz_str_replace_char(text, '"', '\'')
	label := util.rz_str_replace(text, "\n", "\\l", 1)
	defer util.free(label)
	cons.rz_cons_printf(
		state.cons,
		"\t\"0x%08llx\" [fillcolor=\"%s\",color=\"black\", fontname=\"%s\", label=\"%s\", URL=\"%s/0x%08llx\"]\n",
		address,
		color,
		graph_font(state),
		label,
		pair.functions[0].name,
		address,
	)
	return true
}

@(private = "file")
similarity_color :: proc "contextless" (similarity: f64) -> cstring {
	switch {
	case similarity >= 1:
		return "lightgray"
	case similarity >= arch.SIMILARITY_THRESHOLD:
		return "yellow"
	}
	return "red"
}

@(private = "file")
print_dot_nodes :: proc "contextless" (pair: ^Pair) {
	for node := pair.result.matches.head; node != nil; node = node.next {
		match := (^arch.Analysis_Match_Pair)(node.val)
		address := (^arch.Analysis_Block)(match.pair_a).addr
		if !print_dot_node(pair, address, similarity_color(match.similarity), disassemble_match(pair, match)) {
			break
		}
	}
	for node := pair.result.unmatch_a.head; node != nil; node = node.next {
		address := (^arch.Analysis_Block)(node.val).addr
		if !print_dot_node(pair, address, "white", disassemble(pair.states[0], address)) {
			break
		}
	}
}

// attribute is that of the color.
@(private = "file")
print_dot_edge :: proc "contextless" (
	state: ^core.Core,
	block: ^arch.Analysis_Block,
	from, to: u64,
	attribute, color: cstring,
) {
	cons.rz_cons_printf(
		state.cons,
		"\t\"0x%08llx\" -> \"0x%08llx\" [%s=\"%s\"];\n",
		from,
		to,
		attribute,
		color,
	)
	is_current := state.offset >= block.addr && state.offset < block.addr + block.size
	if is_current && config.rz_config_get_b(state.config, "graph.gv.current") {
		cons.rz_cons_printf(
			state.cons,
			"\t\"0x%08llx\" \t[fillcolor=gray style=filled shape=box];\n",
			block.addr,
		)
	}
}

@(private = "file")
print_dot_edges :: proc "contextless" (state: ^core.Core, function: ^arch.Analysis_Function) {
	for element in util.pointers(function.bbs) {
		block := (^arch.Analysis_Block)(element)
		has_false := block.fail != max(u64)
		if block.jump != max(u64) {
			print_dot_edge(
				state,
				block,
				block.addr,
				block.jump,
				"color",
				TRUE_COLOR if has_false else JUMP_COLOR,
			)
		}
		if has_false {
			print_dot_edge(state, block, block.addr, block.fail, "color", FALSE_COLOR)
		}
		if block.switch_op == nil {
			continue
		}
		if has_false {
			print_dot_edge(state, block, block.addr, block.fail, "color", FALSE_COLOR)
		}
		for node := block.switch_op.cases.head; node != nil; node = node.next {
			target := (^arch.Analysis_Case_Op)(node.val)
			print_dot_edge(state, block, target.addr, target.jump, "color2", FALSE_COLOR)
		}
	}
}

@(private = "file")
print_dot :: proc "contextless" (pair: ^Pair) {
	state := pair.states[0]
	print_dot_header(state)
	if pair.functions[0].bbs != nil {
		print_dot_nodes(pair)
		print_dot_edges(state, pair.functions[0])
	} else {
		cons.rz_cons_printf(state.cons, "\t\"0x%08llx\";\n", pair.functions[0].addr)
	}
	cons.rz_cons_printf(state.cons, "}\n")
}

@(private = "file")
print_function_json :: proc "contextless" (json: ^util.Pj, key: cstring, function: ^arch.Analysis_Function) {
	name := util.rz_str_escape_utf8_for_json(function.name, -1)
	defer util.free(name)
	util.pj_ko(json, key)
	util.pj_ks(json, "name", cstring(name) if name != nil else "(null)")
	util.pj_kn(json, "offset", function.addr)
	util.pj_ki(json, "ninstr", function.ninstr)
	util.pj_kn(json, "nargs", u64(arch.rz_analysis_arg_count(function)))
	util.pj_kn(json, "nlocals", u64(arch.rz_analysis_var_local_count(function)))
	util.pj_kn(json, "size", arch.rz_analysis_function_linear_size(function))
	util.pj_ki(json, "stack", function.maxstack)
	util.pj_ks(json, "type", arch.rz_analysis_fcntype_tostring(function.type))
	util.pj_end(json)
}

@(private = "file")
print_block_json :: proc "contextless" (json: ^util.Pj, key: cstring, block: ^arch.Analysis_Block) {
	if block == nil {
		util.pj_knull(json, key)
		return
	}
	util.pj_ko(json, key)
	defer util.pj_end(json)
	util.pj_kn(json, "address", block.addr)
	if block.jump != max(u64) {
		util.pj_kn(json, "jump", block.jump)
	}
	if block.fail != max(u64) {
		util.pj_kn(json, "fail", block.fail)
	}
	if block.switch_op == nil {
		return
	}
	util.pj_ka(json, "switch")
	for node := block.switch_op.cases.head; node != nil; node = node.next {
		target := (^arch.Analysis_Case_Op)(node.val)
		util.pj_o(json)
		util.pj_kn(json, "address", target.addr)
		util.pj_kn(json, "jump", target.jump)
		util.pj_end(json)
	}
	util.pj_end(json)
}

// Frees text. Returns false if it is nil. One of the blocks is nil if it has no match.
@(private = "file")
print_match_json :: proc "contextless" (
	json: ^util.Pj,
	source, match: ^arch.Analysis_Block,
	similarity: f64,
	text: [^]u8,
) -> bool {
	if text == nil {
		return false
	}
	defer util.free(text)
	util.pj_o(json)
	util.pj_ko(json, "pair")
	print_block_json(json, "source", source)
	print_block_json(json, "match", match)
	util.pj_end(json)
	util.pj_ko(json, "similarity")
	util.pj_ks(json, "type", similarity_name(similarity))
	util.pj_kd(json, "score", similarity)
	util.pj_end(json)
	util.pj_ks(json, "opcodes", cstring(text))
	util.pj_end(json)
	return true
}

@(private = "file")
print_json :: proc "contextless" (json: ^util.Pj, pair: ^Pair) {
	util.pj_o(json)
	print_function_json(json, "source", pair.functions[0])
	print_function_json(json, "match", pair.functions[1])
	util.pj_ka(json, "result")
	for node := pair.result.matches.head; node != nil; node = node.next {
		match := (^arch.Analysis_Match_Pair)(node.val)
		text := disassemble_match(pair, match)
		a, b := (^arch.Analysis_Block)(match.pair_a), (^arch.Analysis_Block)(match.pair_b)
		if !print_match_json(json, a, b, match.similarity, text) {
			break
		}
	}
	for node := pair.result.unmatch_a.head; node != nil; node = node.next {
		block := (^arch.Analysis_Block)(node.val)
		if !print_match_json(json, block, nil, 0, disassemble(pair.states[0], block.addr)) {
			break
		}
	}
	for node := pair.result.unmatch_b.head; node != nil; node = node.next {
		block := (^arch.Analysis_Block)(node.val)
		if !print_match_json(json, nil, block, 0, disassemble(pair.states[1], block.addr)) {
			break
		}
	}
	util.pj_end(json)
	util.pj_end(json)
}

@(private = "file")
find_best_match :: proc "contextless" (
	states: [2]^core.Core,
	function: ^arch.Analysis_Function,
	is_verbose: bool,
) -> ^arch.Analysis_Function {
	functions := util.rz_list_new()
	defer util.rz_list_free(functions)
	util.rz_list_append(functions, function)
	options := diff_match_options(states[0], states[1], is_verbose)
	result := arch.rz_analysis_match_functions(
		functions,
		arch.rz_analysis_function_list(states[1].analysis),
		&options,
	)
	defer arch.rz_analysis_match_result_free(result)
	if result == nil || result.matches.head == nil {
		return nil
	}
	return (^arch.Analysis_Function)((^arch.Analysis_Match_Pair)(result.matches.head.val).pair_b)
}

@(private = "file")
function_at :: proc "contextless" (state: ^core.Core, address: u64) -> ^arch.Analysis_Function {
	function := arch.rz_analysis_get_function_at(state.analysis, address)
	if function == nil {
		log_tool_error("rz-diff: cannot get function at 0x%llx\n", address)
	}
	return function
}

@(private = "file")
compare_blocks :: proc "c" (value, other, _: rawptr) -> c.int {
	return compare_match_addresses(
		(^arch.Analysis_Block)(value).addr,
		(^arch.Analysis_Block)(other).addr,
	)
}

@(private = "file")
compare_block_pairs :: proc "c" (value, other, user: rawptr) -> c.int {
	return compare_blocks(
		(^arch.Analysis_Match_Pair)(value).pair_a,
		(^arch.Analysis_Match_Pair)(other).pair_a,
		user,
	)
}

// Prints the graph of the function at the first address, as JSON or for graphviz. The best
// match is taken if the second address is max(u64).
diff_graphs :: proc "contextless" (options: ^Diff_Options, states: [2]^core.Core, addresses: [2]u64) {
	pair := Pair {
		states = states,
	}
	pair.functions[0] = function_at(states[0], addresses[0])
	if pair.functions[0] == nil {
		return
	}
	if addresses[1] == max(u64) {
		pair.functions[1] = find_best_match(states, pair.functions[0], options.is_verbose)
		if pair.functions[1] == nil {
			log_tool_error(
				"rz-diff: cannot find best matching function for function at 0x%llx\n",
				addresses[0],
			)
			return
		}
	} else {
		pair.functions[1] = function_at(states[1], addresses[1])
		if pair.functions[1] == nil {
			return
		}
	}

	match_options := diff_match_options(states[0], states[1], options.is_verbose)
	pair.result = arch.rz_analysis_match_basic_blocks(
		pair.functions[0],
		pair.functions[1],
		&match_options,
	)
	if pair.result == nil {
		log_tool_error(
			"rz-diff: cannot calculate matching basic blocks for function at 0x%llx\n",
			addresses[0],
		)
		return
	}
	defer arch.rz_analysis_match_result_free(pair.result)
	util.rz_list_sort(pair.result.matches, compare_block_pairs, nil)
	util.rz_list_sort(pair.result.unmatch_a, compare_blocks, nil)
	util.rz_list_sort(pair.result.unmatch_b, compare_blocks, nil)

	if options.mode == .JSON {
		json := util.pj_new()
		if json == nil {
			log_tool_error("rz-diff: cannot allocate json structure for function matching\n")
			return
		}
		defer util.pj_free(json)
		print_json(json, &pair)
		cons.rz_cons_printf(states[0].cons, "%s\n", util.pj_string(json))
	} else {
		print_dot(&pair)
	}
	cons.rz_cons_flush(states[0].cons)
}
