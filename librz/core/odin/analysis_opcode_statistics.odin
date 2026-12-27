// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands afis and aflos: how often instructions occur in functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// By what the instructions are counted
@(private = "file")
Statistics_Key :: enum {
	Mnemonic,
	Family,
	Type,
}

@(private = "file")
statistics_key :: proc "contextless" (argc: c.int, argv: [^]cstring) -> Statistics_Key {
	if argc <= 1 {
		return .Mnemonic
	}
	return .Family if argv[1] == "family" else .Type
}

@(private = "file")
increment :: proc "contextless" (counts: ^util.HtSU, name: cstring) {
	found: c.bool
	if pair := util.ht_su_find_kv(counts, name, &found); pair != nil {
		pair.value += 1
	} else {
		util.ht_su_insert(counts, name, 1)
	}
}

@(private = "file")
count_op :: proc "contextless" (core: ^Core, counts: ^util.HtSU, addr: u64, key: Statistics_Key) {
	op := rz_core_analysis_op(core, addr, arch.OP_MASK_BASIC | arch.OP_MASK_HINT | arch.OP_MASK_DISASM)
	if op == nil {
		return
	}
	defer arch.rz_analysis_op_free(op)
	switch key {
	case .Family:
		// Invalid instructions have no family.
		family := arch.rz_analysis_op_family_to_string(c.int(op.family))
		increment(counts, family if family != nil else "unknown")
	case .Type:
		increment(counts, arch.rz_analysis_optype_to_string(c.int(op.type)))
	case .Mnemonic:
		text := ([^]u8)(op.mnemonic if op.mnemonic != nil else "invalid")
		length := 0
		for text[length] != 0 && text[length] != ' ' {
			length += 1
		}
		name := util.rz_str_ndup(text, length)
		increment(counts, name)
		util.free(rawptr(name))
	}
}

// Returns a table from the names to the numbers of the instructions, which the caller frees.
@(private = "file")
count_ops :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	key: Statistics_Key,
) -> ^util.HtSU {
	counts := util.ht_su_new(.Duplicate)
	if counts == nil {
		return nil
	}
	for item in vector_pointers(function.bbs) {
		block := (^arch.Analysis_Block)(item)
		for index in 0 ..< block.ninstr {
			addr := arch.rz_analysis_block_get_op_addr(block, c.size_t(index))
			count_op(core, counts, addr, key)
		}
	}
	return counts
}

@(private = "file")
compare_names :: proc "c" (a, b, user: rawptr) -> c.int {
	return util.strcmp(cstring(a), cstring(b))
}

@(private = "file")
add_name :: proc "c" (user: rawptr, name: cstring, count: u64) -> c.bool {
	util.rz_list_push((^util.List)(user), rawptr(name))
	return true
}

// Returns a list which borrows the names of the table.
@(private = "file")
sorted_names :: proc "contextless" (counts: ^util.HtSU) -> ^util.List {
	names := util.rz_list_newf(nil)
	util.ht_su_foreach(counts, add_name, names)
	util.rz_list_sort(names, compare_names, nil)
	return names
}

@(private = "file")
put_statistics :: proc "contextless" (
	pj: ^util.Pj,
	function: ^arch.Analysis_Function,
	counts: ^util.HtSU,
	names: ^util.List,
) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", function.name)
	util.pj_kn(pj, "addr", function.addr)
	util.pj_ko(pj, "stats")
	for node := first_node(names); node != nil; node = node.next {
		name := cstring(node.val)
		found: c.bool
		if count := util.ht_su_find(counts, name, &found); found {
			util.pj_kn(pj, name, count)
		}
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
add_name_columns :: proc "contextless" (table: ^util.Table, names: ^util.List) {
	for node := first_node(names); node != nil; node = node.next {
		util.rz_table_add_column(table, .Number, cstring(node.val))
	}
}

@(private = "file")
free_cell :: proc "c" (cell: rawptr) {
	util.free(cell)
}

@(private = "file")
add_row :: proc "contextless" (
	table: ^util.Table,
	function: ^arch.Analysis_Function,
	counts: ^util.HtSU,
	names: ^util.List,
	with_addr: bool,
) {
	cells := util.rz_pvector_new(free_cell)
	push_pointer(cells, rawptr(util.rz_str_dup(function.name)))
	if with_addr {
		push_pointer(cells, rawptr(util.rz_str_newf("0x%08llx", function.addr)))
	}
	for node := first_node(names); node != nil; node = node.next {
		count := u32(util.ht_su_find(counts, cstring(node.val), nil))
		push_pointer(cells, rawptr(util.rz_str_newf("%u", count)))
	}
	util.rz_table_add_row_vec(table, cells)
}

@(export)
rz_analysis_function_opcode_stat_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	counts := count_ops(core, function, statistics_key(argc, argv))
	if counts == nil {
		return .Error
	}
	defer util.ht_su_free(counts)
	names := sorted_names(counts)
	defer util.rz_list_free(names)
	#partial switch state.mode {
	case .Table:
		util.rz_table_add_column(state.d.t, .String, "name")
		add_name_columns(state.d.t, names)
		add_row(state.d.t, function, counts, names, false)
	case .Json:
		put_statistics(state.d.pj, function, counts, names)
	case:
		for node := first_node(names); node != nil; node = node.next {
			name := cstring(node.val)
			count := u32(util.ht_su_find(counts, name, nil))
			cons.rz_cons_printf(core.cons, "%4u %s\n", count, name)
		}
	}
	return .Ok
}

@(private = "file")
add_to_set :: proc "c" (user: rawptr, name: cstring, count: u64) -> c.bool {
	util.ht_su_insert((^util.HtSU)(user), name, 1)
	return true
}

@(private = "file")
free_counts :: proc "c" (counts: rawptr) {
	util.ht_su_free((^util.HtSU)(counts))
}

// The table has a column for each name which occurs in one of the functions. JSON only has the
// names which occur in the function itself.
@(export)
rz_analysis_function_all_opcode_stat_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if state.mode != .Table && state.mode != .Json {
		return .Error
	}
	key := statistics_key(argc, argv)
	functions := arch.rz_analysis_function_list(core.analysis)
	all_names := util.ht_su_new(.Duplicate)
	defer util.ht_su_free(all_names)
	// In the order of the functions
	statistics := util.rz_list_newf(free_counts)
	defer util.rz_list_free(statistics)
	if all_names == nil || statistics == nil {
		return .Error
	}
	for node := first_node(functions); node != nil; node = node.next {
		counts := count_ops(core, (^arch.Analysis_Function)(node.val), key)
		util.ht_su_foreach(counts, add_to_set, all_names)
		util.rz_list_append(statistics, counts)
	}
	names := sorted_names(all_names)
	defer util.rz_list_free(names)

	if state.mode == .Json {
		util.pj_a(state.d.pj)
	} else {
		util.rz_table_add_column(state.d.t, .String, "name")
		util.rz_table_add_column(state.d.t, .Number, "addr")
		add_name_columns(state.d.t, names)
	}
	node := first_node(functions)
	for entry := first_node(statistics); entry != nil; entry = entry.next {
		function := (^arch.Analysis_Function)(node.val)
		counts := (^util.HtSU)(entry.val)
		if state.mode == .Json {
			put_statistics(state.d.pj, function, counts, names)
		} else {
			add_row(state.d.t, function, counts, names, true)
		}
		node = node.next
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return .Ok
}
