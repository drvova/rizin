// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ab: the basic blocks of all functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
compare_values :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_addresses((^u64)(a)^, (^u64)(b)^)
}

@(private = "file")
add_once :: proc "contextless" (addrs: ^util.Vector, addr: u64) {
	addr := addr
	if !util.rz_vector_contains(addrs, &addr) {
		util.rz_vector_push(addrs, &addr)
	}
}

// The addresses which refer to the instructions of the block. The caller finalizes the vector.
@(private = "file")
add_sources :: proc "contextless" (block: ^arch.Analysis_Block, sources: ^util.Vector) {
	for index in 0 ..< block.ninstr {
		addr := arch.rz_analysis_block_get_op_addr(block, c.size_t(index))
		xrefs := arch.rz_analysis_xrefs_get_to(block.analysis, addr)
		for node := first_node(xrefs); node != nil; node = node.next {
			add_once(sources, xref_of(node).from)
		}
		util.rz_list_free(xrefs)
	}
}

// The addresses which the block calls, sorted. An instruction without a known destination calls
// those which an analysis found before. Fails if the block is too large.
@(private = "file")
add_calls :: proc "contextless" (
	core: ^Core,
	block: ^arch.Analysis_Block,
	calls: ^util.Vector,
) -> bool {
	data := ([^]u8)(util.malloc(c.size_t(block.size)))
	if data == nil {
		return false
	}
	defer util.free(data)
	io.rz_io_read_at_mapped(core.io, block.addr, data, c.size_t(block.size))
	for offset := u64(0); offset < block.size; {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		addr, left := block.addr + offset, block.size - offset
		if arch.rz_analysis_op(block.analysis, &op, addr, data[offset:], left, arch.OP_MASK_HINT) < 1 {
			offset += 1
			continue
		}
		if op.jump != max(u64) && arch.rz_analysis_op_is_call(&op) {
			add_once(calls, op.jump)
		} else {
			xrefs := arch.rz_analysis_xrefs_get_from(block.analysis, op.addr)
			for node := first_node(xrefs); node != nil; node = node.next {
				if xref := xref_of(node); xref.type == .Call {
					add_once(calls, xref.to)
				}
			}
			util.rz_list_free(xrefs)
		}
		offset += u64(max(op.size, 1))
	}
	util.rz_vector_sort(calls, compare_values, false, nil)
	return true
}

@(export)
rz_analysis_basic_block_info_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
	if block == nil {
		log_failure("No basic block at 0x%llx\n", core.offset)
		return .Error
	}
	rz_core_analysis_bb_info_print(core, block, core.offset, state)
	return .Ok
}

// What the commands abl show of a block.
@(private = "file")
Block_Row :: struct {
	block:          ^arch.Analysis_Block,
	// Where the block continues, max(u64) if nowhere or in a function which it calls
	jump, fail:     u64,
	sources, calls: []u64,
}

@(private = "file")
put_addrs :: proc "contextless" (pj: ^util.Pj, key: cstring, addrs: []u64) {
	util.pj_ka(pj, key)
	for addr in addrs {
		util.pj_n(pj, addr)
	}
	util.pj_end(pj)
}

@(private = "file")
put_row :: proc "contextless" (pj: ^util.Pj, row: Block_Row) {
	block := row.block
	util.pj_o(pj)
	util.pj_kn(pj, "addr", block.addr)
	util.pj_kb(pj, "traced", block.traced)
	util.pj_kn(pj, "ninstr", u64(block.ninstr))
	util.pj_kn(pj, "size", block.size)
	if row.jump != max(u64) {
		util.pj_kn(pj, "jump", row.jump)
	}
	if row.fail != max(u64) {
		util.pj_kn(pj, "fail", row.fail)
	}
	put_addrs(pj, "xrefs", row.sources)
	put_addrs(pj, "calls", row.calls)
	util.pj_ka(pj, "fcns")
	for node := first_node(block.fcns); node != nil; node = node.next {
		util.pj_n(pj, (^arch.Analysis_Function)(node.val).addr)
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
append_addr :: proc "contextless" (buffer: ^util.String_Buffer, addr: u64) {
	util.rz_strbuf_appendf(buffer, " 0x%08llx", addr)
}

@(private = "file")
add_row_to_table :: proc "contextless" (table: ^util.Table, row: Block_Row) {
	jump, fail, functions, calls, sources: util.String_Buffer
	buffers := [?]^util.String_Buffer{&jump, &fail, &functions, &calls, &sources}
	for buffer in buffers {
		util.rz_strbuf_init(buffer)
	}
	if row.jump != max(u64) {
		util.rz_strbuf_appendf(&jump, "0x%08llx", row.jump)
	}
	if row.fail != max(u64) {
		util.rz_strbuf_appendf(&fail, "0x%08llx", row.fail)
	}
	for node := first_node(row.block.fcns); node != nil; node = node.next {
		append_addr(&functions, (^arch.Analysis_Function)(node.val).addr)
	}
	for addr in row.calls {
		append_addr(&calls, addr)
	}
	for addr in row.sources {
		append_addr(&sources, addr)
	}
	util.rz_table_add_rowf(
		table,
		"xnddsssss",
		row.block.addr,
		row.block.size,
		c.int(row.block.traced),
		row.block.ninstr,
		buffer_text(&jump),
		buffer_text(&fail),
		buffer_text(&functions),
		buffer_text(&calls),
		buffer_text(&sources),
	)
	for buffer in buffers {
		util.rz_strbuf_fini(buffer)
	}
}

@(private = "file")
print_row :: proc "contextless" (console: ^cons.Cons, row: Block_Row) {
	cons.rz_cons_printf(console, "0x%08llx", row.block.addr)
	if row.jump != max(u64) {
		cons.rz_cons_printf(console, " .j 0x%08llx", row.jump)
	}
	if row.fail != max(u64) {
		cons.rz_cons_printf(console, " .f 0x%08llx", row.fail)
	}
	for addr in row.sources {
		cons.rz_cons_printf(console, " 0x%08llx", addr)
	}
	cons.rz_cons_strcat(console, " .c")
	for addr in row.calls {
		cons.rz_cons_printf(console, " 0x%08llx", addr)
	}
	for node := first_node(row.block.fcns); node != nil; node = node.next {
		cons.rz_cons_printf(console, " .u 0x%llx", (^arch.Analysis_Function)(node.val).addr)
	}
	cons.rz_cons_printf(console, " .s %lld\n", i64(row.block.size))
}

@(private = "file")
show_block :: proc "contextless" (
	core: ^Core,
	block: ^arch.Analysis_Block,
	state: ^Command_Output,
) -> Command_Status {
	sources, calls: util.Vector
	util.rz_vector_init(&sources, size_of(u64), nil, nil)
	defer util.rz_vector_fini(&sources)
	util.rz_vector_init(&calls, size_of(u64), nil, nil)
	defer util.rz_vector_fini(&calls)
	add_sources(block, &sources)
	if !add_calls(core, block, &calls) {
		return .Error
	}
	jump, fail := block.jump, block.fail
	row := Block_Row {
		block   = block,
		jump    = max(u64) if util.rz_vector_contains(&calls, &jump) else jump,
		fail    = max(u64) if util.rz_vector_contains(&calls, &fail) else fail,
		sources = vector_elements(&sources, u64),
		calls   = vector_elements(&calls, u64),
	}
	#partial switch state.mode {
	case .Json:
		put_row(state.d.pj, row)
	case .Table:
		add_row_to_table(state.d.t, row)
	case .Quiet:
		cons.rz_cons_printf(core.cons, "0x%08llx\n", block.addr)
	case .Standard:
		print_row(core.cons, row)
	case:
		util.warn_if_reached()
		return .Wrong_Args
	}
	return .Ok
}

@(export)
rz_analysis_basic_block_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if state.mode == .Long {
		// The table has all details.
		rz_cmd_state_output_fini(state)
		if !rz_cmd_state_output_init(state, .Table, core) {
			return .Error
		}
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"xnddsssss",
		cstring("addr"),
		cstring("size"),
		cstring("traced"),
		cstring("ninstr"),
		cstring("jump"),
		cstring("fail"),
		cstring("fcns"),
		cstring("calls"),
		cstring("xrefs"),
	)
	status := Command_Status.Ok
	iterator := util.rz_rbtree_first(arch.rz_analysis_get_bb_tree(core.analysis)^)
	for iterator.length > 0 && status != .Error {
		node := iterator.path[iterator.length - 1]
		util.rz_rbtree_iter_next(&iterator)
		status = show_block(core, container_of(node, arch.Analysis_Block, "_rb"), state)
	}
	rz_cmd_state_output_array_end(state)
	return status
}

// Prints the blocks on the shortest path to an address.
@(export)
rz_analysis_basic_block_find_paths_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	destination := evaluate(core, argv[1])
	block := arch.rz_analysis_get_block_at(core.analysis, core.offset)
	if block == nil {
		log_failure("No basic block at 0x%llx\n", core.offset)
		return .Error
	}
	path := arch.rz_analysis_block_shortest_path(block, destination)
	if path == nil {
		return .Error
	}
	status := Command_Status.Ok
	rz_cmd_state_output_array_start(state)
	for node := first_node(path); node != nil; node = node.next {
		addr := (^arch.Analysis_Block)(node.val).addr
		#partial switch state.mode {
		case .Json:
			util.pj_n(state.d.pj, addr)
		case .Standard:
			cons.rz_cons_printf(core.cons, "0x%08llx\n", addr)
		case:
			util.warn_if_reached()
			status = .Wrong_Args
		}
	}
	rz_cmd_state_output_array_end(state)
	util.rz_list_free(path)
	return status
}
