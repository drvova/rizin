// SPDX-FileCopyrightText: 2022 imbillow <billow.fun@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2023 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Graphs of the control flow within and between functions, and of a RzIL effect.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Returns the graph of the RzIL of the instruction at the address, or nil.
@(export)
rz_core_graph_il :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	old_offset := core.offset
	if addr != old_offset {
		rz_core_seek(core, addr, true)
	}
	defer if addr != old_offset {
		rz_core_seek(core, old_offset, true)
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	mask := c.uint(arch.OP_MASK_DISASM | arch.OP_MASK_IL)
	if arch.rz_analysis_op(core.analysis, &op, core.offset, loaded_block(core), u64(core.blocksize), mask) < 1 {
		return nil
	}
	if op.il_op == nil {
		log_failure("core: no RzIL for the instruction at 0x%llx\n", addr)
		return nil
	}
	return il.rz_il_op_effect_graph((^il.Effect)(op.il_op), op.mnemonic)
}

// A graph the nodes of which are found by address.
@(private = "file")
Flow_Graph :: struct {
	graph: ^util.Graph,
	// Address to the id of the node
	ids:   ^util.HtUU,
}

@(private = "file")
find_flow_node :: proc "contextless" (flow: Flow_Graph, addr: u64) -> ^util.Graph_Node {
	found: c.bool
	id := util.ht_uu_find(flow.ids, addr, &found)
	return util.rz_graph_find_node(flow.graph, id) if found else nil
}

// Takes over the data.
@(private = "file")
add_flow_node :: proc "contextless" (
	flow: Flow_Graph,
	addr: u64,
	data: ^util.Graph_Node_Info,
) -> (
	node: ^util.Graph_Node,
) {
	if data == nil {
		return nil
	}
	util.rz_graph_add_node(flow.graph, data, &node)
	if node != nil {
		util.ht_uu_insert(flow.ids, addr, util.rz_graph_node_get_id(node))
	}
	return node
}

@(private = "file")
add_function_node :: proc "contextless" (flow: Flow_Graph, function: ^arch.Analysis_Function) -> ^util.Graph_Node {
	if node := find_flow_node(flow, function.addr); node != nil {
		return node
	}
	flags: util.Graph_Node_Flags
	if arch.rz_analysis_function_is_malloc(function) {
		flags = {.Malloc}
	}
	return add_flow_node(flow, function.addr, util.rz_graph_create_node_info_icfg(function.addr, .ICFG, flags))
}

// Adds the calls of a function and of all functions which it calls.
@(private = "file")
add_calls :: proc "contextless" (flow: Flow_Graph, analysis: ^arch.Analysis, function: ^arch.Analysis_Function) {
	caller := add_function_node(flow, function)
	xrefs := arch.rz_analysis_function_get_xrefs_from(function)
	if xrefs == nil {
		return
	}
	defer util.rz_list_free(xrefs)
	node := xrefs.head
	for xref in next_list_value(&node, ^arch.Xref) {
		if xref.type != .Call {
			continue
		}
		called := arch.rz_analysis_get_function_at(analysis, xref.to)
		if called == nil {
			// A wrong reference or an entry of the global offset table
			continue
		}
		callee := add_function_node(flow, called)
		if util.rz_graph_has_edge(flow.graph, caller, callee) != .Ok {
			util.rz_graph_add_edge(flow.graph, caller, callee, nil)
			add_calls(flow, analysis, called)
		}
	}
}

// Returns the graph of the calls between all known functions, or nil if there are none.
@(export)
rz_core_graph_icfg :: proc "c" (core: ^Core) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	functions := arch.rz_analysis_function_list(core.analysis)
	if functions == nil || functions.length < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Cannot build iCFG without discovered functions. Did you run 'aac' and 'aap'?\n",
		)
		return nil
	}
	flow := Flow_Graph{new_info_graph(), util.ht_uu_new()}
	defer util.ht_uu_free(flow.ids)
	if flow.graph == nil || flow.ids == nil {
		util.rz_graph_free(flow.graph)
		return nil
	}
	node := functions.head
	for function in next_list_value(&node, ^arch.Analysis_Function) {
		add_calls(flow, core.analysis, function)
	}
	return flow.graph
}

@(private = "file")
is_call :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	// The mask removes the flags of indirect calls and those with a register
	switch op.type & arch.OP_TYPE_MASK {
	case arch.OP_TYPE_CALL, arch.OP_TYPE_UCALL, arch.OP_TYPE_CCALL, arch.OP_TYPE_UCCALL:
		return true
	}
	return false
}

// The control flow does not continue in the function.
@(private = "file")
is_leaf :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	switch op.type & arch.OP_TYPE_MASK {
	case arch.OP_TYPE_ILL, arch.OP_TYPE_RET, arch.OP_TYPE_UNK:
		return true
	}
	return false
}

@(private = "file")
add_instruction_node :: proc "contextless" (
	flow: Flow_Graph,
	op: ^arch.Analysis_Op,
	is_entry: bool,
) -> ^util.Graph_Node {
	flags: util.Graph_Node_Flags
	target := max(u64)
	if is_call(op) {
		flags += {.Call}
		target = op.jump
	}
	if op.type & arch.OP_TYPE_MASK == arch.OP_TYPE_RET {
		flags += {.Return}
	}
	if op.type & arch.OP_HINT_MASK == arch.OP_TYPE_COND {
		flags += {.Condition}
	}
	if is_entry {
		flags += {.Entry}
	}
	return add_flow_node(flow, op.addr, util.rz_graph_create_node_info_cfg(op.addr, target, .CFG, flags))
}

@(private = "file")
Control_Flow :: struct {
	using flow: Flow_Graph,
	core:       ^Core,
	entry:      u64,
	// Of u64, the addresses of instructions the successors of which are missing
	pending:    util.Vector,
}

@(private = "file")
Op_Status :: enum {
	Ok,
	Read_Failed,
	Invalid,
}

// The operation has to be released if the status is not .Read_Failed. The control flow must
// not be followed to an address without data, as it would not end in unmapped memory.
@(private = "file")
decode_at :: proc "contextless" (
	core: ^Core,
	op: ^arch.Analysis_Op,
	addr: u64,
	needs_data: bool,
) -> (
	size: c.int,
	status: Op_Status,
) {
	data: [64]u8
	read := io.rz_io_nread_at(core.io, addr, &data[0], len(data))
	if read < 0 || needs_data && read == 0 {
		return 0, .Read_Failed
	}
	size = arch.rz_analysis_op(core.analysis, op, addr, &data[0], len(data), arch.OP_MASK_DISASM)
	return size, .Ok if size > 0 else .Invalid
}

@(private = "file")
report_read_error :: proc "contextless" (cfg: ^Control_Flow, addr: u64) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Could not generate CFG at 0x%llx. rz_io_nread_at() failed at 0x%llx.\n",
		cfg.entry,
		addr,
	)
}

// Adds the edge from an instruction to one of its successors. The message is that for an
// invalid successor.
@(private = "file")
add_successor :: proc "contextless" (
	cfg: ^Control_Flow,
	addr: u64,
	from: ^arch.Analysis_Op,
	target: u64,
	message: cstring,
) -> bool {
	op: arch.Analysis_Op
	_, status := decode_at(cfg.core, &op, target, true)
	if status == .Read_Failed {
		report_read_error(cfg, addr)
		return false
	}
	defer arch.rz_analysis_op_fini(&op)
	if status == .Invalid {
		util.rz_log(#procedure, #file, #line, .Error, nil, message, cfg.entry, addr)
		return false
	}
	from_node := find_flow_node(cfg, from.addr)
	if from_node == nil && from.addr != op.addr {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"'from' node should have been added before. 0x%llx -> 0x%llx\n",
			from.addr,
			op.addr,
		)
		return false
	}
	to_node := find_flow_node(cfg, op.addr)
	if to_node == nil {
		to_node = add_instruction_node(cfg, &op, false)
		if to_node == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not add node at 0x%llx\n", op.addr)
			return false
		}
		if from.addr != op.addr {
			to := op.addr
			util.rz_vector_push(&cfg.pending, &to)
		}
	}
	util.rz_graph_add_edge(cfg.graph, to_node if from.addr == op.addr else from_node, to_node, nil)
	return true
}

@(private = "file")
add_successors :: proc "contextless" (cfg: ^Control_Flow, addr: u64) -> bool {
	INVALID_TARGET :: "Could not generate CFG at 0x%llx. The target of 0x%llx is not an instruction.\n"
	NO_NEXT :: "Could not generate CFG at 0x%llx. There is no instruction after 0x%llx.\n"

	op: arch.Analysis_Op
	size, status := decode_at(cfg.core, &op, addr, false)
	if status == .Read_Failed {
		report_read_error(cfg, addr)
		return false
	}
	defer arch.rz_analysis_op_fini(&op)
	if status == .Invalid || is_leaf(&op) {
		return true
	}
	if !is_call(&op) {
		if op.jump != max(u64) && !add_successor(cfg, addr, &op, op.jump, INVALID_TARGET) {
			return false
		}
		if op.fail != max(u64) && !add_successor(cfg, addr, &op, op.fail, INVALID_TARGET) {
			return false
		}
		// Such instructions have the next one as fail
		if op.type & arch.OP_TYPE_MASK == arch.OP_TYPE_JMP || op.fail != max(u64) {
			return true
		}
	}
	return add_successor(cfg, addr, &op, addr + u64(size), NO_NEXT)
}

// Returns the control flow graph of the instructions which are reached from the address
// without following calls, or nil.
@(export)
rz_core_graph_cfg :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil && core.io != nil) {
		return nil
	}
	cfg := Control_Flow {
		flow = {new_info_graph(), util.ht_uu_new()},
		core = core,
		entry = addr,
	}
	defer util.ht_uu_free(cfg.ids)
	if cfg.graph == nil || cfg.ids == nil {
		util.rz_graph_free(cfg.graph)
		return nil
	}
	util.rz_vector_init(&cfg.pending, size_of(u64), nil, nil)
	defer util.rz_vector_fini(&cfg.pending)

	op: arch.Analysis_Op
	if _, status := decode_at(core, &op, addr, false); status == .Read_Failed {
		report_read_error(&cfg, addr)
		util.rz_graph_free(cfg.graph)
		return nil
	}
	add_instruction_node(cfg, &op, true)
	arch.rz_analysis_op_fini(&op)
	next := addr
	for {
		if !add_successors(&cfg, next) {
			util.rz_graph_free(cfg.graph)
			return nil
		}
		if cfg.pending.len == 0 {
			return cfg.graph
		}
		util.rz_vector_pop(&cfg.pending, &next)
	}
}
