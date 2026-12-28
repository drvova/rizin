// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dt for traces of instructions, calls and the emulation, and for trace sessions.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// An address in the tree of the traced calls, which is shared by all its nodes there.
@(private)
Trace_Node :: struct {
	addr: u64,
	refs: c.int,
}

@(private = "file")
Call_Trace :: struct {
	core:         ^Core,
	from, to:     u64,
	// Also follows the calls out of the range
	is_shallow:   bool,
	current:      ^util.Tree_Node,
	// Where to continue without steps, max(u64) if there are none to skip
	skip_until:   u64,
	// Whether the instruction at PC was reached, but not looked at yet
	has_arrived:  bool,
}

@(private = "file")
is_in_range :: proc "contextless" (trace: ^Call_Trace, addr: u64) -> bool {
	return addr >= trace.from && addr < trace.to
}

@(private = "file")
add_traced_call :: proc "contextless" (trace: ^Call_Trace, addr: u64) {
	dbg := trace.core.dbg
	node := (^Trace_Node)(util.ht_up_find(dbg.tracenodes, addr, nil))
	if node == nil {
		node = (^Trace_Node)(util.calloc(1, size_of(Trace_Node)))
		if node == nil {
			return
		}
		node.addr = addr
		util.ht_up_insert(dbg.tracenodes, addr, node)
	}
	node.refs += 1
	trace.current = util.rz_tree_add_node(dbg.tree, trace.current, node)
}

// Handles a call from the address. A called function outside of the range is skipped.
@(private = "file")
trace_call :: proc "contextless" (trace: ^Call_Trace, addr, target, next: u64) {
	is_traced := is_in_range(trace, addr)
	if !is_traced && !trace.is_shallow {
		return
	}
	add_traced_call(trace, addr)
	if is_traced && !trace.is_shallow && !is_in_range(trace, target) {
		trace.skip_until = next
		trace.current = trace.current.parent
	}
}

@(private = "file")
trace_instruction :: proc "contextless" (trace: ^Call_Trace, addr: u64, op: ^arch.Analysis_Op) {
	dbg := trace.core.dbg
	switch c.int(op.type) {
	case arch.OP_TYPE_UCALL, arch.OP_TYPE_ICALL, arch.OP_TYPE_RCALL, arch.OP_TYPE_IRCALL:
		// Only the step into the function shows its address
		trace.has_arrived = bool(debug.rz_debug_step_advance(dbg, false))
		debug.rz_debug_reg_sync(dbg, c.int(regs.Register_Type.Gpr), 0)
		target := debug.rz_debug_reg_get(dbg, "PC")
		trace_call(trace, addr, target, addr + u64(op.size))
	case arch.OP_TYPE_CALL:
		trace_call(trace, addr, op.jump, op.addr + u64(op.size))
	case arch.OP_TYPE_RET:
		if trace.current != dbg.tree.root {
			trace.current = trace.current.parent
		}
	}
}

// Steps until the final address and adds the calls to the tree.
@(private = "file")
trace_until_address :: proc "contextless" (trace: ^Call_Trace, final_addr: u64) {
	core := trace.core
	dbg := core.dbg
	trace.skip_until = max(u64)
	trace.has_arrived = true
	// Only sets the root if there is none
	util.rz_tree_add_node(dbg.tree, nil, nil)
	trace.current = dbg.tree.root
	for count: c.int = 0; !has_stepping_ended(core); count += 1 {
		if trace.skip_until != max(u64) {
			if debug.rz_debug_continue_until(dbg, trace.skip_until) == 0 {
				break
			}
			// Otherwise something else has stopped the program, maybe at the call itself
			trace.has_arrived = debug.rz_debug_reg_get(dbg, "PC") == trace.skip_until
		}
		if count > 0 && debug.rz_debug_reg_get(dbg, "PC") == final_addr {
			// It was reached by the call itself, inside of the skipped function or after it
			break
		}
		if !trace.has_arrived && !debug.rz_debug_step_advance(dbg, false) {
			break
		}
		trace.has_arrived = false
		trace.skip_until = max(u64)
		if !debug.rz_debug_reg_sync(dbg, c.int(regs.Register_Type.Gpr), 0) {
			break
		}
		addr := debug.rz_debug_reg_get(dbg, "PC")
		if count > 0 && addr == final_addr {
			break
		}
		code: [32]u8
		op: arch.Analysis_Op
		io.rz_io_read_at_mapped(core.io, addr, &code[0], len(code))
		arch.rz_analysis_op_init(&op)
		arch.rz_analysis_op(core.analysis, &op, addr, &code[0], len(code), arch.OP_MASK_BASIC)
		libc.fprintf(libc.stderr, "%d %llx\r", count, addr)
		trace_instruction(trace, addr, &op)
		arch.rz_analysis_op_fini(&op)
	}
}

@(private = "file")
print_traced_call :: proc "c" (node: ^util.Tree_Node, visitor: ^util.Tree_Visitor) {
	traced := (^Trace_Node)(node.data)
	if traced == nil {
		return
	}
	core := (^Core)(visitor.data)
	for _ in 1 ..< node.depth {
		cons.rz_cons_strcat(core.cons, "  ")
	}
	name := rz_core_addr_get_flag_offset(core.flags, traced.addr)
	defer util.free(rawptr(name))
	cons.rz_cons_printf(core.cons, " 0x%08llx refs %d %s\n", traced.addr, traced.refs, text_or_empty(name))
}

// dtc
rz_cmd_debug_trace_calls_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	from := util.rz_num_math_ut64(core.num, argv[1]) if argc > 1 else 0
	to := util.rz_num_math_ut64(core.num, argv[2]) if argc > 2 else max(u64)
	final_addr := util.rz_num_math_ut64(core.num, argv[3]) if argc > 3 else max(u64)
	dbg := core.dbg
	if debug.rz_debug_is_dead(dbg) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: No process to debug.\n")
		return .Ok
	}
	previous := dbg.trace.enabled
	dbg.trace.enabled = 0
	defer dbg.trace.enabled = previous
	push_debug_stop(core)
	defer util.rz_interrupt_break_pop(core.intr)
	regs.rz_reg_arena_swap(dbg.reg, 1)

	breakpoint: ^debug.Breakpoint_Item
	if final_addr != max(u64) {
		use_hardware := config.rz_config_get_b(core.config, "dbg.hwbp")
		breakpoint = debug.rz_debug_bp_add(dbg, final_addr, 0, use_hardware, false, 0, nil, 0)
		if breakpoint == nil {
			message := cstring("core: Cannot set breakpoint at final address (%llx)\n")
			util.rz_log(#procedure, #file, #line, .Error, nil, message, final_addr)
		}
	}
	trace := Call_Trace {
		core       = core,
		from       = from,
		to         = to,
		is_shallow = bool(config.rz_config_get_b(core.config, "dbg.trace.inrange")),
	}
	trace_until_address(&trace, final_addr)
	if breakpoint != nil {
		debug.rz_bp_del(dbg.bp, final_addr)
	}

	// Clears the line with the progress
	libc.fprintf(libc.stderr, "\x1b[2K\r")
	libc.fflush(libc.stderr)
	visitor := util.Tree_Visitor {
		pre_visit = print_traced_call,
		data      = core,
	}
	util.rz_tree_dfs(dbg.tree, &visitor)
	return .Ok
}

// dt
rz_cmd_debug_trace_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	point := debug.rz_debug_trace_get(core.dbg, core.offset)
	if point == nil {
		message := cstring("Cannot find any debug trace at address %llx.\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, core.offset)
		return .Error
	}
	cons.rz_cons_printf(core.cons, "offset = 0x%llx\n", point.addr)
	cons.rz_cons_printf(core.cons, "opsize = %d\n", point.size)
	cons.rz_cons_printf(core.cons, "times = %d\n", point.times)
	cons.rz_cons_printf(core.cons, "count = %d\n", point.count)
	return .Ok
}

// dtl
rz_cmd_debug_traces_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_debug_trace_print(core.dbg, state, core.offset)
	return .Ok
}

// dtl=
rz_cmd_debug_traces_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_debug_traces_ascii(core.dbg, core.offset)
	return .Ok
}

// dt+
rz_cmd_debug_trace_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	count := int_argument_or(core, argc, argv, 1)
	op := rz_core_op_analysis(core, core.offset, arch.OP_MASK_HINT)
	if op == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot analyze opcode at 0x%08llx\n", core.offset)
		return .Error
	}
	defer arch.rz_analysis_op_free(op)
	point := debug.rz_debug_trace_add(core.dbg, core.offset, op.size)
	if point == nil {
		return .Error
	}
	point.count = count
	return .Ok
}

// dt++
rz_cmd_debug_trace_add_addrs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	for argument in argv[1:argc] {
		addr := util.rz_num_get(nil, argument)
		if debug.rz_debug_trace_add(core.dbg, addr, 1) == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot add trace at address %llx.\n", addr)
			return .Error
		}
	}
	return .Ok
}

// dt-
rz_cmd_debug_traces_reset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_tree_reset(core.dbg.tree)
	debug.rz_debug_trace_free(core.dbg.trace)
	debug.rz_debug_tracenodes_reset(core.dbg)
	core.dbg.trace = debug.rz_debug_trace_new()
	return .Ok
}

// dtt
rz_cmd_debug_trace_tag_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	debug.rz_debug_trace_tag(core.dbg, int_argument(core, argv[1]))
	return .Ok
}

// dte
rz_cmd_debug_trace_esil_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_init(core)
	index := int_argument(core, argv[1])
	arch.rz_analysis_esil_trace_show(arch.rz_analysis_get_esil(core.analysis), index, core.cons)
	return .Ok
}

// dtel
rz_cmd_debug_trace_esils_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_init(core)
	arch.rz_analysis_esil_trace_list(arch.rz_analysis_get_esil(core.analysis), core.cons)
	return .Ok
}

@(private = "file")
free_traced_instruction :: proc "c" (instruction: rawptr) {
	arch.rz_analysis_il_trace_instruction_free((^arch.IL_Trace_Instruction)(instruction))
}

// dte-*
rz_cmd_debug_traces_esil_delete_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_init(core)
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil != nil && esil.trace != nil {
		util.rz_pvector_free(esil.trace.instructions)
		esil.trace.instructions = util.rz_pvector_new(free_traced_instruction)
	}
	return .Ok
}

// dtei
rz_cmd_debug_traces_esil_i_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_esil_init(core)
	op := rz_core_analysis_op(core, core.offset, arch.OP_MASK_ESIL)
	if op == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot analyze opcode at 0x%08llx\n", core.offset)
		return .Error
	}
	defer arch.rz_analysis_op_free(op)
	esil := arch.rz_analysis_get_esil(core.analysis)
	arch.rz_analysis_esil_trace_op(esil, op.addr, cstring(util.rz_strbuf_get(&op.esil)))
	return .Ok
}

// dts+
rz_cmd_debug_start_trace_session_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if debug.rz_debug_is_dead(core.dbg) {
		message := cstring("Cannot start session outside of debug mode, run ood?\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return .Error
	}
	if core.dbg.session != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Session already started\n")
		return .Error
	}
	core.dbg.session = debug.rz_debug_session_new()
	debug.rz_debug_add_checkpoint(core.dbg)
	return .Ok
}

// Logs an error if there is no session.
@(private = "file")
has_session :: proc "contextless" (core: ^Core) -> bool {
	if core.dbg.session == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No session started\n")
		return false
	}
	return true
}

// dts-
rz_cmd_debug_stop_trace_session_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_session(core) {
		return .Error
	}
	debug.rz_debug_session_free(core.dbg.session)
	core.dbg.session = nil
	return .Ok
}

// dtst
rz_cmd_debug_save_trace_session_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_session(core) {
		return .Error
	}
	debug.rz_debug_session_save(core.dbg.session, argv[1])
	return .Ok
}

// dtsf
rz_cmd_debug_load_trace_session_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	debug.rz_debug_session_free(core.dbg.session)
	core.dbg.session = debug.rz_debug_session_new()
	debug.rz_debug_session_load(core.dbg, argv[1])
	return .Ok
}

// dtsm
rz_cmd_debug_list_trace_session_mmap_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if core.dbg.session != nil {
		debug.rz_debug_session_list_memory(core.dbg)
	}
	return .Ok
}
