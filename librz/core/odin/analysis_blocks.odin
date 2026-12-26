// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The basic blocks of functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg args: ..any) ---
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
}

@(export)
bb_cmpaddr :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	return compare_addresses((^arch.Analysis_Block)(a).addr, (^arch.Analysis_Block)(b).addr)
}

@(private = "file")
info_free :: proc "c" (data: rawptr) {
	debug.rz_debug_listinfo_free((^debug.Debug_List_Info)(data))
}

// Prints bars with the positions of all blocks.
@(export)
rz_core_analysis_bbs_asciiart :: proc "c" (core: ^Core, fcn: ^arch.Analysis_Function) {
	infos := util.rz_list_newf(info_free)
	if infos == nil {
		return
	}
	defer util.rz_list_free(infos)
	for item in util.pointers(fcn.bbs) {
		block := (^arch.Analysis_Block)(item)
		interval := util.Address_Interval{block.addr, block.size}
		info := debug.rz_debug_listinfo_new(nil, interval, interval, -1, nil)
		if info == nil {
			break
		}
		util.rz_list_append(infos, info)
	}
	table := rz_core_table(core)
	defer util.rz_table_free(table)
	rz_core_debug_listinfo_to_table(
		table,
		infos,
		core.offset,
		u64(core.blocksize),
		cons.rz_cons_get_size(core.cons, nil),
		config.rz_config_get_i(core.config, "scr.color") != 0,
	)
	text := util.rz_table_tostring(table)
	defer util.free(text)
	cons.rz_cons_printf(core.cons, "\n%s\n", text)
}

@(private = "file")
decode_block_op :: proc "contextless" (
	core: ^Core,
	block: ^arch.Analysis_Block,
	index: int,
) -> ^arch.Analysis_Op {
	addr := arch.rz_analysis_block_get_op_addr(block, c.size_t(index))
	return rz_core_op_analysis(core, addr, arch.OP_MASK_HINT) if addr != max(u64) else nil
}

@(private = "file")
ends_block :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	return bool(arch.rz_analysis_op_is_eob(op) || arch.rz_analysis_op_is_call(op))
}

// Returns the instruction which leaves the block. A delayed transfer controls the exit even
// though its slots follow it in memory.
@(private)
block_exit_op :: proc "contextless" (
	core: ^Core,
	block: ^arch.Analysis_Block,
) -> ^arch.Analysis_Op {
	last := int(block.ninstr) - 1
	op := decode_block_op(core, block, last)
	if op == nil || !arch.rz_analysis_get_options(core.analysis).delay || ends_block(op) {
		return op
	}
	if block.fail == max(u64) && block.jump == block.addr + block.size {
		return op
	}
	for i := last - 1; i >= 0; i -= 1 {
		previous := decode_block_op(core, block, i)
		if previous == nil {
			break
		}
		if int(previous.delay) == last - i {
			arch.rz_analysis_op_free(op)
			return previous
		}
		is_transfer := ends_block(previous)
		arch.rz_analysis_op_free(previous)
		if is_transfer {
			break
		}
	}
	return op
}

// Prints the addresses of the instructions which leave the function.
@(export)
rz_core_analysis_fcn_returns :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	state: ^Command_Output,
) {
	rz_cmd_state_output_array_start(state)
	for item in util.pointers(fcn.bbs) {
		block := (^arch.Analysis_Block)(item)
		if block.jump != max(u64) {
			continue
		}
		op := block_exit_op(core, block)
		if op == nil {
			continue
		}
		if state.mode == .Json {
			util.pj_n(state.d.pj, op.addr)
		} else {
			cons.rz_cons_printf(core.cons, "0x%08llx\n", op.addr)
		}
		arch.rz_analysis_op_free(op)
	}
	rz_cmd_state_output_array_end(state)
}

@(private = "file")
Block_Info :: struct {
	block:   ^arch.Analysis_Block,
	inputs:  c.int,
	outputs: c.int,
	// Of the instruction which contains the requested address, or max(u64)
	op_addr: u64,
}

@(private = "file")
cases_differ :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	return c.int((^arch.Analysis_Case_Op)(a).addr != (^arch.Analysis_Case_Op)(b).addr)
}

@(private = "file")
op_addr_in :: proc "contextless" (block: ^arch.Analysis_Block, addr: u64) -> u64 {
	if !block_contains(block, addr) {
		return max(u64)
	}
	for i in 0 ..< int(block.ninstr) {
		start := arch.rz_analysis_block_get_op_addr(block, c.size_t(i))
		end := arch.rz_analysis_block_get_op_addr(block, c.size_t(i + 1))
		if start <= addr && addr < end {
			return start
		}
	}
	return max(u64)
}

// The function can be nil.
@(private = "file")
block_info :: proc "contextless" (
	function: ^arch.Analysis_Function,
	block: ^arch.Analysis_Block,
	addr: u64,
) -> Block_Info {
	info := Block_Info {
		block   = block,
		outputs = c.int(block.jump != max(u64)) + c.int(block.fail != max(u64)),
		op_addr = op_addr_in(block, addr),
	}
	if function != nil {
		for item in util.pointers(function.bbs) {
			other := (^arch.Analysis_Block)(item)
			info.inputs += c.int(other.jump == block.addr) + c.int(other.fail == block.addr)
		}
	}
	if block.switch_op != nil {
		cases := util.rz_list_uniq(block.switch_op.cases, cases_differ, nil)
		info.outputs += c.int(list_length(cases))
		util.rz_list_free(cases)
	}
	return info
}

@(private = "file")
print_block_line :: proc "contextless" (core: ^Core, block: ^arch.Analysis_Block) {
	console := core.cons
	times, count: c.int
	if tracepoint := debug.rz_debug_trace_get(core.dbg, block.addr); tracepoint != nil {
		times, count = tracepoint.times, tracepoint.count
	}
	cons.rz_cons_printf(
		console,
		"0x%08llx 0x%08llx %02X:%04X %lld",
		block.addr,
		block.addr + block.size,
		times,
		count,
		block.size,
	)
	if block.jump != max(u64) {
		cons.rz_cons_printf(console, " j 0x%08llx", block.jump)
	}
	if block.fail != max(u64) {
		cons.rz_cons_printf(console, " f 0x%08llx", block.fail)
	}
	if block.switch_op != nil {
		cases := util.rz_list_uniq(block.switch_op.cases, cases_differ, nil)
		for node := cases.head if cases != nil else nil; node != nil; node = node.next {
			cons.rz_cons_printf(console, " s 0x%08llx", (^arch.Analysis_Case_Op)(node.val).addr)
		}
		util.rz_list_free(cases)
	}
	cons.rz_cons_newline(console)
}

@(private = "file")
add_switch_json :: proc "contextless" (pj: ^util.Pj, switch_op: ^arch.Analysis_Switch_Op) {
	util.pj_k(pj, "switch_op")
	util.pj_o(pj)
	util.pj_kn(pj, "addr", switch_op.addr)
	util.pj_kn(pj, "min_val", switch_op.min_val)
	util.pj_kn(pj, "def_val", switch_op.def_val)
	util.pj_kn(pj, "max_val", switch_op.max_val)
	util.pj_k(pj, "cases")
	util.pj_a(pj)
	cases := switch_op.cases
	for node := cases.head if cases != nil else nil; node != nil; node = node.next {
		case_op := (^arch.Analysis_Case_Op)(node.val)
		util.pj_o(pj)
		util.pj_kn(pj, "addr", case_op.addr)
		util.pj_kn(pj, "jump", case_op.jump)
		util.pj_kn(pj, "value", case_op.value)
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
add_block_json :: proc "contextless" (pj: ^util.Pj, info: ^Block_Info) {
	block := info.block
	util.pj_o(pj)
	if block.jump != max(u64) {
		util.pj_kn(pj, "jump", block.jump)
	}
	if block.fail != max(u64) {
		util.pj_kn(pj, "fail", block.fail)
	}
	if block.switch_op != nil {
		add_switch_json(pj, block.switch_op)
	}
	util.pj_kn(pj, "opaddr", info.op_addr)
	util.pj_kn(pj, "addr", block.addr)
	util.pj_ki(pj, "size", c.int(block.size))
	util.pj_ki(pj, "inputs", info.inputs)
	util.pj_ki(pj, "outputs", info.outputs)
	util.pj_ki(pj, "ninstr", block.ninstr)
	util.pj_kb(pj, "traced", block.traced)
	util.pj_end(pj)
}

@(private = "file")
print_block_details :: proc "contextless" (console: ^cons.Cons, info: ^Block_Info) {
	block := info.block
	if block.jump != max(u64) {
		cons.rz_cons_printf(console, "jump: 0x%08llx\n", block.jump)
	}
	if block.fail != max(u64) {
		cons.rz_cons_printf(console, "fail: 0x%08llx\n", block.fail)
	}
	cons.rz_cons_printf(console, "opaddr: 0x%08llx\n", info.op_addr)
	cons.rz_cons_printf(console, "addr: 0x%08llx\nsize: %lld\n", block.addr, block.size)
	cons.rz_cons_printf(console, "inputs: %d\noutputs: %d\n", info.inputs, info.outputs)
	cons.rz_cons_printf(
		console,
		"ninstr: %d\ntraced: %s\n",
		block.ninstr,
		util.rz_str_bool(c.int(block.traced)),
	)
}

@(private = "file")
print_block :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	block: ^arch.Analysis_Block,
	addr: u64,
	state: ^Command_Output,
) {
	info := block_info(function, block, addr)
	#partial switch state.mode {
	case .Standard:
		print_block_line(core, block)
	case .Json:
		add_block_json(state.d.pj, &info)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"xdxx",
			block.addr,
			block.size,
			block.jump,
			block.fail,
		)
	case .Quiet:
		cons.rz_cons_printf(core.cons, "0x%08llx\n", block.addr)
	case .Long:
		print_block_details(core.cons, &info)
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
set_block_columns :: proc "contextless" (state: ^Command_Output) {
	rz_cmd_state_output_set_columnsf(
		state,
		"xdxx",
		cstring("addr"),
		cstring("size"),
		cstring("jump"),
		cstring("fail"),
	)
}

@(export)
rz_core_analysis_bbs_info_print :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	state: ^Command_Output,
) {
	if !util.precondition(core != nil && fcn != nil && state != nil) {
		return
	}
	rz_cmd_state_output_array_start(state)
	set_block_columns(state)
	util.rz_pvector_sort(fcn.bbs, bb_cmpaddr, nil)
	for item in util.pointers(fcn.bbs) {
		block := (^arch.Analysis_Block)(item)
		print_block(core, fcn, block, block.addr, state)
	}
	rz_cmd_state_output_array_end(state)
}

@(export)
rz_core_analysis_bb_info_print :: proc "c" (
	core: ^Core,
	bb: ^arch.Analysis_Block,
	addr: u64,
	state: ^Command_Output,
) {
	if !util.precondition(core != nil && bb != nil && state != nil) {
		return
	}
	set_block_columns(state)
	print_block(core, (^arch.Analysis_Function)(list_first(bb.fcns)), bb, addr, state)
}

// Seeks to the start of the block which contains the address, if there is one.
@(export)
rz_core_analysis_bb_seek :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr)
	if block == nil {
		return false
	}
	rz_core_seek_and_save(core, block.addr, false)
	return true
}
