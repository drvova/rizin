// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The core of the abstract interpretation. The abstraction of values belongs to
// the value domain, and everything that is needed from Rizin is requested
// through callbacks, so that this can run on any thread if the callbacks can.
//
// The interpreter runs until a fixpoint is reached, and only then collects
// information such as xrefs in a second pass, because the states do not yet
// represent all possible concrete states before.
package rz_inquiry

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_plugin_current :: proc(analysis: ^Analysis) -> ^Analysis_Plugin ---
	rz_analysis_il_context_resolve :: proc(analysis: ^Analysis) -> ^Analysis_IL_Context ---
	rz_analysis_il_context_free :: proc(il_context: ^Analysis_IL_Context) ---
	rz_il_var_name_hash :: proc(name: cstring) -> u64 ---
}

// Whether results are collected, instead of discovering states.
is_analyzing :: #force_inline proc "contextless" (run: ^Run_Context) -> bool {
	return run.result != nil
}

@(private = "file")
fill_variable_names :: proc "contextless" (instance: ^Instance) -> bool {
	bindings := instance.il_context.reg_bindings
	for register in bindings.regs[:bindings.regs_count] {
		hash := rz_il_var_name_hash(register.name)
		name := util.rz_str_dup(register.name)
		if !util.ht_up_insert(instance.variable_names, hash, rawptr(name)) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Hash collision of the register name %s. Hash = 0x%llx\n",
				register.name,
				hash,
			)
			util.free(rawptr(name))
			return false
		}
	}
	return true
}

// Returns nil if the current plugin of analysis does not support RzIL. The
// configuration is copied.
@(export)
rz_absint_instance_new :: proc "c" (analysis: ^Analysis, config: ^Config) -> ^Instance {
	if !util.precondition(
		analysis != nil &&
		config != nil &&
		config.value_domain != nil &&
		config.io_read != nil &&
		config.lift_block != nil,
	) {
		return nil
	}
	plugin := rz_analysis_plugin_current(analysis)
	if plugin == nil || plugin.arch == nil {
		return nil
	}
	if plugin.il_config == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Plugin %s does not support RzIL.\n", plugin.arch)
		return nil
	}
	instance := (^Instance)(util.calloc(1, size_of(Instance)))
	if instance == nil {
		return nil
	}
	instance.config = config^
	instance.arch_name = plugin.arch
	instance.il_context = rz_analysis_il_context_resolve(analysis)
	if instance.il_context == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to create analysis IL context.\n")
		util.free(instance)
		return nil
	}
	instance.variable_names = util.ht_up_new(nil, util.free)
	if instance.variable_names == nil || !fill_variable_names(instance) {
		rz_absint_instance_free(instance)
		return nil
	}
	return instance
}

@(export)
rz_absint_instance_free :: proc "c" (instance: ^Instance) {
	if instance == nil {
		return
	}
	util.ht_up_free(instance.variable_names)
	rz_analysis_il_context_free(instance.il_context)
	util.free(instance)
}

// Joins a newly discovered state with the known one at the same pc, and queues
// the block that starts there if this has changed something. is_fallthrough tells
// that the state comes from the end of the preceding block.
@(export)
rz_absint_run_push :: proc "c" (run: ^Run_Context, state: ^State, is_fallthrough: c.bool) {
	if !util.precondition(!is_analyzing(run)) {
		return
	}
	switch state.pc_state {
	case .Any:
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "Encountered state with unknown/top pc\n")
		}
		return
	case .Unreachable:
		util.warn_if_reached()
		return
	case .Const:
	}
	if .Eval_Block in run.instance.config.trace_options {
		util.rz_log(#procedure, #file, #line, .Info, nil, "  push successor state @ 0x%llx\n", state.pc)
	}
	block := rz_absint_block_at(run, state.pc)
	if block != nil {
		if join_states(run.instance, block.entry_state, state) {
			mark_uninterpreted(run, block)
		}
	} else {
		block = rz_absint_block_create(run.instance, &run.blocks, state)
		if block == nil {
			return
		}
		mark_uninterpreted(run, block)
	}
	if !is_fallthrough {
		block.non_fallthrough_in = true
	}
}

// Records that the control flow continues at the address after the block.
add_out_edge :: proc "contextless" (block: ^Block, target: u64) {
	if target == block_end(block) + 1 {
		block.is_fallthrough = true
	} else {
		add_jump_target(block, target)
	}
}

@(private = "file")
add_comment :: proc "contextless" (run: ^Run_Context, addr: u64, comment: cstring) {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	existing := (^u8)(util.ht_up_find(run.result.comments, addr, nil))
	if existing != nil {
		util.rz_strbuf_appendf(&text, "%s; ", existing)
	}
	util.rz_strbuf_append(&text, comment)
	value := util.rz_strbuf_drain_nofree(&text)
	if !util.ht_up_update(run.result.comments, addr, value) {
		util.free(value)
	}
}

// Describes the state at the start of an instruction, and whether it is the
// first or the last one of the block.
@(private = "file")
add_state_comment :: proc "contextless" (run: ^Run_Context, addr: u64, is_first, is_last: bool) {
	description: util.String_Buffer
	util.rz_strbuf_init(&description)
	rz_absint_state_as_str_short(run.instance, run.state, &description)
	add_comment(run, addr, cstring(util.rz_strbuf_get(&description)))
	util.rz_strbuf_fini(&description)
	if is_first {
		add_comment(run, addr, "<-")
	}
	if is_last {
		add_comment(run, addr, "->")
	}
}

// Evaluates the block on run.state, and pushes the state after it.
@(private = "file")
eval_block :: proc "contextless" (run: ^Run_Context, block: ^Block, il_block: ^IL_Block) -> Evaluation {
	run.block = block
	run.il_block_end = il_block.addr + u64(il_block.size)
	run.block_stores_return_address = false
	end := block_end(block)
	trace := .Eval_Block in run.instance.config.trace_options
	if trace {
		util.rz_log(#procedure, #file, #line, .Info, nil, "Evaluating absint block @ 0x%llx\n", block_start(block))
	}

	state := run.state
	packets := block_packets(il_block)
	for packet, i in packets {
		addr := state.pc
		if addr > end {
			// The start of another block has truncated this one.
			break
		}
		run.insn_addr = addr
		// The evaluation may overwrite the pc.
		next := addr + u64(packet.size)
		rz_absint_state_set_pc_const(state, next)
		if is_analyzing(run) && .Comments in run.dimensions {
			add_state_comment(run, addr, addr == il_block.addr, i == len(packets) - 1)
		}
		result := eval_effect(run, packet.effect, packet.size)
		if result != .Ok {
			if result != .Break {
				util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to evaluate op at 0x%llx\n", addr)
			}
			return result
		}
		if state.pc_state != .Const {
			break
		}
		if !is_analyzing(run) && state.pc != next {
			add_jump_target(block, state.pc)
			break
		}
	}

	if !is_analyzing(run) && state.pc_state != .Unreachable {
		is_fallthrough := state.pc_state == .Const && state.pc == end + 1
		if is_fallthrough {
			block.is_fallthrough = true
		}
		rz_absint_run_push(run, state, is_fallthrough)
	}
	if trace {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Finished evaluating absint block @ 0x%llx\n\n",
			block_start(block),
		)
	}
	return .Ok
}

// Interprets a block from its entry state. Returns false if the interpreter has
// to stop. Blocks that can't be evaluated are kept.
@(private = "file")
interpret_block :: proc "contextless" (run: ^Run_Context, block: ^Block) -> bool {
	config := &run.instance.config
	il_block: ^IL_Block
	start := block_start(block)
	switch config.lift_block(start, &il_block, config.user) {
	case .Break:
		return false
	case .Failed:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to lift block at 0x%llX\n", start)
		return true
	case .Ok:
	}
	run.state = rz_absint_state_clone(run.instance, block.entry_state)
	if run.state == nil {
		return true
	}
	if !is_analyzing(run) {
		rz_absint_block_resolve_bounds(run, block, il_block)
	}
	result := eval_block(run, block, il_block)
	rz_absint_state_free(run.instance, run.state)
	run.state = nil
	return result != .Break
}

@(export)
rz_absint_run_context_init :: proc "c" (run: ^Run_Context, instance: ^Instance) -> c.bool {
	if !util.precondition(run != nil && instance != nil) {
		return false
	}
	run.instance = instance
	run.state = nil
	run.result = nil
	run.workqueue = util.rz_list_new()
	if run.workqueue == nil {
		return false
	}
	util.rz_interval_tree_init(&run.blocks, nil)
	return true
}

@(export)
rz_absint_run_context_fini :: proc "c" (run: ^Run_Context) {
	if run == nil {
		return
	}
	util.rz_list_free(run.workqueue)
	free_blocks(run.instance, &run.blocks)
}

// Interprets blocks until no state is left that has not been explored. Returns
// false if the interpreter has to stop.
@(private = "file")
reach_fixpoint :: proc "contextless" (run: ^Run_Context) -> bool {
	for {
		block := (^Block)(util.rz_list_pop(run.workqueue))
		if block == nil {
			return true
		}
		block.uninterpreted = false
		if !interpret_block(run, block) {
			return false
		}
	}
}

// Evaluates all blocks once more to fill run.result. Returns false if the
// interpreter has to stop.
@(private = "file")
collect_results :: proc "contextless" (run: ^Run_Context) -> bool {
	iterator := first_interval(&run.blocks)
	for node := interval_node(&iterator); node != nil; node = interval_node(&iterator) {
		if !interpret_block(run, (^Block)(node.data)) {
			return false
		}
		util.rz_rbtree_iter_next(&iterator)
	}
	return true
}

@(private = "file")
trace_blocks :: proc "contextless" (run: ^Run_Context, has_analysis: bool) {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	print_blocks(&run.blocks, &text)
	util.rz_log(#procedure, #file, #line, .Info, nil, "%s", util.rz_strbuf_get(&text))
	util.rz_strbuf_fini(&text)
	if has_analysis {
		util.rz_log(#procedure, #file, #line, .Info, nil, "=============== analysis pass ===============\n\n")
	}
}

// Runs the interpreter from a single entry point until a fixpoint is reached.
// It does not follow calls, so the blocks are those of a function. The caller
// frees the result with rz_absint_result_free().
@(export)
rz_absint_run :: proc "c" (
	instance: ^Instance,
	entry_point: u64,
	dimensions: Result_Dimensions,
	output: ^^Result,
) -> Result_Code {
	if !util.precondition(instance != nil && output != nil) {
		return .Failed
	}
	run: Run_Context
	if !rz_absint_run_context_init(&run, instance) {
		return .Failed
	}
	defer rz_absint_run_context_fini(&run)

	entry_state := rz_absint_state_new(instance)
	if entry_state == nil {
		return .Failed
	}
	rz_absint_state_set_pc_const(entry_state, entry_point)
	rz_absint_run_push(&run, entry_state, false)
	rz_absint_state_free(instance, entry_state)
	if !reach_fixpoint(&run) {
		return .Break
	}

	result := (^Result)(util.calloc(1, size_of(Result)))
	if result == nil {
		return .Failed
	}
	result.entry = entry_point
	if .Eval_Block in instance.config.trace_options {
		trace_blocks(&run, dimensions != {})
	}
	if dimensions != {} {
		if .Xrefs in dimensions {
			util.rz_vector_init(&result.xrefs, size_of(Xref), nil, nil)
		}
		if .Comments in dimensions {
			result.comments = util.ht_up_new(nil, util.free)
			if result.comments == nil {
				rz_absint_result_free(instance, result)
				return .Failed
			}
		}
		run.result = result
		run.dimensions = dimensions
		if !collect_results(&run) {
			rz_absint_result_free(instance, result)
			return .Break
		}
	}
	result.blocks = run.blocks
	run.blocks = {}
	output^ = result
	return .Ok
}
