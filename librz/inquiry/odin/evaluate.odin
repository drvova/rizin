// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Abstract evaluation of RzIL. Values are only accessed through the value
// domain. This is the hot path of the interpreter.
package rz_inquiry

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_var_kind_name :: proc(kind: Variable_Kind) -> cstring ---
}

Evaluation :: enum {
	Ok,
	// Not evaluated, and reported.
	Error,
	// Not evaluated, so that the result is top. Only used inside of this file.
	Unknown,
	// The interpreter has to stop.
	Break,
}

// Runs of a repeat's body in a row while its condition stays true. Past them
// the condition is taken as unknown: a loop the code never leaves, such as one
// polling memory, which is not modelled, would run forever otherwise.
@(private = "file")
REPEAT_RUNS_MAX :: 0x1000

// The size of the program counter and of addresses in bits
@(private = "file")
ADDRESS_BITS :: 64

// The API of RzBuffer only supports st64 addresses, so bit 63 has to be unset.
@(private = "file")
ADDRESS_MASK :: 0x7fffffffffffffff

@(private = "file")
free_bits :: #force_inline proc "contextless" (bits: ^util.Bit_Vector) {
	if bits.large != nil {
		util.rz_bv_fini(bits)
	}
}

@(private = "file")
domain_of :: #force_inline proc "contextless" (run: ^Run_Context) -> ^Value_Domain {
	return run.instance.config.value_domain
}

// Reports a reference from the current instruction if its target is known.
@(private = "file")
report_xref :: proc "contextless" (run: ^Run_Context, packet_size: c.size_t, to: ^Value, type: Xref_Type) {
	if !is_analyzing(run) || .Xrefs not_in run.dimensions {
		return
	}
	bits := util.Bit_Vector {
		len = ADDRESS_BITS,
	}
	defer free_bits(&bits)
	// A value domain with sets of values could report several targets.
	if !domain_of(run).to_concrete_const(to, &bits) || bits.len > ADDRESS_BITS {
		return
	}
	target := util.rz_bv_to_ut64(&bits)
	from := run.insn_addr
	// The plugin of Hexagon has to add a jump to the end of every instruction
	// packet, because RzIL VM would add 4 to the pc, which is too little for a
	// packet of several instructions. That is no reference. RzArch is needed to
	// remove this.
	if type == .Code && target == from + u64(packet_size) && util.strcmp(run.instance.arch_name, "hexagon") == 0 {
		return
	}
	xref := Xref{from, target, type}
	util.rz_vector_push(&run.result.xrefs, &xref)
}

@(private = "file")
write_variable :: proc "contextless" (run: ^Run_Context, is_local: bool, hash: u64, source: ^Value) {
	variables := run.state.locals if is_local else run.state.globals
	value := (^Value)(util.ht_up_find(variables, hash, nil))
	if value == nil {
		if !is_local {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "New global variable created: 0x%llx\n", hash)
			return
		}
		value = domain_of(run).new_top()
		if value == nil {
			util.warn_if_reached()
			return
		}
		util.ht_up_insert(variables, hash, value)
	}
	domain_of(run).copy(value, source)
}

@(private = "file")
eval_variable :: #force_inline proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	variable := &pure.op.var
	variables: ^util.HtUP
	switch variable.kind {
	case .Global:
		variables = run.state.globals
	case .Local:
		variables = run.state.locals
	case .Local_Pure:
		variables = run.state.lets
	}
	value: ^Value
	if variables != nil {
		value = (^Value)(util.ht_up_find(variables, variable.hash, nil))
	}
	if value == nil {
		// Reading a variable before it is written is a bug of the lifter.
		util.warn_if_reached()
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"prototype: VAR failed to evaluate. The %s '%s' doesn't exist.\n",
			rz_il_var_kind_name(variable.kind),
			variable.name,
		)
		return .Error
	}
	domain_of(run).copy(output, value)
	return .Ok
}

// Evaluates an operand, which name describes in messages. An error makes the
// whole expression unknown.
@(private = "file")
eval_operand :: #force_inline proc "contextless" (
	run: ^Run_Context,
	pure: ^Pure,
	output: ^Value,
	name: cstring,
) -> Evaluation {
	result := eval_pure(run, pure, output)
	if result == .Error {
		util.rz_log(#procedure, #file, #line, .Error, nil, "eval_pure failed to evaluate %s\n", name)
		return .Unknown
	}
	return result
}

@(private = "file")
eval_let :: proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	domain := domain_of(run)
	lets := run.state.lets
	let := &pure.op.let
	eval_operand(run, let.value, output, "pure->op.let.exp") or_return

	// The table only has pointers to values, so bound stays valid if lets in
	// the body insert new names.
	bound := (^Value)(util.ht_up_find(lets, let.hash, nil))
	shadowed: ^Value
	value := domain.new_top()
	if value == nil {
		return .Unknown
	}
	if bound != nil {
		// An enclosing let has the same name. Its value must be visible again
		// after the body.
		shadowed = value
		domain.copy(shadowed, bound)
	} else {
		bound = value
		if !util.ht_up_insert(lets, let.hash, bound) {
			domain.free(bound)
			return .Unknown
		}
	}
	domain.copy(bound, output)

	result := eval_operand(run, let.body, output, "pure->op.let.body")

	if shadowed != nil {
		domain.copy(bound, shadowed)
		domain.free(shadowed)
	} else {
		// Every clone of the state would also clone values that are not used
		// anymore if they were kept.
		util.ht_up_delete(lets, let.hash)
		domain.free(bound)
	}
	return result
}

@(private = "file")
eval_ite :: proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	domain := domain_of(run)
	ite := &pure.op.ite
	eval_operand(run, ite.condition, output, "pure->op.ite.condition") or_return
	may_be_true := domain.may_be_bool(output, true)
	may_be_false := domain.may_be_bool(output, false)
	if may_be_false && !may_be_true {
		return eval_operand(run, ite.y, output, "pure->op.ite.y")
	}
	eval_operand(run, ite.x, output, "pure->op.ite.x") or_return
	if may_be_true && !may_be_false {
		return .Ok
	}
	other := domain.new_top()
	if other == nil {
		return .Unknown
	}
	defer domain.free(other)
	eval_operand(run, ite.y, other, "pure->op.ite.y") or_return
	domain.join(output, other)
	return .Ok
}

@(private = "file")
eval_binop :: proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	domain := domain_of(run)
	x, y := pure.op.binop.x, pure.op.binop.y
	if pure.code == .Append {
		// Appending high bits in place is faster than prepending low ones.
		x, y = pure.op.append.low, pure.op.append.high
	}
	eval_operand(run, x, output, "px") or_return
	// Some value domains could stop here if output is top, others would lose
	// precision.
	value := domain.new_top()
	if value == nil {
		return .Error
	}
	defer domain.free(value)
	eval_operand(run, y, value, "py") or_return
	domain.eval_binop(pure.code, output, value)
	return .Ok
}

@(private = "file")
eval_shift :: proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	domain := domain_of(run)
	shift := &pure.op.shift
	eval_operand(run, shift.x, output, "px") or_return
	distance := domain.new_top()
	if distance == nil {
		return .Error
	}
	defer domain.free(distance)
	eval_operand(run, shift.y, distance, "py") or_return
	fill_bit := domain.new_top()
	if fill_bit == nil {
		return .Error
	}
	defer domain.free(fill_bit)
	eval_operand(run, shift.fill_bit, fill_bit, "pfill_bit") or_return
	domain.eval_shift(pure.code == .Shiftr, output, distance, fill_bit)
	return .Ok
}

@(private = "file")
eval_cast :: proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	domain := domain_of(run)
	cast_ := &pure.op.cast_
	eval_operand(run, cast_.value, output, "pure->op.cast.val") or_return
	fill_bit := domain.new_top()
	if fill_bit == nil {
		return .Error
	}
	defer domain.free(fill_bit)
	eval_operand(run, cast_.fill, fill_bit, "pure->op.cast.fill") or_return
	domain.eval_cast(cast_.length, fill_bit, output)
	return .Ok
}

// Only loads from a single constant address. If the set of addresses is small,
// the results of all of them could be joined.
@(private = "file")
eval_load :: proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	domain := domain_of(run)
	// The members of load are also the first ones of loadw.
	memory := pure.op.load.memory
	n_bits := pure.op.loadw.n_bits if pure.code == .Loadw else 8
	eval_operand(run, pure.op.load.key, output, "key") or_return

	addr := util.Bit_Vector {
		len = ADDRESS_BITS,
	}
	defer free_bits(&addr)
	if !domain.to_concrete_const(output, &addr) {
		return .Unknown
	}
	if addr.len == ADDRESS_BITS {
		addr.small &= ADDRESS_MASK
	}
	report_xref(run, 0, output, .Mem_Read)

	data: util.Bit_Vector
	util.rz_bv_init(&data, n_bits)
	defer free_bits(&data)
	config := &run.instance.config
	request := Read_Request {
		memory     = c.size_t(memory),
		big_endian = run.instance.il_context.config.big_endian,
		addr       = &addr,
		data       = &data,
		n_bits     = c.size_t(n_bits),
	}
	switch config.io_read(&request, config.user) {
	case .Break:
		return .Break
	case .Ok:
		domain.set_const_bv(output, &data)
		when BUILD_DEBUG {
			digits := util.rz_bv_as_hex_string(&data, true)
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"prototype: READ @ mem:%d 0x%llx : %s\n",
				memory,
				util.rz_bv_to_ut64(&addr),
				digits,
			)
			util.free(rawptr(digits))
		}
		return .Ok
	case .Top:
	}
	return .Unknown
}

// Evaluates pure into output. Any result but .Ok, .Error and .Break is top.
@(private = "file")
eval_pure :: proc "contextless" (run: ^Run_Context, pure: ^Pure, output: ^Value) -> Evaluation {
	result: Evaluation
	#partial switch pure.code {
	case .Let:
		result = eval_let(run, pure, output)
	case .Ite:
		result = eval_ite(run, pure, output)
	case .B0, .B1:
		domain_of(run).set_const_bool(output, pure.code == .B1)
	case .Cast:
		result = eval_cast(run, pure, output)
	case .Bitv:
		domain_of(run).set_const_bv(output, pure.op.bitv.value)
	case .Append, .Logand, .And, .Logor, .Or, .Logxor, .Xor, .Add, .Sub, .Sle, .Ule, .Eq, .Mul, .Mod, .Div:
		result = eval_binop(run, pure, output)
	case .Lognot, .Inv, .Is_Zero, .Lsb, .Msb, .Neg:
		result = eval_operand(run, pure.op.unop.x, output, "pure->op.unop.x")
		if result == .Ok {
			domain_of(run).eval_unop(pure.code, output)
		}
	case .Shiftl, .Shiftr:
		result = eval_shift(run, pure, output)
	case .Load, .Loadw:
		result = eval_load(run, pure, output)
	case .Sdiv, .Smod, .Float ..= .Fexcept:
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Unhandled pure %d\n", c.int(pure.code))
		result = .Unknown
	case:
		return eval_variable(run, pure, output)
	}
	if result == .Unknown {
		domain_of(run).set_top(output)
		return .Ok
	}
	return result
}

// Decides whether the value, when stored, may be assumed to be a return address.
//
// A call is a jump that is preceded by a store (to a register or memory) of a
// value that may be a matching return address. The store and the jump must be in
// the same block and not have any in-edges or other jumps in between them. This
// function defines what "matching return address" means, and may be refined for
// other architectures. The idea of this identification of calls is from:
//
// Rev.ng: a unified binary analysis framework to recover CFGs and function
// boundaries (CC 2017), https://doi.org/10.1145/3033019.3033028
//
// The pc is an opaque bitvector in lifted code, so it is not known whether the
// value comes from the pc or matches the address by chance. A flag of the
// bitvector op could tell, and would also help with sparc. But this would not
// be a call in code that can't be relocated anymore, and it is questionable
// whether it should be:
//
//	0x42 mov lr, 0x4a
//	0x46 mov pc, r0
//	0x4a ...
@(private = "file")
is_return_address :: proc "contextless" (run: ^Run_Context, value: ^Value) -> bool {
	bits := util.Bit_Vector {
		len = ADDRESS_BITS,
	}
	defer free_bits(&bits)
	if !domain_of(run).to_concrete_const(value, &bits) {
		return false
	}
	addr := util.rz_bv_to_ut64(&bits)
	if addr == run.il_block_end {
		return true
	}
	// Sparc stores the pc of the call into o7, and returns to o7 + 8.
	return addr == run.state.pc - 4 && util.rz_str_startswith(run.instance.arch_name, "sparc")
}

// Sets every variable that the effect may write to top. Returns false if it has
// a store, whose memory would have to be set to top as well. That is not done as
// long as memory is not modelled.
@(private = "file")
set_written_variables_to_top :: proc "contextless" (run: ^Run_Context, effect: ^Effect) -> bool {
	if effect == nil {
		return true
	}
	#partial switch effect.code {
	case .Set:
		top := domain_of(run).new_top()
		if top == nil {
			break
		}
		write_variable(run, effect.op.set.is_local, effect.op.set.hash, top)
		domain_of(run).free(top)
	case .Seq:
		x := set_written_variables_to_top(run, effect.op.seq.x)
		y := set_written_variables_to_top(run, effect.op.seq.y)
		return x && y
	case .Branch:
		x := set_written_variables_to_top(run, effect.op.branch.true_effect)
		y := set_written_variables_to_top(run, effect.op.branch.false_effect)
		return x && y
	case .Repeat:
		return set_written_variables_to_top(run, effect.op.repeat.data_effect)
	case .Blk:
		x := set_written_variables_to_top(run, effect.op.blk.data_effect)
		y := set_written_variables_to_top(run, effect.op.blk.control_effect)
		return x && y
	case .Store, .Storew:
		// https://github.com/rizinorg/rizin/issues/6749
		return false
	}
	return true
}

// Evaluates an operand of an effect. The caller frees the value, which is nil if
// the evaluation fails.
@(private = "file")
eval_effect_operand :: #force_inline proc "contextless" (
	run: ^Run_Context,
	pure: ^Pure,
	name: cstring,
) -> (
	value: ^Value,
	result: Evaluation,
) {
	value = domain_of(run).new_top()
	if value == nil {
		return nil, .Error
	}
	result = eval_pure(run, pure, value)
	if result != .Ok {
		if result != .Break {
			util.rz_log(#procedure, #file, #line, .Error, nil, "eval_effect failed to evaluate %s\n", name)
		}
		domain_of(run).free(value)
		value = nil
	}
	return
}

@(private = "file")
eval_sub_effect :: #force_inline proc "contextless" (
	run: ^Run_Context,
	effect: ^Effect,
	packet_size: c.size_t,
	name: cstring,
) -> Evaluation {
	result := eval_effect(run, effect, packet_size)
	if result != .Ok && result != .Break {
		util.rz_log(#procedure, #file, #line, .Error, nil, "eval_effect failed to evaluate %s\n", name)
	}
	return result
}

@(private = "file")
eval_set :: proc "contextless" (run: ^Run_Context, effect: ^Effect) -> Evaluation {
	set := &effect.op.set
	value := eval_effect_operand(run, set.x, "effect->op.set.x") or_return
	defer domain_of(run).free(value)
	write_variable(run, set.is_local, set.hash, value)
	if set.is_local || !is_return_address(run, value) {
		return .Ok
	}
	// This only works across a single block. Consider an indirect call in ARMv4:
	//
	//	A> mov lr, pc
	//	B> mov pc, r0
	//	C> ...
	//
	// where both A and B are the starts of blocks. If A is discovered first, the
	// call is recognized, and C is not reached by fallthrough anymore once B is
	// discovered. If B is discovered first, the call is not recognized because A
	// and B are separate blocks already. So C may only be evaluated partially at
	// the fixpoint, which is accepted without a practical example. A could be
	// marked as storing the return address for the evaluation of B.
	run.block_stores_return_address = true
	if .Eval_Block in run.instance.config.trace_options {
		util.rz_log(#procedure, #file, #line, .Info, nil, "  set: value indicates ret addr write\n")
	}
	return .Ok
}

@(private = "file")
eval_jump :: proc "contextless" (run: ^Run_Context, effect: ^Effect, packet_size: c.size_t) -> Evaluation {
	domain := domain_of(run)
	value := eval_effect_operand(run, effect.op.jmp.destination, "effect->op.jmp.dst") or_return
	defer domain.free(value)
	destination := util.Bit_Vector {
		len = ADDRESS_BITS,
	}
	defer free_bits(&destination)
	is_const := domain.to_concrete_const(value, &destination)
	is_call := run.block_stores_return_address
	when BUILD_DEBUG {
		if is_const {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"prototype: JMP - Set PC: 0x%llx -> 0x%llx\n",
				run.state.pc,
				util.rz_bv_to_ut64(&destination),
			)
		} else {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"PC is going to be set to an abstract value! Current PC = 0x%llx\n",
				run.state.pc,
			)
		}
	}
	if is_const {
		report_xref(run, packet_size, value, .Call if is_call else .Code)
	}

	if is_call {
		if .Eval_Block in run.instance.config.trace_options {
			util.rz_log(#procedure, #file, #line, .Info, nil, "  call detected\n")
		}
		// Assume that the callee returns, and that it changes all registers.
		// The ABI could tell which data is preserved.
		set_variables_to_top(domain, run.state.globals)
		return .Ok
	}
	if is_const {
		rz_absint_state_set_pc_const(run.state, util.rz_bv_to_ut64(&destination))
	} else {
		run.state.pc_state = .Any
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"prototype: set_abstr_pc() - Set PC: 0x%llx (%s)\n",
			run.state.pc,
			cstring("Constant") if is_const else cstring("Top"),
		)
	}
	return .Ok
}

// Evaluates both arms of a branch and continues with the state of the false one.
@(private = "file")
eval_both_arms :: proc "contextless" (run: ^Run_Context, effect: ^Effect, packet_size: c.size_t) -> Evaluation {
	branch := &effect.op.branch
	fallthrough_pc := run.state.pc
	false_state := run.state
	true_state := rz_absint_state_clone(run.instance, false_state)
	if true_state == nil {
		return .Error
	}
	defer rz_absint_state_free(run.instance, true_state)

	run.state = true_state
	result := eval_sub_effect(run, branch.true_effect, packet_size, "effect->op.branch.true_eff")
	run.state = false_state
	if result != .Ok {
		return result
	}
	eval_sub_effect(run, branch.false_effect, packet_size, "effect->op.branch.false_eff") or_return

	if true_state.pc_state == false_state.pc_state && true_state.pc == false_state.pc {
		join_states(run.instance, false_state, true_state)
	} else if !is_analyzing(run) {
		is_const := true_state.pc_state == .Const
		rz_absint_run_push(run, true_state, is_const && true_state.pc == fallthrough_pc)
		if is_const {
			add_out_edge(run.block, true_state.pc)
		}
	}
	return .Ok
}

@(private = "file")
eval_branch :: proc "contextless" (run: ^Run_Context, effect: ^Effect, packet_size: c.size_t) -> Evaluation {
	domain := domain_of(run)
	branch := &effect.op.branch
	condition := eval_effect_operand(run, branch.condition, "effect->op.branch.condition") or_return
	may_be_true := domain.may_be_bool(condition, true)
	may_be_false := domain.may_be_bool(condition, false)
	domain.free(condition)
	switch {
	case may_be_true && may_be_false:
		return eval_both_arms(run, effect, packet_size)
	case may_be_true:
		return eval_sub_effect(run, branch.true_effect, packet_size, "effect->op.branch.true_eff")
	case may_be_false:
		return eval_sub_effect(run, branch.false_effect, packet_size, "effect->op.branch.false_eff")
	}
	return .Ok
}

// Memory is not modelled, so only the reference and a return address matter.
// See https://github.com/rizinorg/rizin/issues/6749
@(private = "file")
eval_store :: proc "contextless" (run: ^Run_Context, effect: ^Effect, packet_size: c.size_t) -> Evaluation {
	store := &effect.op.store
	addr := eval_effect_operand(run, store.key, "key") or_return
	report_xref(run, packet_size, addr, .Mem_Write)
	domain_of(run).free(addr)

	value := eval_effect_operand(run, store.value, "pval") or_return
	defer domain_of(run).free(value)
	if is_return_address(run, value) {
		run.block_stores_return_address = true
		if .Eval_Block in run.instance.config.trace_options {
			util.rz_log(#procedure, #file, #line, .Info, nil, "  store/storew: value indicates ret addr write\n")
		}
	}
	return .Ok
}

@(private = "file")
eval_repeat :: proc "contextless" (run: ^Run_Context, effect: ^Effect, packet_size: c.size_t) -> Evaluation {
	domain := domain_of(run)
	repeat := &effect.op.repeat
	for runs := 0;; runs += 1 {
		condition := eval_effect_operand(run, repeat.condition, "effect->op.repeat.condition") or_return
		may_be_true := domain.may_be_bool(condition, true)
		may_be_false := domain.may_be_bool(condition, false)
		domain.free(condition)
		if !may_be_true {
			return .Ok
		}
		if may_be_false || runs == REPEAT_RUNS_MAX {
			// The body may run any number of times more. It has data effects
			// only, so setting what it writes to top covers them all.
			all := set_written_variables_to_top(run, repeat.data_effect)
			if is_analyzing(run) && !all {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Warn,
					nil,
					"The repeat at 0x%llx stores to memory, which is not set to top: memory is not modelled yet.\n",
					run.insn_addr,
				)
			}
			return .Ok
		}
		eval_sub_effect(run, repeat.data_effect, packet_size, "effect->op.repeat.data_eff") or_return
	}
}

// Evaluates an effect of the instruction packet at run.insn_addr on run.state,
// whose pc must be constant.
eval_effect :: proc "contextless" (run: ^Run_Context, effect: ^Effect, packet_size: c.size_t) -> Evaluation {
	if !util.precondition(run.state.pc_state == .Const) {
		return .Error
	}
	#partial switch effect.code {
	case .Seq:
		eval_sub_effect(run, effect.op.seq.x, packet_size, "effect->op.seq.x") or_return
		return eval_sub_effect(run, effect.op.seq.y, packet_size, "effect->op.seq.y")
	case .Set:
		return eval_set(run, effect)
	case .Jmp:
		return eval_jump(run, effect, packet_size)
	case .Branch:
		return eval_branch(run, effect, packet_size)
	case .Store, .Storew:
		return eval_store(run, effect, packet_size)
	case .Repeat:
		return eval_repeat(run, effect, packet_size)
	case .Goto, .Blk:
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Unhandled effect %d\n", c.int(effect.code))
	}
	return .Ok
}
