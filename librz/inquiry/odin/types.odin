// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The types of rz_absint.h, which are shared with C.
package rz_inquiry

import "core:c"
import il "rz:il/odin"
import rz_io "rz:io/odin"
import util "rz:util/odin"

// How an unknown value or address and an unreachable state are printed.
TOP: cstring : "⊤"
BOTTOM: cstring : "⊥"

// Mirrors RzAbsIntTraceOptions.
Trace_Option :: enum {
	// Log IL blocks as they are lifted.
	IL_Block,
	// Log coarse information about blocks as they are evaluated.
	Eval_Block,
	// Log how the bounds of blocks are resolved.
	Bounds,
}
Trace_Options :: distinct bit_set[Trace_Option;c.uint]

// Mirrors RzAbsIntVal. Its contents belong to the value domain.
Value :: struct {}

// Mirrors RzAbsIntValueDomain. The first value of an evaluation is both its
// input and its output.
Value_Domain :: struct {
	name:              cstring,
	new_top:           proc "c" () -> ^Value,
	free:              proc "c" (value: ^Value),
	is_top:            proc "c" (value: ^Value) -> c.bool,
	may_be_bool:       proc "c" (value: ^Value, bit: c.bool) -> c.bool,
	set_top:           proc "c" (value: ^Value),
	set_const_bool:    proc "c" (value: ^Value, bit: c.bool),
	set_const_bv:      proc "c" (value: ^Value, bits: ^util.Bit_Vector),
	// Returns true and fills bits, if it is not nil, for exactly one value.
	to_concrete_const: proc "c" (value: ^Value, bits: ^util.Bit_Vector) -> c.bool,
	copy:              proc "c" (destination, source: ^Value),
	// Sets a to the least upper bound. Returns whether that changed it.
	join:              proc "c" (a, b: ^Value) -> c.bool,
	as_string:         proc "c" (value: ^Value, output: ^util.String_Buffer) -> c.bool,
	eval_cast:         proc "c" (length: u32, fill, value: ^Value),
	eval_shift:        proc "c" (right: c.bool, x, y, fill_bit: ^Value),
	// For Pure_Code.Append, x is the low part.
	eval_binop:        proc "c" (code: il.Pure_Code, x, y: ^Value),
	eval_unop:         proc "c" (code: il.Pure_Code, value: ^Value),
}

// Mirrors RzAbsIntPCState.
Pc_State :: enum c.uint {
	Const,
	Unreachable,
	Any,
}

// Mirrors RzAbsIntState. The tables own their values of type ^Value, by the
// hash of the variable name.
State :: struct {
	// The instruction to execute next. Only valid for Pc_State.Const.
	pc:       u64,
	pc_state: Pc_State,
	globals:  ^util.HtUP,
	locals:   ^util.HtUP,
	lets:     ^util.HtUP,
}

// Mirrors RzAbsIntBlock.
Block :: struct {
	// Has this block as data. Its end is inclusive.
	node:               ^util.Interval_Node,
	// The join of all states that reach the start of the block. Its pc is the
	// start.
	entry_state:        ^State,
	// The u32 offsets of all instructions but the first from the start
	insn_offsets:       util.Vector,
	// insn_offsets and node.end are valid.
	bounds_resolved:    c.bool,
	// The block is in the workqueue.
	uninterpreted:      c.bool,
	// Another edge than a fallthrough reaches the block.
	non_fallthrough_in: c.bool,
	// The block has been merged with the preceding one for the analysis.
	added_to_analysis:  c.bool,
	is_fallthrough:     c.bool,
	// Of u64, without the fallthrough
	jump_targets:       util.Vector,
}

// Mirrors RzAbsIntIOReadRequest.
Read_Request :: struct {
	memory:     c.size_t,
	big_endian: c.bool,
	addr:       ^util.Bit_Vector,
	// Borrowed, to be filled.
	data:       ^util.Bit_Vector,
	n_bits:     c.size_t,
}

// Mirrors RzAbsIntIOReadResult.
Read_Result :: enum c.uint {
	Ok,
	// The contents are unknown.
	Top,
	// The interpreter has to stop.
	Break,
}

// Mirrors RzAbsIntLiftBlockResult.
Lift_Result :: enum c.uint {
	Ok,
	Failed,
	// The interpreter has to stop.
	Break,
}

// Mirrors RzAbsIntConfig.
Config :: struct {
	value_domain:  ^Value_Domain,
	trace_options: Trace_Options,
	user:          rawptr,
	io_read:       proc "c" (request: ^Read_Request, user: rawptr) -> Read_Result,
	lift_block:    proc "c" (addr: u64, block: ^^IL_Block, user: rawptr) -> Lift_Result,
}

// Mirrors RzAbsIntInstance.
Instance :: struct {
	config:         Config,
	il_context:     ^Analysis_IL_Context,
	// The owned names of all globals by their hash
	variable_names: ^util.HtUP,
	arch_name:      cstring,
}

// Mirrors RzAbsIntResultDimen.
Result_Dimension :: enum {
	Xrefs,
	// A description of the state for every address, for debugging
	Comments,
}
Result_Dimensions :: distinct bit_set[Result_Dimension;c.uint]

// Mirrors RzAbsIntRunContext.
Run_Context :: struct {
	instance:                    ^Instance,
	// Of ^Block. A fixpoint is reached when it is empty.
	workqueue:                   ^util.List,
	// Of ^Block by address
	blocks:                      util.Interval_Tree,
	dimensions:                  Result_Dimensions,
	// Set after the fixpoint, to collect results instead of states.
	result:                      ^Result,
	// The following belong to the block that is interpreted.
	block:                       ^Block,
	// The end of the IL block, which can be behind the last instruction of block.
	il_block_end:                u64,
	state:                       ^State,
	// The current instruction, as state.pc is that of the next one already.
	insn_addr:                   u64,
	// The block stores what is probably a return address, so that its jump is
	// a call.
	block_stores_return_address: c.bool,
}

// Mirrors RzAbsIntResult.
Result :: struct {
	entry:    u64,
	blocks:   util.Interval_Tree,
	// Of Xref
	xrefs:    util.Vector,
	// Owned strings by address, or nil
	comments: ^util.HtUP,
}

// Mirrors RzAbsIntResultCode.
Result_Code :: enum c.uint {
	Ok,
	Failed,
	Break,
}

// Mirrors RzAbsIntBuiltinValueDomain.
Builtin_Value_Domain :: enum c.uint {
	Const,
}

// Mirrors RzAbsIntDriverConfig.
Driver_Config :: struct {
	interrupt:               ^util.Interrupt,
	analysis:                ^Analysis,
	io:                      ^rz_io.Io,
	function_entry_points:   ^util.Integer_Set,
	dimensions:              Result_Dimensions,
	trace_options:           Trace_Options,
	n_threads:               c.size_t,
	// Can be nil, and can return nil. The caller frees the name.
	choose_function_name:    proc "c" (addr: u64, user: rawptr) -> cstring,
	choose_function_user:    rawptr,
}

// Mirrors RzILCacheInsnPkt.
Instruction_Packet :: struct {
	effect: ^il.Effect,
	size:   c.size_t,
}

// Mirrors RzILCacheBlock.
IL_Block :: struct {
	// Of ^Instruction_Packet
	packets: ^util.Pointer_Vector,
	size:    c.size_t,
	addr:    u64,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Value_Domain, to_concrete_const) == 64)
	#assert(offset_of(Value_Domain, eval_unop) == 120)
	#assert(size_of(Value_Domain) == 128)
	#assert(offset_of(State, globals) == 16)
	#assert(size_of(State) == 40)
	#assert(offset_of(Block, insn_offsets) == 16)
	#assert(offset_of(Block, bounds_resolved) == 72)
	#assert(offset_of(Block, is_fallthrough) == 76)
	#assert(offset_of(Block, jump_targets) == 80)
	#assert(size_of(Block) == 136)
	#assert(offset_of(Read_Request, addr) == 16)
	#assert(size_of(Read_Request) == 40)
	#assert(offset_of(Config, user) == 16)
	#assert(size_of(Config) == 40)
	#assert(offset_of(Instance, il_context) == 40)
	#assert(size_of(Instance) == 64)
	#assert(offset_of(Run_Context, blocks) == 16)
	#assert(offset_of(Run_Context, result) == 40)
	#assert(offset_of(Run_Context, state) == 64)
	#assert(size_of(Run_Context) == 88)
	#assert(offset_of(Result, xrefs) == 24)
	#assert(offset_of(Result, comments) == 80)
	#assert(size_of(Result) == 88)
	#assert(offset_of(Driver_Config, dimensions) == 32)
	#assert(offset_of(Driver_Config, n_threads) == 40)
	#assert(size_of(Driver_Config) == 64)
	#assert(size_of(Instruction_Packet) == 16)
	#assert(size_of(IL_Block) == 24)
}
