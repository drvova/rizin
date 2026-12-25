// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Mirrors the types of rz_esil.h. test_arch_layout.c checks the C side.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RzAnalysisEsilWord.
Esil_Word :: struct {
	type: c.int,
	str:  cstring,
}

// Mirrors RzAnalysisEsilSource.
Esil_Source :: struct {
	id:      u32,
	claimed: u32,
	content: rawptr,
}

// Mirrors RzAnalysisEsil.
Esil :: struct {
	pcore:                        rawptr,
	panalysis:                    rawptr,
	stack_size:                   c.size_t,
	stack:                        [^]cstring,
	address:                      u64,
	addrmask:                     u64,
	stackptr:                     c.int,
	skip:                         u32,
	nowrite:                      c.int,
	repeat:                       c.int,
	parse_stop:                   c.int,
	parse_goto:                   c.int,
	parse_goto_recursion_counter: c.size_t,
	flags:                        u64,
	delay:                        c.int,
	jump_target:                  u64,
	jump_target_set:              c.int,
	trap:                         c.int,
	trap_code:                    u32,
	old:                          u64,
	cur:                          u64,
	lastsz:                       u8,
	ops:                          ^util.HtSP,
	current_opstr:                util.String_Buffer,
	sources:                      ^util.ID_Storage,
	interrupts:                   ^util.HtUP,
	stats:                        ^util.Sdb,
	trace:                        ^Esil_Trace,
	cb:                           Esil_Callbacks,
	cmd:                          proc "c" (^Esil, cstring, u64, u64) -> c.bool,
	user:                         rawptr,
	stack_fd:                     c.int,
	in_cmd_step:                  c.bool,
	esilinterstate:               ^Esil_Inter_State,
	config:                       ^Esil_Config,
}

// Mirrors RzAnalysisEsilInterruptCB.
Esil_Interrupt_Callback :: proc "c" (^Esil, u32, rawptr) -> c.bool

// Mirrors RzAnalysisEsilInterruptHandler.
Esil_Interrupt_Handler :: struct {
	num:  u32,
	name: cstring,
	init: proc "c" (^Esil) -> rawptr,
	cb:   Esil_Interrupt_Callback,
	fini: proc "c" (rawptr),
}

// Mirrors RzAnalysisEsilRegChange.
Esil_Reg_Change :: struct {
	idx:  c.int,
	data: u64,
}

// Mirrors RzAnalysisEsilMemChange.
Esil_Mem_Change :: struct {
	idx:  c.int,
	data: u8,
}

// Mirrors RzAnalysisEsilTrace.
Esil_Trace :: struct {
	idx:          c.int,
	end_idx:      c.int,
	registers:    ^util.HtUP,
	memory:       ^util.HtUP,
	arena:        [13]^regs.Arena,
	stack_addr:   u64,
	stack_size:   u64,
	stack_data:   [^]u8,
	// Of ^IL_Trace_Instruction
	instructions: ^util.Pointer_Vector,
}

// Mirrors RzAnalysisEsilHookRegWriteCB.
Esil_Hook_Reg_Write :: proc "c" (^Esil, cstring, ^u64) -> c.int

// Mirrors RzAnalysisEsilCallbacks.
Esil_Callbacks :: struct {
	user:           rawptr,
	hook_flag_read: proc "c" (^Esil, cstring, ^u64) -> c.int,
	hook_command:   proc "c" (^Esil, cstring) -> c.int,
	hook_mem_read:  proc "c" (^Esil, u64, [^]u8, c.int) -> c.int,
	mem_read:       proc "c" (^Esil, u64, [^]u8, c.int) -> c.int,
	hook_mem_write: proc "c" (^Esil, u64, [^]u8, c.int) -> c.int,
	mem_write:      proc "c" (^Esil, u64, [^]u8, c.int) -> c.int,
	hook_reg_read:  proc "c" (^Esil, cstring, ^u64, ^c.int) -> c.int,
	reg_read:       proc "c" (^Esil, cstring, ^u64, ^c.int) -> c.int,
	hook_reg_write: Esil_Hook_Reg_Write,
	reg_write:      proc "c" (^Esil, cstring, u64) -> c.int,
}

// Mirrors RzAnalysisEsilInterState.
Esil_Inter_State :: struct {
	analysis_stop: c.bool,
	last_read:     u64,
	last_data:     u64,
	emustack_min:  u64,
	emustack_max:  u64,
	// Of ^Esil_Memory_Region
	memreads:      ^util.List,
	// Of ^Esil_Memory_Region
	memwrites:     ^util.List,
	callbacks:     Esil_Callbacks,
	callbacks_set: c.bool,
}

// Mirrors RzEsilConfig.
Esil_Config :: struct {
	// Step before esil evaluation in `de` commands
	prestep:        c.bool,
	// Initialize ESIL stack with (random, debrujn, sequence, zeros, ...)
	fillstack:      i8,
	// Show ESIL verbose level (0, 1, 2)
	verbose:        u64,
	// Maximum number of gotos per ESIL expression
	gotolimit:      u64,
	// Number of elements that can be pushed on the esilstack
	stack_depth:    u64,
	// Set stack size in ESIL VM
	stack_size:     u64,
	// Set stack address in ESIL VM
	stack_addr:     u64,
	// Specify fill pattern to initialize the stack (0, w, d, i)
	stack_pattern:  i8,
	// Maximum address size in accessed by the ESIL VM
	addr_size:      u64,
	// Break esil execution when instruction is invalid
	breakoninvalid: c.bool,
	// A timeout (in seconds) for when we should give up emulating
	timeout_sec:    u64,
	// Trap when executing code in non-executable memory
	exectrap:       c.bool,
	// Invalid read or writes produce a trap exception
	iotrap:         c.bool,
	// Set memory as read-only for ESIL
	romem:          c.bool,
	// Statistics from ESIL emulation stored in sdb
	stats:          c.bool,
	// Prevent memory read, memory write at null pointer
	no_null:        c.bool,
	// Specify a range of memory to be handled by cmd.esil.mdev
	mdev_range:     cstring,
	// Command to run before performing a step in the emulator
	cmd_step:       cstring,
	// Command to run after performing a step in the emulator
	cmd_stepout:    cstring,
	// Command to run when memory device address is accessed
	cmd_mdev:       cstring,
	// Command to run when an esil interrupt happens
	cmd_intr:       cstring,
	// Command to run when an esil trap happens
	cmd_trap:       cstring,
	cmd_todo:       cstring,
	// Command to run when esil fails to IO (invalid read/write)
	cmd_ioer:       cstring,
}

// Mirrors RzAnalysisRzilRegChange.
Analysis_IL_Reg_Change :: struct {
	idx:  c.int,
	data: u64,
}

// Mirrors RzAnalysisRzilMemChange.
Analysis_IL_Mem_Change :: struct {
	idx:  c.int,
	data: u8,
}

// Mirrors RzAnalysisEsilInterrupt.
Esil_Interrupt :: struct {
	handler: ^Esil_Interrupt_Handler,
	user:    rawptr,
	src_id:  u32,
	esil:    ^Esil,
}

// Mirrors RzAnalysisEsilOpCb.
Esil_Op_Callback :: proc "c" (^Esil) -> c.bool

// Mirrors RzAnalysisEsilOp.
Esil_Op :: struct {
	code: Esil_Op_Callback,
	// Amount of operands pushed
	push: u32,
	// Amount of operands popped
	pop:  u32,
	type: u32,
}

// Mirrors RzAnalysisEsilEOffset.
Esil_E_Offset :: struct {
	off: u64,
	idx: u16,
}

// Mirrors RzAnalysisEsilBlockEnterType.
Esil_Block_Enter_Type :: enum c.uint {
	Normal = 0,
	True   = 1,
	False  = 2,
	Glue   = 3,
}

// Mirrors RzAnalysisEsilBB.
Esil_BB :: struct {
	first: Esil_E_Offset,
	last:  Esil_E_Offset,
	// Synthesized esil-expression for this block
	expr:  cstring,
	// Maybe more type is needed here
	enter: Esil_Block_Enter_Type,
}

// Mirrors RzAnalysisEsilMemoryRegion.
Esil_Memory_Region :: struct {
	// Memory address
	addr: u64,
	// Size of the region
	size: c.size_t,
}
