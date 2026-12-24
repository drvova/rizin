// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 xvilka <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_arch, exported through the C ABI declared in
// rz_analysis.h, rz_asm.h, rz_parse.h, rz_arch.h, rz_esil.h and rz_platform.h.
// See doc/odin.md for the porting rules.
//
// The types are in analysis_abi.odin, asm_abi.odin and esil_abi.odin. This file
// has the constants and the inline functions of the same headers.
package rz_arch

import "core:c"
import flag "rz:flag/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_arch is only ported for Linux")
}

// Enables RZ_LOG_DEBUG(). Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors RZ_SDB in rz_userconf.h.
RZ_SDB :: #config(RZ_SDB, "share/rizin")

// Mirrors RZ_STACK_ADDR_INVALID, the value of an unknown Stack_Addr.
STACK_ADDR_INVALID :: Stack_Addr(max(i32))

OP_INVALID_STACKPTR :: 0
OP_MASK_WILDCARD :: 0xfffff

// The mask for the type of an instruction without its modifiers, and the one of
// the modifiers.
OP_TYPE_MASK :: 0x8000ffff
OP_HINT_MASK :: 0xff000000

CC_MAXARG :: 16
BLOCK_MAX_SIZE :: max(u16)

VAR_PREFIX :: "var"
ARG_PREFIX :: "arg"

// Mirrors RZ_ANALYSIS_ADDR_TYPE_*, a set of flags.
ADDR_TYPE_EXEC :: 1
ADDR_TYPE_READ :: 1 << 1
ADDR_TYPE_WRITE :: 1 << 2
ADDR_TYPE_FLAG :: 1 << 3
ADDR_TYPE_FUNC :: 1 << 4
ADDR_TYPE_HEAP :: 1 << 5
ADDR_TYPE_STACK :: 1 << 6
ADDR_TYPE_REG :: 1 << 7
ADDR_TYPE_PROGRAM :: 1 << 8
ADDR_TYPE_LIBRARY :: 1 << 9
ADDR_TYPE_ASCII :: 1 << 10
ADDR_TYPE_SEQUENCE :: 1 << 11

// Mirrors RZ_ANALYSIS_REFLINE_TYPE_*, a set of flags.
REFLINE_TYPE_UTF8 :: 1
REFLINE_TYPE_WIDE :: 2
REFLINE_TYPE_MIDDLE_BEFORE :: 4
REFLINE_TYPE_MIDDLE_AFTER :: 8

// Mirrors RZ_ANALYSIS_TRAP_*.
TRAP_NONE :: 0
TRAP_UNHANDLED :: 1
TRAP_BREAKPOINT :: 2
TRAP_DIVBYZERO :: 3
TRAP_WRITE_ERR :: 4
TRAP_READ_ERR :: 5
TRAP_EXEC_ERR :: 6
TRAP_INVALID :: 7
TRAP_UNALIGNED :: 8
TRAP_TODO :: 9
TRAP_HALT :: 10

ESIL_GOTO_LIMIT :: 4096
ESIL_STACK_DEPTH_DEFAULT :: 256
ESIL_STACK_SIZE_DEFAULT :: 0x000f0000
ESIL_STACK_ADDR_DEFAULT :: 0x00100000
ESIL_ADDR_SIZE_DEFAULT :: 64
ESIL_INTERNAL_PREFIX :: '$'
ESIL_STACK_NAME :: "esil.ram"

// Mirrors RZ_ANALYSIS_ESIL_FLAG_*, a set of flags.
ESIL_FLAG_ZERO :: 1
ESIL_FLAG_CARRY :: 2
ESIL_FLAG_OVERFLOW :: 4
ESIL_FLAG_PARITY :: 8
ESIL_FLAG_SIGN :: 16

// Mirrors RZ_ANALYSIS_ESIL_PARM_*.
ESIL_PARM_INVALID :: 0
ESIL_PARM_REG :: 1
ESIL_PARM_NUM :: 2

SIMILARITY_THRESHOLD :: 0.5

// Mirrors RzFlagGet, RzFlagGetAtAddr and RzFlagSet.
Flag_Get :: proc "c" (flags: ^flag.Flag, name: cstring) -> ^flag.Flag_Item
Flag_Get_At :: proc "c" (flags: ^flag.Flag, addr: u64) -> ^flag.Flag_Item
Flag_Set :: proc "c" (flags: ^flag.Flag, name: cstring, addr: u64, size: u32) -> ^flag.Flag_Item

// Mirrors SdbForeachCallback.
Sdb_Foreach :: proc "c" (user: rawptr, key, value: cstring) -> c.bool

is_block_containing :: #force_inline proc "contextless" (block: ^Analysis_Block, addr: u64) -> bool {
	return addr >= block.addr && addr < block.addr + block.size
}

are_blocks_contiguous :: #force_inline proc "contextless" (a, b: ^Analysis_Block) -> bool {
	return a.addr + a.size == b.addr
}

// The interval of a meta item includes its end.
meta_item_size :: #force_inline proc "contextless" (start, end: u64) -> u64 {
	return end - start + 1
}

is_x86_32_or_64 :: #force_inline proc "contextless" (analysis: ^Analysis) -> bool {
	return analysis != nil && analysis.cur != nil && analysis.cur.arch != nil && analysis.cur.arch == "x86" && analysis.bits != 16
}

// A PA-RISC branch linking to its own return address saves the PC for PIC code.
resolve_hppa_pc_link :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op) {
	if op.type == OP_TYPE_CALL &&
	   op.jump != max(u64) &&
	   op.jump == op.fail &&
	   analysis.cur != nil &&
	   analysis.cur.arch != nil &&
	   analysis.cur.arch == "hppa" {
		op.type = OP_TYPE_JMP
		op.fail = max(u64)
	}
}

// Mirrors RZ_TYPE_COND_SINGLE().
is_single_condition :: #force_inline proc "contextless" (condition: ^Analysis_Cond) -> bool {
	return condition.arg[1] == nil || condition.arg[0] == condition.arg[1]
}

@(export)
rz_arch_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}
