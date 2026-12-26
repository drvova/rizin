// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The lifter of x86 to RzIL, until it is a part of this package.
package rz_arch

import "core:c"

@(default_calling_convention = "c")
foreign _ {
	rz_x86_il_opcode :: proc(analysis: ^Analysis, op: ^Analysis_Op, pc: u64, instruction: ^X86_Il_Instruction) -> c.bool ---
	rz_x86_il_config :: proc(analysis: ^Analysis) -> ^Analysis_IL_Config ---
}
