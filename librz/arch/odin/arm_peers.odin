// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The lifters and the assemblers, which are called by the plugin.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_arm_cs_32_il :: proc(handle: ^cs.csh, instruction: ^cs.cs_insn, thumb, mclass: c.bool) -> ^il.Effect ---
	rz_arm_cs_32_il_config :: proc(big_endian, mclass: c.bool) -> ^Analysis_IL_Config ---
	rz_arm_cs_is_group_member :: proc(instruction: ^cs.cs_insn, group: cs.arm_insn_group) -> c.bool ---
	// The fields are none, and spsr is not set, if the instruction is no MSR.
	rz_arm_cs_msr_psr_fields :: proc(instruction: ^cs.cs_insn, spsr: ^c.bool) -> Arm_Psr_Fields ---
	rz_arm_cs_64_il :: proc(handle: ^cs.csh, instruction: ^cs.cs_insn) -> ^il.Effect ---
	rz_arm_cs_64_il_config :: proc(big_endian: c.bool) -> ^Analysis_IL_Config ---
	// Returns max(u32) if the instruction is invalid.
	armass_assemble :: proc(text: cstring, address: u64, thumb: c.int) -> u32 ---
	arm64ass :: proc(text: cstring, address: u64, code: ^u32) -> c.bool ---
}
