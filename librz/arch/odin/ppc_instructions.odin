// SPDX-FileCopyrightText: 2022 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// What the analysis, the ESIL and the RzIL of the PowerPC need to know about the
// instructions of Capstone.
package rz_arch

import "core:encoding/endian"
import cs "rz:arch/odin/capstone"

// It varies from implementation to implementation.
PPC_CACHE_LINE_SIZE :: 128

// The option bits of the field BO of a branch. See PowerISA v3.1B, Book I,
// Section 2.4.1 "Branch Conditional".
PPC_BO_IGNORE_CR :: 0x10
// Branch if the bit of CR is set, not if it is clear
PPC_BO_CR_IS_SET :: 0x08
// CTR is neither decremented nor tested
PPC_BO_IGNORE_CTR :: 0x04
// Branch if CTR is zero, not if it is not zero
PPC_BO_CTR_IS_ZERO :: 0x02

// An instruction of Capstone with its details. The operands are the ones of the
// real instruction, also if the mnemonic is an alias.
Ppc_Instruction :: struct {
	handle:        cs.csh,
	raw:           ^cs.cs_insn,
	id:            u32,
	alias:         u64,
	// The encoding
	word:          u32,
	is_big_endian: bool,
	is_64:         bool,
	// The width of the registers, 32 or 64
	bits:          u32,
}

ppc_instruction :: proc "contextless" (
	handle: cs.csh,
	raw: ^cs.cs_insn,
	big_endian, is_64: bool,
) -> Ppc_Instruction {
	order: endian.Byte_Order = .Big if big_endian else .Little
	word, _ := endian.get_u32(raw.bytes[:4], order)
	return {
		handle = handle,
		raw = raw,
		id = raw.id,
		alias = raw.alias_id,
		word = word,
		is_64 = is_64,
		is_big_endian = big_endian,
		bits = 64 if is_64 else 32,
	}
}

// Returns an operand of type PPC_OP_INVALID if the instruction has less.
ppc_operand :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction, index: int) -> cs.cs_ppc_op {
	details := &instruction.raw.detail.ppc
	if index >= int(details.op_count) || index >= len(details.operands) {
		return {}
	}
	return details.operands[index]
}

// Returns the name of the register which is an operand, or nil.
ppc_register :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction, index: int) -> cstring {
	return cs.cs_reg_name(instruction.handle, ppc_operand(instruction, index).reg)
}

ppc_immediate :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction, index: int) -> i64 {
	return ppc_operand(instruction, index).imm
}

ppc_branch_options :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction) -> u32 {
	return instruction.word >> 21 & 0x1f
}

ppc_branch_condition_bit :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction) -> u32 {
	return instruction.word >> 16 & 0x1f
}

// Returns a mask with the bits from first to last, the most significant bit is
// the bit 0. The mask wraps around if last is before first. The text of an
// instruction can have any number, so only its lowest bits are used.
ppc_mask_64 :: proc "contextless" (first, last: u64) -> u64 {
	after_first, until_last := max(u64) >> (first & 63), max(u64) << ((63 - last) & 63)
	return after_first & until_last if first <= last else after_first | until_last
}

ppc_mask_32 :: proc "contextless" (first, last: u32) -> u32 {
	after_first, until_last := max(u32) >> (first & 31), max(u32) << ((31 - last) & 31)
	return after_first & until_last if first <= last else after_first | until_last
}

Ppc_Access_Flag :: enum u8 {
	// The address is the sum of two registers. It is only set for the
	// instructions with a general register.
	Indexed,
	// The base register is set to the address after the access.
	Update,
	// The loaded value is extended with its sign.
	Algebraic,
}

Ppc_Access :: struct {
	// The width of the access, 0 if it is not known
	bits:  u32,
	flags: bit_set[Ppc_Access_Flag;u8],
}

// Describes a load or store.
ppc_memory_access :: proc "contextless" (id: u32) -> Ppc_Access {
	switch id {
	case cs.PPC_INS_LBZ, cs.PPC_INS_STB:
		return {8, {}}
	case cs.PPC_INS_LBZU, cs.PPC_INS_STBU:
		return {8, {.Update}}
	case cs.PPC_INS_LBZX, cs.PPC_INS_LBZCIX, cs.PPC_INS_STBX, cs.PPC_INS_STBCIX:
		return {8, {.Indexed}}
	case cs.PPC_INS_LBZUX, cs.PPC_INS_STBUX:
		return {8, {.Indexed, .Update}}
	case cs.PPC_INS_LHZ, cs.PPC_INS_STH, cs.PPC_INS_STHBRX:
		return {16, {}}
	case cs.PPC_INS_LHZU, cs.PPC_INS_STHU:
		return {16, {.Update}}
	case cs.PPC_INS_LHZX, cs.PPC_INS_LHZCIX, cs.PPC_INS_LHBRX, cs.PPC_INS_STHX, cs.PPC_INS_STHCIX:
		return {16, {.Indexed}}
	case cs.PPC_INS_LHZUX, cs.PPC_INS_STHUX:
		return {16, {.Indexed, .Update}}
	case cs.PPC_INS_LHA:
		return {16, {.Algebraic}}
	case cs.PPC_INS_LHAU:
		return {16, {.Update, .Algebraic}}
	case cs.PPC_INS_LHAX:
		return {16, {.Indexed, .Algebraic}}
	case cs.PPC_INS_LHAUX:
		return {16, {.Indexed, .Update, .Algebraic}}
	case cs.PPC_INS_LWZ, cs.PPC_INS_LMW, cs.PPC_INS_STW, cs.PPC_INS_STWBRX, cs.PPC_INS_STMW:
		return {32, {}}
	case cs.PPC_INS_LWZU, cs.PPC_INS_STWU:
		return {32, {.Update}}
	case cs.PPC_INS_LWZX,
	     cs.PPC_INS_LWZCIX,
	     cs.PPC_INS_LWBRX,
	     cs.PPC_INS_LWARX,
	     cs.PPC_INS_STWX,
	     cs.PPC_INS_STWCIX,
	     cs.PPC_INS_STWCX:
		return {32, {.Indexed}}
	case cs.PPC_INS_LWZUX, cs.PPC_INS_STWUX:
		return {32, {.Indexed, .Update}}
	case cs.PPC_INS_LWA:
		return {32, {.Algebraic}}
	case cs.PPC_INS_LWAX:
		return {32, {.Indexed, .Algebraic}}
	case cs.PPC_INS_LWAUX:
		return {32, {.Indexed, .Update, .Algebraic}}
	case cs.PPC_INS_LD, cs.PPC_INS_STD, cs.PPC_INS_STDBRX:
		return {64, {}}
	case cs.PPC_INS_LDU, cs.PPC_INS_STDU:
		return {64, {.Update}}
	case cs.PPC_INS_LDX,
	     cs.PPC_INS_LDCIX,
	     cs.PPC_INS_LDBRX,
	     cs.PPC_INS_LDARX,
	     cs.PPC_INS_STDX,
	     cs.PPC_INS_STDCIX,
	     cs.PPC_INS_STDCX:
		return {64, {.Indexed}}
	case cs.PPC_INS_LDUX, cs.PPC_INS_STDUX:
		return {64, {.Indexed, .Update}}
	case cs.PPC_INS_LFDU,
	     cs.PPC_INS_LFDUX,
	     cs.PPC_INS_LFSU,
	     cs.PPC_INS_LFSUX,
	     cs.PPC_INS_STFDU,
	     cs.PPC_INS_STFDUX,
	     cs.PPC_INS_STFSU,
	     cs.PPC_INS_STFSUX:
		return {0, {.Update}}
	}
	return {}
}
