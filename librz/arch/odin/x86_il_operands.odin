// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers, the memory and the operands of an instruction in the RzIL of
// x86.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

BITS_PER_BYTE :: 8

// The state of the lifter for one instruction.
X86_Il_Lift :: struct {
	using instruction:  ^X86_Il_Instruction,
	// Address of the next instruction
	pc:                 u64,
	// 16, 32 or 64
	bits:               u32,
	// The effect needs the rounding mode of the FPU in the local variable _rmode
	uses_rounding_mode: bool,
}

@(private = "file")
Register_Part :: enum {
	Low_Byte,
	High_Byte,
	Word,
	Double_Word,
	Quad_Word,
}

// The widest register of the bitness, which is the variable of the IL, and the
// part of it with the wanted register.
@(private = "file")
General_Register :: struct {
	name:   cstring,
	number: u8,
	part:   Register_Part,
}

@(rodata, private = "file")
PART_BITS := [Register_Part]u32 {
	.Low_Byte    = 8,
	.High_Byte   = 8,
	.Word        = 16,
	.Double_Word = 32,
	.Quad_Word   = 64,
}

@(private = "file")
general_register :: proc "contextless" (register: zydis.ZydisRegister, bits: u32) -> (result: General_Register, ok: bool) {
	result.number = u8(zydis.ZydisRegisterGetId(register))
	switch zydis.ZydisRegisterGetClass(register) {
	case zydis.ZYDIS_REGCLASS_GPR8:
		// al, cl, dl, bl, ah, ch, dh, bh, spl, bpl, sil, dil, r8b, ...
		if result.number >= 4 {
			result.part = .High_Byte if result.number < 8 else .Low_Byte
			result.number -= 4
		}
		if result.part == .High_Byte {
			break
		}
	case zydis.ZYDIS_REGCLASS_GPR16:
		result.part = .Word
	case zydis.ZYDIS_REGCLASS_GPR32:
		result.part = .Double_Word
	case zydis.ZYDIS_REGCLASS_GPR64:
		result.part = .Quad_Word
	case:
		return {}, false
	}
	class: zydis.ZydisRegisterClass = zydis.ZYDIS_REGCLASS_GPR64
	switch bits {
	case 16:
		class = zydis.ZYDIS_REGCLASS_GPR16
	case 32:
		class = zydis.ZYDIS_REGCLASS_GPR32
	}
	result.name = zydis.ZydisRegisterGetString(zydis.ZydisRegisterEncode(class, result.number))
	return result, true
}

@(private = "file")
is_program_counter :: proc "contextless" (register: zydis.ZydisRegister) -> bool {
	return zydis.ZydisRegisterGetClass(register) == zydis.ZYDIS_REGCLASS_IP
}

@(private = "file")
is_segment :: proc "contextless" (register: zydis.ZydisRegister) -> bool {
	return zydis.ZydisRegisterGetClass(register) == zydis.ZYDIS_REGCLASS_SEGMENT
}

@(private = "file")
is_fs_or_gs :: proc "contextless" (register: zydis.ZydisRegister) -> bool {
	return register == zydis.ZYDIS_REGISTER_FS || register == zydis.ZYDIS_REGISTER_GS
}

// The value of a register, which can be a part of a variable.
x86_il_get_register :: proc "contextless" (lift: ^X86_Il_Lift, register: zydis.ZydisRegister) -> ^il.Pure {
	if is_program_counter(register) {
		return il_un(lift.bits, lift.pc)
	}
	general, is_general := general_register(register, lift.bits)
	if !is_general {
		value := il_varg(zydis.ZydisRegisterGetString(register))
		// The register profile has 64 bits for each selector.
		return il_unsigned(16, value) if is_segment(register) && lift.bits == 64 else value
	}
	value := il_varg(general.name)
	if general.part == .High_Byte {
		return il_unsigned(8, il_shiftr0(value, il_u8(8)))
	}
	width := PART_BITS[general.part]
	return value if width == lift.bits || width == 64 else il_unsigned(width, value)
}

// Set a register. A write of 32 bits clears the upper half of a register with
// 64 bits, the other parts leave the remaining bits as they are.
x86_il_set_register :: proc "contextless" (lift: ^X86_Il_Lift, register: zydis.ZydisRegister, value: ^il.Pure) -> ^il.Effect {
	general, is_general := general_register(register, lift.bits)
	if !is_general {
		name := zydis.ZydisRegisterGetString(register)
		return il_setg(name, il_unsigned(64, value) if is_segment(register) && lift.bits == 64 else value)
	}
	if PART_BITS[general.part] == lift.bits || general.part == .Quad_Word {
		return il_setg(general.name, value)
	}
	mask: u64
	part := il_unsigned(lift.bits, value)
	switch general.part {
	case .Low_Byte:
		mask = 0xff
	case .High_Byte:
		mask = 0xff00
		part = il_shiftl0(part, il_u8(8))
	case .Word:
		mask = 0xffff
	case .Double_Word, .Quad_Word:
		return il_setg(general.name, part)
	}
	others := il_logand(il_varg(general.name), il_lognot(il_un(lift.bits, mask)))
	return il_setg(general.name, il_logor(others, part))
}

// Add the base of a segment to an offset with the width of the bitness.
//
//  - 64 bit: only FS and GS have a base.
//  - 32 bit: protected mode, where all systems have the base 0 for CS, DS, ES
//    and SS. The bases of FS and GS are not known, their selectors are used
//    like in real mode.
//  - 16 bit: real mode, the base is selector * 0x10. DS is ignored.
x86_il_add_segment_base :: proc "contextless" (lift: ^X86_Il_Lift, offset: ^il.Pure, segment: zydis.ZydisRegister) -> ^il.Pure {
	if lift.bits == 64 {
		if !is_fs_or_gs(segment) {
			return offset
		}
		return il_add(offset, il_varg("fs_base" if segment == zydis.ZYDIS_REGISTER_FS else "gs_base"))
	}
	if segment == zydis.ZYDIS_REGISTER_NONE || segment == zydis.ZYDIS_REGISTER_DS || (lift.bits == 32 && !is_fs_or_gs(segment)) {
		return offset
	}
	selector := il_unsigned(lift.bits, x86_il_get_register(lift, segment))
	return il_add(offset, il_shiftl0(selector, il_u8(4)))
}

// A register of an address with the width of the bitness.
@(private = "file")
address_register :: proc "contextless" (lift: ^X86_Il_Lift, register: zydis.ZydisRegister) -> ^il.Pure {
	value := x86_il_get_register(lift, register)
	general, is_general := general_register(register, lift.bits)
	if is_general && general.number < 8 && PART_BITS[general.part] == lift.bits || register == zydis.ZYDIS_REGISTER_RIP {
		return value
	}
	return il_unsigned(lift.bits, value)
}

// The address of a memory operand without the base of its segment. It wraps
// around at the address size of the instruction.
x86_il_get_offset :: proc "contextless" (lift: ^X86_Il_Lift, memory: ^zydis.ZydisDecodedOperandMem) -> ^il.Pure {
	address_width := u32(lift.structure.address_width)
	displacement := u64(memory.disp.value)
	offset: ^il.Pure
	if memory.base != zydis.ZYDIS_REGISTER_NONE {
		offset = address_register(lift, memory.base)
	}
	if memory.index != zydis.ZYDIS_REGISTER_NONE {
		index := il_mul(address_register(lift, memory.index), il_un(lift.bits, u64(memory.scale)))
		offset = il_add(offset, index) if offset != nil else index
	}
	if offset == nil {
		return il_un(lift.bits, displacement & (1 << address_width - 1))
	}
	if displacement != 0 {
		offset = il_add(offset, il_un(lift.bits, displacement))
	}
	is_sum := memory.index != zydis.ZYDIS_REGISTER_NONE || displacement != 0
	if is_sum && address_width < lift.bits {
		offset = il_unsigned(lift.bits, il_unsigned(address_width, offset))
	}
	return offset
}

x86_il_get_address :: proc "contextless" (lift: ^X86_Il_Lift, memory: ^zydis.ZydisDecodedOperandMem) -> ^il.Pure {
	return x86_il_add_segment_base(lift, x86_il_get_offset(lift, memory), memory.segment)
}

// The value of an immediate operand, or the target of a relative branch.
x86_il_get_immediate :: proc "contextless" (lift: ^X86_Il_Lift, operand: int) -> u64 {
	immediate := lift.operands[operand].imm
	return immediate.value.u + lift.pc if immediate.is_relative != 0 else immediate.value.u
}

// Width of an operand in bits.
x86_il_get_width :: proc "contextless" (lift: ^X86_Il_Lift, operand: int) -> u32 {
	return u32(lift.operands[operand].size) * BITS_PER_BYTE
}

x86_il_get_operand :: proc "contextless" (lift: ^X86_Il_Lift, index: int) -> ^il.Pure {
	operand := &lift.operands[index]
	width := x86_il_get_width(lift, index)
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		return x86_il_get_register(lift, operand.reg.value)
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		return il_sn(width, i64(x86_il_get_immediate(lift, index)))
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		return il_loadw(width, x86_il_get_address(lift, &operand.mem))
	}
	return nil
}

x86_il_set_operand :: proc "contextless" (lift: ^X86_Il_Lift, index: int, value: ^il.Pure) -> ^il.Effect {
	operand := &lift.operands[index]
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		return x86_il_set_register(lift, operand.reg.value, value)
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		return il_storew(x86_il_get_address(lift, &operand.mem), value)
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "x86: RzIL: Cannot set an operand of the type %d\n", operand.type)
	il.rz_il_op_pure_free(value)
	return nil
}

// The second operand in the width of the first one, with the sign extension of
// an immediate.
x86_il_get_source :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Pure {
	if lift.operands[1].type == zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE {
		return il_sn(x86_il_get_width(lift, 0), i64(x86_il_get_immediate(lift, 1)))
	}
	return x86_il_get_operand(lift, 1)
}
