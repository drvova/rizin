// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The operands of an instruction of ARM or AArch64 as structured data
package rz_arch

import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(rodata, private = "file")
vector_data_names := [?]cstring {
	cs.ARM_VECTORDATA_INVALID = "",
	cs.ARM_VECTORDATA_I8      = "i8",
	cs.ARM_VECTORDATA_I16     = "i16",
	cs.ARM_VECTORDATA_I32     = "i32",
	cs.ARM_VECTORDATA_I64     = "i64",
	cs.ARM_VECTORDATA_S8      = "s8",
	cs.ARM_VECTORDATA_S16     = "s16",
	cs.ARM_VECTORDATA_S32     = "s32",
	cs.ARM_VECTORDATA_S64     = "s64",
	cs.ARM_VECTORDATA_U8      = "u8",
	cs.ARM_VECTORDATA_U16     = "u16",
	cs.ARM_VECTORDATA_U32     = "u32",
	cs.ARM_VECTORDATA_U64     = "u64",
	cs.ARM_VECTORDATA_P8      = "p8",
	cs.ARM_VECTORDATA_P16     = "p16",
	cs.ARM_VECTORDATA_F16     = "f16",
	cs.ARM_VECTORDATA_F32     = "f32",
	cs.ARM_VECTORDATA_F64     = "f64",
	cs.ARM_VECTORDATA_F16F64  = "f16.f64",
	cs.ARM_VECTORDATA_F64F16  = "f64.f16",
	cs.ARM_VECTORDATA_F32F16  = "f32.f16",
	cs.ARM_VECTORDATA_F16F32  = "f16.f32",
	cs.ARM_VECTORDATA_F64F32  = "f64.f32",
	cs.ARM_VECTORDATA_F32F64  = "f32.f64",
	cs.ARM_VECTORDATA_S32F32  = "s32.f32",
	cs.ARM_VECTORDATA_U32F32  = "u32.f32",
	cs.ARM_VECTORDATA_F32S32  = "f32.s32",
	cs.ARM_VECTORDATA_F32U32  = "f32.u32",
	cs.ARM_VECTORDATA_F64S16  = "f64.s16",
	cs.ARM_VECTORDATA_F32S16  = "f32.s16",
	cs.ARM_VECTORDATA_F64S32  = "f64.s32",
	cs.ARM_VECTORDATA_S16F64  = "s16.f64",
	cs.ARM_VECTORDATA_S16F32  = "s16.f32",
	cs.ARM_VECTORDATA_S32F64  = "s32.f64",
	cs.ARM_VECTORDATA_U16F64  = "u16.f64",
	cs.ARM_VECTORDATA_U16F32  = "u16.f32",
	cs.ARM_VECTORDATA_U32F64  = "u32.f64",
	cs.ARM_VECTORDATA_F64U16  = "f64.u16",
	cs.ARM_VECTORDATA_F32U16  = "f32.u16",
	cs.ARM_VECTORDATA_F64U32  = "f64.u32",
	cs.ARM_VECTORDATA_F16U16  = "f16.u16",
	cs.ARM_VECTORDATA_U16F16  = "u16.f16",
	cs.ARM_VECTORDATA_F16U32  = "f16.u32",
	cs.ARM_VECTORDATA_U32F16  = "u32.f16",
	cs.ARM_VECTORDATA_F16S16  = "f16.s16",
	cs.ARM_VECTORDATA_S16F16  = "s16.f16",
	cs.ARM_VECTORDATA_F16S32  = "f16.s32",
	cs.ARM_VECTORDATA_S32F16  = "s32.f16",
}

@(rodata, private = "file")
extension_names := [?]cstring {
	cs.AARCH64_EXT_INVALID = "",
	cs.AARCH64_EXT_UXTB    = "uxtb",
	cs.AARCH64_EXT_UXTH    = "uxth",
	cs.AARCH64_EXT_UXTW    = "uxtw",
	cs.AARCH64_EXT_UXTX    = "uxtx",
	cs.AARCH64_EXT_SXTB    = "sxtb",
	cs.AARCH64_EXT_SXTH    = "sxth",
	cs.AARCH64_EXT_SXTW    = "sxtw",
	cs.AARCH64_EXT_SXTX    = "sxtx",
}

@(private = "file")
arrangement_name :: proc "contextless" (layout: cs.AArch64Layout_VectorLayout) -> cstring {
	switch layout {
	case cs.AARCH64LAYOUT_VL_8B:
		return "8b"
	case cs.AARCH64LAYOUT_VL_16B:
		return "16b"
	case cs.AARCH64LAYOUT_VL_4H:
		return "4h"
	case cs.AARCH64LAYOUT_VL_8H:
		return "8h"
	case cs.AARCH64LAYOUT_VL_2S:
		return "2s"
	case cs.AARCH64LAYOUT_VL_4S:
		return "4s"
	case cs.AARCH64LAYOUT_VL_2D:
		return "2d"
	case cs.AARCH64LAYOUT_VL_1D:
		return "1d"
	case cs.AARCH64LAYOUT_VL_1Q:
		return "1q"
	}
	return ""
}

@(private = "file")
add_string :: proc "contextless" (data: ^util.Structured_Data, key, value: cstring) {
	util.rz_structured_data_map_add_string(data, key, value)
}

@(private = "file")
add_signed :: proc "contextless" (data: ^util.Structured_Data, key: cstring, value: i64) {
	util.rz_structured_data_map_add_signed(data, key, value)
}

@(private = "file")
add_hexadecimal :: proc "contextless" (data: ^util.Structured_Data, key: cstring, value: u64) {
	util.rz_structured_data_map_add_unsigned(data, key, value, true)
}

// Adds the entry if it is true.
@(private = "file")
add_flag :: proc "contextless" (data: ^util.Structured_Data, key: cstring, value: bool) {
	if value {
		util.rz_structured_data_map_add_boolean(data, key, true)
	}
}

@(private = "file")
new_opex :: proc "contextless" () -> (root, opex, operands: ^util.Structured_Data) {
	root = util.rz_structured_data_new_map()
	opex = util.rz_structured_data_map_add_map(root, "opex")
	operands = util.rz_structured_data_map_add_array(opex, "operands")
	return
}

@(private = "file")
add_operand :: proc "contextless" (operand: ^util.Structured_Data, handle: cs.csh, op: ^cs.cs_arm_op) {
	switch op.type {
	case cs.ARM_OP_REG:
		add_string(operand, "type", "reg")
		add_string(operand, "value", cs.cs_reg_name(handle, u32(op.reg)))
	case cs.ARM_OP_IMM:
		add_string(operand, "type", "imm")
		add_signed(operand, "value", op.imm)
	case cs.ARM_OP_MEM:
		add_string(operand, "type", "mem")
		if op.mem.base != cs.ARM_REG_INVALID {
			add_string(operand, "base", cs.cs_reg_name(handle, op.mem.base))
		}
		if op.mem.index != cs.ARM_REG_INVALID {
			add_string(operand, "index", cs.cs_reg_name(handle, op.mem.index))
		}
		add_signed(operand, "scale", i64(op.mem.scale))
		add_signed(operand, "disp", i64(op.mem.disp))
	case cs.ARM_OP_FP:
		add_string(operand, "type", "fp")
		util.rz_structured_data_map_add_double(operand, "value", op.fp)
	case cs.ARM_OP_CIMM:
		add_string(operand, "type", "cimm")
		add_signed(operand, "value", op.imm)
	case cs.ARM_OP_PIMM:
		add_string(operand, "type", "pimm")
		add_signed(operand, "value", op.imm)
	case cs.ARM_OP_SETEND:
		add_string(operand, "type", "setend")
		switch op.setend {
		case cs.ARM_SETEND_BE:
			add_string(operand, "value", "be")
		case cs.ARM_SETEND_LE:
			add_string(operand, "value", "le")
		case:
			add_string(operand, "value", "invalid")
		}
	case cs.ARM_OP_SYSREG:
		add_string(operand, "type", "sysreg")
		if name := cs.cs_reg_name(handle, u32(op.reg)); name != nil {
			add_string(operand, "value", name)
		}
	case:
		add_string(operand, "type", "invalid")
	}
}

@(private = "file")
add_shift :: proc "contextless" (operand: ^util.Structured_Data, handle: cs.csh, op: ^cs.cs_arm_op) {
	if op.shift.type == cs.ARM_SFT_INVALID {
		return
	}
	shift := util.rz_structured_data_map_add_map(operand, "shift")
	name: cstring
	is_register := false
	switch op.shift.type {
	case cs.ARM_SFT_ASR:
		name = "asr"
	case cs.ARM_SFT_LSL:
		name = "lsl"
	case cs.ARM_SFT_LSR:
		name = "lsr"
	case cs.ARM_SFT_ROR:
		name = "ror"
	case cs.ARM_SFT_RRX:
		name = "rrx"
	case cs.ARM_SFT_ASR_REG:
		name, is_register = "asr_reg", true
	case cs.ARM_SFT_LSL_REG:
		name, is_register = "lsl_reg", true
	case cs.ARM_SFT_LSR_REG:
		name, is_register = "lsr_reg", true
	case cs.ARM_SFT_ROR_REG:
		name, is_register = "ror_reg", true
	case:
		return
	}
	add_string(shift, "type", name)
	if is_register {
		add_string(shift, "value", cs.cs_reg_name(handle, op.shift.value))
	} else {
		util.rz_structured_data_map_add_unsigned(shift, "value", u64(op.shift.value), false)
	}
}

// The caller owns the result.
arm_opex :: proc "contextless" (insn: ^Arm_Instruction) -> ^util.Structured_Data {
	root, opex, operands := new_opex()
	for &op in insn.operands[:insn.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		add_operand(operand, insn.handle, &op)
		add_shift(operand, insn.handle, &op)
		if op.vector_index != -1 {
			add_signed(operand, "vector_index", i64(op.vector_index))
		}
		add_flag(operand, "subtracted", op.subtracted)
	}
	add_flag(opex, "usermode", insn.usermode)
	add_flag(opex, "update_flags", insn.update_flags)
	add_flag(opex, "writeback", insn.detail.writeback)
	if insn.vector_size != 0 {
		add_signed(opex, "vector_size", i64(insn.vector_size))
	}
	if insn.vector_data != cs.ARM_VECTORDATA_INVALID {
		is_known := insn.vector_data < len(vector_data_names)
		add_string(opex, "vector_data", vector_data_names[insn.vector_data] if is_known else "")
	}
	if insn.cps_mode != cs.ARM_CPSMODE_INVALID {
		add_signed(opex, "cps_mode", i64(insn.cps_mode))
	}
	if insn.cps_flag != cs.ARM_CPSFLAG_INVALID {
		add_signed(opex, "cps_flag", i64(insn.cps_flag))
	}
	if name := arm_condition(insn.cc).name; name != nil {
		add_string(opex, "cc", name)
	}
	if insn.mem_barrier != cs.ARM_MB_RESERVED_0 {
		add_signed(opex, "mem_barrier", i64(insn.mem_barrier) - 1)
	}
	return root
}

@(private = "file")
add_system_immediate :: proc "contextless" (operand: ^util.Structured_Data, op: ^cs.cs_aarch64_op) {
	add_string(operand, "type", "sysimm")
	switch op.sysop.imm.dbnxs {
	case cs.AARCH64_DBNXS_ISHNXS:
		add_string(operand, "dbnxs", "ishnxs")
	case cs.AARCH64_DBNXS_NSHNXS:
		add_string(operand, "dbnxs", "nshnxs")
	case cs.AARCH64_DBNXS_OSHNXS:
		add_string(operand, "dbnxs", "oshnxs")
	case cs.AARCH64_DBNXS_SYNXS:
		add_string(operand, "dbnxs", "synxs")
	case:
		add_hexadecimal(operand, "dbnxs", u64(op.sysop.imm.dbnxs))
	}
	switch op.sysop.imm.exactfpimm {
	case cs.AARCH64_EXACTFPIMM_HALF:
		add_string(operand, "exactfpimm", "half")
	case cs.AARCH64_EXACTFPIMM_ONE:
		add_string(operand, "exactfpimm", "one")
	case cs.AARCH64_EXACTFPIMM_TWO:
		add_string(operand, "exactfpimm", "two")
	case cs.AARCH64_EXACTFPIMM_ZERO:
		add_string(operand, "exactfpimm", "zero")
	case:
		add_hexadecimal(operand, "exactfpimm", u64(op.sysop.imm.exactfpimm))
	}
}

@(private = "file")
add_system_alias :: proc "contextless" (operand: ^util.Structured_Data, op: ^cs.cs_aarch64_op) {
	alias := &op.sysop.alias
	switch op.sysop.sub_type {
	case cs.AARCH64_OP_PSTATEIMM0_1:
		add_string(operand, "type", "pstate")
		add_signed(operand, "value", i64(alias.pstateimm0_1))
	case cs.AARCH64_OP_PSTATEIMM0_15:
		add_string(operand, "type", "pstate")
		switch alias.pstateimm0_15 {
		case cs.AARCH64_PSTATEIMM0_15_SPSEL:
			add_string(operand, "value", "spsel")
		case cs.AARCH64_PSTATEIMM0_15_DAIFSET:
			add_string(operand, "value", "daifset")
		case cs.AARCH64_PSTATEIMM0_15_DAIFCLR:
			add_string(operand, "value", "daifclr")
		case:
			add_signed(operand, "value", i64(alias.pstateimm0_15))
		}
	case cs.AARCH64_OP_PRFM:
		add_string(operand, "type", "prefetch")
		add_signed(operand, "value", i64(alias.prfm))
	case cs.AARCH64_OP_DB:
		add_string(operand, "type", "prefetch")
		add_signed(operand, "value", i64(alias.db))
	case:
		add_string(operand, "type", "sys")
		util.rz_structured_data_map_add_unsigned(operand, "value", u64(alias.raw_val), false)
	}
}

@(private = "file")
add_operand64 :: proc "contextless" (operand: ^util.Structured_Data, handle: cs.csh, op: ^cs.cs_aarch64_op) {
	switch op.type {
	case cs.AARCH64_OP_REG:
		add_string(operand, "type", "reg")
		add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
	case cs.AARCH64_OP_REG_MRS:
		add_string(operand, "type", "reg_mrs")
	case cs.AARCH64_OP_REG_MSR:
		add_string(operand, "type", "reg_msr")
	case cs.AARCH64_OP_IMM:
		add_string(operand, "type", "imm")
		add_signed(operand, "value", op.imm)
	case cs.AARCH64_OP_MEM:
		add_string(operand, "type", "mem")
		if op.mem.base != cs.AARCH64_REG_INVALID {
			add_string(operand, "base", cs.cs_reg_name(handle, op.mem.base))
		}
		if op.mem.index != cs.AARCH64_REG_INVALID {
			add_string(operand, "index", cs.cs_reg_name(handle, op.mem.index))
		}
		add_signed(operand, "disp", op.mem.disp)
	case cs.AARCH64_OP_FP:
		add_string(operand, "type", "fp")
		util.rz_structured_data_map_add_double(operand, "value", op.fp)
	case cs.AARCH64_OP_CIMM:
		add_string(operand, "type", "cimm")
		add_signed(operand, "value", op.imm)
	case cs.AARCH64_OP_SYSREG:
		add_string(operand, "type", "sysreg")
		add_hexadecimal(operand, "sysreg", u64(op.sysop.reg.sysreg))
		add_hexadecimal(operand, "tlbi", u64(op.sysop.reg.tlbi))
		add_hexadecimal(operand, "ic", u64(op.sysop.reg.ic))
	case cs.AARCH64_OP_SYSIMM:
		add_system_immediate(operand, op)
	case cs.AARCH64_OP_SYSALIAS:
		add_system_alias(operand, op)
	case:
		add_string(operand, "type", "invalid")
	}
}

@(private = "file")
add_shift64 :: proc "contextless" (operand: ^util.Structured_Data, op: ^cs.cs_aarch64_op) {
	if op.shift.type == cs.AARCH64_SFT_INVALID {
		return
	}
	shift := util.rz_structured_data_map_add_map(operand, "shift")
	switch op.shift.type {
	case cs.AARCH64_SFT_LSL:
		add_string(shift, "type", "lsl")
	case cs.AARCH64_SFT_MSL:
		add_string(shift, "type", "msl")
	case cs.AARCH64_SFT_LSR:
		add_string(shift, "type", "lsr")
	case cs.AARCH64_SFT_ASR:
		add_string(shift, "type", "asr")
	case cs.AARCH64_SFT_ROR:
		add_string(shift, "type", "ror")
	}
	util.rz_structured_data_map_add_unsigned(shift, "value", u64(op.shift.value), false)
}

// The caller owns the result.
arm64_opex :: proc "contextless" (insn: ^Arm64_Instruction) -> ^util.Structured_Data {
	root, opex, operands := new_opex()
	for &op in insn.operands[:insn.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		add_operand64(operand, insn.handle, &op)
		add_shift64(operand, &op)
		if op.ext != cs.AARCH64_EXT_INVALID {
			add_string(operand, "ext", extension_names[op.ext] if op.ext < len(extension_names) else "")
		}
		if op.vector_index != -1 {
			add_signed(operand, "vector_index", i64(op.vector_index))
		}
		if op.vas != cs.AARCH64LAYOUT_INVALID {
			add_string(operand, "vas", arrangement_name(op.vas))
		}
	}
	add_flag(opex, "update_flags", insn.update_flags)
	add_flag(opex, "writeback", insn.detail.writeback)
	if name := arm_condition(insn.cc).name; name != nil {
		add_string(opex, "cc", name)
	}
	return root
}
