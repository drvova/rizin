// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Short names to build RzIL, for the plugins which lift instructions. They
// mirror the macros of rz_il/rz_il_opbuilder_begin.h: SETG() is il_setg().
//
// Every operation takes the ownership of its operands. Use il_dup() to use one
// twice.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

il_dup :: il.rz_il_op_pure_dup
il_ite :: il.rz_il_op_new_ite
il_un :: il.rz_il_op_new_bitv_from_ut64
il_cast :: il.rz_il_op_new_cast
il_sn :: il.rz_il_op_new_bitv_from_st64
il_bv2f :: il.rz_il_op_new_float
il_f32 :: il.rz_il_op_new_float_from_f32
il_f64 :: il.rz_il_op_new_float_from_f64
il_f2bv :: il.rz_il_op_new_fbits
il_is_finite :: il.rz_il_op_new_is_finite
il_is_fnan :: il.rz_il_op_new_is_nan
il_is_finf :: il.rz_il_op_new_is_inf
il_is_fzero :: il.rz_il_op_new_is_fzero
il_is_fneg :: il.rz_il_op_new_is_fneg
il_is_fpos :: il.rz_il_op_new_is_fpos
il_fneg :: il.rz_il_op_new_fneg
il_fabs :: il.rz_il_op_new_fabs
il_f2int :: il.rz_il_op_new_fcast_int
il_f2sint :: il.rz_il_op_new_fcast_sint
il_int2f :: il.rz_il_op_new_fcast_float
il_sint2f :: il.rz_il_op_new_fcast_sfloat
il_f2int_dyn_rmode :: il.rz_il_op_new_fcast_int_dyn_rmode
il_f2sint_dyn_rmode :: il.rz_il_op_new_fcast_sint_dyn_rmode
il_int2f_dyn_rmode :: il.rz_il_op_new_fcast_float_dyn_rmode
il_sint2f_dyn_rmode :: il.rz_il_op_new_fcast_sfloat_dyn_rmode
il_fconvert :: il.rz_il_op_new_fconvert
il_fsucc :: il.rz_il_op_new_fsucc
il_fpred :: il.rz_il_op_new_fpred
il_forder :: il.rz_il_op_new_forder
il_fround :: il.rz_il_op_new_fround
il_fsqrt :: il.rz_il_op_new_fsqrt
il_frsqrt :: il.rz_il_op_new_frsqrt
il_fexcept :: il.rz_il_op_new_fexcept
il_fadd :: il.rz_il_op_new_fadd
il_fsub :: il.rz_il_op_new_fsub
il_fmul :: il.rz_il_op_new_fmul
il_fdiv :: il.rz_il_op_new_fdiv
il_fmod :: il.rz_il_op_new_fmod
il_fpow :: il.rz_il_op_new_fpow
il_fmad :: il.rz_il_op_new_fmad
il_fconvert_dyn_rmode :: il.rz_il_op_new_fconvert_dyn_rmode
il_fround_dyn_rmode :: il.rz_il_op_new_fround_dyn_rmode
il_fsqrt_dyn_rmode :: il.rz_il_op_new_fsqrt_dyn_rmode
il_frsqrt_dyn_rmode :: il.rz_il_op_new_frsqrt_dyn_rmode
il_fadd_dyn_rmode :: il.rz_il_op_new_fadd_dyn_rmode
il_fsub_dyn_rmode :: il.rz_il_op_new_fsub_dyn_rmode
il_fmul_dyn_rmode :: il.rz_il_op_new_fmul_dyn_rmode
il_fdiv_dyn_rmode :: il.rz_il_op_new_fdiv_dyn_rmode
il_fmod_dyn_rmode :: il.rz_il_op_new_fmod_dyn_rmode
il_fpow_dyn_rmode :: il.rz_il_op_new_fpow_dyn_rmode
il_fmad_dyn_rmode :: il.rz_il_op_new_fmad_dyn_rmode
il_false :: il.rz_il_op_new_b0
il_true :: il.rz_il_op_new_b1
il_inv :: il.rz_il_op_new_bool_inv
il_xor :: il.rz_il_op_new_bool_xor
il_and :: il.rz_il_op_new_bool_and
il_or :: il.rz_il_op_new_bool_or
il_fne :: il.rz_il_op_new_fneq
il_feq :: il.rz_il_op_new_feq
il_flt :: il.rz_il_op_new_flt
il_fle :: il.rz_il_op_new_fle
il_fgt :: il.rz_il_op_new_fgt
il_fge :: il.rz_il_op_new_fge
il_unsigned :: il.rz_il_op_new_unsigned
il_signed :: il.rz_il_op_new_signed
il_append :: il.rz_il_op_new_append
il_add :: il.rz_il_op_new_add
il_sub :: il.rz_il_op_new_sub
il_mul :: il.rz_il_op_new_mul
il_div :: il.rz_il_op_new_div
il_sdiv :: il.rz_il_op_new_sdiv
il_mod :: il.rz_il_op_new_mod
il_smod :: il.rz_il_op_new_smod
il_shiftl :: il.rz_il_op_new_shiftl
il_shiftr :: il.rz_il_op_new_shiftr
il_shiftra :: il.rz_il_op_new_shiftr_arith
il_logand :: il.rz_il_op_new_log_and
il_logor :: il.rz_il_op_new_log_or
il_logxor :: il.rz_il_op_new_log_xor
il_lognot :: il.rz_il_op_new_log_not
il_neg :: il.rz_il_op_new_neg
il_non_zero :: il.rz_il_op_new_non_zero
il_is_zero :: il.rz_il_op_new_is_zero
il_msb :: il.rz_il_op_new_msb
il_lsb :: il.rz_il_op_new_lsb
il_eq :: il.rz_il_op_new_eq
il_ne :: il.rz_il_op_new_ne
il_ult :: il.rz_il_op_new_ult
il_ule :: il.rz_il_op_new_ule
il_ugt :: il.rz_il_op_new_ugt
il_uge :: il.rz_il_op_new_uge
il_slt :: il.rz_il_op_new_slt
il_sle :: il.rz_il_op_new_sle
il_sgt :: il.rz_il_op_new_sgt
il_sge :: il.rz_il_op_new_sge
il_storewi :: il.rz_il_op_new_storew
il_let :: il.rz_il_op_new_let
il_empty :: il.rz_il_op_new_empty
il_nop :: il.rz_il_op_new_nop
il_branch :: il.rz_il_op_new_branch
il_repeat :: il.rz_il_op_new_repeat
il_jmp :: il.rz_il_op_new_jmp
il_goto :: il.rz_il_op_new_goto
il_extract32 :: il.rz_il_extract32
il_extract64 :: il.rz_il_extract64
il_sextract32 :: il.rz_il_sextract32
il_sextract64 :: il.rz_il_sextract64
il_deposit32 :: il.rz_il_deposit32
il_deposit64 :: il.rz_il_deposit64
il_bswap16 :: il.rz_il_bswap16
il_bswap32 :: il.rz_il_bswap32
il_bitrev32 :: il.rz_il_bitrev32
il_popcount_bytes32 :: il.rz_il_popcount_bytes32
il_deinterleave32 :: il.rz_il_deinterleave32
il_interleave32 :: il.rz_il_interleave32
il_bswap64 :: il.rz_il_bswap64


il_u8 :: #force_inline proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(8, value)
}

il_u16 :: #force_inline proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(16, value)
}

il_u32 :: #force_inline proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(32, value)
}

il_u48 :: #force_inline proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(48, value)
}

il_u64 :: #force_inline proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(64, value)
}

il_s8 :: #force_inline proc "contextless" (value: i64) -> ^il.Pure {
	return il_sn(8, value)
}

il_s16 :: #force_inline proc "contextless" (value: i64) -> ^il.Pure {
	return il_sn(16, value)
}

il_s32 :: #force_inline proc "contextless" (value: i64) -> ^il.Pure {
	return il_sn(32, value)
}

il_s64 :: #force_inline proc "contextless" (value: i64) -> ^il.Pure {
	return il_sn(64, value)
}

il_bool_to_bv :: #force_inline proc "contextless" (condition: ^il.Pure, length: u32) -> ^il.Pure {
	return il_ite(condition, il_un(length, 1), il_un(length, 0))
}

il_floatv16 :: #force_inline proc "contextless" (bits: ^il.Pure) -> ^il.Pure {
	return il_bv2f(.Binary16, bits)
}

il_floatv32 :: #force_inline proc "contextless" (bits: ^il.Pure) -> ^il.Pure {
	return il_bv2f(.Binary32, bits)
}

il_floatv64 :: #force_inline proc "contextless" (bits: ^il.Pure) -> ^il.Pure {
	return il_bv2f(.Binary64, bits)
}

il_floatv128 :: #force_inline proc "contextless" (bits: ^il.Pure) -> ^il.Pure {
	return il_bv2f(.Binary128, bits)
}

il_fqnan :: #force_inline proc "contextless" (format: util.Float_Format) -> ^il.Pure {
	return il.rz_il_op_new_float_from_rz_float(util.rz_float_new_qnan(format))
}

il_fsnan :: #force_inline proc "contextless" (format: util.Float_Format) -> ^il.Pure {
	return il.rz_il_op_new_float_from_rz_float(util.rz_float_new_snan(format))
}

il_shiftl0 :: #force_inline proc "contextless" (value, distance: ^il.Pure) -> ^il.Pure {
	return il_shiftl(il_false(), value, distance)
}

il_shiftr0 :: #force_inline proc "contextless" (value, distance: ^il.Pure) -> ^il.Pure {
	return il_shiftr(il_false(), value, distance)
}

il_load :: #force_inline proc "contextless" (address: ^il.Pure) -> ^il.Pure {
	return il.rz_il_op_new_load(0, address)
}

il_loadw :: #force_inline proc "contextless" (bits: u32, address: ^il.Pure) -> ^il.Pure {
	return il.rz_il_op_new_loadw(0, address, bits)
}

il_loadwi :: #force_inline proc "contextless" (memory: il.Memory_Index, bits: u32, address: ^il.Pure) -> ^il.Pure {
	return il.rz_il_op_new_loadw(memory, address, bits)
}

il_store :: #force_inline proc "contextless" (address, value: ^il.Pure) -> ^il.Effect {
	return il.rz_il_op_new_store(0, address, value)
}

il_storew :: #force_inline proc "contextless" (address, value: ^il.Pure) -> ^il.Effect {
	return il.rz_il_op_new_storew(0, address, value)
}

il_varg :: #force_inline proc "contextless" (name: cstring) -> ^il.Pure {
	return il.rz_il_op_new_var(name, .Global)
}

il_varl :: #force_inline proc "contextless" (name: cstring) -> ^il.Pure {
	return il.rz_il_op_new_var(name, .Local)
}

il_varlp :: #force_inline proc "contextless" (name: cstring) -> ^il.Pure {
	return il.rz_il_op_new_var(name, .Local_Pure)
}

il_setg :: #force_inline proc "contextless" (name: cstring, value: ^il.Pure) -> ^il.Effect {
	return il.rz_il_op_new_set(name, false, value)
}

il_setl :: #force_inline proc "contextless" (name: cstring, value: ^il.Pure) -> ^il.Effect {
	return il.rz_il_op_new_set(name, true, value)
}

// Execute the effects one after the other. The tree is the one of
// rz_il_op_new_seqn(): each sequence has the rest as its second operand.
il_seq :: proc "contextless" (effects: ..^il.Effect) -> ^il.Effect {
	if len(effects) == 0 {
		return il_nop()
	}
	result := effects[len(effects) - 1]
	#reverse for effect in effects[:len(effects) - 1] {
		result = il.rz_il_op_new_seq(effect, result)
	}
	return result
}
