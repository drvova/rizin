// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The type, the values and the operands of TriCore instructions for the analysis.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Bytes which fcall pushes to the stack
@(private = "file")
LINK_BYTES :: 4

@(private = "file")
CONTEXT_BYTES :: 16 * 4

@(private = "file")
WORD_BYTES :: 4

// What is known from the id of an instruction.
@(private = "file")
Class :: struct {
	type:      u32,
	is_signed: bool,
	family:    Analysis_Op_Family,
}

// Instructions of the privileged modes, except those with another family.
@(private = "file")
is_privileged :: proc "contextless" (id: u32) -> bool {
	switch id {
	case cs.TRICORE_INS_MTCR, cs.TRICORE_INS_CACHEI_I, cs.TRICORE_INS_CACHEA_I, cs.TRICORE_INS_RFM:
		return true
	}
	return false
}

// Instructions with packed bytes, half-words or words.
@(private = "file")
is_packed :: proc "contextless" (id: u32) -> bool {
	switch id {
	case cs.TRICORE_INS_ABS_B,
	     cs.TRICORE_INS_ABS_H,
	     cs.TRICORE_INS_ABSDIF_B,
	     cs.TRICORE_INS_ABSDIF_H,
	     cs.TRICORE_INS_ABSDIFS_H,
	     cs.TRICORE_INS_ABSS_H,
	     cs.TRICORE_INS_ADD_B,
	     cs.TRICORE_INS_ADD_H,
	     cs.TRICORE_INS_ADDS_H,
	     cs.TRICORE_INS_ADDS_HU,
	     cs.TRICORE_INS_CLO_H,
	     cs.TRICORE_INS_CLS_H,
	     cs.TRICORE_INS_CLZ_H,
	     cs.TRICORE_INS_CLO_B,
	     cs.TRICORE_INS_CLS_B,
	     cs.TRICORE_INS_CLZ_B,
	     cs.TRICORE_INS_EQ_B,
	     cs.TRICORE_INS_EQ_W,
	     cs.TRICORE_INS_EQ_H,
	     cs.TRICORE_INS_LT_B,
	     cs.TRICORE_INS_LT_BU,
	     cs.TRICORE_INS_LT_H,
	     cs.TRICORE_INS_LT_HU,
	     cs.TRICORE_INS_LT_W,
	     cs.TRICORE_INS_LT_WU,
	     cs.TRICORE_INS_MADD_H,
	     cs.TRICORE_INS_MADDS_H,
	     cs.TRICORE_INS_MADD_Q,
	     cs.TRICORE_INS_MADDS_Q,
	     cs.TRICORE_INS_MADDM_H,
	     cs.TRICORE_INS_MADDMS_H,
	     cs.TRICORE_INS_MADDR_H,
	     cs.TRICORE_INS_MADDRS_H,
	     cs.TRICORE_INS_MADDR_Q,
	     cs.TRICORE_INS_MADDRS_Q,
	     cs.TRICORE_INS_MADDSU_H,
	     cs.TRICORE_INS_MADDSUS_H,
	     cs.TRICORE_INS_MADDSUM_H,
	     cs.TRICORE_INS_MADDSUMS_H,
	     cs.TRICORE_INS_MADDSUR_H,
	     cs.TRICORE_INS_MADDSURS_H,
	     cs.TRICORE_INS_MAX_B,
	     cs.TRICORE_INS_MAX_BU,
	     cs.TRICORE_INS_MAX_H,
	     cs.TRICORE_INS_MAX_HU,
	     cs.TRICORE_INS_MIN_B,
	     cs.TRICORE_INS_MIN_BU,
	     cs.TRICORE_INS_MIN_H,
	     cs.TRICORE_INS_MIN_HU,
	     cs.TRICORE_INS_MSUB_H,
	     cs.TRICORE_INS_MSUBS_H,
	     cs.TRICORE_INS_MSUBAD_H,
	     cs.TRICORE_INS_MSUBADS_H,
	     cs.TRICORE_INS_MSUBADM_H,
	     cs.TRICORE_INS_MSUBADMS_H,
	     cs.TRICORE_INS_MSUBADR_H,
	     cs.TRICORE_INS_MSUBADRS_H,
	     cs.TRICORE_INS_MSUBM_H,
	     cs.TRICORE_INS_MSUBMS_H,
	     cs.TRICORE_INS_MSUBR_H,
	     cs.TRICORE_INS_MSUBRS_H,
	     cs.TRICORE_INS_MUL_H,
	     cs.TRICORE_INS_MULM_H,
	     cs.TRICORE_INS_MULR_H,
	     cs.TRICORE_INS_SH_H,
	     cs.TRICORE_INS_SHA_B,
	     cs.TRICORE_INS_SHA_H,
	     cs.TRICORE_INS_SUB_B,
	     cs.TRICORE_INS_SUB_H:
		return true
	}
	return false
}

@(private = "file")
classify :: proc "contextless" (id: u32) -> Class {
	family: Analysis_Op_Family = .Priv if is_privileged(id) else .Mmx if is_packed(id) else .Cpu
	switch id {
	case cs.TRICORE_INS_FCALLI, cs.TRICORE_INS_CALLI, cs.TRICORE_INS_JLI:
		return {OP_TYPE_IRCALL, false, family}
	case cs.TRICORE_INS_FCALLA,
	     cs.TRICORE_INS_FCALL,
	     cs.TRICORE_INS_CALLA,
	     cs.TRICORE_INS_CALL,
	     cs.TRICORE_INS_JLA,
	     cs.TRICORE_INS_JL:
		return {OP_TYPE_CALL, false, family}
	case cs.TRICORE_INS_FRET, cs.TRICORE_INS_RFM, cs.TRICORE_INS_RET, cs.TRICORE_INS_RFE:
		return {OP_TYPE_RET, false, family}
	case cs.TRICORE_INS_FTOHP,
	     cs.TRICORE_INS_FTOIZ,
	     cs.TRICORE_INS_FTOI,
	     cs.TRICORE_INS_FTOQ31Z,
	     cs.TRICORE_INS_FTOQ31,
	     cs.TRICORE_INS_FTOUZ,
	     cs.TRICORE_INS_FTOU,
	     cs.TRICORE_INS_HPTOF,
	     cs.TRICORE_INS_ITOF,
	     cs.TRICORE_INS_Q31TOF,
	     cs.TRICORE_INS_UTOF:
		return {OP_TYPE_CAST, false, .Fpu}
	case cs.TRICORE_INS_CMP_F:
		return {OP_TYPE_CMP, false, .Fpu}
	case cs.TRICORE_INS_DIV_F:
		return {OP_TYPE_DIV, false, .Fpu}
	case cs.TRICORE_INS_ADD_F, cs.TRICORE_INS_MADD_F:
		return {OP_TYPE_ADD, false, .Fpu}
	case cs.TRICORE_INS_MSUB_F, cs.TRICORE_INS_SUB_F:
		return {OP_TYPE_SUB, false, .Fpu}
	case cs.TRICORE_INS_MUL_F:
		return {OP_TYPE_MUL, false, .Fpu}
	case cs.TRICORE_INS_QSEED_F, cs.TRICORE_INS_UPDFL, cs.TRICORE_INS_UNPACK, cs.TRICORE_INS_PACK:
		return {OP_TYPE_UNK, false, .Fpu}
	case cs.TRICORE_INS_ABSDIFS_B,
	     cs.TRICORE_INS_ABSDIFS_H,
	     cs.TRICORE_INS_ABSDIFS,
	     cs.TRICORE_INS_ABSDIF_B,
	     cs.TRICORE_INS_ABSDIF_H,
	     cs.TRICORE_INS_ABSDIF,
	     cs.TRICORE_INS_ABSS_B,
	     cs.TRICORE_INS_ABSS_H,
	     cs.TRICORE_INS_ABSS,
	     cs.TRICORE_INS_ABS_B,
	     cs.TRICORE_INS_ABS_H,
	     cs.TRICORE_INS_ABS:
		return {OP_TYPE_ABS, false, family}
	case cs.TRICORE_INS_ADDC,
	     cs.TRICORE_INS_ADDIH_A,
	     cs.TRICORE_INS_ADDIH,
	     cs.TRICORE_INS_ADDI,
	     cs.TRICORE_INS_ADDSC_AT,
	     cs.TRICORE_INS_ADDSC_A,
	     cs.TRICORE_INS_ADDS_B,
	     cs.TRICORE_INS_ADDS_H,
	     cs.TRICORE_INS_ADDS,
	     cs.TRICORE_INS_ADDX,
	     cs.TRICORE_INS_ADD_A,
	     cs.TRICORE_INS_ADD_B,
	     cs.TRICORE_INS_ADD_H,
	     cs.TRICORE_INS_ADD,
	     cs.TRICORE_INS_CADDN_A,
	     cs.TRICORE_INS_CADDN,
	     cs.TRICORE_INS_CADD_A,
	     cs.TRICORE_INS_CADD,
	     cs.TRICORE_INS_MADDMS_H,
	     cs.TRICORE_INS_MADDMS,
	     cs.TRICORE_INS_MADDM_H,
	     cs.TRICORE_INS_MADDM_Q,
	     cs.TRICORE_INS_MADDM,
	     cs.TRICORE_INS_MADDRS_H,
	     cs.TRICORE_INS_MADDRS_Q,
	     cs.TRICORE_INS_MADDR_H,
	     cs.TRICORE_INS_MADDR_Q,
	     cs.TRICORE_INS_MADDSUMS_H,
	     cs.TRICORE_INS_MADDSUM_H,
	     cs.TRICORE_INS_MADDSURS_H,
	     cs.TRICORE_INS_MADDSUR_H,
	     cs.TRICORE_INS_MADDSUS_H,
	     cs.TRICORE_INS_MADDSU_H,
	     cs.TRICORE_INS_MADDS_H,
	     cs.TRICORE_INS_MADDS_Q,
	     cs.TRICORE_INS_MADDS,
	     cs.TRICORE_INS_MADD_H,
	     cs.TRICORE_INS_MADD_Q,
	     cs.TRICORE_INS_MADD:
		return {OP_TYPE_ADD, true, family}
	case cs.TRICORE_INS_ADDS_HU,
	     cs.TRICORE_INS_ADDS_BU,
	     cs.TRICORE_INS_ADDS_U,
	     cs.TRICORE_INS_MADDMS_U,
	     cs.TRICORE_INS_MADDM_U,
	     cs.TRICORE_INS_MADDS_U,
	     cs.TRICORE_INS_MADD_U:
		return {OP_TYPE_ADD, false, family}
	case cs.TRICORE_INS_AND_LT, cs.TRICORE_INS_AND_GE:
		return {OP_TYPE_AND, true, family}
	case cs.TRICORE_INS_ANDN_T,
	     cs.TRICORE_INS_ANDN,
	     cs.TRICORE_INS_AND_ANDN_T,
	     cs.TRICORE_INS_AND_AND_T,
	     cs.TRICORE_INS_AND_EQ,
	     cs.TRICORE_INS_AND_GE_U,
	     cs.TRICORE_INS_AND_LT_U,
	     cs.TRICORE_INS_AND_NE,
	     cs.TRICORE_INS_AND_NOR_T,
	     cs.TRICORE_INS_AND_OR_T,
	     cs.TRICORE_INS_AND_T,
	     cs.TRICORE_INS_AND:
		return {OP_TYPE_AND, false, family}
	case cs.TRICORE_INS_BISR,
	     cs.TRICORE_INS_SYSCALL,
	     cs.TRICORE_INS_DISABLE,
	     cs.TRICORE_INS_ENABLE,
	     cs.TRICORE_INS_SVLCX,
	     cs.TRICORE_INS_RESTORE:
		return {OP_TYPE_SWI, false, .Unknown}
	case cs.TRICORE_INS_CRC32B_W, cs.TRICORE_INS_CRC32L_W, cs.TRICORE_INS_CRC32_B, cs.TRICORE_INS_CRCN:
		return {OP_TYPE_CRYPTO, false, .Crypto}
	case cs.TRICORE_INS_DIV:
		return {OP_TYPE_DIV, true, family}
	case cs.TRICORE_INS_DIV_U:
		return {OP_TYPE_DIV, false, family}
	case cs.TRICORE_INS_DEBUG, cs.TRICORE_INS_NOP:
		return {OP_TYPE_NOP, false, family}
	case cs.TRICORE_INS_NOR_T, cs.TRICORE_INS_NOR:
		return {OP_TYPE_NOR, false, family}
	case cs.TRICORE_INS_EXTR:
		return {OP_TYPE_REG, true, family}
	case cs.TRICORE_INS_DEXTR,
	     cs.TRICORE_INS_EXTR_U,
	     cs.TRICORE_INS_INSERT,
	     cs.TRICORE_INS_INSN_T,
	     cs.TRICORE_INS_INS_T:
		return {OP_TYPE_REG, false, family}
	case cs.TRICORE_INS_WAIT, cs.TRICORE_INS_ISYNC, cs.TRICORE_INS_DSYNC:
		return {OP_TYPE_SYNC, false, .Thread}
	case cs.TRICORE_INS_DVINIT_B,
	     cs.TRICORE_INS_DVINIT_H,
	     cs.TRICORE_INS_DVINIT,
	     cs.TRICORE_INS_DVSTEP,
	     cs.TRICORE_INS_IXMIN,
	     cs.TRICORE_INS_IXMAX,
	     cs.TRICORE_INS_MAX_B,
	     cs.TRICORE_INS_MAX_H,
	     cs.TRICORE_INS_MAX,
	     cs.TRICORE_INS_MIN_B,
	     cs.TRICORE_INS_MIN_H,
	     cs.TRICORE_INS_MIN,
	     cs.TRICORE_INS_SAT_H,
	     cs.TRICORE_INS_SAT_B:
		return {OP_TYPE_UNK, true, family}
	case cs.TRICORE_INS_LOOPU, cs.TRICORE_INS_JA, cs.TRICORE_INS_J:
		return {OP_TYPE_JMP, false, family}
	case cs.TRICORE_INS_JI:
		return {OP_TYPE_IRJMP, false, family}
	case cs.TRICORE_INS_JEQ,
	     cs.TRICORE_INS_JEQ_A,
	     cs.TRICORE_INS_JNE,
	     cs.TRICORE_INS_JNEI,
	     cs.TRICORE_INS_JNED,
	     cs.TRICORE_INS_JNE_A,
	     cs.TRICORE_INS_JZ_T,
	     cs.TRICORE_INS_JNZ_A,
	     cs.TRICORE_INS_JNZ_T,
	     cs.TRICORE_INS_JGE,
	     cs.TRICORE_INS_JLT:
		return {OP_TYPE_CJMP, true, family}
	case cs.TRICORE_INS_JLT_U,
	     cs.TRICORE_INS_JGE_U,
	     cs.TRICORE_INS_JGEZ,
	     cs.TRICORE_INS_JGTZ,
	     cs.TRICORE_INS_JLEZ,
	     cs.TRICORE_INS_JLTZ,
	     cs.TRICORE_INS_JNZ,
	     cs.TRICORE_INS_JZ_A,
	     cs.TRICORE_INS_JZ,
	     cs.TRICORE_INS_LOOP:
		return {OP_TYPE_CJMP, false, family}
	case cs.TRICORE_INS_LDLCX,
	     cs.TRICORE_INS_LDUCX,
	     cs.TRICORE_INS_LDMST,
	     cs.TRICORE_INS_LD_A,
	     cs.TRICORE_INS_LD_BU,
	     cs.TRICORE_INS_LD_B,
	     cs.TRICORE_INS_LD_DA,
	     cs.TRICORE_INS_LD_D,
	     cs.TRICORE_INS_LD_HU,
	     cs.TRICORE_INS_LD_H,
	     cs.TRICORE_INS_LD_Q,
	     cs.TRICORE_INS_LD_W:
		return {OP_TYPE_LOAD, false, family}
	case cs.TRICORE_INS_LEA, cs.TRICORE_INS_LHA:
		return {OP_TYPE_LEA, false, family}
	case cs.TRICORE_INS_LT_B,
	     cs.TRICORE_INS_LT_A,
	     cs.TRICORE_INS_LT_H,
	     cs.TRICORE_INS_LT_W,
	     cs.TRICORE_INS_LT,
	     cs.TRICORE_INS_GE:
		return {OP_TYPE_CMP, true, family}
	case cs.TRICORE_INS_LT_BU,
	     cs.TRICORE_INS_LT_HU,
	     cs.TRICORE_INS_LT_U,
	     cs.TRICORE_INS_LT_WU,
	     cs.TRICORE_INS_GE_A,
	     cs.TRICORE_INS_GE_U,
	     cs.TRICORE_INS_EQANY_B,
	     cs.TRICORE_INS_EQANY_H,
	     cs.TRICORE_INS_EQZ_A,
	     cs.TRICORE_INS_EQ_A,
	     cs.TRICORE_INS_EQ_B,
	     cs.TRICORE_INS_EQ_H,
	     cs.TRICORE_INS_EQ_W,
	     cs.TRICORE_INS_EQ,
	     cs.TRICORE_INS_CMPSWAP_W:
		return {OP_TYPE_CMP, false, family}
	case cs.TRICORE_INS_MOVH_A,
	     cs.TRICORE_INS_MOVH,
	     cs.TRICORE_INS_MOVZ_A,
	     cs.TRICORE_INS_MOV_AA,
	     cs.TRICORE_INS_MOV_A,
	     cs.TRICORE_INS_MOV_D,
	     cs.TRICORE_INS_MOV_U,
	     cs.TRICORE_INS_MOV,
	     cs.TRICORE_INS_CMOVN,
	     cs.TRICORE_INS_CMOV,
	     cs.TRICORE_INS_MFCR,
	     cs.TRICORE_INS_MTCR,
	     cs.TRICORE_INS_BMERGE,
	     cs.TRICORE_INS_BSPLIT,
	     cs.TRICORE_INS_SHUFFLE:
		return {OP_TYPE_MOV, false, family}
	case cs.TRICORE_INS_MSUBADMS_H,
	     cs.TRICORE_INS_MSUBADM_H,
	     cs.TRICORE_INS_MSUBADRS_H,
	     cs.TRICORE_INS_MSUBADR_H,
	     cs.TRICORE_INS_MSUBADS_H,
	     cs.TRICORE_INS_MSUBAD_H,
	     cs.TRICORE_INS_MSUBMS_H,
	     cs.TRICORE_INS_MSUBMS,
	     cs.TRICORE_INS_MSUBM_H,
	     cs.TRICORE_INS_MSUBM_Q,
	     cs.TRICORE_INS_MSUBM,
	     cs.TRICORE_INS_MSUBRS_H,
	     cs.TRICORE_INS_MSUBRS_Q,
	     cs.TRICORE_INS_MSUBR_H,
	     cs.TRICORE_INS_MSUBR_Q,
	     cs.TRICORE_INS_MSUBS_H,
	     cs.TRICORE_INS_MSUBS_Q,
	     cs.TRICORE_INS_MSUBS,
	     cs.TRICORE_INS_MSUB_H,
	     cs.TRICORE_INS_MSUB_Q,
	     cs.TRICORE_INS_MSUB,
	     cs.TRICORE_INS_CSUBN_A,
	     cs.TRICORE_INS_CSUBN,
	     cs.TRICORE_INS_CSUB_A,
	     cs.TRICORE_INS_CSUB,
	     cs.TRICORE_INS_SUBC,
	     cs.TRICORE_INS_SUBSC_A,
	     cs.TRICORE_INS_SUBS_B,
	     cs.TRICORE_INS_SUBS_H,
	     cs.TRICORE_INS_SUBS,
	     cs.TRICORE_INS_SUBX,
	     cs.TRICORE_INS_SUB_A,
	     cs.TRICORE_INS_SUB_B,
	     cs.TRICORE_INS_SUB_H,
	     cs.TRICORE_INS_SUB,
	     cs.TRICORE_INS_RSUBS,
	     cs.TRICORE_INS_RSUB:
		return {OP_TYPE_SUB, true, family}
	case cs.TRICORE_INS_RSUBS_U,
	     cs.TRICORE_INS_SUBS_U,
	     cs.TRICORE_INS_SUBS_HU,
	     cs.TRICORE_INS_SUBS_BU,
	     cs.TRICORE_INS_MSUB_U,
	     cs.TRICORE_INS_MSUBS_U,
	     cs.TRICORE_INS_MSUBM_U,
	     cs.TRICORE_INS_MSUBMS_U:
		return {OP_TYPE_SUB, false, family}
	case cs.TRICORE_INS_MULMS_H,
	     cs.TRICORE_INS_MULM_H,
	     cs.TRICORE_INS_MULM,
	     cs.TRICORE_INS_MULR_H,
	     cs.TRICORE_INS_MULR_Q,
	     cs.TRICORE_INS_MULS,
	     cs.TRICORE_INS_MUL_H,
	     cs.TRICORE_INS_MUL_Q,
	     cs.TRICORE_INS_MUL:
		return {OP_TYPE_MUL, true, family}
	case cs.TRICORE_INS_MUL_U, cs.TRICORE_INS_MULS_U, cs.TRICORE_INS_MULM_U:
		return {OP_TYPE_MUL, false, family}
	case cs.TRICORE_INS_NOT:
		return {OP_TYPE_NOT, false, family}
	case cs.TRICORE_INS_ORN_T,
	     cs.TRICORE_INS_ORN,
	     cs.TRICORE_INS_OR_ANDN_T,
	     cs.TRICORE_INS_OR_AND_T,
	     cs.TRICORE_INS_OR_EQ,
	     cs.TRICORE_INS_OR_GE,
	     cs.TRICORE_INS_OR_LT,
	     cs.TRICORE_INS_OR_NE,
	     cs.TRICORE_INS_OR_NOR_T,
	     cs.TRICORE_INS_OR_OR_T,
	     cs.TRICORE_INS_OR_T,
	     cs.TRICORE_INS_OR:
		return {OP_TYPE_OR, true, family}
	case cs.TRICORE_INS_OR_LT_U, cs.TRICORE_INS_OR_GE_U:
		return {OP_TYPE_OR, false, family}
	case cs.TRICORE_INS_SH_LT, cs.TRICORE_INS_SH_GE:
		return {OP_TYPE_SHL, true, family}
	case cs.TRICORE_INS_SELN_A,
	     cs.TRICORE_INS_SELN,
	     cs.TRICORE_INS_SEL_A,
	     cs.TRICORE_INS_SEL,
	     cs.TRICORE_INS_SHAS,
	     cs.TRICORE_INS_SHA_B,
	     cs.TRICORE_INS_SHA_H,
	     cs.TRICORE_INS_SHA,
	     cs.TRICORE_INS_SH_ANDN_T,
	     cs.TRICORE_INS_SH_AND_T,
	     cs.TRICORE_INS_SH_B,
	     cs.TRICORE_INS_SH_EQ,
	     cs.TRICORE_INS_SH_GE_U,
	     cs.TRICORE_INS_SH_H,
	     cs.TRICORE_INS_SH_LT_U,
	     cs.TRICORE_INS_SH_NAND_T,
	     cs.TRICORE_INS_SH_NE,
	     cs.TRICORE_INS_SH_NOR_T,
	     cs.TRICORE_INS_SH_ORN_T,
	     cs.TRICORE_INS_SH_OR_T,
	     cs.TRICORE_INS_SH_XNOR_T,
	     cs.TRICORE_INS_SH_XOR_T,
	     cs.TRICORE_INS_SH:
		return {OP_TYPE_SHL, false, family}
	case cs.TRICORE_INS_STLCX,
	     cs.TRICORE_INS_STUCX,
	     cs.TRICORE_INS_ST_A,
	     cs.TRICORE_INS_ST_B,
	     cs.TRICORE_INS_ST_DA,
	     cs.TRICORE_INS_ST_D,
	     cs.TRICORE_INS_ST_H,
	     cs.TRICORE_INS_ST_Q,
	     cs.TRICORE_INS_ST_T,
	     cs.TRICORE_INS_ST_W:
		return {OP_TYPE_STORE, false, family}
	case cs.TRICORE_INS_TRAPSV, cs.TRICORE_INS_TRAPV:
		return {OP_TYPE_TRAP, false, family}
	case cs.TRICORE_INS_XOR_LT, cs.TRICORE_INS_XOR_EQ:
		return {OP_TYPE_XOR, true, family}
	case cs.TRICORE_INS_XNOR_T,
	     cs.TRICORE_INS_XNOR,
	     cs.TRICORE_INS_XOR_GE_U,
	     cs.TRICORE_INS_XOR_GE,
	     cs.TRICORE_INS_XOR_LT_U,
	     cs.TRICORE_INS_XOR_NE,
	     cs.TRICORE_INS_XOR,
	     cs.TRICORE_INS_XOR_T:
		return {OP_TYPE_XOR, false, family}
	}
	return {OP_TYPE_UNK, false, family}
}

@(private = "file")
condition_of :: proc "contextless" (id: u32) -> types.Condition {
	switch id {
	case cs.TRICORE_INS_JEQ, cs.TRICORE_INS_JEQ_A, cs.TRICORE_INS_JZ, cs.TRICORE_INS_JZ_A, cs.TRICORE_INS_JZ_T:
		return .Eq
	case cs.TRICORE_INS_JNE,
	     cs.TRICORE_INS_JNE_A,
	     cs.TRICORE_INS_JNED,
	     cs.TRICORE_INS_JNEI,
	     cs.TRICORE_INS_JNZ,
	     cs.TRICORE_INS_JNZ_A,
	     cs.TRICORE_INS_JNZ_T,
	     cs.TRICORE_INS_LOOP:
		return .Ne
	case cs.TRICORE_INS_JGE, cs.TRICORE_INS_JGE_U, cs.TRICORE_INS_JGEZ:
		return .Ge
	case cs.TRICORE_INS_JGTZ:
		return .Gt
	case cs.TRICORE_INS_JLEZ:
		return .Le
	case cs.TRICORE_INS_JLT, cs.TRICORE_INS_JLT_U, cs.TRICORE_INS_JLTZ:
		return .Lt
	}
	return .Al
}

// The name of a register in the profile. Capstone has another one for the stack pointer.
@(private = "file")
profile_name :: proc "contextless" (handle: cs.csh, register: u32) -> cstring {
	return "a10" if register == cs.TRICORE_REG_A10 else cs.cs_reg_name(handle, register)
}

@(private = "file")
is_stack_pointer :: proc "contextless" (operand: ^cs.cs_tricore_op) -> bool {
	return operand.type == cs.TRICORE_OP_REG && operand.reg == cs.TRICORE_REG_A10
}

// Whether an operand is the stack pointer or an address relative to it.
@(private = "file")
is_stack_operand :: proc "contextless" (operand: ^cs.cs_tricore_op) -> bool {
	return is_stack_pointer(operand) || operand.type == cs.TRICORE_OP_MEM && operand.mem.base == cs.TRICORE_REG_A10
}

// The target of a direct jump: the last operand.
@(private = "file")
jump_target :: proc "contextless" (operands: []cs.cs_tricore_op) -> u64 {
	if len(operands) == 0 || operands[len(operands) - 1].type != cs.TRICORE_OP_IMM {
		util.warn_if_reached()
		return 0
	}
	return u64(u32(operands[len(operands) - 1].imm))
}

// The register with the target of an indirect jump or call.
@(private = "file")
jump_register :: proc "contextless" (handle: cs.csh, operands: []cs.cs_tricore_op) -> cstring {
	if len(operands) == 0 {
		util.warn_if_reached()
		return nil
	}
	return profile_name(handle, operands[0].reg) if operands[0].type == cs.TRICORE_OP_REG else nil
}

// Adds the constant of `add sp, 8` or `sub.a sp, 8`. A push has a positive change.
@(private = "file")
set_constant :: proc "contextless" (op: ^Analysis_Op, operands: []cs.cs_tricore_op, is_subtraction: bool) {
	if len(operands) < 2 || operands[1].type != cs.TRICORE_OP_IMM {
		return
	}
	constant := operands[1].imm
	op.val = u64(constant)
	if is_stack_pointer(&operands[0]) {
		op.stackop = .Inc
		op.stackptr = constant if is_subtraction else -constant
	}
}

// Sets everything in op which depends on the kind of the instruction.
tricore_analyze_type :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn, op: ^Analysis_Op) {
	details := &instruction.detail.tricore
	operands := details.operands[:details.op_count]
	class := classify(instruction.id)
	op.type = class.type
	op.family = class.family
	if class.is_signed {
		op.sign = true
	}
	switch class.type {
	case OP_TYPE_CALL, OP_TYPE_JMP:
		op.jump = jump_target(operands)
	case OP_TYPE_IRCALL, OP_TYPE_IRJMP:
		op.reg = jump_register(handle, operands)
	case OP_TYPE_CJMP:
		op.jump = jump_target(operands)
		op.fail = instruction.address + u64(instruction.size)
		op.cond = condition_of(instruction.id)
	}
	switch instruction.id {
	case cs.TRICORE_INS_FCALL, cs.TRICORE_INS_FCALLA, cs.TRICORE_INS_FCALLI:
		op.stackop = .Inc
		op.stackptr = LINK_BYTES
	case cs.TRICORE_INS_FRET:
		op.stackop = .Inc
		op.stackptr = -LINK_BYTES
	case cs.TRICORE_INS_CALL,
	     cs.TRICORE_INS_CALLA,
	     cs.TRICORE_INS_CALLI,
	     cs.TRICORE_INS_RET,
	     cs.TRICORE_INS_RFE:
		op.stackop = .Get
	case cs.TRICORE_INS_RFM:
		op.stackop = .Set
	case cs.TRICORE_INS_ADDC,
	     cs.TRICORE_INS_ADDIH_A,
	     cs.TRICORE_INS_ADDIH,
	     cs.TRICORE_INS_ADDI,
	     cs.TRICORE_INS_ADDSC_AT,
	     cs.TRICORE_INS_ADDSC_A,
	     cs.TRICORE_INS_ADDS_B,
	     cs.TRICORE_INS_ADDS_H,
	     cs.TRICORE_INS_ADDS,
	     cs.TRICORE_INS_ADDX,
	     cs.TRICORE_INS_ADD_A,
	     cs.TRICORE_INS_ADD_B,
	     cs.TRICORE_INS_ADD_H,
	     cs.TRICORE_INS_ADD,
	     cs.TRICORE_INS_CADDN_A,
	     cs.TRICORE_INS_CADDN,
	     cs.TRICORE_INS_CADD_A,
	     cs.TRICORE_INS_CADD,
	     cs.TRICORE_INS_ADDS_HU,
	     cs.TRICORE_INS_ADDS_BU,
	     cs.TRICORE_INS_ADDS_U:
		set_constant(op, operands, false)
	case cs.TRICORE_INS_MSUBADMS_H,
	     cs.TRICORE_INS_MSUBADM_H,
	     cs.TRICORE_INS_MSUBADRS_H,
	     cs.TRICORE_INS_MSUBADR_H,
	     cs.TRICORE_INS_MSUBADS_H,
	     cs.TRICORE_INS_MSUBAD_H,
	     cs.TRICORE_INS_MSUBMS_H,
	     cs.TRICORE_INS_MSUBMS,
	     cs.TRICORE_INS_MSUBM_H,
	     cs.TRICORE_INS_MSUBM_Q,
	     cs.TRICORE_INS_MSUBM,
	     cs.TRICORE_INS_MSUBRS_H,
	     cs.TRICORE_INS_MSUBRS_Q,
	     cs.TRICORE_INS_MSUBR_H,
	     cs.TRICORE_INS_MSUBR_Q,
	     cs.TRICORE_INS_MSUBS_H,
	     cs.TRICORE_INS_MSUBS_Q,
	     cs.TRICORE_INS_MSUBS,
	     cs.TRICORE_INS_MSUB_H,
	     cs.TRICORE_INS_MSUB_Q,
	     cs.TRICORE_INS_MSUB,
	     cs.TRICORE_INS_CSUBN_A,
	     cs.TRICORE_INS_CSUBN,
	     cs.TRICORE_INS_CSUB_A,
	     cs.TRICORE_INS_CSUB,
	     cs.TRICORE_INS_SUBC,
	     cs.TRICORE_INS_SUBSC_A,
	     cs.TRICORE_INS_SUBS_B,
	     cs.TRICORE_INS_SUBS_H,
	     cs.TRICORE_INS_SUBS,
	     cs.TRICORE_INS_SUBX,
	     cs.TRICORE_INS_SUB_A,
	     cs.TRICORE_INS_SUB_B,
	     cs.TRICORE_INS_SUB_H,
	     cs.TRICORE_INS_SUB,
	     cs.TRICORE_INS_RSUBS,
	     cs.TRICORE_INS_RSUB,
	     cs.TRICORE_INS_RSUBS_U,
	     cs.TRICORE_INS_SUBS_U,
	     cs.TRICORE_INS_SUBS_HU,
	     cs.TRICORE_INS_SUBS_BU,
	     cs.TRICORE_INS_MSUB_U,
	     cs.TRICORE_INS_MSUBS_U,
	     cs.TRICORE_INS_MSUBM_U,
	     cs.TRICORE_INS_MSUBMS_U:
		set_constant(op, operands, true)
	case cs.TRICORE_INS_LDLCX, cs.TRICORE_INS_LDUCX:
		op.refptr = CONTEXT_BYTES
		op.stackop = .Get
	case cs.TRICORE_INS_LDMST,
	     cs.TRICORE_INS_LD_A,
	     cs.TRICORE_INS_LD_BU,
	     cs.TRICORE_INS_LD_B,
	     cs.TRICORE_INS_LD_DA,
	     cs.TRICORE_INS_LD_D,
	     cs.TRICORE_INS_LD_HU,
	     cs.TRICORE_INS_LD_H,
	     cs.TRICORE_INS_LD_Q,
	     cs.TRICORE_INS_LD_W:
		op.refptr = WORD_BYTES
		if len(operands) >= 2 && is_stack_operand(&operands[1]) {
			op.stackop = .Get
		}
	case cs.TRICORE_INS_STLCX, cs.TRICORE_INS_STUCX:
		op.ptrsize = CONTEXT_BYTES
		op.stackop = .Get
		switch details.operands[0].type {
		case cs.TRICORE_OP_IMM:
			op.ptr = details.operands[0].imm
		case cs.TRICORE_OP_MEM:
			op.ptr = details.operands[0].mem.disp
		case:
			op.ptr = -1
		}
	case cs.TRICORE_INS_ST_A,
	     cs.TRICORE_INS_ST_B,
	     cs.TRICORE_INS_ST_DA,
	     cs.TRICORE_INS_ST_D,
	     cs.TRICORE_INS_ST_H,
	     cs.TRICORE_INS_ST_Q,
	     cs.TRICORE_INS_ST_T,
	     cs.TRICORE_INS_ST_W:
		op.ptrsize = WORD_BYTES
		if details.operands[0].type == cs.TRICORE_OP_IMM {
			op.ptr = details.operands[0].imm
			break
		}
		op.ptr = 0
		if is_stack_operand(&details.operands[0]) {
			op.stackop = .Set
		}
	case cs.TRICORE_INS_MOVH_A,
	     cs.TRICORE_INS_MOVH,
	     cs.TRICORE_INS_MOVZ_A,
	     cs.TRICORE_INS_MOV_AA,
	     cs.TRICORE_INS_MOV_A,
	     cs.TRICORE_INS_MOV_D,
	     cs.TRICORE_INS_MOV_U,
	     cs.TRICORE_INS_MOV,
	     cs.TRICORE_INS_CMOVN,
	     cs.TRICORE_INS_CMOV:
		if operands[0].type == cs.TRICORE_OP_REG {
			op.reg = profile_name(handle, operands[0].reg)
		}
		if len(operands) == 2 && operands[1].type == cs.TRICORE_OP_IMM {
			op.val = u64(operands[1].imm)
		}
	}
}

@(private = "file")
new_value :: proc "contextless" (handle: cs.csh, operand: ^cs.cs_tricore_op, registers: ^regs.Reg) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	switch operand.type {
	case cs.TRICORE_OP_IMM:
		value.type = .Imm
		value.imm = operand.imm
	case cs.TRICORE_OP_REG:
		value.type = .Reg
		value.reg = regs.rz_reg_get(registers, profile_name(handle, operand.reg), c.int(regs.Register_Type.Any))
	case cs.TRICORE_OP_MEM:
		value.type = .Mem
		value.reg = regs.rz_reg_get(registers, profile_name(handle, u32(operand.mem.base)), c.int(regs.Register_Type.Any))
		value.delta = operand.mem.disp
	case:
		value.type = .Unk
	}
	if operand.access & cs.CS_AC_READ != 0 {
		value.access |= ACC_R
	}
	if operand.access & cs.CS_AC_WRITE != 0 {
		value.access |= ACC_W
	}
	return value
}

// Sets the sources and the destination, which is the first written operand.
tricore_fill_values :: proc "contextless" (
	handle: cs.csh,
	instruction: ^cs.cs_insn,
	registers: ^regs.Reg,
	op: ^Analysis_Op,
) {
	details := &instruction.detail.tricore
	sources := 0
	for &operand in details.operands[:details.op_count] {
		if operand.access & cs.CS_AC_READ != 0 && sources < len(op.src) {
			op.src[sources] = new_value(handle, &operand, registers)
			sources += 1
		}
		if operand.access & cs.CS_AC_WRITE != 0 && op.dst == nil {
			op.dst = new_value(handle, &operand, registers)
		}
	}
}

// Returns the operands for `opex` of the instruction.
tricore_operands_data :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	details := &instruction.detail.tricore
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.TRICORE_OP_REG:
			util.rz_structured_data_map_add_string(operand, "type", "reg")
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.TRICORE_OP_IMM:
			util.rz_structured_data_map_add_string(operand, "type", "imm")
			util.rz_structured_data_map_add_signed(operand, "value", op.imm)
		case cs.TRICORE_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "type", "mem")
			if op.mem.base != cs.TRICORE_REG_INVALID {
				util.rz_structured_data_map_add_string(operand, "base", cs.cs_reg_name(handle, u32(op.mem.base)))
			}
			util.rz_structured_data_map_add_signed(operand, "disp", op.mem.disp)
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}
