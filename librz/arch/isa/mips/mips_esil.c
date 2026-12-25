// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "mips_internal.h"
#include <capstone/capstone.h>
#include <capstone/mips.h>

// ESIL macros:
// put the sign bit on the stack
#define ES_IS_NEGATIVE(arg) "1," arg ",<<<,1,&"

// call with delay slot
#define ES_CALL_DR(ra, addr) "pc,4,+," ra ",=," ES_J(addr)
#define ES_CALL_D(addr)      ES_CALL_DR("ra", addr)

// call without delay slot
#define ES_CALL_NDR(ra, addr) "pc," ra ",=," ES_J(addr)
#define ES_CALL_ND(addr)      ES_CALL_NDR("ra", addr)

// the conditional calls write the link register even when the branch is not taken
#define ES_LINK_D()  "pc,4,+,ra,=,"
#define ES_LINK_ND() "pc,ra,=,"

#define USE_DS 0
#if USE_DS
// emit ERR trap if executed in a delay slot
#define ES_TRAP_DS() "$ds,!,!,?{,$$,1,TRAP,BREAK,},"
// jump to address
#define ES_J(addr) addr ",SETJT,1,SETD"
#else
#define ES_TRAP_DS() ""
#define ES_J(addr)   addr ",pc,="
#endif

#define ES_B(x) "0xff," x ",&"
#define ES_H(x) "0xffff," x ",&"
#define ES_W(x) "0xffffffff," x ",&"

// sign extend 32 -> 64
#define ES_SIGN32_64(arg) es_sign_n_64(gprlen, op, arg, 32)

#define ES_ADD_CK32_OVERF(x, y, z) es_add_ck(gprlen, op, x, y, z, 32)
#define ES_ADD_CK64_OVERF(x, y, z) es_add_ck(gprlen, op, x, y, z, 64)

// sets the first operand to the value; the result of an operation on words is sign extended to 64 bits
#define ES_SET(value, ...) rz_strbuf_appendf(&op->esil, value ",%s,=", __VA_ARGS__, ARG(0))
#define ES_SET_WORD(value, ...) \
	rz_strbuf_appendf(&op->esil, gprlen > 32 ? "32," value ",~,%s,=" : value ",%s,=", __VA_ARGS__, ARG(0))

// the 16-bit forms with 2 operands use the destination also as first source
#define SRC1() (OPCOUNT() > 2 ? 1 : 0)
#define SRC2() (OPCOUNT() > 2 ? 2 : 1)

#if CS_NEXT_VERSION < 6
#define IS_ALIAS() (true) // the 16-bit forms are not supported
#else
#define IS_ALIAS() (insn->is_alias)
#endif

static inline void es_sign_n_64(ut32 gprlen, RzAnalysisOp *op, const char *arg, int bit) {
	if (gprlen == 64) {
		rz_strbuf_appendf(&op->esil, ",%d,%s,~,%s,=,", bit, arg, arg);
	} else {
		rz_strbuf_append(&op->esil, ",");
	}
}

/// Traps when the sign of the sum differs from the signs of both operands.
static inline void es_add_ck(ut32 gprlen, RzAnalysisOp *op, const char *a1, const char *a2, const char *re, int bit) {
	ut64 mask = 1ULL << (bit - 1);
	rz_strbuf_appendf(&op->esil, "0x%" PFMT64x ",%s,%s,+,%s,^,%s,%s,+,%s,^,&,&,?{,$$,1,TRAP,}{,",
		mask, a1, a2, a1, a1, a2, a2);
	rz_strbuf_appendf(&op->esil, bit < gprlen ? "32,%s,%s,+,~,%s,=,}" : "%s,%s,+,%s,=,}", a1, a2, re);
}

#if CS_NEXT_VERSION < 6
#define IS_ZERO_REG(x) (REGID(x) == MIPS_REG_ZERO)
#else
#define IS_ZERO_REG(x) (REGID(x) == MIPS_REG_ZERO || REGID(x) == MIPS_REG_ZERO_64 || REGID(x) == MIPS_REG_ZERO_NM)
#endif // CS_NEXT_VERSION

#define PROTECT_ZERO() \
	if (IS_ZERO_REG(0)) { \
		rz_strbuf_appendf(&op->esil, ","); \
	} else

#define ESIL_LOAD(size) \
	if (!address) { \
		return -1; \
	} \
	PROTECT_ZERO() { \
		rz_strbuf_appendf(&op->esil, "%s,[" size "],%s,=", \
			address, REG(0)); \
	}

#define ESIL_STORE(size) \
	do { \
		if (!address) { \
			return -1; \
		} \
		rz_strbuf_appendf(&op->esil, "%s,%s,=[" size "]", ARG(0), address); \
	} while (0)

#define ESIL_LOAD_SIGNED(size, bits) \
	if (!address) { \
		return -1; \
	} \
	PROTECT_ZERO() { \
		rz_strbuf_appendf(&op->esil, bits ",%s,[" size "],~,%s,=", \
			address, REG(0)); \
	}

/// Checks that only HI and LO are used and none of the additional accumulators of the DSP module.
static bool uses_hi_lo(cs_insn *insn) {
#if CS_NEXT_VERSION >= 6
	for (int i = 0; i < OPCOUNT(); i++) {
		switch (IS_REG(i) ? REGID(i) : MIPS_REG_INVALID) {
		case MIPS_REG_AC1:
		case MIPS_REG_AC2:
		case MIPS_REG_AC3:
		case MIPS_REG_HI1:
		case MIPS_REG_HI2:
		case MIPS_REG_HI3:
		case MIPS_REG_LO1:
		case MIPS_REG_LO2:
		case MIPS_REG_LO3:
			return false;
		default:
			break;
		}
	}
#endif
	return true;
}

static const char *arg(csh *handle, cs_insn *insn, char *buf, int n) {
	*buf = 0;
	switch (insn->detail->mips.operands[n].type) {
	case MIPS_OP_INVALID:
		break;
	case MIPS_OP_REG:
		sprintf(buf, "%s",
			cs_reg_name(*handle,
				insn->detail->mips.operands[n].reg));
		break;
	case MIPS_OP_IMM: {
		st64 x = (st64)insn->detail->mips.operands[n].imm;
		sprintf(buf, "%" PFMT64d, x);
	} break;
	case MIPS_OP_MEM: {
		int disp = insn->detail->mips.operands[n].mem.disp;
		if (disp < 0) {
			sprintf(buf, "%" PFMT64d ",%s,-",
				(ut64)-insn->detail->mips.operands[n].mem.disp,
				cs_reg_name(*handle,
					insn->detail->mips.operands[n].mem.base));
		} else {
			sprintf(buf, "0x%" PFMT64x ",%s,+",
				(ut64)insn->detail->mips.operands[n].mem.disp,
				cs_reg_name(*handle,
					insn->detail->mips.operands[n].mem.base));
		}
	} break;
	}
	return buf;
}

#define ARG(x) (*str[x] != 0) ? str[x] : arg(handle, insn, str[x], x)

/// Address of the operands 1 (and 2) of loads and stores, NULL if capstone does not give it.
static const char *memory_address(csh *handle, cs_insn *insn, char *buf, size_t size, char str[8][32]) {
	if (OPCOUNT() < 2) {
		return NULL;
	}
	if (IS_MEM(1)) {
		return ARG(1);
	}
	if (OPCOUNT() < 3 || !IS_REG(1) || !IS_REG(2)) {
		return NULL;
	}
	// index and base
	snprintf(buf, size, "%s,%s,+", REG(1), REG(2));
	return buf;
}

#define ES_ALL_BITS(size) ((size) == 8 ? "0xffffffffffffffff" : "0xffffffff")

/// Address of the aligned word or doubleword, in which the address lies.
static void es_aligned(RzAnalysisOp *op, const char *address, int size) {
	rz_strbuf_appendf(&op->esil, "%d,%d,%s,|,^", size - 1, size - 1, address);
}

/**
 * Number of bits between the end of the register and the end of the part of the aligned word, which
 * the left (upper) or right (lower) variant of an unaligned load or store transfers.
 */
static void es_unaligned_shift(RzAnalysisOp *op, const char *address, int size, bool left, bool big_endian) {
	rz_strbuf_appendf(&op->esil, "%d,%s,&,8,*", size - 1, address);
	if (left != big_endian) {
		rz_strbuf_appendf(&op->esil, ",%d,-", (size - 1) * 8);
	}
}

static void es_load_unaligned(RzAnalysisOp *op, const char *address, const char *reg, int size, bool left, bool big_endian, const ut32 gprlen) {
	const bool sign_extend = size * 8 < gprlen;
	if (sign_extend) {
		rz_strbuf_append(&op->esil, "32,");
	}
	// the bits which the register keeps
	if (left) {
		rz_strbuf_append(&op->esil, "1,");
		es_unaligned_shift(op, address, size, left, big_endian);
		rz_strbuf_appendf(&op->esil, ",1,<<,-,%s,&,", reg);
	} else {
		es_unaligned_shift(op, address, size, left, big_endian);
		rz_strbuf_appendf(&op->esil, ",%s,>>,%s,^,%s,&,", ES_ALL_BITS(size), ES_ALL_BITS(size), reg);
	}
	es_unaligned_shift(op, address, size, left, big_endian);
	rz_strbuf_append(&op->esil, ",");
	es_aligned(op, address, size);
	rz_strbuf_appendf(&op->esil, ",[%d],%s,|,%s%s,=", size, left ? "<<" : ">>", sign_extend ? "~," : "", reg);
}

static void es_store_unaligned(RzAnalysisOp *op, const char *address, const char *reg, int size, bool left, bool big_endian) {
	// the bits which the memory keeps
	if (left) {
		es_unaligned_shift(op, address, size, left, big_endian);
		rz_strbuf_appendf(&op->esil, ",%s,>>,%s,^,", ES_ALL_BITS(size), ES_ALL_BITS(size));
	} else {
		rz_strbuf_append(&op->esil, "1,");
		es_unaligned_shift(op, address, size, left, big_endian);
		rz_strbuf_append(&op->esil, ",1,<<,-,");
	}
	es_aligned(op, address, size);
	rz_strbuf_appendf(&op->esil, ",[%d],&,", size);
	es_unaligned_shift(op, address, size, left, big_endian);
	rz_strbuf_appendf(&op->esil, ",%s,%s,&,%s,|,", ES_ALL_BITS(size), reg, left ? ">>" : "<<");
	es_aligned(op, address, size);
	rz_strbuf_appendf(&op->esil, ",=[%d]", size);
}

RZ_IPI int analyze_op_esil(RzAnalysisOp *op, csh *handle, cs_insn *insn, const ut32 gprlen, bool big_endian) {
	char str[8][32] = { { 0 } };
	char address_buf[64];

	rz_strbuf_init(&op->esil);
	rz_strbuf_set(&op->esil, "");

	if (!insn) {
		return 0;
	}

	// caching operands
	for (int i = 0; i < insn->detail->mips.op_count && i < 8; i++) {
		*str[i] = 0;
		ARG(i);
	}
	const char *address = memory_address(handle, insn, address_buf, sizeof(address_buf), str);
	{
		switch (insn->id) {
		case MIPS_INS_NOP:
			rz_strbuf_setf(&op->esil, ",");
			break;
		case MIPS_INS_BREAK: {
			const st64 code = OPCOUNT() > 0 ? IMM(0) : 0;
			rz_strbuf_setf(&op->esil, "%" PFMT64d ",%" PFMT64d ",TRAP", code, code);
		} break;
		case MIPS_INS_SD:
			ESIL_STORE("8");
			break;
		case MIPS_INS_SW:
		case MIPS_INS_SWC1:
			ESIL_STORE("4");
			break;
		case MIPS_INS_SWL:
		case MIPS_INS_SWR:
			if (!address) {
				return -1;
			}
			es_store_unaligned(op, address, ARG(0), 4, insn->id == MIPS_INS_SWL, big_endian);
			break;
		case MIPS_INS_SH:
			ESIL_STORE("2");
			break;
		case MIPS_INS_SB:
			ESIL_STORE("1");
			break;
#if CS_NEXT_VERSION >= 6
		case MIPS_INS_CMPU_LE_QB:
		case MIPS_INS_CMPGU_LE_QB:
		case MIPS_INS_CMPGDU_LE_QB:
			rz_strbuf_appendf(&op->esil, "%s,%s,<=", ARG(1), ARG(0));
			break;
		case MIPS_INS_CMPU_LT_QB:
		case MIPS_INS_CMPGU_LT_QB:
		case MIPS_INS_CMPGDU_LT_QB:
			rz_strbuf_appendf(&op->esil, "%s,%s,<", ARG(1), ARG(0));
			break;
#endif /* CS_NEXT_VERSION */
		case MIPS_INS_CMP:
#if CS_NEXT_VERSION < 6
		case MIPS_INS_CMPU:
		case MIPS_INS_CMPGU:
		case MIPS_INS_CMPGDU:
#else
		case MIPS_INS_CMPU_EQ_QB:
		case MIPS_INS_CMPGU_EQ_QB:
		case MIPS_INS_CMPGDU_EQ_QB:
#endif /* CS_NEXT_VERSION */
		case MIPS_INS_CMPI:
			rz_strbuf_appendf(&op->esil, "%s,%s,==", ARG(1), ARG(0));
			break;
		case MIPS_INS_DSRA:
			PROTECT_ZERO() {
				ES_SET("%s,%s,>>>>", ARG(2), ARG(1));
			}
			break;
#if CS_NEXT_VERSION < 6
		case MIPS_INS_SHRAV:
		case MIPS_INS_SHRAV_R:
		case MIPS_INS_SHRA:
		case MIPS_INS_SHRA_R:
#else
		case MIPS_INS_SHRA_PH:
		case MIPS_INS_SHRA_QB:
		case MIPS_INS_SHRA_R_PH:
		case MIPS_INS_SHRA_R_QB:
		case MIPS_INS_SHRA_R_W:
		case MIPS_INS_SHRAV_PH:
		case MIPS_INS_SHRAV_QB:
		case MIPS_INS_SHRAV_R_PH:
		case MIPS_INS_SHRAV_R_QB:
		case MIPS_INS_SHRAV_R_W:
#endif /* CS_NEXT_VERSION */
		case MIPS_INS_SRA:
			PROTECT_ZERO() {
				ES_SET_WORD("0xffffffff,%s,%s,>>,&,31,%s,>>,?{,%s,32,-,0xffffffff,<<,0xffffffff,&,}{,0,},|",
					ARG(2), ARG(1), ARG(1), ARG(2));
			}
			break;
#if CS_NEXT_VERSION < 6
		case MIPS_INS_SHRL:
#else
		case MIPS_INS_SHRL_PH:
		case MIPS_INS_SHRL_QB:
		case MIPS_INS_SHRLV_PH:
		case MIPS_INS_SHRLV_QB:
#endif /* CS_NEXT_VERSION */
			rz_strbuf_appendf(&op->esil, "%s,%s,>>,%s,=", ARG(2), ARG(1), ARG(0));
			break;
		case MIPS_INS_SRL:
			PROTECT_ZERO() {
				if (gprlen > 32) {
					rz_strbuf_appendf(&op->esil, "32,%s," ES_W("%s") ",>>,~,%s,=", ARG(2), ARG(1), ARG(0));
				} else {
					ES_SET("%s,%s,>>", ARG(2), ARG(1));
				}
			}
			break;
		case MIPS_INS_SRLV:
			if (OPCOUNT() < 3) {
				return -1;
			}
			PROTECT_ZERO() {
				ES_SET_WORD("31,%s,&," ES_W("%s") ",>>", ARG(2), ARG(1));
			}
			break;
		case MIPS_INS_SLL:
#if CS_NEXT_VERSION >= 6
			if (REGID(0) == MIPS_REG_INVALID) {
				// NOP
				rz_strbuf_setf(&op->esil, ",");
				break;
			}
#endif /* CS_NEXT_VERSION */
			PROTECT_ZERO() {
				ES_SET_WORD("%s,%s,<<", ARG(2), ARG(1));
			}
			break;
		case MIPS_INS_SLLV:
			if (OPCOUNT() < 3) {
				return -1;
			}
			PROTECT_ZERO() {
				ES_SET_WORD("31,%s,&,%s,<<", ARG(2), ARG(1));
			}
			break;
		case MIPS_INS_BAL:
		case MIPS_INS_JAL:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_CALL_D("%s"), ARG(0));
			break;
		case MIPS_INS_JALR:
		case MIPS_INS_JALRS:
#if CS_NEXT_VERSION >= 6
			if (insn->size == 2 && cs_insn_group(*handle, insn, MIPS_FEATURE_HASMIPS32R6)) {
				// JALRC16 of microMIPS has no delay slot
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_CALL_ND("%s"), ARG(0));
				break;
			}
			if (insn->is_alias && insn->alias_id == MIPS_INS_ALIAS_JR) {
				// jalr zero, rs
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_J("%s"), ARG(0));
				break;
			}
#endif /* CS_NEXT_VERSION */
			if (OPCOUNT() < 2) {
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_CALL_D("%s"), ARG(0));
			} else if (IS_ZERO_REG(0)) {
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_J("%s"), ARG(1));
			} else {
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_CALL_DR("%s", "%s"), ARG(0), ARG(1));
			}
			break;
		case MIPS_INS_JALRC: // no delay
			if (OPCOUNT() < 2) {
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_CALL_ND("%s"), ARG(0));
			} else if (IS_ZERO_REG(0)) {
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_J("%s"), ARG(1));
			} else {
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_CALL_NDR("%s", "%s"), ARG(0), ARG(1));
			}
			break;
		case MIPS_INS_JRADDIUSP:
			// increment stackpointer in X and jump to %ra
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "%s,sp,+=," ES_J("ra"), ARG(0));
			break;
		case MIPS_INS_JR:
		case MIPS_INS_JRC:
		case MIPS_INS_J:
		case MIPS_INS_B: // ???
			// jump to address with conditional
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_J("%s"), ARG(0));
			break;
		case MIPS_INS_BNE: // bne $s, $t, offset
		case MIPS_INS_BNEL:
			if (OPCOUNT() < 3) {
				// bnez
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "%s,0,==,$z,!,?{," ES_J("%s") ",}",
					ARG(0), ARG(1));
				break;
			}
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "%s,%s,==,$z,!,?{," ES_J("%s") ",}",
				ARG(0), ARG(1), ARG(2));
			break;
		case MIPS_INS_BEQ:
		case MIPS_INS_BEQL:
			if (OPCOUNT() < 2) {
				// b
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_J("%s"), ARG(0));
				break;
			} else if (OPCOUNT() < 3) {
				// beqz
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "%s,0,==,$z,?{," ES_J("%s") ",}",
					ARG(0), ARG(1));
				break;
			}
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "%s,%s,==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1), ARG(2));
			break;
#if CS_NEXT_VERSION < 6
		case MIPS_INS_BZ:
#else
		case MIPS_INS_BZ_B:
		case MIPS_INS_BZ_D:
		case MIPS_INS_BZ_H:
		case MIPS_INS_BZ_V:
		case MIPS_INS_BZ_W:
#endif /* CS_NEXT_VERSION */
		case MIPS_INS_BEQZ:
		case MIPS_INS_BEQZC:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "%s,0,==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BNEZ:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "%s,0,==,$z,!,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BEQZALC:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_LINK_ND() "%s,0,==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BLEZ:
		case MIPS_INS_BLEZC:
		case MIPS_INS_BLEZL:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "0,%s,==,$z,?{," ES_J("%s") ",BREAK,},",
				ARG(0), ARG(1));
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "1," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BGEZ:
		case MIPS_INS_BGEZC:
		case MIPS_INS_BGEZL:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "0," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BGEZAL:
			if (OPCOUNT() < 2) {
				// bal
				rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_CALL_D("%s"), ARG(0));
				break;
			}
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_LINK_D() "0," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BGEZALC:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_LINK_ND() "0," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BGTZALC:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_LINK_ND() "0,%s,==,$z,?{,BREAK,},", ARG(0));
			rz_strbuf_appendf(&op->esil, "0," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BLTZAL:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "" ES_LINK_D() "1," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BLTZ:
		case MIPS_INS_BLTZC:
		case MIPS_INS_BLTZL:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "1," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BGTZ:
		case MIPS_INS_BGTZC:
		case MIPS_INS_BGTZL:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "0,%s,==,$z,?{,BREAK,},", ARG(0));
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "0," ES_IS_NEGATIVE("%s") ",==,$z,?{," ES_J("%s") ",}",
				ARG(0), ARG(1));
			break;
		case MIPS_INS_BTEQZ:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "0,t,==,$z,?{," ES_J("%s") ",}", ARG(0));
			break;
		case MIPS_INS_BTNEZ:
			rz_strbuf_appendf(&op->esil, ES_TRAP_DS() "0,t,==,$z,!,?{," ES_J("%s") ",}", ARG(0));
			break;
#if CS_NEXT_VERSION < 6
		case MIPS_INS_MOV:
#else
		case MIPS_INS_MOV_D:
		case MIPS_INS_MOV_S:
#endif /* CS_NEXT_VERSION */
		case MIPS_INS_MOVE:
			PROTECT_ZERO() {
				rz_strbuf_appendf(&op->esil, "%s,%s,=", ARG(1), REG(0));
			}
			break;
		case MIPS_INS_MOVZ:
		case MIPS_INS_MOVF:
			PROTECT_ZERO() {
				rz_strbuf_appendf(&op->esil, "0,%s,==,$z,?{,%s,%s,=,}",
					ARG(2), ARG(1), REG(0));
			}
			break;
		case MIPS_INS_MOVT:
			PROTECT_ZERO() {
				rz_strbuf_appendf(&op->esil, "1,%s,==,$z,?{,%s,%s,=,}",
					ARG(2), ARG(1), REG(0));
			}
			break;
#if CS_NEXT_VERSION < 6
		case MIPS_INS_FSUB:
#else
		case MIPS_INS_FSUB_D:
		case MIPS_INS_FSUB_W:
#endif /* CS_NEXT_VERSION */
			PROTECT_ZERO() {
				ES_SET("%s,%s,-", ARG(2), ARG(1));
			}
			break;
		case MIPS_INS_SUB:
		case MIPS_INS_SUBU:
			PROTECT_ZERO() {
				if (OPCOUNT() < 3) {
					// neg, negu
					ES_SET_WORD("%s,0,-", ARG(1));
				} else {
					ES_SET_WORD("%s,%s,-", ARG(2), ARG(1));
				}
			}
			break;
		case MIPS_INS_DSUB:
		case MIPS_INS_DSUBU:
			PROTECT_ZERO() {
				if (OPCOUNT() < 3) {
					ES_SET("%s,0,-", ARG(1));
				} else {
					ES_SET("%s,%s,-", ARG(2), ARG(1));
				}
			}
			break;
#if CS_NEXT_VERSION < 6
		case MIPS_INS_NEGU:
#else
		case MIPS_INS_NEG_D:
		case MIPS_INS_NEG_S:
#endif /* CS_NEXT_VERSION */
		case MIPS_INS_NEG:
			rz_strbuf_appendf(&op->esil, "%s,0,-,%s,=,",
				ARG(1), ARG(0));
			break;

		/** signed -- sets overflow flag */
		case MIPS_INS_ADD: {
			PROTECT_ZERO() {
				ES_ADD_CK32_OVERF(ARG(1), ARG(2), ARG(0));
			}
		} break;
		case MIPS_INS_ADDI:
			PROTECT_ZERO() {
				ES_ADD_CK32_OVERF(ARG(1), ARG(2), ARG(0));
			}
			break;
		case MIPS_INS_DADD:
		case MIPS_INS_DADDI:
			PROTECT_ZERO() {
				ES_ADD_CK64_OVERF(ARG(1), ARG(2), ARG(0));
			}
			break;
		/** unsigned */
		case MIPS_INS_DADDU:
		case MIPS_INS_ADDU:
		case MIPS_INS_ADDIU:
		case MIPS_INS_DADDIU: {
			const bool is_word = insn->id == MIPS_INS_ADDU || insn->id == MIPS_INS_ADDIU;
			const char *arg1 = ARG(SRC1());
			const char *arg2 = ARG(SRC2());
			PROTECT_ZERO() {
				if (OPCOUNT() < 3 && IS_ALIAS()) {
					// move, li
					if (is_word) {
						ES_SET_WORD("%s", arg2);
					} else {
						ES_SET("%s", arg2);
					}
					break;
				}
				const char *sign = *arg2 == '-' ? "-" : "+";
				if (*arg2 == '-') {
					arg2++;
				}
				if (is_word) {
					ES_SET_WORD("%s,%s,%s", arg2, arg1, sign);
				} else {
					ES_SET("%s,%s,%s", arg2, arg1, sign);
				}
			}
		} break;
		case MIPS_INS_LI:
#if CS_NEXT_VERSION < 6
		case MIPS_INS_LDI:
#else
		case MIPS_INS_LDI_B:
		case MIPS_INS_LDI_D:
		case MIPS_INS_LDI_H:
		case MIPS_INS_LDI_W:
#endif /* CS_NEXT_VERSION */
			rz_strbuf_appendf(&op->esil, "0x%" PFMT64x ",%s,=", (ut64)IMM(1), ARG(0));
			break;
		case MIPS_INS_LUI:
			PROTECT_ZERO() {
#if CS_NEXT_VERSION >= 6
				if (cs_insn_group(*handle, insn, MIPS_FEATURE_HASNANOMIPS)) {
					// the operand is already shifted
					rz_strbuf_appendf(&op->esil, "0x%x,%s,=", (ut32)IMM(1), ARG(0));
					break;
				}
#endif /* CS_NEXT_VERSION */
				if (gprlen > 32 && IMM(1) & 0x8000) {
					rz_strbuf_appendf(&op->esil, "0xffffffff%04x0000,%s,=", (ut32)IMM(1) & 0xffff, ARG(0));
				} else {
					rz_strbuf_appendf(&op->esil, "0x%" PFMT64x "0000,%s,=", (ut64)IMM(1), ARG(0));
				}
			}
			break;
		case MIPS_INS_LB:
			op->sign = true;
			ESIL_LOAD_SIGNED("1", "8");
			break;
		case MIPS_INS_LBU:
		case MIPS_INS_LBUX:
			ESIL_LOAD("1");
			break;
		case MIPS_INS_LL:
		case MIPS_INS_LW:
		case MIPS_INS_LWX:
			if (gprlen > 32) {
				ESIL_LOAD_SIGNED("4", "32");
				break;
			}
			/* fall-thru */
		case MIPS_INS_LWC1:
		case MIPS_INS_LWC2:
		case MIPS_INS_LWU:
		case MIPS_INS_LWXC1:
			ESIL_LOAD("4");
			break;

		case MIPS_INS_LD:
		case MIPS_INS_LDC1:
		case MIPS_INS_LDC2:
		case MIPS_INS_LDXC1:
		case MIPS_INS_LLD:
			ESIL_LOAD("8");
			break;

		case MIPS_INS_LWL:
		case MIPS_INS_LWR:
		case MIPS_INS_LDL:
		case MIPS_INS_LDR: {
			const int size = insn->id == MIPS_INS_LWL || insn->id == MIPS_INS_LWR ? 4 : 8;
			const bool left = insn->id == MIPS_INS_LWL || insn->id == MIPS_INS_LDL;
			if (!address) {
				return -1;
			}
			PROTECT_ZERO() {
				es_load_unaligned(op, address, ARG(0), size, left, big_endian, gprlen);
			}
		} break;

		case MIPS_INS_LHU:
			ESIL_LOAD("2");
			break;
		case MIPS_INS_LH:
		case MIPS_INS_LHX:
			ESIL_LOAD_SIGNED("2", "16");
			break;

		case MIPS_INS_AND:
		case MIPS_INS_ANDI: {
			const char *arg0 = ARG(0);
			const char *arg1 = ARG(SRC1());
			const char *arg2 = ARG(SRC2());
			PROTECT_ZERO() {
				if (!strcmp(arg0, arg1)) {
					rz_strbuf_appendf(&op->esil, "%s,%s,&=", arg2, arg1);
				} else {
					ES_SET("%s,%s,&", arg2, arg1);
				}
			}
		} break;
		case MIPS_INS_OR:
		case MIPS_INS_ORI:
			PROTECT_ZERO() {
				if (OPCOUNT() < 3 && IS_ALIAS()) {
					// move
					ES_SET("%s", ARG(1));
				} else {
					ES_SET("%s,%s,|", ARG(SRC2()), ARG(SRC1()));
				}
			}
			break;
		case MIPS_INS_XOR:
		case MIPS_INS_XORI:
			PROTECT_ZERO() {
				ES_SET("%s,%s,^", ARG(SRC2()), ARG(SRC1()));
			}
			break;
		case MIPS_INS_NOR:
			PROTECT_ZERO() {
				const char *mask = gprlen > 32 ? "0xffffffffffffffff" : "0xffffffff";
				if (OPCOUNT() < 3) {
					// not
					ES_SET("%s,%s,^", ARG(1), mask);
				} else {
					ES_SET("%s,%s,|,%s,^", ARG(2), ARG(1), mask);
				}
			}
			break;
		case MIPS_INS_SLT:
		case MIPS_INS_SLTI: {
			const char *arg2 = ARG(SRC2());
			char imm[24];
			if (IS_IMM(SRC2()) && IMM(SRC2()) < 0 && gprlen < 64) {
				// the value must have the size of the register
				arg2 = rz_strf(imm, "0x%x", (ut32)IMM(SRC2()));
			}
			if (OPCOUNT() < 3) {
				rz_strbuf_appendf(&op->esil, "%s,%s,<,t,=", arg2, ARG(0));
			} else {
				PROTECT_ZERO() {
					ES_SET("%s,%s,<", arg2, ARG(1));
				}
			}
			break;
		}
		case MIPS_INS_SLTU:
		case MIPS_INS_SLTIU:
			if (OPCOUNT() < 3) {
				rz_strbuf_appendf(&op->esil, ES_W("%s") "," ES_W("%s") ",<,t,=",
					ARG(1), ARG(0));
			} else {
				PROTECT_ZERO() {
					if (gprlen > 32) {
						// swaps the halves of the value range, since the comparison is signed
						ES_SET("0x8000000000000000,%s,^,0x8000000000000000,%s,^,<", ARG(2), ARG(1));
					} else {
						ES_SET(ES_W("%s") "," ES_W("%s") ",<", ARG(2), ARG(1));
					}
				}
			}
			break;
		case MIPS_INS_MUL:
			PROTECT_ZERO() {
				ES_SET(ES_W("%s,%s,*"), ARG(1), ARG(2));
				ES_SIGN32_64(ARG(0));
			}
			break;
		case MIPS_INS_MULT:
		case MIPS_INS_MULTU: {
			if (!uses_hi_lo(insn)) {
				return -1;
			}
			// the first operand of the DSP forms is the accumulator
			const char *rs = ARG(OPCOUNT() - 2);
			const char *rt = ARG(OPCOUNT() - 1);
			rz_strbuf_appendf(&op->esil, ES_W("%s,%s,*") ",lo,=", rs, rt);
			ES_SIGN32_64("lo");
			if (insn->id == MIPS_INS_MULT) {
				rz_strbuf_appendf(&op->esil, ES_W("32,32,%s,~,32,%s,~,*,>>") ",hi,=", rs, rt);
			} else {
				rz_strbuf_appendf(&op->esil, ES_W("32," ES_W("%s") "," ES_W("%s") ",*,>>") ",hi,=", rs, rt);
			}
			ES_SIGN32_64("hi");
		} break;
		case MIPS_INS_MFLO:
			if (!uses_hi_lo(insn)) {
				return -1;
			}
			PROTECT_ZERO() {
				rz_strbuf_appendf(&op->esil, "lo,%s,=", REG(0));
			}
			break;
		case MIPS_INS_MFHI:
			if (!uses_hi_lo(insn)) {
				return -1;
			}
			PROTECT_ZERO() {
				rz_strbuf_appendf(&op->esil, "hi,%s,=", REG(0));
			}
			break;
		case MIPS_INS_MTLO:
			if (!uses_hi_lo(insn)) {
				return -1;
			}
			rz_strbuf_appendf(&op->esil, "%s,lo,=,", REG(0));
			break;
		case MIPS_INS_MTHI:
			if (!uses_hi_lo(insn)) {
				return -1;
			}
			rz_strbuf_appendf(&op->esil, "%s,hi,=,", REG(0));
			break;
		default:
			return -1;
		}
	}
	return 0;
}
