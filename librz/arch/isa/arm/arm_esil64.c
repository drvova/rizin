// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>

#if CC_SUPPORTS_W_ENUM_COMPARE
#pragma GCC diagnostic ignored "-Wenum-compare"
#endif

#ifdef CC_SUPPORTS_W_ENUM_CONVERION
#pragma GCC diagnostic ignored "-Wenum-conversion"
#endif

#define CAPSTONE_AARCH64_COMPAT_HEADER
#include <capstone/capstone.h>

#include "arm_cs.h"
#include "arm_accessors64.h"

#define REG64(x)      reg_name(handle, REGID64(x))
#define MEMBASE64(x)  (REGBASE64(x) == ARM64_REG_INVALID ? "0" : reg_name(handle, REGBASE64(x)))
#define MEMINDEX64(x) reg_name(handle, INSOP64(x).mem.index)
#define IS_WIDE64(x)  (reg_bits(REGID64(x)) == 64)

static const char *reg_name(csh handle, ut32 reg) {
	return rz_str_get_null(cs_reg_name(handle, reg));
}

/**
 * \brief The condition as ESIL
 * \return NULL if the instruction is always executed
 */
static const char *cond_esil(arm64_cc cond) {
	switch (cond) {
	case ARM64_CC_EQ:
		return "zf";
	case ARM64_CC_NE:
		return "zf,!";
	case ARM64_CC_HS:
		return "cf";
	case ARM64_CC_LO:
		return "cf,!";
	case ARM64_CC_MI:
		return "nf";
	case ARM64_CC_PL:
		return "nf,!";
	case ARM64_CC_VS:
		return "vf";
	case ARM64_CC_VC:
		return "vf,!";
	case ARM64_CC_HI:
		return "cf,zf,!,&";
	case ARM64_CC_LS:
		return "cf,!,zf,|";
	case ARM64_CC_GE:
		return "nf,vf,^,!";
	case ARM64_CC_LT:
		return "nf,vf,^";
	case ARM64_CC_GT:
		// zf == 0 && nf == vf
		return "zf,!,nf,vf,^,!,&";
	case ARM64_CC_LE:
		// zf == 1 || nf != vf
		return "zf,nf,vf,^,|";
	default:
		return NULL;
	}
}

static bool is_w_reg(ut32 reg) {
	return (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W30) || reg == ARM64_REG_WSP || reg == ARM64_REG_WZR;
}

static bool is_gpr(ut32 reg) {
	return is_w_reg(reg) || (reg >= ARM64_REG_X0 && reg <= ARM64_REG_X28) || reg == ARM64_REG_X29 ||
		reg == ARM64_REG_X30 || reg == ARM64_REG_SP || reg == ARM64_REG_XZR;
}

/**
 * \brief Size of the register in bits, 0 if it is a vector without a scalar in it
 */
static ut32 reg_bits(ut32 reg) {
	if (is_w_reg(reg) || (reg >= ARM64_REG_S0 && reg <= ARM64_REG_S31)) {
		return 32;
	}
	if (is_gpr(reg) || (reg >= ARM64_REG_D0 && reg <= ARM64_REG_D31)) {
		return 64;
	}
	if (reg >= ARM64_REG_B0 && reg <= ARM64_REG_B31) {
		return 8;
	}
	if (reg >= ARM64_REG_H0 && reg <= ARM64_REG_H31) {
		return 16;
	}
	if (reg >= ARM64_REG_Q0 && reg <= ARM64_REG_Q31) {
		return 128;
	}
	return 0;
}

/**
 * \brief The register of 64 bits which a write to \p reg changes, as the upper part becomes 0
 */
static ut32 written_reg(ut32 reg) {
	if (reg >= ARM64_REG_W0 && reg <= ARM64_REG_W28) {
		return ARM64_REG_X0 + (reg - ARM64_REG_W0);
	}
	if (reg >= ARM64_REG_S0 && reg <= ARM64_REG_S31) {
		return ARM64_REG_D0 + (reg - ARM64_REG_S0);
	}
	if (reg >= ARM64_REG_H0 && reg <= ARM64_REG_H31) {
		return ARM64_REG_D0 + (reg - ARM64_REG_H0);
	}
	if (reg >= ARM64_REG_B0 && reg <= ARM64_REG_B31) {
		return ARM64_REG_D0 + (reg - ARM64_REG_B0);
	}
	switch (reg) {
	case ARM64_REG_W29:
		return ARM64_REG_X29;
	case ARM64_REG_W30:
		return ARM64_REG_X30;
	case ARM64_REG_WSP:
		return ARM64_REG_SP;
	case ARM64_REG_WZR:
		return ARM64_REG_XZR;
	default:
		return reg;
	}
}

/**
 * \brief Assign the value on the stack to the register of operand 0
 * \param exceeds the value may have more bits than the register
 */
static void set_reg0(RzStrBuf *sb, csh handle, const cs_insn *insn, bool exceeds) {
	const ut32 reg = REGID64(0);
	rz_strbuf_appendf(sb, "%s,%s,=", exceeds && reg_bits(reg) == 32 ? ",0xffffffff,&" : "", reg_name(handle, written_reg(reg)));
}

/**
 * \brief Append the register \p reg with the extension and the shift of operand \p n
 */
static void append_shifted_reg(RzStrBuf *sb, csh handle, const cs_insn *insn, int n, ut32 reg) {
	const char *name = reg_name(handle, reg);
	const ut32 shift = LSHIFT2_64(n);
	const char *shift_op = NULL;
	switch (INSOP64(n).shift.type) {
	case ARM64_SFT_LSL:
	case ARM64_SFT_MSL:
		shift_op = "<<";
		break;
	case ARM64_SFT_LSR:
		shift_op = ">>";
		break;
	case ARM64_SFT_ASR:
		shift_op = ">>>>";
		break;
	case ARM64_SFT_ROR:
		shift_op = ">>>";
		break;
	default:
		// Capstone may give only the value for the shift of an extended register
		shift_op = "<<";
		break;
	}
	if (shift) {
		rz_strbuf_appendf(sb, "%u,", shift);
	}
	switch (INSOP64(n).ext) {
	case ARM64_EXT_UXTB:
		rz_strbuf_appendf(sb, "0xff,%s,&", name);
		break;
	case ARM64_EXT_UXTH:
		rz_strbuf_appendf(sb, "0xffff,%s,&", name);
		break;
	case ARM64_EXT_UXTW:
		rz_strbuf_appendf(sb, is_w_reg(reg) ? "%s" : "0xffffffff,%s,&", name);
		break;
	case ARM64_EXT_SXTB:
		rz_strbuf_appendf(sb, "8,%s,~", name);
		break;
	case ARM64_EXT_SXTH:
		rz_strbuf_appendf(sb, "16,%s,~", name);
		break;
	case ARM64_EXT_SXTW:
		rz_strbuf_appendf(sb, "32,%s,~", name);
		break;
	default:
		rz_strbuf_append(sb, name);
		break;
	}
	if (shift) {
		rz_strbuf_appendf(sb, ",%s", shift_op);
	}
}

/**
 * \brief Append the value of the last operand of an arithmetic operation
 */
static void append_value(RzStrBuf *sb, csh handle, const cs_insn *insn, int n) {
	if (ISREG64(n)) {
		append_shifted_reg(sb, handle, insn, n, REGID64(n));
	} else {
		rz_strbuf_appendf(sb, "%" PFMT64d, (st64)(IMM64(n) << LSHIFT2_64(n)));
	}
}

/**
 * \brief Operation \p opchar of the operands 1 and 2
 * \param invert Invert the bits of the last operand
 */
static void math(RzStrBuf *sb, csh handle, const cs_insn *insn, const char *opchar, bool invert) {
	const ut32 reg = REGID64(0);
	if (!ISREG64(0) || !ISREG64(1) || INSOP64(0).vas || !reg_bits(reg) || reg_bits(reg) > 64) {
		return;
	}
	append_value(sb, handle, insn, 2);
	rz_strbuf_appendf(sb, "%s,%s,%s", invert ? ",-1,^" : "", REG64(1), opchar);
	// The operands have the size of the result, unless they are shifted.
	bool exceeds = strcmp(opchar, "&");
	if (!strcmp(opchar, "|") || !strcmp(opchar, "^")) {
		exceeds = invert || LSHIFT2_64(2);
	}
	set_reg0(sb, handle, insn, exceeds);
}

/**
 * \brief Set the flags to those of the operand \p n minus the next one
 */
static void compare(RzStrBuf *sb, csh handle, const cs_insn *insn, int n) {
	const ut32 bits = reg_bits(REGID64(n));
	const char *a = REG64(n);
	append_value(sb, handle, insn, n + 1);
	rz_strbuf_appendf(sb, ",%s,==,$z,zf,:=,%u,$s,nf,:=,%u,$b,!,cf,:=,%u,", a, bits - 1, bits, bits - 1);
	if (!ISREG64(n + 1)) {
		rz_strbuf_append(sb, "$o,vf,:=");
		return;
	}
	// $o is wrong if the subtrahend is the smallest number.
	// The operands have different signs and the result does not have that of the first one.
	append_value(sb, handle, insn, n + 1);
	rz_strbuf_appendf(sb, ",%s,-,%s,^,", a, a);
	append_value(sb, handle, insn, n + 1);
	rz_strbuf_appendf(sb, ",%s,^,&,>>,1,&,vf,:=", a);
}

/**
 * \brief Set tmp to the sum of the operand \p n and the next one, and the flags to those of the addition
 */
static void compare_negative(RzStrBuf *sb, csh handle, const cs_insn *insn, int n) {
	const ut32 bits = reg_bits(REGID64(n));
	const char *a = REG64(n);
	RzStrBuf value;
	rz_strbuf_init(&value);
	append_value(&value, handle, insn, n + 1);
	const char *b = rz_strbuf_get(&value);
	rz_strbuf_appendf(sb, "%s,%s,+%s,tmp,=,$z,zf,:=,%u,$s,nf,:=", b, a, bits == 32 ? ",0xffffffff,&" : "", bits - 1);
	// carry: both operands have the uppermost bit, or one of them has it and the result does not
	rz_strbuf_appendf(sb, ",%u,%s,%s,&,tmp,-1,^,%s,%s,|,&,|,>>,1,&,cf,:=", bits - 1, b, a, b, a);
	// overflow: the operands have the same sign, which the result does not have
	rz_strbuf_appendf(sb, ",%u,tmp,%s,^,tmp,%s,^,&,>>,1,&,vf,:=", bits - 1, b, a);
	rz_strbuf_fini(&value);
}

/**
 * \brief Set tmp to the operand \p n and the next one, and the flags to those of the operation
 */
static void test_bits(RzStrBuf *sb, csh handle, const cs_insn *insn, int n) {
	append_value(sb, handle, insn, n + 1);
	rz_strbuf_appendf(sb, ",%s,&,tmp,=,$z,zf,:=,%u,$s,nf,:=,0,cf,:=,0,vf,:=", REG64(n), reg_bits(REGID64(n)) - 1);
}

static void conditional_compare(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	const char *cond = cond_esil(insn->detail->arm64.cc);
	if (cond) {
		rz_strbuf_appendf(sb, "%s,?{,", cond);
	}
	if (insn->id == ARM64_INS_CCMP) {
		compare(sb, handle, insn, 0);
	} else {
		compare_negative(sb, handle, insn, 0);
	}
	if (cond) {
		const ut32 nzcv = IMM64(2);
		rz_strbuf_appendf(sb, ",}{,%u,nf,:=,%u,zf,:=,%u,cf,:=,%u,vf,:=,}", nzcv >> 3 & 1, nzcv >> 2 & 1, nzcv >> 1 & 1, nzcv & 1);
	}
}

/**
 * \brief SBFM and UBFM, of which most of the shifts and extensions are aliases
 */
static void move_bitfield(RzStrBuf *sb, csh handle, const cs_insn *insn, ut32 immr, ut32 imms, bool is_signed) {
	const ut32 bits = reg_bits(REGID64(0));
	const char *src = REG64(1);
	if (imms < immr) {
		// The lowest bits move up
		const ut32 shift = bits - immr;
		const ut32 width = imms + 1;
		if (is_signed) {
			rz_strbuf_appendf(sb, "%u,%u,%s,~,<<", shift, width, src);
		} else if (shift + width == bits) {
			rz_strbuf_appendf(sb, "%u,%s,<<", shift, src);
		} else {
			rz_strbuf_appendf(sb, "%u,%s,%" PFMT64u ",&,<<", shift, src, rz_num_bitmask(width));
		}
		set_reg0(sb, handle, insn, is_signed || shift + width == bits);
		return;
	}
	const ut32 width = imms - immr + 1;
	if (is_signed) {
		if (imms == bits - 1) {
			rz_strbuf_appendf(sb, "%u,%s,>>>>", immr, src);
		} else {
			rz_strbuf_appendf(sb, "%u,%u,%s,>>,~", width, immr, src);
		}
	} else if (imms == bits - 1) {
		rz_strbuf_appendf(sb, "%u,%s,>>", immr, src);
	} else {
		rz_strbuf_appendf(sb, "%" PFMT64u ",%u,%s,>>,&", rz_num_bitmask(width), immr, src);
	}
	set_reg0(sb, handle, insn, is_signed);
}

/**
 * \brief BFM: insert a bitfield into the other bits of the destination
 */
static void insert_bitfield(RzStrBuf *sb, csh handle, const cs_insn *insn, ut32 immr, ut32 imms) {
	const char *dst = REG64(0);
	const char *src = REG64(1);
	if (imms < immr) {
		const ut32 shift = reg_bits(REGID64(0)) - immr;
		const ut64 mask = rz_num_bitmask(imms + 1);
		rz_strbuf_appendf(sb, "%" PFMT64u ",%s,&,%u,%" PFMT64u ",%s,&,<<,|", ~(mask << shift), dst, shift, mask, src);
	} else {
		const ut64 mask = rz_num_bitmask(imms - immr + 1);
		rz_strbuf_appendf(sb, "%" PFMT64u ",%s,&,%" PFMT64u ",%u,%s,>>,&,|", ~mask, dst, mask, immr, src);
	}
	set_reg0(sb, handle, insn, false);
}

/**
 * \brief Shift or rotation by a register or an immediate, which only counts modulo the size
 */
static void shift(RzStrBuf *sb, csh handle, const cs_insn *insn, const char *opchar) {
	const ut32 bits = reg_bits(REGID64(0));
	if (!is_gpr(REGID64(0))) {
		return;
	}
	if (ISREG64(2)) {
		rz_strbuf_appendf(sb, "%u,%s,%%,%s,%s", bits, REG64(2), REG64(1), opchar);
	} else {
		rz_strbuf_appendf(sb, "%" PFMT64u ",%s,%s", IMM64(2) % bits, REG64(1), opchar);
	}
	set_reg0(sb, handle, insn, strcmp(opchar, ">>"));
}

static void divide(RzStrBuf *sb, csh handle, const cs_insn *insn, bool is_signed) {
	const char *a = REG64(1);
	const char *b = REG64(2);
	// The result of a division by 0 is 0.
	rz_strbuf_appendf(sb, "%s,!,?{,0,}{,", b);
	if (!is_signed) {
		rz_strbuf_appendf(sb, "%s,%s,/", b, a);
	} else if (IS_WIDE64(0)) {
		// Dividing by -1 can overflow.
		rz_strbuf_appendf(sb, "%s,-1,^,!,?{,%s,0,-,}{,%s,%s,~/,}", b, a, b, a);
	} else {
		rz_strbuf_appendf(sb, "32,%s,~,32,%s,~,~/", b, a);
	}
	rz_strbuf_append(sb, ",}");
	set_reg0(sb, handle, insn, is_signed);
}

/**
 * \brief Swap the parts of tmp with \p shift bits each, of which \p mask covers the lower ones
 */
static void swap_parts(RzStrBuf *sb, ut32 shift, ut64 mask) {
	rz_strbuf_appendf(sb, "%u,0x%" PFMT64x ",tmp,&,<<,0x%" PFMT64x ",%u,tmp,>>,&,|,tmp,=,", shift, mask, mask, shift);
}

static void reverse_bits(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	static const ut64 masks[] = {
		0x5555555555555555, 0x3333333333333333, 0x0f0f0f0f0f0f0f0f,
		0x00ff00ff00ff00ff, 0x0000ffff0000ffff, 0x00000000ffffffff
	};
	const ut32 bits = reg_bits(REGID64(0));
	if (!is_gpr(REGID64(0))) {
		return;
	}
	rz_strbuf_appendf(sb, "%s,tmp,=,", REG64(1));
	for (ut32 i = 0; 1U << i < bits; i++) {
		swap_parts(sb, 1U << i, masks[i] & rz_num_bitmask(bits));
	}
	rz_strbuf_append(sb, "tmp");
	set_reg0(sb, handle, insn, false);
}

/**
 * \brief Reverse the order of the bytes in parts of 32 bits, or of the size of the register
 */
static void reverse_bytes(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	const char *src = REG64(1);
	if (!is_gpr(REGID64(0))) {
		return;
	}
	if (insn->id == ARM64_INS_REV16) {
		rz_strbuf_appendf(sb,
			"8,0xff00ff00ff00ff00,%s,&,>>,tmp,=,"
			"8,0x00ff00ff00ff00ff,%s,&,<<,tmp,|=,tmp",
			src, src);
	} else if (insn->id == ARM64_INS_REV32) {
		rz_strbuf_appendf(sb,
			"24,0x000000ff000000ff,%s,&,<<,tmp,=,"
			"16,0x000000ff000000ff,8,%s,>>,&,<<,tmp,|=,"
			"8,0x000000ff000000ff,16,%s,>>,&,<<,tmp,|=,"
			"0x000000ff000000ff,24,%s,>>,&,tmp,|=,tmp",
			src, src, src, src);
	} else if (IS_WIDE64(1)) {
		rz_strbuf_appendf(sb,
			"56,0xff,%s,&,<<,tmp,=,"
			"48,0xff,8,%s,>>,&,<<,tmp,|=,"
			"40,0xff,16,%s,>>,&,<<,tmp,|=,"
			"32,0xff,24,%s,>>,&,<<,tmp,|=,"
			"24,0xff,32,%s,>>,&,<<,tmp,|=,"
			"16,0xff,40,%s,>>,&,<<,tmp,|=,"
			"8,0xff,48,%s,>>,&,<<,tmp,|=,"
			"0xff,56,%s,>>,&,tmp,|=,tmp",
			src, src, src, src, src, src, src, src);
	} else {
		rz_strbuf_appendf(sb,
			"24,0xff,%s,&,<<,tmp,=,"
			"16,0xff,8,%s,>>,&,<<,tmp,|=,"
			"8,0xff,16,%s,>>,&,<<,tmp,|=,"
			"0xff,24,%s,>>,&,tmp,|=,tmp",
			src, src, src, src);
	}
	set_reg0(sb, handle, insn, false);
}

/**
 * \brief Count the leading zeros by a binary search for the highest bit
 *
 * from https://en.wikipedia.org/wiki/Find_first_set modified for up to size 64
 * if (x & 0xFFFF0000) = 0: n = n + 16, x = x << 16
 * if (x & 0xFF000000) = 0: n = n +  8, x = x <<  8
 * ...
 * The steps count only to the size - 1, so one is missing for x = 0.
 */
static void count_leading_zeros(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	const ut32 bits = reg_bits(REGID64(0));
	if (!is_gpr(REGID64(0))) {
		return;
	}
	rz_strbuf_appendf(sb, "%s,tmp,=,0", REG64(1));
	for (ut32 step = bits / 2; step; step /= 2) {
		const ut64 mask = rz_num_bitmask(step) << (bits - step);
		rz_strbuf_appendf(sb, ",tmp,0x%" PFMT64x ",&,!,?{,%u,tmp,<<=,%u,+,}", mask, step, step);
	}
	rz_strbuf_appendf(sb, ",%s,!,+", REG64(1));
	set_reg0(sb, handle, insn, false);
}

/**
 * \brief Number of bytes which the instruction accesses, for a register the register's size
 */
static ut32 access_size(const cs_insn *insn, int reg) {
	switch (insn->id) {
	case ARM64_INS_LDRB:
	case ARM64_INS_LDARB:
	case ARM64_INS_LDAXRB:
	case ARM64_INS_LDXRB:
	case ARM64_INS_LDURB:
	case ARM64_INS_LDRSB:
	case ARM64_INS_LDURSB:
	case ARM64_INS_STRB:
	case ARM64_INS_STURB:
	case ARM64_INS_STXRB:
	case ARM64_INS_STLRB:
	case ARM64_INS_STLXRB:
#if CS_API_MAJOR > 4
	case ARM64_INS_LDAPRB:
	case ARM64_INS_LDAPURB:
	case ARM64_INS_LDAPURSB:
	case ARM64_INS_LDLARB:
	case ARM64_INS_STLURB:
	case ARM64_INS_STLLRB:
#endif
		return 1;
	case ARM64_INS_LDRH:
	case ARM64_INS_LDARH:
	case ARM64_INS_LDXRH:
	case ARM64_INS_LDAXRH:
	case ARM64_INS_LDURH:
	case ARM64_INS_LDRSH:
	case ARM64_INS_LDURSH:
	case ARM64_INS_STRH:
	case ARM64_INS_STURH:
	case ARM64_INS_STXRH:
	case ARM64_INS_STLRH:
	case ARM64_INS_STLXRH:
#if CS_API_MAJOR > 4
	case ARM64_INS_LDAPRH:
	case ARM64_INS_LDAPURH:
	case ARM64_INS_LDAPURSH:
	case ARM64_INS_LDLARH:
	case ARM64_INS_STLURH:
	case ARM64_INS_STLLRH:
#endif
		return 2;
	case ARM64_INS_LDRSW:
	case ARM64_INS_LDURSW:
	case ARM64_INS_LDPSW:
#if CS_API_MAJOR > 4
	case ARM64_INS_LDAPURSW:
#endif
		return 4;
	default:
		return reg_bits(REGID64(reg)) / 8;
	}
}

/**
 * \brief Offset which is added to the base after the access
 */
static st64 post_index(const cs_insn *insn, int mem) {
#if CS_NEXT_VERSION < 6
	return IMM64(mem + 1);
#else
	return MEMDISP64(mem);
#endif
}

/**
 * \brief Append the address of the memory operand 1, and change the base first if it is a pre-indexed one
 */
static void append_address(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	if (ISIMM64(1)) {
		// a literal, whose address is computed by Capstone
		rz_strbuf_appendf(sb, "%" PFMT64d, (st64)IMM64(1));
		return;
	}
	const char *base = MEMBASE64(1);
	if (HASMEMINDEX64(1)) {
		if (LSHIFT2_64(1) || INSOP64(1).ext) {
			append_shifted_reg(sb, handle, insn, 1, INSOP64(1).mem.index);
			rz_strbuf_appendf(sb, ",%s,+", base);
		} else {
			rz_strbuf_appendf(sb, "%s,%s,+", base, MEMINDEX64(1));
		}
		return;
	}
	const st64 disp = MEMDISP64(1);
#if CS_NEXT_VERSION >= 6
	if (ISPOSTINDEX64()) {
		rz_strbuf_appendf(sb, "0,%s,+,DUP,tmp,=", base);
		return;
	}
#endif
	if (disp < 0) {
		rz_strbuf_appendf(sb, "%" PFMT64d ",%s,-", -disp, base);
	} else if (REGBASE64(1) == ARM64_REG_INVALID) {
		rz_strbuf_appendf(sb, "%" PFMT64d, disp);
	} else {
		rz_strbuf_appendf(sb, "%" PFMT64d ",%s,+", disp, base);
	}
	rz_strbuf_append(sb, ",DUP,tmp,=");
	if (ISPREINDEX64()) {
		rz_strbuf_appendf(sb, ",tmp,%s,=", base);
	}
}

static void append_post_index(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	if (ISMEM64(1) && !HASMEMINDEX64(1) && ISPOSTINDEX64()) {
		rz_strbuf_appendf(sb, ",tmp,%" PFMT64d ",+,%s,=", post_index(insn, 1), MEMBASE64(1));
	}
}

static void load(RzStrBuf *sb, csh handle, const cs_insn *insn, bool is_signed) {
	const ut32 size = access_size(insn, 0);
	if (!size) {
		return;
	}
	if (is_signed) {
		rz_strbuf_appendf(sb, "%u,", size * 8);
	}
	append_address(sb, handle, insn);
	rz_strbuf_appendf(sb, ",[%u]%s", size, is_signed ? ",~" : "");
	set_reg0(sb, handle, insn, is_signed);
	append_post_index(sb, handle, insn);
}

static void store(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	const ut32 size = access_size(insn, 0);
	if (!size) {
		return;
	}
	rz_strbuf_appendf(sb, "%s,", REG64(0));
	append_address(sb, handle, insn);
	rz_strbuf_appendf(sb, ",=[%u]", size);
	append_post_index(sb, handle, insn);
}

/**
 * \brief LDP, STP and similar instructions, whose operands are two registers and the memory
 */
static void access_pair(RzStrBuf *sb, csh handle, const cs_insn *insn, bool is_load, bool is_signed) {
	const char *base = MEMBASE64(2);
	const ut32 size = access_size(insn, 0);
	if (!size) {
		return;
	}
	const bool pre = ISPREINDEX64();
	const bool post = ISPOSTINDEX64();
	const st64 disp = post ? post_index(insn, 2) : MEMDISP64(2);
	const char sign = disp < 0 ? '-' : '+';
	const ut64 offset = disp < 0 ? -disp : disp;
	char address[64];
	if (pre || post) {
		rz_strf(address, "%s", base);
	} else {
		rz_strf(address, "%" PFMT64u ",%s,%c", offset, base, sign);
	}
	if (pre) {
		rz_strbuf_appendf(sb, "%" PFMT64u ",%s,%c=,", offset, base, sign);
	}
	if (is_load) {
		// Both values are loaded before the first register changes, which can be the base.
		char extension[8] = "";
		if (is_signed) {
			rz_strf(extension, "%u,", size * 8);
		}
		const char *extend = is_signed ? ",~" : "";
		rz_strbuf_appendf(sb, "%s%u,%s,+,[%u]%s,%s%s,[%u]%s,%s,=,%s,=", extension, size, address, size, extend, extension, address, size, extend,
			reg_name(handle, written_reg(REGID64(0))), reg_name(handle, written_reg(REGID64(1))));
	} else {
		rz_strbuf_appendf(sb, "%s,%s,=[%u],%s,%s,%u,+,=[%u]", REG64(0), address, size, REG64(1), address, size, size);
	}
	if (post) {
		rz_strbuf_appendf(sb, ",%" PFMT64u ",%s,%c=", offset, base, sign);
	}
}

/**
 * \brief STXP and STLXP, which always succeed
 *
 * The operands are the register of the result, the two stored registers and the memory without an offset.
 */
static void store_exclusive_pair(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	const char *base = MEMBASE64(3);
	const ut32 size = access_size(insn, 1);
	rz_strbuf_appendf(sb, "%s,%s,=[%u],%s,%u,%s,+,=[%u],0", REG64(1), base, size, REG64(2), size, base, size);
	set_reg0(sb, handle, insn, false);
}

/**
 * \brief CSEL and the instructions which increment the second value
 */
static void select_value(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	arm64_cc cc = insn->detail->arm64.cc;
	const char *then = NULL;
	const char *otherwise = NULL;
	char incremented[64];
	bool exceeds = true;
	switch (insn->id) {
#if CS_NEXT_VERSION < 6
	case ARM64_INS_CSET: // cset Wd --> Wd := (cond) ? 1 : 0
		then = "1";
		otherwise = "0";
		exceeds = false;
		break;
	case ARM64_INS_CINC: // cinc Wd, Wn --> Wd := (cond) ? (Wn+1) : Wn
		then = rz_strf(incremented, "1,%s,+", REG64(1));
		otherwise = REG64(1);
		break;
#endif
	case ARM64_INS_CSINC: // csinc Wd, Wn, Wm --> Wd := (cond) ? Wn : (Wm+1)
#if CS_NEXT_VERSION >= 6
		if (insn->alias_id == AARCH64_INS_ALIAS_CSET) {
			cc = AArch64CC_getInvertedCondCode(cc);
			then = "1";
			otherwise = "0";
			exceeds = false;
			break;
		}
		if (insn->alias_id == AARCH64_INS_ALIAS_CINC) {
			cc = AArch64CC_getInvertedCondCode(cc);
			then = rz_strf(incremented, "1,%s,+", REG64(1));
			otherwise = REG64(1);
			break;
		}
#endif
		then = REG64(1);
		otherwise = rz_strf(incremented, "1,%s,+", REG64(2));
		break;
	default: // csel Wd, Wn, Wm --> Wd := (cond) ? Wn : Wm
		then = REG64(1);
		otherwise = REG64(2);
		exceeds = false;
		break;
	}
	const char *cond = cond_esil(cc);
	if (cond) {
		rz_strbuf_appendf(sb, "%s,?{,%s,}{,%s,}", cond, then, otherwise);
	} else {
		rz_strbuf_append(sb, then);
	}
	set_reg0(sb, handle, insn, exceeds);
}

/**
 * \brief Append the ESIL of \p insn, or nothing if there is none
 */
static void insn_esil(RzStrBuf *sb, csh handle, const cs_insn *insn) {
	switch (insn->id) {
	case ARM64_INS_REV:
	case ARM64_INS_REV32:
	case ARM64_INS_REV16:
		reverse_bytes(sb, handle, insn);
		break;
	case ARM64_INS_RBIT:
		reverse_bits(sb, handle, insn);
		break;
	case ARM64_INS_CLZ:
		count_leading_zeros(sb, handle, insn);
		break;
	case ARM64_INS_ADR:
	case ARM64_INS_ADRP:
		rz_strbuf_appendf(sb, "%" PFMT64d, (st64)IMM64(1));
		set_reg0(sb, handle, insn, false);
		break;
	case ARM64_INS_SMADDL:
		rz_strbuf_appendf(sb, "32,%s,~,32,%s,~,*,%s,+", REG64(2), REG64(1), REG64(3));
		set_reg0(sb, handle, insn, false);
		break;
	case ARM64_INS_UMADDL:
	case ARM64_INS_MADD:
		rz_strbuf_appendf(sb, "%s,%s,*,%s,+", REG64(2), REG64(1), REG64(3));
		set_reg0(sb, handle, insn, true);
		break;
	case ARM64_INS_MSUB:
		rz_strbuf_appendf(sb, "%s,%s,*,%s,-", REG64(2), REG64(1), REG64(3));
		set_reg0(sb, handle, insn, true);
		break;
	case ARM64_INS_SMULL:
		if (is_gpr(REGID64(0))) {
			rz_strbuf_appendf(sb, "32,%s,~,32,%s,~,*", REG64(2), REG64(1));
			set_reg0(sb, handle, insn, false);
		}
		break;
	case ARM64_INS_UMULL:
		if (is_gpr(REGID64(0))) {
			rz_strbuf_appendf(sb, "%s,%s,*", REG64(1), REG64(2));
			set_reg0(sb, handle, insn, false);
		}
		break;
	case ARM64_INS_ADD:
		math(sb, handle, insn, "+", false);
		break;
	case ARM64_INS_SUB:
		math(sb, handle, insn, "-", false);
		break;
	case ARM64_INS_MUL:
		math(sb, handle, insn, "*", false);
		break;
	case ARM64_INS_AND:
		math(sb, handle, insn, "&", false);
		break;
	case ARM64_INS_ORR:
		math(sb, handle, insn, "|", false);
		break;
	case ARM64_INS_EOR:
		math(sb, handle, insn, "^", false);
		break;
	case ARM64_INS_ORN:
		math(sb, handle, insn, "|", true);
		break;
	case ARM64_INS_EON:
		math(sb, handle, insn, "^", true);
		break;
	case ARM64_INS_BIC:
		if (OPCOUNT64() == 3) {
			math(sb, handle, insn, "&", true);
		}
		break;
	case ARM64_INS_ADC:
		rz_strbuf_appendf(sb, "cf,%s,+,%s,+", REG64(2), REG64(1));
		set_reg0(sb, handle, insn, true);
		break;
	case ARM64_INS_SBC:
		rz_strbuf_appendf(sb, "cf,!,%s,+,%s,-", REG64(2), REG64(1));
		set_reg0(sb, handle, insn, true);
		break;
	case ARM64_INS_LSL:
		shift(sb, handle, insn, "<<");
		break;
	case ARM64_INS_LSR:
		shift(sb, handle, insn, ">>");
		break;
	case ARM64_INS_ASR:
		shift(sb, handle, insn, ">>>>");
		break;
	case ARM64_INS_ROR:
		shift(sb, handle, insn, ">>>");
		break;
	case ARM64_INS_SDIV:
	case ARM64_INS_UDIV:
		if (ISREG64(2) && is_gpr(REGID64(0))) {
			divide(sb, handle, insn, insn->id == ARM64_INS_SDIV);
		}
		break;
	case ARM64_INS_EXTR:
		rz_strbuf_appendf(sb, "%" PFMT64u ",%s,>>,%" PFMT64u ",%s,<<,|",
			IMM64(3), REG64(2), reg_bits(REGID64(0)) - IMM64(3), REG64(1));
		set_reg0(sb, handle, insn, true);
		break;
	case ARM64_INS_MOV:
		if (is_gpr(REGID64(0)) && (!ISREG64(1) || is_gpr(REGID64(1)))) {
			append_value(sb, handle, insn, 1);
			set_reg0(sb, handle, insn, !ISREG64(1));
		}
		break;
#if CS_NEXT_VERSION < 6
	case ARM64_INS_MVN:
#endif
	case ARM64_INS_MOVN:
		append_value(sb, handle, insn, 1);
		rz_strbuf_append(sb, ",-1,^");
		set_reg0(sb, handle, insn, true);
		break;
	case ARM64_INS_MOVZ:
		append_value(sb, handle, insn, 1);
		set_reg0(sb, handle, insn, false);
		break;
	case ARM64_INS_MOVK: {
		const ut32 pos = LSHIFT2_64(1);
		rz_strbuf_appendf(sb, "0x%" PFMT64x ",%s,&,%" PFMT64u ",|", ~((ut64)0xffff << pos), REG64(0), IMM64(1) << pos);
		set_reg0(sb, handle, insn, false);
		break;
	}
	case ARM64_INS_LDR:
	case ARM64_INS_LDRB:
	case ARM64_INS_LDRH:
	case ARM64_INS_LDUR:
	case ARM64_INS_LDURB:
	case ARM64_INS_LDURH:
	case ARM64_INS_LDXR:
	case ARM64_INS_LDXRB:
	case ARM64_INS_LDXRH:
	case ARM64_INS_LDAXR:
	case ARM64_INS_LDAXRB:
	case ARM64_INS_LDAXRH:
	case ARM64_INS_LDAR:
	case ARM64_INS_LDARB:
	case ARM64_INS_LDARH:
#if CS_API_MAJOR > 4
	case ARM64_INS_LDAPR:
	case ARM64_INS_LDAPRB:
	case ARM64_INS_LDAPRH:
	case ARM64_INS_LDAPUR:
	case ARM64_INS_LDAPURB:
	case ARM64_INS_LDAPURH:
	case ARM64_INS_LDLAR:
	case ARM64_INS_LDLARB:
	case ARM64_INS_LDLARH:
#endif
		load(sb, handle, insn, false);
		break;
	case ARM64_INS_LDRSB:
	case ARM64_INS_LDRSH:
	case ARM64_INS_LDRSW:
	case ARM64_INS_LDURSB:
	case ARM64_INS_LDURSH:
	case ARM64_INS_LDURSW:
#if CS_API_MAJOR > 4
	case ARM64_INS_LDAPURSB:
	case ARM64_INS_LDAPURSH:
	case ARM64_INS_LDAPURSW:
#endif
		load(sb, handle, insn, true);
		break;
	case ARM64_INS_STR:
	case ARM64_INS_STRB:
	case ARM64_INS_STRH:
	case ARM64_INS_STUR:
	case ARM64_INS_STURB:
	case ARM64_INS_STURH:
	case ARM64_INS_STLR:
	case ARM64_INS_STLRB:
	case ARM64_INS_STLRH:
#if CS_API_MAJOR > 4
	case ARM64_INS_STLUR:
	case ARM64_INS_STLURB:
	case ARM64_INS_STLURH:
	case ARM64_INS_STLLR:
	case ARM64_INS_STLLRB:
	case ARM64_INS_STLLRH:
#endif
		store(sb, handle, insn);
		break;
	case ARM64_INS_STXR:
	case ARM64_INS_STXRB:
	case ARM64_INS_STXRH:
	case ARM64_INS_STLXR:
	case ARM64_INS_STLXRB:
	case ARM64_INS_STLXRH: {
		// The store always succeeds.
		const ut32 size = access_size(insn, 1);
		rz_strbuf_appendf(sb, "%s,%s,%" PFMT64d ",+,=[%u],0", REG64(1), MEMBASE64(2), (st64)MEMDISP64(2), size);
		set_reg0(sb, handle, insn, false);
		break;
	}
	case ARM64_INS_STXP:
	case ARM64_INS_STLXP:
		store_exclusive_pair(sb, handle, insn);
		break;
	case ARM64_INS_LDPSW:
		access_pair(sb, handle, insn, true, true);
		break;
	case ARM64_INS_LDP:
	case ARM64_INS_LDNP:
	case ARM64_INS_LDXP:
	case ARM64_INS_LDAXP:
#if CS_NEXT_VERSION >= 6
	case ARM64_INS_LDIAPP:
#endif
		access_pair(sb, handle, insn, true, false);
		break;
	case ARM64_INS_STNP:
	case ARM64_INS_STP:
#if CS_NEXT_VERSION >= 6
	case ARM64_INS_STILP:
#endif
		access_pair(sb, handle, insn, false, false);
		break;
#if CS_NEXT_VERSION < 6
	case ARM64_INS_TST:
		test_bits(sb, handle, insn, 0);
		break;
	case ARM64_INS_CMP:
		compare(sb, handle, insn, 0);
		break;
	case ARM64_INS_CMN:
		compare_negative(sb, handle, insn, 0);
		break;
	case ARM64_INS_MNEG:
		rz_strbuf_appendf(sb, "%s,%s,*,0,-", REG64(2), REG64(1));
		set_reg0(sb, handle, insn, true);
		break;
	case ARM64_INS_NEG:
	case ARM64_INS_NEGS:
		if (ISREG64(0) && !INSOP64(0).vas) {
			append_value(sb, handle, insn, 1);
			rz_strbuf_append(sb, ",0,-");
			set_reg0(sb, handle, insn, true);
		}
		break;
	case ARM64_INS_BFI:
		insert_bitfield(sb, handle, insn, reg_bits(REGID64(0)) - IMM64(2), IMM64(3) - 1);
		break;
	case ARM64_INS_BFXIL:
		insert_bitfield(sb, handle, insn, IMM64(2), IMM64(2) + IMM64(3) - 1);
		break;
	case ARM64_INS_SBFIZ:
	case ARM64_INS_UBFIZ:
		// The lowest bit 0 is the one of a move without a shift
		move_bitfield(sb, handle, insn, IMM64(2) ? reg_bits(REGID64(0)) - IMM64(2) : 0, IMM64(3) - 1, insn->id == ARM64_INS_SBFIZ);
		break;
	case ARM64_INS_SBFX:
	case ARM64_INS_UBFX:
		move_bitfield(sb, handle, insn, IMM64(2), IMM64(2) + IMM64(3) - 1, insn->id == ARM64_INS_SBFX);
		break;
	case ARM64_INS_SXTB:
	case ARM64_INS_UXTB:
		move_bitfield(sb, handle, insn, 0, 7, insn->id == ARM64_INS_SXTB);
		break;
	case ARM64_INS_SXTH:
	case ARM64_INS_UXTH:
		move_bitfield(sb, handle, insn, 0, 15, insn->id == ARM64_INS_SXTH);
		break;
	case ARM64_INS_SXTW:
		rz_strbuf_appendf(sb, "32,%s,~", REG64(1));
		set_reg0(sb, handle, insn, false);
		break;
	case ARM64_INS_CSET:
	case ARM64_INS_CINC:
#else
	case AARCH64_INS_SUBS:
		compare(sb, handle, insn, 1);
		if (REGID64(0) != ARM64_REG_XZR && REGID64(0) != ARM64_REG_WZR) {
			rz_strbuf_append(sb, ",");
			math(sb, handle, insn, "-", false);
		}
		break;
	case AARCH64_INS_ADDS:
	case AARCH64_INS_ANDS:
		if (insn->id == AARCH64_INS_ADDS) {
			compare_negative(sb, handle, insn, 1);
		} else {
			test_bits(sb, handle, insn, 1);
		}
		if (REGID64(0) != ARM64_REG_XZR && REGID64(0) != ARM64_REG_WZR) {
			rz_strbuf_append(sb, ",tmp");
			set_reg0(sb, handle, insn, false);
		}
		break;
	case AARCH64_INS_BFM:
		insert_bitfield(sb, handle, insn, IMM64(2), IMM64(3));
		break;
	case AARCH64_INS_UBFM:
	case AARCH64_INS_SBFM:
		move_bitfield(sb, handle, insn, IMM64(2), IMM64(3), insn->id == AARCH64_INS_SBFM);
		break;
#endif
	case ARM64_INS_CSINC:
	case ARM64_INS_CSEL:
	case ARM64_INS_FCSEL:
		select_value(sb, handle, insn);
		break;
	case ARM64_INS_CCMP:
	case ARM64_INS_CCMN:
		conditional_compare(sb, handle, insn);
		break;
	case ARM64_INS_FCMP:
		if (ISREG64(1)) {
			compare(sb, handle, insn, 0);
		}
		break;
	case ARM64_INS_B: {
		// Capstone computes the resulting address, using PC + IMM
		const char *cond = cond_esil(insn->detail->arm64.cc);
		if (cond) {
			rz_strbuf_appendf(sb, "%s,?{,%" PFMT64d ",pc,=,}", cond, (st64)IMM64(0));
		} else {
			rz_strbuf_appendf(sb, "%" PFMT64d ",pc,=", (st64)IMM64(0));
		}
		break;
	}
	case ARM64_INS_BL:
		rz_strbuf_appendf(sb, "pc,lr,=,%" PFMT64d ",pc,=", (st64)IMM64(0));
		break;
	case ARM64_INS_BR:
		rz_strbuf_appendf(sb, "%s,pc,=", REG64(0));
		break;
	case ARM64_INS_BLR:
		if (REGID64(0) == ARM64_REG_X30) {
			rz_strbuf_append(sb, "lr,tmp,=,pc,lr,=,tmp,pc,=");
		} else {
			rz_strbuf_appendf(sb, "pc,lr,=,%s,pc,=", REG64(0));
		}
		break;
	case ARM64_INS_RET:
		rz_strbuf_appendf(sb, "%s,pc,=", OPCOUNT64() && REGID64(0) != ARM64_REG_X30 ? REG64(0) : "lr");
		break;
	case ARM64_INS_ERET:
		rz_strbuf_append(sb, "lr,pc,=");
		break;
	case ARM64_INS_CBZ:
		rz_strbuf_appendf(sb, "%s,!,?{,%" PFMT64d ",pc,=,}", REG64(0), (st64)IMM64(1));
		break;
	case ARM64_INS_CBNZ:
		rz_strbuf_appendf(sb, "%s,?{,%" PFMT64d ",pc,=,}", REG64(0), (st64)IMM64(1));
		break;
	case ARM64_INS_TBZ:
		// tbz x0, 4, label
		// if (!((1<<4) & x0)) goto label;
		rz_strbuf_appendf(sb, "%" PFMT64d ",1,<<,%s,&,!,?{,%" PFMT64d ",pc,=,}", (st64)IMM64(1), REG64(0), (st64)IMM64(2));
		break;
	case ARM64_INS_TBNZ:
		// tbnz x0, 4, label
		// if ((1<<4) & x0) goto label;
		rz_strbuf_appendf(sb, "%" PFMT64d ",1,<<,%s,&,?{,%" PFMT64d ",pc,=,}", (st64)IMM64(1), REG64(0), (st64)IMM64(2));
		break;
	case ARM64_INS_SVC:
		rz_strbuf_appendf(sb, "%" PFMT64u ",$", IMM64(0));
		break;
	default:
		break;
	}
}

RZ_IPI int rz_arm_cs_analysis_op_64_esil(RzAnalysis *a, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn) {
	rz_strbuf_init(&op->esil);
	insn_esil(&op->esil, *handle, insn);
	const char *cond = cond_esil(insn->detail->arm64.cc);
	if (cond && rz_strbuf_is_empty(&op->esil)) {
		// only the condition, as nothing describes the operation
		rz_strbuf_setf(&op->esil, "%s,?{,,}", cond);
	}
	return 0;
}
