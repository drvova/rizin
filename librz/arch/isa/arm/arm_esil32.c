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
#include "arm_accessors32.h"

#define REG(x)      reg_name(ctx->handle, REGID(x))
#define MEMBASE(x)  reg_name(ctx->handle, REGBASE(x))
#define MEMINDEX(x) reg_name(ctx->handle, INSOP(x).mem.index)

typedef struct {
	RzStrBuf *sb;
	csh handle;
	const cs_insn *insn;
	ut32 pc_offset; ///< what is added to the address when an instruction reads the pc
} EsilContext;

static const char *reg_name(csh handle, ut32 reg) {
	return rz_str_get_null(cs_reg_name(handle, reg));
}

/**
 * \brief The condition as ESIL
 * \return NULL if the instruction is always executed
 */
#if CS_NEXT_VERSION >= 6
static const char *cond_esil(ARMCC_CondCodes cond) {
#else
static const char *cond_esil(arm_cc cond) {
#endif
	switch (cond) {
	case CS_ARMCC(EQ):
		return "zf";
	case CS_ARMCC(NE):
		return "zf,!";
	case CS_ARMCC(HS):
		return "cf";
	case CS_ARMCC(LO):
		return "cf,!";
	case CS_ARMCC(MI):
		return "nf";
	case CS_ARMCC(PL):
		return "nf,!";
	case CS_ARMCC(VS):
		return "vf";
	case CS_ARMCC(VC):
		return "vf,!";
	case CS_ARMCC(HI):
		return "cf,zf,!,&";
	case CS_ARMCC(LS):
		return "cf,!,zf,|";
	case CS_ARMCC(GE):
		return "nf,vf,^,!";
	case CS_ARMCC(LT):
		return "nf,vf,^";
	case CS_ARMCC(GT):
		// zf == 0 && nf == vf
		return "zf,!,nf,vf,^,!,&";
	case CS_ARMCC(LE):
		// zf == 1 || nf != vf
		return "zf,nf,vf,^,|";
	default:
		return NULL;
	}
}

/**
 * \brief Size of the register in bytes
 */
static ut32 reg_size(ut32 reg) {
	if (reg >= ARM_REG_D0 && reg <= ARM_REG_D31) {
		return 8;
	}
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		return 16;
	}
	return 4; // s0-s31, r0-r15
}

/**
 * \brief A register, or its value if it is the pc
 */
static void append_reg(const EsilContext *ctx, ut32 reg) {
	if (reg == ARM_REG_PC) {
		rz_strbuf_appendf(ctx->sb, "%u,$$,+", ctx->pc_offset);
	} else {
		rz_strbuf_append(ctx->sb, reg_name(ctx->handle, reg));
	}
}

/**
 * \brief Assign the value on the stack to \p reg
 */
static void set_reg(const EsilContext *ctx, ut32 reg) {
	// The lowest bit of an address selects the instruction set.
	rz_strbuf_appendf(ctx->sb, "%s,%s,=", reg == ARM_REG_PC ? ",0xfffffffe,&" : "", reg_name(ctx->handle, reg));
}

typedef enum {
	SHIFT_NONE,
	SHIFT_LSL,
	SHIFT_LSR,
	SHIFT_ASR,
	SHIFT_ROR,
	SHIFT_RRX,
} ShiftType;

/**
 * \brief An operand of a data processing instruction: an immediate or a register that is shifted
 */
typedef struct {
	bool is_imm;
	ut32 imm;
	bool sets_carry; ///< Whether the rotation of the immediate gives a carry, its uppermost bit
	ut32 reg;
	ShiftType shift;
	bool by_reg; ///< Whether amount is a register
	ut32 amount;
} Operand;

static ShiftType shift_type(arm_shifter type) {
	switch (type) {
	case ARM_SFT_ASR:
	case ARM_SFT_ASR_REG:
		return SHIFT_ASR;
	case ARM_SFT_LSR:
	case ARM_SFT_LSR_REG:
		return SHIFT_LSR;
	case ARM_SFT_LSL:
	case ARM_SFT_LSL_REG:
		return SHIFT_LSL;
	case ARM_SFT_ROR:
	case ARM_SFT_ROR_REG:
		return SHIFT_ROR;
	case ARM_SFT_RRX:
#if CS_NEXT_VERSION < 6
	case ARM_SFT_RRX_REG:
#endif
		return SHIFT_RRX;
	default:
		return SHIFT_NONE;
	}
}

static ut32 rotate_right(ut32 value, ut32 count) {
	count &= 31;
	return count ? value >> count | value << (32 - count) : value;
}

/**
 * \brief Whether the encoding of an immediate rotates it by at least one bit
 *
 * In Thumb those which repeat a byte are not rotated: 0x00XY00XY, 0xXY00XY00 and 0xXYXYXYXY.
 */
static bool imm_is_rotated(ut32 imm, bool thumb) {
	return imm > 0xff && !(thumb && imm >> 16 == (imm & 0xffff));
}

static Operand get_operand(const EsilContext *ctx, int n) {
	const cs_insn *insn = ctx->insn;
	Operand res = { 0 };
	if (n >= OPCOUNT()) {
		return res;
	}
	if (!ISREG(n)) {
		res.is_imm = true;
		res.imm = IMM(n);
		if (n + 1 < OPCOUNT() && ISIMM(n + 1)) {
			// An immediate which is not encoded as usual comes as its bits and rotation.
			res.sets_carry = (IMM(n + 1) & 31) != 0;
			res.imm = rotate_right(res.imm, IMM(n + 1));
		} else {
			res.sets_carry = imm_is_rotated(res.imm, ctx->pc_offset == 4);
		}
		return res;
	}
	res.reg = REGID(n);
	res.shift = ISSHIFTED(n) || SHIFTTYPE(n) == ARM_SFT_RRX ? shift_type(SHIFTTYPE(n)) : SHIFT_NONE;
	res.by_reg = SHIFTTYPEREG(n);
	res.amount = SHIFTVALUE(n);
	return res;
}

/**
 * \brief Append the value of \p o, which has not more than 32 bits
 */
static void append_operand(const EsilContext *ctx, const Operand *o) {
	RzStrBuf *sb = ctx->sb;
	if (o->is_imm) {
		rz_strbuf_appendf(sb, "%u", o->imm);
		return;
	}
	if (o->shift == SHIFT_NONE) {
		append_reg(ctx, o->reg);
		return;
	}
	if (o->by_reg) {
		// Only the lowest byte of the register counts.
		const char *reg = reg_name(ctx->handle, o->reg);
		const char *amount = reg_name(ctx->handle, o->amount);
		switch (o->shift) {
		case SHIFT_LSL:
			rz_strbuf_appendf(sb, "0xe0,%s,&,?{,0,}{,31,%s,&,%s,<<,0xffffffff,&,}", amount, amount, reg);
			break;
		case SHIFT_LSR:
			rz_strbuf_appendf(sb, "0xff,%s,&,%s,>>", amount, reg);
			break;
		case SHIFT_ASR:
			rz_strbuf_appendf(sb, "0xe0,%s,&,?{,31,}{,31,%s,&,},%s,>>>>,0xffffffff,&", amount, amount, reg);
			break;
		default:
			rz_strbuf_appendf(sb, "%s,%s,>>>,0xffffffff,&", amount, reg);
			break;
		}
		return;
	}
	switch (o->shift) {
	case SHIFT_LSL:
		rz_strbuf_appendf(sb, "%u,", o->amount);
		append_reg(ctx, o->reg);
		rz_strbuf_append(sb, ",<<,0xffffffff,&");
		break;
	case SHIFT_LSR:
		rz_strbuf_appendf(sb, "%u,", o->amount);
		append_reg(ctx, o->reg);
		rz_strbuf_append(sb, ",>>");
		break;
	case SHIFT_ASR:
		rz_strbuf_appendf(sb, "%u,32,", o->amount);
		append_reg(ctx, o->reg);
		rz_strbuf_append(sb, ",~,>>,0xffffffff,&");
		break;
	case SHIFT_ROR:
		rz_strbuf_appendf(sb, "%u,32,", o->amount);
		append_reg(ctx, o->reg);
		rz_strbuf_append(sb, ",<<,");
		append_reg(ctx, o->reg);
		rz_strbuf_append(sb, ",|,>>,0xffffffff,&");
		break;
	default:
		rz_strbuf_append(sb, "1,");
		append_reg(ctx, o->reg);
		rz_strbuf_append(sb, ",>>,31,cf,<<,|");
		break;
	}
}

/**
 * \brief Set the carry to the last bit that the shift or rotation of \p o moved out
 */
static void set_shift_carry(const EsilContext *ctx, const Operand *o) {
	RzStrBuf *sb = ctx->sb;
	if (o->is_imm) {
		if (o->sets_carry) {
			rz_strbuf_appendf(sb, ",%u,cf,:=", o->imm >> 31);
		}
		return;
	}
	if (o->shift == SHIFT_NONE) {
		return;
	}
	if (o->by_reg) {
		const char *reg = reg_name(ctx->handle, o->reg);
		const char *amount = reg_name(ctx->handle, o->amount);
		rz_strbuf_appendf(sb, ",0xff,%s,&,?{,", amount);
		switch (o->shift) {
		case SHIFT_LSL:
			rz_strbuf_appendf(sb, "0xc0,%s,&,?{,0,}{,32,63,%s,&,%s,<<,>>,1,&,}", amount, amount, reg);
			break;
		case SHIFT_LSR:
			rz_strbuf_appendf(sb, "0xff,%s,&,1,%s,<<,>>,1,&", amount, reg);
			break;
		case SHIFT_ASR:
			rz_strbuf_appendf(sb, "0xff,%s,&,1,32,%s,~,<<,>>,1,&", amount, reg);
			break;
		default:
			rz_strbuf_appendf(sb, "31,%s,%s,>>>,>>,1,&", amount, reg);
			break;
		}
		rz_strbuf_append(sb, ",cf,:=,}");
		return;
	}
	ut32 bit = o->amount - 1;
	if (o->shift == SHIFT_LSL) {
		bit = 32 - o->amount;
	} else if (o->shift == SHIFT_RRX) {
		bit = 0;
	}
	rz_strbuf_appendf(sb, ",%u,", bit);
	append_reg(ctx, o->reg);
	rz_strbuf_append(sb, ",>>,1,&,cf,:=");
}

/**
 * \brief Set the flags N and Z to those of the value which was assigned to a register
 */
static void set_nz(const EsilContext *ctx) {
	rz_strbuf_append(ctx->sb, ",$z,zf,:=,31,$s,nf,:=");
}

static bool sets_flags(const EsilContext *ctx) {
	const cs_insn *insn = ctx->insn;
	// With the pc as destination it is a return from an exception, which restores the CPSR.
	return insn->detail->arm.update_flags && !(OPCOUNT() && ISREG(0) && REGID(0) == ARM_REG_PC);
}

/**
 * \brief The two operands of an instruction, where the first one can be the destination
 */
static void get_operands(const EsilContext *ctx, Operand *a, Operand *b) {
	const cs_insn *insn = ctx->insn;
	const bool has_dest = OPCOUNT() > 2 && !ISIMM(1);
	*a = get_operand(ctx, has_dest ? 1 : 0);
	*b = get_operand(ctx, has_dest ? 2 : 1);
}

/**
 * \brief Bitwise operation, whose carry comes from the shift of the second operand
 * \param opchar The operation, NULL if there is only one operand
 */
static void bitwise(const EsilContext *ctx, const char *opchar, bool invert) {
	const cs_insn *insn = ctx->insn;
	Operand a, b;
	if (opchar) {
		get_operands(ctx, &a, &b);
	} else {
		b = get_operand(ctx, 1);
	}
	const bool flags = sets_flags(ctx);
	if (!opchar && !invert && !b.is_imm && b.shift == SHIFT_NONE) {
		// Also for the pc: fcn.c finds the calls by "mov lr, pc" and a branch by this text.
		rz_strbuf_append(ctx->sb, reg_name(ctx->handle, b.reg));
	} else {
		append_operand(ctx, &b);
	}
	if (flags) {
		// after the shift, as RRX needs the old one
		set_shift_carry(ctx, &b);
	}
	if (invert) {
		rz_strbuf_append(ctx->sb, ",0xffffffff,^");
	}
	if (opchar) {
		rz_strbuf_append(ctx->sb, ",");
		append_operand(ctx, &a);
		rz_strbuf_appendf(ctx->sb, ",%s,0xffffffff,&", opchar);
	}
	set_reg(ctx, REGID(0));
	if (flags) {
		set_nz(ctx);
	}
}

/**
 * \brief The instructions which shift, given as the operand of a move
 */
static void shift(const EsilContext *ctx, ShiftType type) {
	const cs_insn *insn = ctx->insn;
	const int src = OPCOUNT() > 2 ? 1 : 0;
	const int amount = OPCOUNT() > 2 ? 2 : 1;
	Operand o = { 0 };
	if (type == SHIFT_RRX) {
		o.reg = REGID(1);
	} else if (OPCOUNT() == 2 && ISSHIFTED(1)) {
		o = get_operand(ctx, 1);
	} else if (ISREG(amount)) {
		o.reg = REGID(src);
		o.by_reg = true;
		o.amount = REGID(amount);
	} else {
		o.reg = REGID(src);
		o.amount = IMM(amount);
	}
	o.shift = o.by_reg || o.amount || type == SHIFT_RRX ? type : SHIFT_NONE;
	append_operand(ctx, &o);
	const bool flags = sets_flags(ctx);
	if (flags) {
		set_shift_carry(ctx, &o);
	}
	set_reg(ctx, REGID(0));
	if (flags) {
		set_nz(ctx);
	}
}

/**
 * \brief Append the sum or difference of 33 bits, where the uppermost one is the carry or borrow
 */
static void append_sum(const EsilContext *ctx, const Operand *a, const Operand *b, bool subtract, bool with_carry) {
	append_operand(ctx, b);
	rz_strbuf_append(ctx->sb, ",");
	if (with_carry) {
		rz_strbuf_append(ctx->sb, subtract ? "cf,!,+," : "cf,+,");
	}
	append_operand(ctx, a);
	rz_strbuf_append(ctx->sb, subtract ? ",-" : ",+");
}

/**
 * \brief Set the overflow flag: the result has not the sign that the ones of the operands require
 */
static void set_overflow(const EsilContext *ctx, const Operand *a, const Operand *b, bool subtract, bool with_carry) {
	rz_strbuf_append(ctx->sb, ",31,");
	append_sum(ctx, a, b, subtract, with_carry);
	rz_strbuf_append(ctx->sb, ",");
	append_operand(ctx, a);
	rz_strbuf_append(ctx->sb, ",^,");
	if (subtract) {
		append_operand(ctx, a);
	} else {
		append_sum(ctx, a, b, subtract, with_carry);
	}
	rz_strbuf_append(ctx->sb, ",");
	append_operand(ctx, b);
	rz_strbuf_append(ctx->sb, ",^,&,>>,1,&,vf,:=");
}

static void set_carry(const EsilContext *ctx, const Operand *a, const Operand *b, bool subtract, bool with_carry) {
	rz_strbuf_append(ctx->sb, ",32,");
	append_sum(ctx, a, b, subtract, with_carry);
	rz_strbuf_appendf(ctx->sb, ",>>,1,&%s,cf,:=", subtract ? ",!" : "");
}

static void add(const EsilContext *ctx, bool subtract, bool with_carry, bool reverse) {
	const cs_insn *insn = ctx->insn;
	Operand a, b;
	get_operands(ctx, reverse ? &b : &a, reverse ? &a : &b);
	append_sum(ctx, &a, &b, subtract, with_carry);
	rz_strbuf_append(ctx->sb, ",0xffffffff,&");
	const bool flags = sets_flags(ctx);
	if (flags) {
		// The carry is an operand, too, and so can be the destination.
		set_overflow(ctx, &a, &b, subtract, with_carry);
		set_carry(ctx, &a, &b, subtract, with_carry);
	}
	set_reg(ctx, REGID(0));
	if (flags) {
		set_nz(ctx);
	}
}

static void compare(const EsilContext *ctx) {
	const Operand a = get_operand(ctx, 0);
	const Operand b = get_operand(ctx, 1);
	append_operand(ctx, &b);
	rz_strbuf_append(ctx->sb, ",");
	append_operand(ctx, &a);
	rz_strbuf_append(ctx->sb, ",==,$z,zf,:=,31,$s,nf,:=");
	// $o is wrong if the subtrahend is the smallest number.
	if (b.is_imm && b.imm != 0x80000000) {
		rz_strbuf_append(ctx->sb, ",32,$b,!,cf,:=,31,$o,vf,:=");
	} else {
		// RRX needs the old carry, so that it changes last.
		set_overflow(ctx, &a, &b, true, false);
		rz_strbuf_append(ctx->sb, ",32,$b,!,cf,:=");
	}
}

static void compare_negative(const EsilContext *ctx) {
	const Operand a = get_operand(ctx, 0);
	const Operand b = get_operand(ctx, 1);
	append_sum(ctx, &a, &b, false, false);
	rz_strbuf_append(ctx->sb, ",0xffffffff,&,!,zf,:=,31,");
	append_sum(ctx, &a, &b, false, false);
	rz_strbuf_append(ctx->sb, ",>>,1,&,nf,:=");
	set_overflow(ctx, &a, &b, false, false);
	set_carry(ctx, &a, &b, false, false);
}

static void test_bits(const EsilContext *ctx, const char *opchar) {
	const Operand a = get_operand(ctx, 0);
	const Operand b = get_operand(ctx, 1);
	rz_strbuf_append(ctx->sb, "0,");
	append_operand(ctx, &b);
	rz_strbuf_append(ctx->sb, ",");
	append_operand(ctx, &a);
	rz_strbuf_appendf(ctx->sb, ",%s,==", opchar);
	set_nz(ctx);
	set_shift_carry(ctx, &b);
}

/**
 * \brief SADD8, SSUB8 and those of 16 bits: independent operations on the parts of the registers
 *
 * The flags GE of a part are set if the exact result of it is not negative.
 */
static void add_parts(const EsilContext *ctx, char opchar, ut32 bits) {
	const cs_insn *insn = ctx->insn;
	const int first = OPCOUNT() > 2 ? 1 : 0;
	const char *a = REG(first);
	const char *b = REG(first + 1);
	for (ut32 pos = 0; pos < 32; pos += bits) {
		rz_strbuf_appendf(ctx->sb, "%u,0x%" PFMT64x ",%u,%s,>>,%u,%s,>>,%c,&,<<%s,",
			pos, rz_num_bitmask(bits), pos, b, pos, a, opchar, pos ? ",|" : "");
	}
	for (ut32 pos = 0; pos < 32; pos += bits) {
		rz_strbuf_appendf(ctx->sb, "%u,%u,63,%u,%u,%s,>>,~,%u,%u,%s,>>,~,%c,>>,!,*,<<%s,",
			pos / 8, bits == 8 ? 1 : 3, bits, pos, b, bits, pos, a, opchar, pos ? ",|" : "");
	}
	rz_strbuf_append(ctx->sb, "gef,:=");
	set_reg(ctx, REGID(0));
}

/**
 * \brief Append a shifted value for SXTB and the like, which rotate the register
 */
static void extend(const EsilContext *ctx, ut32 bits, bool is_signed) {
	const cs_insn *insn = ctx->insn;
	const Operand o = get_operand(ctx, 1);
	if (is_signed) {
		rz_strbuf_appendf(ctx->sb, "%u,", bits);
		append_operand(ctx, &o);
		rz_strbuf_append(ctx->sb, ",~,0xffffffff,&");
	} else {
		append_operand(ctx, &o);
		rz_strbuf_appendf(ctx->sb, ",0x%" PFMT64x ",&", rz_num_bitmask(bits));
	}
	set_reg(ctx, REGID(0));
}

/**
 * \brief Append the offset of the memory operand \p n: its index with the shift, or the absolute displacement
 * \param hex Format of the displacement
 */
static void append_offset(const EsilContext *ctx, int n, bool hex) {
	const cs_insn *insn = ctx->insn;
	if (HASMEMINDEX(n)) {
		const Operand o = {
			.reg = INSOP(n).mem.index,
			.shift = SHIFTTYPE(n) == ARM_SFT_RRX || SHIFTVALUE(n) ? shift_type(SHIFTTYPE(n)) : SHIFT_NONE,
			.amount = SHIFTVALUE(n),
		};
		append_operand(ctx, &o);
	} else {
		const st64 disp = MEMDISP(n);
		rz_strbuf_appendf(ctx->sb, hex ? "0x%" PFMT64x : "%" PFMT64u, (ut64)RZ_ABS(disp));
	}
}

static char offset_sign(const EsilContext *ctx, int n) {
	const cs_insn *insn = ctx->insn;
	const bool negative = HASMEMINDEX(n) ? ISMEMINDEXSUB(n) || INSOP(n).mem.scale < 0 : MEMDISP(n) < 0;
	return negative ? '-' : '+';
}

/**
 * \brief Append the base of the memory operand \p n, which is aligned if it is the pc
 */
static void append_base(const EsilContext *ctx, int n) {
	const cs_insn *insn = ctx->insn;
	if (REGBASE(n) == ARM_REG_PC) {
		rz_strbuf_appendf(ctx->sb, "2,2,%u,$$,+,>>,<<", ctx->pc_offset);
	} else {
		rz_strbuf_append(ctx->sb, MEMBASE(n));
	}
}

/**
 * \brief Append the sum of base and offset of the memory operand \p n
 */
static void append_sum_of_mem(const EsilContext *ctx, int n, bool hex) {
	append_offset(ctx, n, hex);
	rz_strbuf_append(ctx->sb, ",");
	append_base(ctx, n);
	rz_strbuf_appendf(ctx->sb, ",%c", offset_sign(ctx, n));
}

/**
 * \brief Append the address which is accessed
 */
static void append_address(const EsilContext *ctx, int n, bool is_load) {
	const cs_insn *insn = ctx->insn;
	if (ISPOSTINDEX32()) {
		append_base(ctx, n);
	} else {
		append_sum_of_mem(ctx, n, !is_load || offset_sign(ctx, n) == '-');
	}
	rz_strbuf_append(ctx->sb, ",0xffffffff,&");
}

/**
 * \brief Load a register, or two if the memory is operand 2
 */
static void load(const EsilContext *ctx, ut32 size, bool is_signed, int mem) {
	const cs_insn *insn = ctx->insn;
	if (is_signed) {
		rz_strbuf_appendf(ctx->sb, "%u,", size * 8);
	}
	append_address(ctx, mem, true);
	// The base changes before a register does which may be the index.
	if (ISWRITEBACK32() && ISPOSTINDEX32()) {
		rz_strbuf_append(ctx->sb, ",");
		append_sum_of_mem(ctx, mem, false);
		rz_strbuf_appendf(ctx->sb, ",0xffffffff,&,%s,=", MEMBASE(mem));
	} else if (ISWRITEBACK32()) {
		rz_strbuf_appendf(ctx->sb, ",DUP,%s,=", MEMBASE(mem));
	}
	if (mem == 2) {
		rz_strbuf_append(ctx->sb, ",DUP,[4]");
		set_reg(ctx, REGID(0));
		rz_strbuf_append(ctx->sb, ",4,+,[4]");
		set_reg(ctx, REGID(1));
		return;
	}
	rz_strbuf_appendf(ctx->sb, ",[%u]%s", size, is_signed ? ",~,0xffffffff,&" : "");
	set_reg(ctx, REGID(0));
}

/**
 * \brief Store a register, or two if the memory is operand 2
 */
static void store(const EsilContext *ctx, ut32 size, int mem) {
	const cs_insn *insn = ctx->insn;
	append_reg(ctx, REGID(0));
	rz_strbuf_append(ctx->sb, ",");
	append_address(ctx, mem, false);
	rz_strbuf_appendf(ctx->sb, ",=[%u]", size);
	if (mem == 2) {
		rz_strbuf_append(ctx->sb, ",");
		append_reg(ctx, REGID(1));
		rz_strbuf_append(ctx->sb, ",4,");
		append_address(ctx, mem, false);
		rz_strbuf_append(ctx->sb, ",+,=[4]");
	}
	if (ISWRITEBACK32()) {
		rz_strbuf_append(ctx->sb, ",");
		append_sum_of_mem(ctx, mem, false);
		rz_strbuf_appendf(ctx->sb, ",%s,=", MEMBASE(mem));
	}
}

/**
 * \brief Address of the first register that LDM or STM accesses, relative to the base
 */
static int first_offset(const cs_insn *insn) {
	const int size = (OPCOUNT() - 1) * 4;
	switch (insn->id) {
	case ARM_INS_LDMIB:
	case ARM_INS_STMIB:
		return 4;
	case ARM_INS_LDMDB:
	case ARM_INS_STMDB:
		return -size;
	case ARM_INS_LDMDA:
	case ARM_INS_STMDA:
		return 4 - size;
	default:
		return 0;
	}
}

static void multiple_writeback(const EsilContext *ctx, bool decrement) {
	const cs_insn *insn = ctx->insn;
	if (ISWRITEBACK32()) {
		const int size = (OPCOUNT() - 1) * 4;
		rz_strbuf_appendf(ctx->sb, "%d,%s,+=,", decrement ? -size : size, REG(0));
	}
}

static void store_multiple(const EsilContext *ctx) {
	const cs_insn *insn = ctx->insn;
	int offset = first_offset(insn);
	for (int i = 1; i < OPCOUNT(); i++, offset += 4) {
		append_reg(ctx, REGID(i));
		rz_strbuf_appendf(ctx->sb, ",%s,%d,+,=[4],", REG(0), offset);
	}
	multiple_writeback(ctx, insn->id == ARM_INS_STMDB || insn->id == ARM_INS_STMDA);
}

static void load_multiple(const EsilContext *ctx) {
	const cs_insn *insn = ctx->insn;
	const int first = first_offset(insn);
	int base = 0;
	for (int i = 1; i <= OPCOUNT(); i++) {
		// The base is loaded last, as the other addresses need it.
		const int n = i < OPCOUNT() ? i : base;
		if (!n || (i < OPCOUNT() && REGID(i) == REGID(0))) {
			base = n;
			continue;
		}
		rz_strbuf_appendf(ctx->sb, "%s,%d,+,[4]", REG(0), first + (n - 1) * 4);
		set_reg(ctx, REGID(n));
		rz_strbuf_append(ctx->sb, ",");
	}
	if (!base) {
		multiple_writeback(ctx, insn->id == ARM_INS_LDMDB || insn->id == ARM_INS_LDMDA);
	}
}

/**
 * \brief VLDM and VSTM, whose registers have 4 or 8 bytes
 */
static void access_multiple_float(const EsilContext *ctx, bool is_load, bool decrement) {
	const cs_insn *insn = ctx->insn;
	ut32 size = 0;
	for (int i = 1; i < OPCOUNT(); i++) {
		size += reg_size(REGID(i));
	}
	ut32 offset = decrement ? size : 0;
	for (int i = 1; i < OPCOUNT(); i++) {
		const ut32 width = reg_size(REGID(i));
		if (!is_load) {
			rz_strbuf_appendf(ctx->sb, "%s,", REG(i));
		}
		rz_strbuf_appendf(ctx->sb, "%u,", offset);
		append_reg(ctx, REGID(0));
		rz_strbuf_appendf(ctx->sb, ",%c,", decrement ? '-' : '+');
		if (is_load) {
			rz_strbuf_appendf(ctx->sb, "[%u],%s,=,", width, REG(i));
		} else {
			rz_strbuf_appendf(ctx->sb, "=[%u],", width);
		}
		offset += decrement ? -width : width;
	}
	if (ISWRITEBACK32()) {
		rz_strbuf_appendf(ctx->sb, "%u,%s,%c=,", size, REG(0), decrement ? '-' : '+');
	}
}

/**
 * \brief Count the leading zeros by a binary search for the highest bit in the destination
 *
 * The steps count only to 31, so one is missing if there is no bit.
 */
static void count_leading_zeros(const EsilContext *ctx) {
	const cs_insn *insn = ctx->insn;
	const char *dst = REG(0);
	rz_strbuf_appendf(ctx->sb, "%s,%s,=,0", REG(1), dst);
	for (ut32 step = 16; step; step /= 2) {
		const ut64 mask = rz_num_bitmask(step) << (32 - step);
		rz_strbuf_appendf(ctx->sb, ",%s,0x%" PFMT64x ",&,!,?{,%u,%s,<<=,%u,+,}", dst, mask, step, dst, step);
	}
	rz_strbuf_appendf(ctx->sb, ",%s,!,+,%s,=", dst, dst);
}

static void reverse_bytes(const EsilContext *ctx) {
	const cs_insn *insn = ctx->insn;
	const char *src = REG(1);
	switch (insn->id) {
	case ARM_INS_REV:
		rz_strbuf_appendf(ctx->sb,
			"24,0xff,%s,&,<<,"
			"16,0xff,8,%s,>>,&,<<,|,"
			"8,0xff,16,%s,>>,&,<<,|,"
			"0xff,24,%s,>>,&,|",
			src, src, src, src);
		break;
	case ARM_INS_REV16:
		rz_strbuf_appendf(ctx->sb,
			"8,0xff00ff00,%s,&,>>,"
			"8,0x00ff00ff,%s,&,<<,|",
			src, src);
		break;
	default: // REVSH
		rz_strbuf_appendf(ctx->sb,
			"16,8,0xff00,%s,&,>>,"
			"8,0x00ff,%s,&,<<,|,~,0xffffffff,&",
			src, src);
		break;
	}
	set_reg(ctx, REGID(0));
}

/**
 * \brief Branches, which can change the instruction set
 *
 * In ARM mode a set lowest bit of the address stays in the pc, as the analysis
 * of the core finds Thumb code by it.
 */
static void branch(const EsilContext *ctx, ut64 addr) {
	const cs_insn *insn = ctx->insn;
	const bool link = insn->id == ARM_INS_BL || insn->id == ARM_INS_BLX;
	const ut32 thumb = ctx->pc_offset == 4;
	if (link && ISREG(0) && REGID(0) == ARM_REG_LR) {
		rz_strbuf_appendf(ctx->sb, "0x%x,%s,&,pc,%u,+,lr,=,pc,=", thumb ? 0xfffffffe : UT32_MAX, REG(0), thumb);
		return;
	}
	if (link) {
		rz_strbuf_appendf(ctx->sb, "pc,%u,+,lr,=,", thumb);
	}
	if (!ISREG(0)) {
		rz_strbuf_appendf(ctx->sb, "%u,pc,=", IMM(0));
	} else if (REGID(0) == ARM_REG_PC) {
		rz_strbuf_appendf(ctx->sb, "0x%" PFMT64x ",pc,=", (addr & ~(ut64)3) + ctx->pc_offset);
	} else {
		rz_strbuf_appendf(ctx->sb, "%s%s,pc,=", REG(0), thumb ? ",0xfffffffe,&" : "");
	}
}

static void multiply(const EsilContext *ctx, const char *text) {
	const cs_insn *insn = ctx->insn;
	const int first = insn->id == ARM_INS_MUL && OPCOUNT() < 3 ? 0 : 1;
	rz_strbuf_appendf(ctx->sb, "%s,%s,*%s", REG(first + 1), REG(first), text);
	if (insn->id != ARM_INS_MUL) {
		rz_strbuf_appendf(ctx->sb, ",%s,%c", REG(3), insn->id == ARM_INS_MLS ? '-' : '+');
	}
	rz_strbuf_append(ctx->sb, ",0xffffffff,&");
	set_reg(ctx, REGID(0));
	if (sets_flags(ctx)) {
		set_nz(ctx);
	}
}

/**
 * \brief Get the cpsr bits that an MSR writes.
 *
 * \return Mask of the written cpsr bits, 0 if there are none
 */
static ut32 msr_cpsr_mask(const cs_insn *insn) {
	bool spsr;
	ut32 fields = rz_arm_cs_msr_psr_fields(insn, &spsr);
	if (spsr) {
		return 0;
	}
	// MSR never writes the execution state bits (IT, J, T). Without a tracked
	// processor mode, the privileged bits (A, I, F, M) are always written.
	return (fields & RZ_ARM_PSR_FIELD_F ? 0xf8000000 : 0) |
		(fields & RZ_ARM_PSR_FIELD_S ? 0x000f0000 : 0) |
		(fields & RZ_ARM_PSR_FIELD_X ? 0x00000300 : 0) |
		(fields & RZ_ARM_PSR_FIELD_C ? 0x000000df : 0);
}

/**
 * \brief Append the ESIL of \p insn without its condition, or nothing if there is none
 */
static void insn_esil(const EsilContext *ctx, ut64 addr) {
	const cs_insn *insn = ctx->insn;
	RzStrBuf *sb = ctx->sb;
	switch (insn->id) {
	case ARM_INS_CLZ:
		count_leading_zeros(ctx);
		break;
	case ARM_INS_IT:
		rz_strbuf_append(sb, "2,$$,+,pc,=");
		break;
	case ARM_INS_BKPT:
		rz_strbuf_appendf(sb, "%u,%u,TRAP", IMM(0), IMM(0));
		break;
	case ARM_INS_UDF:
		rz_strbuf_appendf(sb, "%u,TRAP", IMM(0));
		break;
	case ARM_INS_SVC:
		rz_strbuf_appendf(sb, "%u,$", IMM(0));
		break;
#if CS_NEXT_VERSION < 6
	case ARM_INS_NOP:
#else
	case ARM_INS_HINT:
#endif
		rz_strbuf_append(sb, ",");
		break;
	case ARM_INS_BL:
	case ARM_INS_BLX:
	case ARM_INS_BX:
	case ARM_INS_BXJ:
	case ARM_INS_B:
		branch(ctx, addr);
		break;
	case ARM_INS_CBZ:
		rz_strbuf_appendf(sb, "%s,!,?{,%u,pc,=,}", REG(0), IMM(1));
		break;
	case ARM_INS_CBNZ:
		rz_strbuf_appendf(sb, "%s,?{,%u,pc,=,}", REG(0), IMM(1));
		break;
	case ARM_INS_TBB:
	case ARM_INS_TBH: {
		const bool half = insn->id == ARM_INS_TBH;
		rz_strbuf_appendf(sb, "1,%u,%s,<<,", half ? 1 : 0, MEMINDEX(0));
		append_reg(ctx, REGBASE(0));
		rz_strbuf_appendf(sb, ",+,0xffffffff,&,[%u],<<,4,$$,+,+,pc,=", half ? 2 : 1);
		break;
	}
	case ARM_INS_SADD16:
		add_parts(ctx, '+', 16);
		break;
	case ARM_INS_SADD8:
		add_parts(ctx, '+', 8);
		break;
	case ARM_INS_SSUB16:
		add_parts(ctx, '-', 16);
		break;
	case ARM_INS_SSUB8:
		add_parts(ctx, '-', 8);
		break;
	case ARM_INS_ADDW:
	case ARM_INS_ADD:
		add(ctx, false, false, false);
		break;
	case ARM_INS_ADC:
		add(ctx, false, true, false);
		break;
	case ARM_INS_SUBW:
	case ARM_INS_SUB:
		add(ctx, true, false, false);
		break;
	case ARM_INS_SBC:
		add(ctx, true, true, false);
		break;
	case ARM_INS_RSB:
		add(ctx, true, false, true);
		break;
	case ARM_INS_RSC:
		add(ctx, true, true, true);
		break;
	case ARM_INS_CMP:
		compare(ctx);
		break;
	case ARM_INS_CMN:
		compare_negative(ctx);
		break;
	case ARM_INS_TST:
		test_bits(ctx, "&");
		break;
	case ARM_INS_TEQ:
		test_bits(ctx, "^");
		break;
	case ARM_INS_AND:
		bitwise(ctx, "&", false);
		break;
	case ARM_INS_ORR:
		bitwise(ctx, "|", false);
		break;
	case ARM_INS_EOR:
		bitwise(ctx, "^", false);
		break;
	case ARM_INS_BIC:
		bitwise(ctx, "&", true);
		break;
	case ARM_INS_ORN:
		bitwise(ctx, "|", true);
		break;
	case ARM_INS_MVN:
		bitwise(ctx, NULL, true);
		break;
	case ARM_INS_MOV:
#if CS_API_MAJOR > 4
	case ARM_INS_MOVS:
#endif
	case ARM_INS_MOVW:
		bitwise(ctx, NULL, false);
		break;
	case ARM_INS_MOVT:
		rz_strbuf_appendf(sb, "0xffff,%s,&,%u,|", REG(0), IMM(1) << 16);
		set_reg(ctx, REGID(0));
		break;
	case ARM_INS_VMOV:
		if (OPCOUNT() == 2 && ISREG(0) && ISREG(1) && reg_size(REGID(0)) == reg_size(REGID(1)) && reg_size(REGID(0)) <= 8 &&
			INSOP(0).vector_index < 0 && INSOP(1).vector_index < 0) {
			rz_strbuf_append(sb, REG(1));
			set_reg(ctx, REGID(0));
		}
		break;
	case ARM_INS_LSL:
		shift(ctx, SHIFT_LSL);
		break;
	case ARM_INS_LSR:
		shift(ctx, SHIFT_LSR);
		break;
	case ARM_INS_ASR:
		shift(ctx, SHIFT_ASR);
		break;
	case ARM_INS_ROR:
		shift(ctx, SHIFT_ROR);
		break;
	case ARM_INS_RRX:
		shift(ctx, SHIFT_RRX);
		break;
	case ARM_INS_ADR:
		rz_strbuf_appendf(sb, "%u,0xfffffffc,%u,$$,+,&,+,0xffffffff,&", IMM(1), ctx->pc_offset);
		set_reg(ctx, REGID(0));
		break;
	case ARM_INS_MUL:
	case ARM_INS_MLA:
	case ARM_INS_MLS:
		multiply(ctx, "");
		break;
	case ARM_INS_SMMLA:
	case ARM_INS_SMMLAR:
		rz_strbuf_appendf(sb, "32,%s32,%s,~,32,%s,~,*%s,>>,%s,+,0xffffffff,&",
			insn->id == ARM_INS_SMMLAR ? "0x80000000," : "", REG(1), REG(2),
			insn->id == ARM_INS_SMMLAR ? ",+" : "", REG(3));
		set_reg(ctx, REGID(0));
		break;
	case ARM_INS_UMULL:
		rz_strbuf_appendf(sb, "32,%s,%s,*,DUP,0xffffffff,&,%s,=,>>,%s,=", REG(2), REG(3), REG(0), REG(1));
		if (sets_flags(ctx)) {
			rz_strbuf_appendf(sb, ",31,$s,nf,:=,%s,%s,|,!,zf,:=", REG(0), REG(1));
		}
		break;
	case ARM_INS_SXTB:
		extend(ctx, 8, true);
		break;
	case ARM_INS_SXTH:
		extend(ctx, 16, true);
		break;
	case ARM_INS_UXTB:
		extend(ctx, 8, false);
		break;
	case ARM_INS_UXTH:
		extend(ctx, 16, false);
		break;
	case ARM_INS_UBFX:
		rz_strbuf_appendf(sb, "%u,%s,%u,%" PFMT64u ",<<,&,>>", IMM(2), REG(1), IMM(2), rz_num_bitmask((ut8)IMM(3)));
		set_reg(ctx, REGID(0));
		break;
	case ARM_INS_BFI:
	case ARM_INS_BFC: {
		const bool insert = insn->id == ARM_INS_BFI;
		const ut32 pos = IMM(insert ? 2 : 1);
		const ut64 mask = rz_num_bitmask((ut8)IMM(insert ? 3 : 2));
		rz_strbuf_appendf(sb, "%" PFMT64u ",%s,&,", ~(mask << pos), REG(0));
		if (insert) {
			rz_strbuf_appendf(sb, "%u,%" PFMT64u ",%s,&,<<,|,", pos, mask, REG(1));
		}
		rz_strbuf_append(sb, "0xffffffff,&");
		set_reg(ctx, REGID(0));
		break;
	}
	case ARM_INS_REV:
	case ARM_INS_REV16:
	case ARM_INS_REVSH:
		reverse_bytes(ctx);
		break;
	case ARM_INS_PUSH:
		// PUSH { r4, r5, r6, r7, lr }
		// 20,sp,-=,lr,r7,r6,r5,r4,5,sp,=[*]
		rz_strbuf_appendf(sb, "%d,sp,-=,", 4 * OPCOUNT());
		for (int i = OPCOUNT(); i > 0; i--) {
			rz_strbuf_appendf(sb, "%s,", REG(i - 1));
		}
		rz_strbuf_appendf(sb, "%d,sp,=[*]", OPCOUNT());
		break;
	case ARM_INS_POP:
		// POP { r4, r5, r6 }
		// r6,r5,r4,3,sp,[*],12,sp,+=
		for (int i = OPCOUNT(); i > 0; i--) {
			rz_strbuf_appendf(sb, "%s,", REG(i - 1));
		}
		rz_strbuf_appendf(sb, "%d,sp,[*],%d,sp,+=", OPCOUNT(), 4 * OPCOUNT());
		if (REGID(OPCOUNT() - 1) == ARM_REG_PC) {
			rz_strbuf_append(sb, ",0xfffffffe,pc,&=");
		}
		break;
	case ARM_INS_STM:
	case ARM_INS_STMDA:
	case ARM_INS_STMDB:
	case ARM_INS_STMIB:
		store_multiple(ctx);
		break;
	case ARM_INS_LDM:
	case ARM_INS_LDMDA:
	case ARM_INS_LDMDB:
	case ARM_INS_LDMIB:
		load_multiple(ctx);
		break;
	case ARM_INS_VSTMIA:
		access_multiple_float(ctx, false, false);
		break;
	case ARM_INS_VSTMDB:
		access_multiple_float(ctx, false, true);
		break;
	case ARM_INS_VLDMIA:
		access_multiple_float(ctx, true, false);
		break;
	case ARM_INS_VLDMDB:
		access_multiple_float(ctx, true, true);
		break;
	case ARM_INS_STR:
	case ARM_INS_STRT:
		store(ctx, 4, 1);
		break;
	case ARM_INS_STRH:
	case ARM_INS_STRHT:
		store(ctx, 2, 1);
		break;
	case ARM_INS_STRB:
	case ARM_INS_STRBT:
		store(ctx, 1, 1);
		break;
	case ARM_INS_STRD:
		store(ctx, 4, 2);
		break;
	case ARM_INS_LDR:
	case ARM_INS_LDRT:
	case ARM_INS_LDREX:
		load(ctx, 4, false, 1);
		break;
	case ARM_INS_LDRH:
	case ARM_INS_LDRHT:
	case ARM_INS_LDREXH:
		load(ctx, 2, false, 1);
		break;
	case ARM_INS_LDRB:
	case ARM_INS_LDRBT:
	case ARM_INS_LDREXB:
		load(ctx, 1, false, 1);
		break;
	case ARM_INS_LDRSH:
	case ARM_INS_LDRSHT:
		load(ctx, 2, true, 1);
		break;
	case ARM_INS_LDRSB:
	case ARM_INS_LDRSBT:
		load(ctx, 1, true, 1);
		break;
	case ARM_INS_LDRD:
	case ARM_INS_LDREXD:
		load(ctx, 4, false, 2);
		break;
	case ARM_INS_MSR: {
		const ut32 psr_mask = msr_cpsr_mask(insn);
		if (!psr_mask) {
			break;
		}
		if (ISREG(1)) {
			rz_strbuf_appendf(sb, "%s,0x%" PFMT32x ",&,cpsr,0x%" PFMT32x ",&,|,cpsr,=",
				REG(1), psr_mask, ~psr_mask);
		} else if (ISIMM(1)) {
			rz_strbuf_appendf(sb, "0x%" PFMT32x ",cpsr,0x%" PFMT32x ",&,|,cpsr,=",
				get_operand(ctx, 1).imm & psr_mask, ~psr_mask);
		}
		break;
	}
	default:
		break;
	}
}

/**
 * \brief Set what the analysis reads from the loads, besides their ESIL
 */
static void set_load_info(RzAnalysisOp *op, ut64 addr, const cs_insn *insn, ut32 pc_offset) {
	int mem = 1;
	switch (insn->id) {
	case ARM_INS_LDREX:
	case ARM_INS_LDREXB:
	case ARM_INS_LDREXD:
	case ARM_INS_LDREXH:
		op->family = RZ_ANALYSIS_OP_FAMILY_THREAD;
		return;
	case ARM_INS_LDRD:
		mem = 2;
		break;
	case ARM_INS_LDR:
	case ARM_INS_LDRT:
	case ARM_INS_LDRBT:
	case ARM_INS_LDRH:
	case ARM_INS_LDRHT:
	case ARM_INS_LDRSB:
	case ARM_INS_LDRSBT:
	case ARM_INS_LDRSH:
	case ARM_INS_LDRSHT:
		break;
	default:
		return;
	}
	if (ISMEM(mem) && REGBASE(mem) == ARM_REG_PC && !HASMEMINDEX(mem)) {
		op->refptr = 4;
		op->ptr = (addr & ~(ut64)3) + pc_offset + MEMDISP(mem);
	}
}

RZ_IPI int rz_arm_cs_analysis_op_32_esil(RzAnalysis *a, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn, bool thumb) {
	rz_strbuf_init(&op->esil);
	RzStrBuf body;
	rz_strbuf_init(&body);
	const EsilContext ctx = { .sb = &body, .handle = *handle, .insn = insn, .pc_offset = thumb ? 4 : 8 };
	insn_esil(&ctx, addr);
	const char *cond = insn->id == ARM_INS_BKPT ? NULL : cond_esil(insn->detail->arm.cc);
	if (cond) {
		rz_strbuf_setf(&op->esil, "%s,?{,%s,}", cond, rz_strbuf_get(&body));
	} else {
		rz_strbuf_set(&op->esil, rz_strbuf_get(&body));
	}
	rz_strbuf_fini(&body);
	set_load_info(op, addr, insn, ctx.pc_offset);
	return 0;
}
