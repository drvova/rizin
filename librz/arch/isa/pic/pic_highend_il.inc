// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il.h>
#include <rz_il/rz_il_opbuilder_begin.h>
#include "pic_il.inc"

/**
 * \file
 * RzIL of the high-end (PIC18) instructions.
 *
 * The data memory with the special function registers is the memory 0.
 *
 * An instruction which skips the next one sets the variable `_skip`, because the
 * next one can have two or four bytes. Every instruction checks it first.
 *
 * TOSU, TOSH and TOSL hold the top of the return address stack. The hardware has
 * its own memory for the entries below it, they are the register `_stack` with 24
 * bits for each one, the first one is in the lowest bits.
 */

#define U24(x) UN(24, x)

enum {
	ACCESS_RAM_END = 0x80, ///< The access bank has the special function registers from here on
	SFR_BANK = 0xf00,
	STATUS = 0xfd8,
	RCON = 0xfd0,
	FSR2L = 0xfd9,
	PLUSW2 = 0xfdb,
	BSR = 0xfe0,
	FSR1L = 0xfe1,
	PLUSW1 = 0xfe3,
	WREG = 0xfe8,
	FSR0L = 0xfe9,
	PLUSW0 = 0xfeb,
	INTCON = 0xff2,
	PRODL = 0xff3,
	PRODH = 0xff4,
	TABLAT = 0xff5,
	TBLPTRL = 0xff6,
	PCL = 0xff9,
	PCLATH = 0xffa,
	PCLATU = 0xffb,
	STKPTR = 0xffc,
	TOSL = 0xffd,
};

/// Distance of the registers which access the memory at an FSR from PLUSWn, the first one of them
enum {
	PLUSW,
	PREINC,
	POSTDEC,
	POSTINC,
	INDF,
	INDIRECT_COUNT
};

enum {
	STATUS_C,
	STATUS_DC,
	STATUS_Z,
	STATUS_OV,
	STATUS_N
};

#define FLAGS_ZN         ((1 << STATUS_Z) | (1 << STATUS_N))
#define FLAGS_CZN        (FLAGS_ZN | (1 << STATUS_C))
#define FLAGS_ALL        (FLAGS_CZN | (1 << STATUS_DC) | (1 << STATUS_OV))
#define RCON_IPEN        7
#define INTCON_GIEH      7
#define INTCON_GIEL      6
#define STKPTR_MASK      0x1f
#define STACK_ENTRY_BITS 24
#define STACK_BITS       ((STKPTR_MASK + 1) * STACK_ENTRY_BITS)

/** \brief An operand in the data memory. */
typedef struct {
	ut16 addr; ///< Address of 12 bits, without the bank if \p banked is set
	bool banked; ///< The bank is in the BSR
	const char *local; ///< Local variable with the address for an indirect access
} FileOperand;

static RzILOpPure *sfr(ut32 addr) {
	return LOAD(U24(addr));
}

static RzILOpEffect *set_sfr(ut32 addr, RZ_OWN RzILOpPure *x) {
	return STORE(U24(addr), x);
}

/** \brief Value of a register of 24 bits, \p addr is the address of its low byte. */
static RzILOpPure *sfr24(ut32 addr) {
	return APPEND(sfr(addr + 2), APPEND(sfr(addr + 1), sfr(addr)));
}

static RzILOpEffect *set_sfr24(ut32 addr, RZ_OWN RzILOpPure *x) {
	return SEQ4(
		SETL("_x", x),
		set_sfr(addr + 2, UNSIGNED(8, SHIFTR0(VARL("_x"), U8(16)))),
		set_sfr(addr + 1, UNSIGNED(8, SHIFTR0(VARL("_x"), U8(8)))),
		set_sfr(addr, UNSIGNED(8, VARL("_x"))));
}

#define VRW      sfr(WREG)
#define SET_W(x) set_sfr(WREG, x)
#define RES      VARL("_res")
#define VCARRY   BOOL_TO_BV(pic_il_bit(sfr(STATUS), STATUS_C), 16)
#define NEXT_PC  (op->addr + op->size)

/** \brief The operand `f` with the bit `a`, which selects the access bank or the BSR. */
static FileOperand operand_f(const PicHighendOp *op) {
	return (FileOperand){
		.addr = !op->a && op->f >= ACCESS_RAM_END ? SFR_BANK | op->f : op->f,
		.banked = op->a,
		.local = "_f"
	};
}

/**
 * \brief Find the FSR for one of the registers INDFn, POSTINCn, POSTDECn, PREINCn and PLUSWn.
 * \param fsr address of the low byte of the FSR
 * \param mode one of PLUSW, PREINC, POSTDEC, POSTINC and INDF
 */
static bool is_indirect(const FileOperand *f, RZ_OUT ut32 *fsr, RZ_OUT ut32 *mode) {
	static const struct {
		ut32 plusw;
		ut32 fsr;
	} groups[] = { { PLUSW0, FSR0L }, { PLUSW1, FSR1L }, { PLUSW2, FSR2L } };

	if (f->banked) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(groups); i++) {
		if (f->addr >= groups[i].plusw && f->addr < groups[i].plusw + INDIRECT_COUNT) {
			*fsr = groups[i].fsr;
			*mode = f->addr - groups[i].plusw;
			return true;
		}
	}
	return false;
}

static RzILOpPure *fsr_value(ut32 fsr) {
	return LOGAND(APPEND(sfr(fsr + 1), sfr(fsr)), U16(0xfff));
}

static RzILOpEffect *step_fsr(ut32 fsr, bool increment) {
	return SEQ3(
		SETL("_fsr", LOGAND(increment ? ADD(fsr_value(fsr), U16(1)) : SUB(fsr_value(fsr), U16(1)), U16(0xfff))),
		set_sfr(fsr + 1, UNSIGNED(8, SHIFTR0(VARL("_fsr"), U8(8)))),
		set_sfr(fsr, UNSIGNED(8, VARL("_fsr"))));
}

/**
 * \brief The effects of the access to an operand on the FSR or on the PCLATH
 * \param reads whether the instruction reads the operand
 *
 * \return NULL if there are none
 */
static RZ_NULLABLE RzILOpEffect *prepare_operand(const PicHighendOp *op, const FileOperand *f, bool reads) {
	ut32 fsr;
	ut32 mode;
	if (is_indirect(f, &fsr, &mode)) {
		RzILOpPure *addr = fsr_value(fsr);
		if (mode == PLUSW) {
			addr = LOGAND(ADD(addr, SIGNED(16, VRW)), U16(0xfff));
		}
		RzILOpEffect *set_addr = SETL(f->local, UNSIGNED(24, addr));
		switch (mode) {
		case PREINC: return SEQ2(step_fsr(fsr, true), set_addr);
		case POSTINC: return SEQ2(set_addr, step_fsr(fsr, true));
		case POSTDEC: return SEQ2(set_addr, step_fsr(fsr, false));
		default: return set_addr;
		}
	}
	if (!f->banked && f->addr == PCL && reads) {
		return SEQ2(
			set_sfr(PCLATH, U8(NEXT_PC >> 8)),
			set_sfr(PCLATU, U8(NEXT_PC >> 16)));
	}
	return NULL;
}

static RzILOpPure *operand_address(const FileOperand *f) {
	ut32 fsr;
	ut32 mode;
	if (f->banked) {
		return UNSIGNED(24, APPEND(LOGAND(sfr(BSR), U8(0x0f)), U8(f->addr)));
	}
	return is_indirect(f, &fsr, &mode) ? VARL(f->local) : U24(f->addr);
}

static RzILOpPure *load_operand(const PicHighendOp *op, const FileOperand *f) {
	if (!f->banked && f->addr == PCL) {
		return U8(NEXT_PC);
	}
	return LOAD(operand_address(f));
}

/** \brief Write an operand, it is a jump for the register PCL, so nothing may follow. */
static RzILOpEffect *store_operand(const FileOperand *f, RZ_OWN RzILOpPure *x) {
	if (!f->banked && f->addr == PCL) {
		return JMP(APPEND(sfr(PCLATU), APPEND(sfr(PCLATH), LOGAND(x, U8(0xfe)))));
	}
	return STORE(operand_address(f), x);
}

static RzILOpPure *load_f(const PicHighendOp *op) {
	FileOperand f = operand_f(op);
	return load_operand(op, &f);
}

static RzILOpEffect *store_f(const PicHighendOp *op, RZ_OWN RzILOpPure *x) {
	FileOperand f = operand_f(op);
	return store_operand(&f, x);
}

#define VRF load_f(op)

/**
 * \brief Set the flags in \p mask of the STATUS register
 *
 * Z and N depend on the local variable `_res`, the others are the local variables
 * `_c`, `_dc` and `_ov`.
 */
static RzILOpEffect *set_flags(ut8 mask) {
	RzILOpPure *status = LOGAND(sfr(STATUS), U8((ut8)~mask));
	if (mask & (1 << STATUS_C)) {
		status = LOGOR(status, pic_il_flag(VARL("_c"), STATUS_C));
	}
	if (mask & (1 << STATUS_DC)) {
		status = LOGOR(status, pic_il_flag(VARL("_dc"), STATUS_DC));
	}
	if (mask & (1 << STATUS_Z)) {
		status = LOGOR(status, pic_il_flag(IS_ZERO(RES), STATUS_Z));
	}
	if (mask & (1 << STATUS_OV)) {
		status = LOGOR(status, pic_il_flag(VARL("_ov"), STATUS_OV));
	}
	if (mask & (1 << STATUS_N)) {
		status = LOGOR(status, pic_il_flag(MSB(RES), STATUS_N));
	}
	return set_sfr(STATUS, status);
}

/** \brief Set the flags in \p mask and write `_res` to W. */
static RzILOpEffect *result_w(ut8 mask) {
	return SEQ2(set_flags(mask), SET_W(RES));
}

/** \brief Set the flags in \p mask and write `_res` to the operand `f`. */
static RzILOpEffect *result_f(const PicHighendOp *op, ut8 mask) {
	FileOperand f = operand_f(op);
	if (!f.banked && f.addr == STATUS) {
		// the result is not written if the instruction affects the flags
		return set_flags(mask);
	}
	return SEQ2(set_flags(mask), store_operand(&f, RES));
}

static RzILOpEffect *result(const PicHighendOp *op, ut8 mask) {
	return op->d ? result_f(op, mask) : result_w(mask);
}

/** \brief Write a value to the destination of an instruction which affects no flags. */
static RzILOpEffect *set_dest(const PicHighendOp *op, RZ_OWN RzILOpPure *x) {
	return op->d ? store_f(op, x) : SET_W(x);
}

static RzILOpEffect *op_arithmetic(const PicHighendOp *op, RzILOpPure *a, RzILOpPure *b, RzILOpPure *carry) {
	return SEQ2(pic_il_add(a, b, carry), result(op, FLAGS_ALL));
}

static RzILOpEffect *op_logic(const PicHighendOp *op, RzILOpPure *x) {
	return SEQ2(SETL("_res", x), result(op, FLAGS_ZN));
}

/** \brief Rotate the operand `f`, \p carry is the bit which gets lost. */
static RzILOpEffect *op_rotate_carry(const PicHighendOp *op, RzILOpBool *carry, RzILOpPure *x) {
	return SEQ4(
		SETL("_v", VRF),
		SETL("_c", carry),
		SETL("_res", x),
		result(op, FLAGS_CZN));
}

static RzILOpEffect *op_rotate(const PicHighendOp *op, RzILOpPure *x) {
	return SEQ3(
		SETL("_v", VRF),
		SETL("_res", x),
		result(op, FLAGS_ZN));
}

static RzILOpEffect *op_branch(const PicHighendOp *op, RZ_NULLABLE RzILOpBool *condition) {
	RzILOpEffect *jmp = JMP(U24(pic_highend_branch_target(op)));
	return condition ? BRANCH(condition, jmp, NOP()) : jmp;
}

static RzILOpBool *status_bit(ut32 n) {
	return pic_il_bit(sfr(STATUS), n);
}

static RzILOpEffect *op_skip_if(RzILOpBool *condition) {
	return BRANCH(condition, SETG("_skip", U8(1)), NOP());
}

/** \brief Add \p addend to the operand `f` and skip if the result is zero or if it is not. */
static RzILOpEffect *op_step_skip(const PicHighendOp *op, ut8 addend, bool skip_if_zero) {
	return SEQ3(
		SETL("_res", ADD(VRF, U8(addend))),
		op_skip_if(skip_if_zero ? IS_ZERO(RES) : NON_ZERO(RES)),
		set_dest(op, RES));
}

static RzILOpEffect *op_multiply(RzILOpPure *b) {
	return SEQ3(
		SETL("_res", MUL(UNSIGNED(16, VRW), b)),
		set_sfr(PRODH, UNSIGNED(8, SHIFTR0(RES, U8(8)))),
		set_sfr(PRODL, UNSIGNED(8, RES)));
}

/** \brief The number of the lowest bit of the entry of the stack to which STKPTR points. */
static RzILOpPure *stack_entry_shift(void) {
	return MUL(UNSIGNED(16, LOGAND(sfr(STKPTR), U8(STKPTR_MASK))), U16(STACK_ENTRY_BITS));
}

static RzILOpEffect *op_push(ut64 x) {
	RzILOpPure *mask = SHIFTL0(UNSIGNED(STACK_BITS, U24(0xffffff)), stack_entry_shift());
	RzILOpPure *entry = SHIFTL0(UNSIGNED(STACK_BITS, sfr24(TOSL)), stack_entry_shift());
	return SEQ3(
		SETG("_stack", LOGOR(LOGAND(VARG("_stack"), LOGNOT(mask)), entry)),
		set_sfr(STKPTR, ADD(sfr(STKPTR), U8(1))),
		set_sfr24(TOSL, U24(x)));
}

static RzILOpEffect *op_pop(void) {
	return SEQ2(
		set_sfr(STKPTR, SUB(sfr(STKPTR), U8(1))),
		set_sfr24(TOSL, UNSIGNED(24, SHIFTR0(VARG("_stack"), stack_entry_shift()))));
}

static RzILOpEffect *op_pop_jmp(void) {
	return SEQ3(
		SETL("_pc", sfr24(TOSL)),
		op_pop(),
		JMP(VARL("_pc")));
}

static RzILOpEffect *op_return(const PicHighendOp *op) {
	if (!op->s) {
		return op_pop_jmp();
	}
	return SEQ4(
		SET_W(VARG("wregs")),
		set_sfr(STATUS, VARG("statuss")),
		set_sfr(BSR, VARG("bsrs")),
		op_pop_jmp());
}

static RzILOpEffect *op_retfie(const PicHighendOp *op) {
	RzILOpEffect *enable = BRANCH(
		AND(pic_il_bit(sfr(RCON), RCON_IPEN), pic_il_bit(sfr(INTCON), INTCON_GIEH)),
		set_sfr(INTCON, pic_il_bit_set(sfr(INTCON), INTCON_GIEL, true)),
		set_sfr(INTCON, pic_il_bit_set(sfr(INTCON), INTCON_GIEH, true)));
	return SEQ2(enable, op_return(op));
}

static RzILOpEffect *op_call(const PicHighendOp *op) {
	RzILOpEffect *jmp = JMP(U24(op->k));
	if (!op->s) {
		return SEQ2(op_push(NEXT_PC), jmp);
	}
	return SEQ5(
		op_push(NEXT_PC),
		SETG("wregs", VRW),
		SETG("statuss", sfr(STATUS)),
		SETG("bsrs", sfr(BSR)),
		jmp);
}

static RzILOpEffect *op_lfsr(const PicHighendOp *op) {
	static const ut32 fsrs[] = { FSR0L, FSR1L, FSR2L };
	return SEQ2(
		set_sfr(fsrs[op->f], U8(op->k)),
		set_sfr(fsrs[op->f] + 1, U8(op->k >> 8)));
}

/** \brief The carry of the correction of the lower digit counts for the upper one. */
static RzILOpEffect *op_daw(void) {
	RzILOpPure *fix_low = OR(UGT(LOGAND(VRW, U8(0x0f)), U8(9)), status_bit(STATUS_DC));
	return SEQ5(
		SETL("_low", ADD(UNSIGNED(16, VRW), ITE(fix_low, U16(6), U16(0)))),
		SETL("_c", OR(UGT(VARL("_low"), U16(0x9f)), status_bit(STATUS_C))),
		SETL("_res", UNSIGNED(8, ADD(VARL("_low"), ITE(VARL("_c"), U16(0x60), U16(0))))),
		set_flags(1 << STATUS_C),
		SET_W(RES));
}

static RzILOpEffect *op_clrf(const PicHighendOp *op) {
	FileOperand f = operand_f(op);
	RzILOpEffect *set_z = set_sfr(STATUS, pic_il_bit_set(sfr(STATUS), STATUS_Z, true));
	if (!f.banked && f.addr == STATUS) {
		return set_z;
	}
	return SEQ2(set_z, store_operand(&f, U8(0)));
}

static RzILOpEffect *op_movff(const PicHighendOp *op) {
	FileOperand src = { .addr = op->s, .local = "_src" };
	FileOperand dst = { .addr = op->d, .local = "_dst" };
	RzILOpEffect *prepare_src = prepare_operand(op, &src, true);
	RzILOpEffect *prepare_dst = prepare_operand(op, &dst, false);
	return SEQ4(
		prepare_src ? prepare_src : NOP(),
		SETL("_v", load_operand(op, &src)),
		prepare_dst ? prepare_dst : NOP(),
		store_operand(&dst, VARL("_v")));
}

/** \brief Read the program memory to TABLAT, or write TABLAT to it. */
static RzILOpEffect *op_table(bool write) {
	return write ? STORE(sfr24(TBLPTRL), sfr(TABLAT)) : set_sfr(TABLAT, LOAD(sfr24(TBLPTRL)));
}

static RzILOpEffect *op_table_inc(void) {
	return set_sfr24(TBLPTRL, ADD(sfr24(TBLPTRL), U24(1)));
}

static RzILOpEffect *op_table_dec(void) {
	return set_sfr24(TBLPTRL, SUB(sfr24(TBLPTRL), U24(1)));
}

#define K U8(op->k)
#define V VARL("_v")

static RzILOpEffect *pic_highend_il_op(const PicHighendOp *op) {
	switch (op->code) {
	case PIC_HIGHEND_OPCODE_ADDLW: return SEQ2(pic_il_add(VRW, K, U16(0)), result_w(FLAGS_ALL));
	case PIC_HIGHEND_OPCODE_SUBLW: return SEQ2(pic_il_add(K, LOGNOT(VRW), U16(1)), result_w(FLAGS_ALL));
	case PIC_HIGHEND_OPCODE_ANDLW: return SEQ2(SETL("_res", LOGAND(VRW, K)), result_w(FLAGS_ZN));
	case PIC_HIGHEND_OPCODE_IORLW: return SEQ2(SETL("_res", LOGOR(VRW, K)), result_w(FLAGS_ZN));
	case PIC_HIGHEND_OPCODE_XORLW: return SEQ2(SETL("_res", LOGXOR(VRW, K)), result_w(FLAGS_ZN));
	case PIC_HIGHEND_OPCODE_MOVLW: return SET_W(K);
	case PIC_HIGHEND_OPCODE_MULLW: return op_multiply(U16(op->k));
	case PIC_HIGHEND_OPCODE_MOVLB: return set_sfr(BSR, LOGOR(K, LOGAND(sfr(BSR), U8(0xf0))));
	case PIC_HIGHEND_OPCODE_LFSR: return op_lfsr(op);
	case PIC_HIGHEND_OPCODE_DAW: return op_daw();

	case PIC_HIGHEND_OPCODE_ADDWF: return op_arithmetic(op, VRF, VRW, U16(0));
	case PIC_HIGHEND_OPCODE_ADDWFC: return op_arithmetic(op, VRF, VRW, VCARRY);
	case PIC_HIGHEND_OPCODE_SUBWF: return op_arithmetic(op, VRF, LOGNOT(VRW), U16(1));
	case PIC_HIGHEND_OPCODE_SUBWFB: return op_arithmetic(op, VRF, LOGNOT(VRW), VCARRY);
	case PIC_HIGHEND_OPCODE_SUBFWB: return op_arithmetic(op, VRW, LOGNOT(VRF), VCARRY);
	case PIC_HIGHEND_OPCODE_INCF: return op_arithmetic(op, VRF, U8(1), U16(0));
	case PIC_HIGHEND_OPCODE_DECF: return op_arithmetic(op, VRF, U8(0xff), U16(0));
	case PIC_HIGHEND_OPCODE_NEGF: return SEQ2(pic_il_add(U8(0), LOGNOT(VRF), U16(1)), result_f(op, FLAGS_ALL));

	case PIC_HIGHEND_OPCODE_ANDWF: return op_logic(op, LOGAND(VRW, VRF));
	case PIC_HIGHEND_OPCODE_IORWF: return op_logic(op, LOGOR(VRW, VRF));
	case PIC_HIGHEND_OPCODE_XORWF: return op_logic(op, LOGXOR(VRW, VRF));
	case PIC_HIGHEND_OPCODE_COMF: return op_logic(op, LOGNOT(VRF));
	case PIC_HIGHEND_OPCODE_MOVF: return op_logic(op, VRF);

	case PIC_HIGHEND_OPCODE_RLCF:
		return op_rotate_carry(op, MSB(V), LOGOR(SHIFTL0(V, U8(1)), UNSIGNED(8, VCARRY)));
	case PIC_HIGHEND_OPCODE_RRCF:
		return op_rotate_carry(op, LSB(V), LOGOR(SHIFTR0(V, U8(1)), SHIFTL0(UNSIGNED(8, VCARRY), U8(7))));
	case PIC_HIGHEND_OPCODE_RLNCF:
		return op_rotate(op, LOGOR(SHIFTL0(V, U8(1)), SHIFTR0(V, U8(7))));
	case PIC_HIGHEND_OPCODE_RRNCF:
		return op_rotate(op, LOGOR(SHIFTR0(V, U8(1)), SHIFTL0(V, U8(7))));
	case PIC_HIGHEND_OPCODE_SWAPF:
		return SEQ2(
			SETL("_v", VRF),
			set_dest(op, LOGOR(SHIFTL0(V, U8(4)), SHIFTR0(V, U8(4)))));

	case PIC_HIGHEND_OPCODE_CLRF: return op_clrf(op);
	case PIC_HIGHEND_OPCODE_SETF: return store_f(op, U8(0xff));
	case PIC_HIGHEND_OPCODE_MOVWF: return store_f(op, VRW);
	case PIC_HIGHEND_OPCODE_MOVFF: return op_movff(op);
	case PIC_HIGHEND_OPCODE_MULWF: return op_multiply(UNSIGNED(16, VRF));

	case PIC_HIGHEND_OPCODE_BCF: return store_f(op, pic_il_bit_set(VRF, op->b, false));
	case PIC_HIGHEND_OPCODE_BSF: return store_f(op, pic_il_bit_set(VRF, op->b, true));
	case PIC_HIGHEND_OPCODE_BTG: return store_f(op, LOGXOR(VRF, U8(1 << op->b)));

	case PIC_HIGHEND_OPCODE_BTFSC: return op_skip_if(INV(pic_il_bit(VRF, op->b)));
	case PIC_HIGHEND_OPCODE_BTFSS: return op_skip_if(pic_il_bit(VRF, op->b));
	case PIC_HIGHEND_OPCODE_TSTFSZ: return op_skip_if(IS_ZERO(VRF));
	case PIC_HIGHEND_OPCODE_CPFSEQ: return op_skip_if(EQ(VRF, VRW));
	case PIC_HIGHEND_OPCODE_CPFSGT: return op_skip_if(UGT(VRF, VRW));
	case PIC_HIGHEND_OPCODE_CPFSLT: return op_skip_if(ULT(VRF, VRW));
	case PIC_HIGHEND_OPCODE_DECFSZ: return op_step_skip(op, 0xff, true);
	case PIC_HIGHEND_OPCODE_DCFSNZ: return op_step_skip(op, 0xff, false);
	case PIC_HIGHEND_OPCODE_INCFSZ: return op_step_skip(op, 1, true);
	case PIC_HIGHEND_OPCODE_INFSNZ: return op_step_skip(op, 1, false);

	case PIC_HIGHEND_OPCODE_BC: return op_branch(op, status_bit(STATUS_C));
	case PIC_HIGHEND_OPCODE_BN: return op_branch(op, status_bit(STATUS_N));
	case PIC_HIGHEND_OPCODE_BOV: return op_branch(op, status_bit(STATUS_OV));
	case PIC_HIGHEND_OPCODE_BZ: return op_branch(op, status_bit(STATUS_Z));
	case PIC_HIGHEND_OPCODE_BNC: return op_branch(op, INV(status_bit(STATUS_C)));
	case PIC_HIGHEND_OPCODE_BNN: return op_branch(op, INV(status_bit(STATUS_N)));
	case PIC_HIGHEND_OPCODE_BNOV: return op_branch(op, INV(status_bit(STATUS_OV)));
	case PIC_HIGHEND_OPCODE_BNZ: return op_branch(op, INV(status_bit(STATUS_Z)));
	case PIC_HIGHEND_OPCODE_BRA: return op_branch(op, NULL);
	case PIC_HIGHEND_OPCODE_GOTO: return JMP(U24(op->k));

	case PIC_HIGHEND_OPCODE_CALL: return op_call(op);
	case PIC_HIGHEND_OPCODE_RCALL: return SEQ2(op_push(NEXT_PC), op_branch(op, NULL));
	case PIC_HIGHEND_OPCODE_RETURN: return op_return(op);
	case PIC_HIGHEND_OPCODE_RETFIE: return op_retfie(op);
	case PIC_HIGHEND_OPCODE_RETLW: return SEQ2(SET_W(K), op_pop_jmp());
	case PIC_HIGHEND_OPCODE_PUSH: return op_push(NEXT_PC);
	case PIC_HIGHEND_OPCODE_POP: return op_pop();
	case PIC_HIGHEND_OPCODE_RESET: return JMP(U24(0));

	case PIC_HIGHEND_OPCODE_TBLRDs: return op_table(false);
	case PIC_HIGHEND_OPCODE_TBLRDis: return SEQ2(op_table_inc(), op_table(false));
	case PIC_HIGHEND_OPCODE_TBLRDsd: return SEQ2(op_table(false), op_table_dec());
	case PIC_HIGHEND_OPCODE_TBLRDsi: return SEQ2(op_table(false), op_table_inc());
	case PIC_HIGHEND_OPCODE_TBLWTMs: return op_table(true);
	case PIC_HIGHEND_OPCODE_TBLWTis: return SEQ2(op_table_inc(), op_table(true));
	case PIC_HIGHEND_OPCODE_TBLWTMsd: return SEQ2(op_table(true), op_table_dec());
	case PIC_HIGHEND_OPCODE_TBLWTMsi: return SEQ2(op_table(true), op_table_inc());

	case PIC_HIGHEND_OPCODE_NOP:
	case PIC_HIGHEND_OPCODE_CLRWDT:
	case PIC_HIGHEND_OPCODE_SLEEP:
		return NOP();
	case PIC_HIGHEND_OPCODE_INVALID: break;
	}
	return NULL;
}

/** \brief The effects of the operand `f` before the instruction, NULL if there are none. */
static RZ_NULLABLE RzILOpEffect *prepare_f(const PicHighendOp *op) {
	switch (op->args_kind) {
	case FDA_T:
	case FA_T:
	case FBA_T: {
		FileOperand f = operand_f(op);
		bool reads = op->code != PIC_HIGHEND_OPCODE_MOVWF && op->code != PIC_HIGHEND_OPCODE_CLRF && op->code != PIC_HIGHEND_OPCODE_SETF;
		return prepare_operand(op, &f, reads);
	}
	default:
		return NULL;
	}
}

static RzILOpEffect *pic_highend_lift(const PicHighendOp *op) {
	RzILOpEffect *effect = pic_highend_il_op(op);
	RzILOpEffect *prepare = prepare_f(op);
	return BRANCH(NON_ZERO(VARG("_skip")),
		SETG("_skip", U8(0)),
		prepare ? SEQ2(prepare, effect) : effect);
}

#undef K
#undef V
#undef VRW
#undef SET_W
#undef VRF
#undef RES
#undef VCARRY
#undef NEXT_PC

static const char *pic_highend_reg_bindings[] = {
	"wregs",
	"statuss",
	"bsrs",
	"_sram",
	"_stack",
	"_skip",
	NULL
};

RzAnalysisILConfig *pic_highend_il_config(
	RZ_NONNULL RzAnalysis *analysis) {
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(24, false, 24);
	cfg->reg_bindings = pic_highend_reg_bindings;
	return cfg;
}

#include <rz_il/rz_il_opbuilder_end.h>
