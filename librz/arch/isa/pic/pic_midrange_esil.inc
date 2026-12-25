// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * Type, jump targets and ESIL of the mid-range and the baseline instructions.
 *
 * The special function registers which are the same in all banks are registers
 * of the profile, all the other ones are in the memory at `_sram`.
 *
 * All values are pushed before the first register is written, because the
 * destination can be an operand of the flags, the STATUS or the FSR.
 */

#define e(frag)       rz_strbuf_append(sb, frag)
#define ef(frag, ...) rz_strbuf_appendf(sb, frag, __VA_ARGS__)

#define PIC_MIDRANGE_ESIL_SRAM_START (1 << 16)
#define PIC_MIDRANGE_ESIL_CSTACK_TOP ((1 << 16) + (1 << 12))

#define NEXT_PC (x->addr + 2)
#define SKIP_PC (x->addr + 4)

/** \brief Name of the register of the profile for a file register, or NULL if it is in the memory. */
static const char *esil_core_register(const PicMidrangeOp *x, ut16 f) {
	static const char *names[] = {
		[STATUS] = "status",
		[FSR0L] = "fsr0l",
		[FSR0H] = "fsr0h",
		[FSR1L] = "fsr1l",
		[FSR1H] = "fsr1h",
		[BSR] = "bsr",
		[WREG] = "wreg",
		[PCLATH] = "pclath",
		[INTCON] = "intcon"
	};
	if (f >= RZ_ARRAY_SIZE(names) || (x->baseline && f > FSR0L)) {
		return NULL;
	}
	return names[f];
}

/** \brief Push the address of a file register. */
static void esil_address(RzStrBuf *sb, const PicMidrangeOp *x, ut16 f) {
	if (x->baseline) {
		if (f == INDF0) {
			e("0x10,fsr0l,&,!,!,0x70,*,0xf,|,fsr0l,&,_sram,+,");
		} else if (f < BASELINE_BANKED) {
			ef("0x%x,_sram,+,", f);
		} else {
			ef("5,bsr,<<,0x60,fsr0l,&,|,0x%x,+,_sram,+,", f);
		}
	} else if (f <= INDF1) {
		ef("8,fsr%uh,<<,fsr%ul,|,_sram,+,", f, f);
	} else if (f >= COMMON_RAM) {
		ef("0x%x,_sram,+,", f);
	} else {
		ef("0x80,bsr,*,0x%x,+,_sram,+,", f);
	}
}

/** \brief Push the value of a file register. */
static void esil_get(RzStrBuf *sb, const PicMidrangeOp *x, ut16 f) {
	const char *name = esil_core_register(x, f);
	if (f == PCL) {
		ef("0x%x,", (ut8)(NEXT_PC >> 1));
	} else if (name) {
		// an operator makes it a number, the name of a register is only resolved when it is used
		ef("0,%s,+,", name);
	} else {
		esil_address(sb, x, f);
		e("[1],");
	}
}

/** \brief Push the bits of the program counter above \p mask, for a call or a jump. */
static void esil_page(RzStrBuf *sb, const PicMidrangeOp *x, ut8 mask) {
	if (x->baseline) {
		e("4,0x60,status,&,<<,");
	} else {
		ef("8,0x%x,pclath,&,<<,", mask);
	}
}

/** \brief Pop the value of a file register, see \p set_register_i for \p affects_flags. */
static void esil_set(RzStrBuf *sb, const PicMidrangeOp *x, ut16 f, bool affects_flags) {
	const char *name = esil_core_register(x, f);
	if (f == PCL) {
		esil_page(sb, x, 0x7f);
		e("|,2,*,pc,=,");
	} else if (f == STATUS) {
		ut8 keep = STATUS_READ_ONLY | (affects_flags ? STATUS_FLAGS : 0);
		ef("0x%x,&,0x%x,status,&,|,status,=,", (ut8)~keep, keep);
	} else if (name) {
		ef("%s,=,", name);
	} else {
		esil_address(sb, x, f);
		e("=[1],");
	}
}

/** \brief Pop the result into W or the register `f`. */
static void esil_set_dest(RzStrBuf *sb, const PicMidrangeOp *x, bool affects_flags) {
	if (x->args.d) {
		esil_set(sb, x, x->args.f, affects_flags);
	} else {
		e("wreg,=,");
	}
}

/**
 * \brief Add W, or its complement for a subtraction, to the operand \p a and set all flags.
 *
 * The result goes to the destination of the instruction if it has a register `f`, else to W.
 */
static void esil_arithmetic(RzStrBuf *sb, const PicMidrangeOp *x, const char *a, bool subtract, const char *carry) {
	const char *w = subtract ? "0xff,wreg,^" : "0,wreg,+";
	ef("4,%s,0xf,%s,&,+,0xf,%s,&,+,>>,", carry, w, a);
	ef("8,%s,%s,+,%s,+,>>,", carry, w, a);
	ef("0xff,%s,%s,+,%s,+,&,", carry, w, a);
	e("DUP,!,SWAP,");
	esil_set_dest(sb, x, true);
	e("z,=,c,=,dc,=,");
}

static void esil_arithmetic_f(RzStrBuf *sb, const PicMidrangeOp *x, bool subtract, const char *carry) {
	RzStrBuf f;
	rz_strbuf_init(&f);
	esil_get(&f, x, x->args.f);
	// the separator at the end belongs to the caller
	rz_strbuf_slice(&f, 0, rz_strbuf_length(&f) - 1);
	esil_arithmetic(sb, x, rz_strbuf_get(&f), subtract, carry);
	rz_strbuf_fini(&f);
}

static void esil_arithmetic_k(RzStrBuf *sb, const PicMidrangeOp *x, bool subtract) {
	char k[8];
	rz_strf(k, "0x%x", x->args.k);
	esil_arithmetic(sb, x, k, subtract, subtract ? "1" : "0");
}

/** \brief Apply an operator to the register `f` and an operand, which is `wreg` or a number. */
static void esil_binary_f(RzStrBuf *sb, const PicMidrangeOp *x, const char *operand, const char *operator) {
	ef("%s,", operand);
	esil_get(sb, x, x->args.f);
	ef("%s,", operator);
}

/** \brief Pop the result into the destination and set Z. */
static void esil_result_z(RzStrBuf *sb, const PicMidrangeOp *x) {
	e("DUP,!,SWAP,");
	esil_set_dest(sb, x, true);
	e("z,=,");
}

static void esil_logic_f(RzStrBuf *sb, const PicMidrangeOp *x, const char *operator) {
	esil_binary_f(sb, x, "wreg", operator);
	esil_result_z(sb, x);
}

static void esil_logic_k(RzStrBuf *sb, const PicMidrangeOp *x, const char *operator) {
	ef("0x%x,wreg,%s,", x->args.k, operator);
	esil_result_z(sb, x);
}

/** \brief Add \p addend to the register `f` modulo 256. */
static void esil_step_f(RzStrBuf *sb, const PicMidrangeOp *x, ut8 addend) {
	ef("0xff,0x%x,", addend);
	esil_get(sb, x, x->args.f);
	e("+,&,");
}

static void esil_skip(RzStrBuf *sb, const PicMidrangeOp *x) {
	ef("?{,0x%" PFMT64x ",pc,=,},", SKIP_PC);
}

static void esil_step_skip(RzStrBuf *sb, const PicMidrangeOp *x, ut8 addend) {
	esil_step_f(sb, x, addend);
	if (x->args.d && x->args.f == PCL) {
		esil_set_dest(sb, x, false);
		return;
	}
	e("DUP,!,SWAP,");
	esil_set_dest(sb, x, false);
	esil_skip(sb, x);
}

/** \brief Pop the return address of the stack, which has 16 entries and is empty for 0x1f. */
static void esil_return(RzStrBuf *sb) {
	e("0x1f,stkptr,==,$z,?{,BREAK,},");
	e("_stack,stkptr,2,*,+,[2],2,*,pc,=,");
	e("0x01,stkptr,-=,");
	e("0xff,stkptr,==,$z,?{,0x1f,stkptr,=,},");
}

static void esil_push_next_pc(RzStrBuf *sb, const PicMidrangeOp *x) {
	e("0x1f,stkptr,==,$z,?{,0xff,stkptr,=,},");
	e("0x0f,stkptr,==,$z,?{,0xff,stkptr,=,},");
	e("0x01,stkptr,+=,");
	ef("0x%" PFMT64x ",_stack,stkptr,2,*,+,=[2],", NEXT_PC / 2);
}

static void esil_goto(RzStrBuf *sb, const PicMidrangeOp *x) {
	esil_page(sb, x, 0x78);
	ef("0x%x,|,2,*,pc,=,", x->args.k);
}

static void esil_set_fsr(RzStrBuf *sb, const PicMidrangeOp *x, st16 addend) {
	ut8 n = x->args.n;
	ef("0xffff,0x%x,8,fsr%uh,<<,fsr%ul,|,+,&,", (ut16)addend, n, n);
	ef("DUP,8,SWAP,>>,fsr%uh,=,0xff,&,fsr%ul,=,", n, n);
}

/** \brief Push the address in the memory for the FSR with an offset. */
static void esil_fsr_address(RzStrBuf *sb, const PicMidrangeOp *x, st16 offset) {
	ef("0xffff,0x%x,8,fsr%uh,<<,fsr%ul,|,+,&,_sram,+,", (ut16)offset, x->args.n, x->args.n);
}

static st16 fsr_step(const PicMidrangeOp *x) {
	return x->args.m & 1 ? -1 : 1;
}

static bool fsr_steps_after_access(const PicMidrangeOp *x) {
	return x->args.m & 2;
}

static void esil_conditional_skip(RzAnalysisOp *op, const PicMidrangeOp *x) {
	op->type = RZ_ANALYSIS_OP_TYPE_CJMP;
	op->jump = SKIP_PC;
	op->fail = NEXT_PC;
}

INST_HANDLER(NOP) {
	op->type = RZ_ANALYSIS_OP_TYPE_NOP;
}

INST_HANDLER(RETFIE) {
	op->type = RZ_ANALYSIS_OP_TYPE_RET;
}

INST_HANDLER(OPTION) {
	op->type = RZ_ANALYSIS_OP_TYPE_STORE;
}

INST_HANDLER(TRIS) {
	op->type = RZ_ANALYSIS_OP_TYPE_STORE;
}

INST_HANDLER(RETURN) {
	op->type = RZ_ANALYSIS_OP_TYPE_RET;
	esil_return(sb);
}

INST_HANDLER(CALL) {
	op->type = RZ_ANALYSIS_OP_TYPE_CALL;
	// the page is only known at run time
	op->jump = 2 * x->args.k;
	esil_goto(sb, x);
	esil_push_next_pc(sb, x);
}

INST_HANDLER(GOTO) {
	op->type = RZ_ANALYSIS_OP_TYPE_JMP;
	// the page is only known at run time
	op->jump = 2 * x->args.k;
	esil_goto(sb, x);
}

INST_HANDLER(BCF) {
	op->type = RZ_ANALYSIS_OP_TYPE_AND;
	ef("0x%x,", (ut8) ~(1 << x->args.b));
	esil_get(sb, x, x->args.f);
	e("&,");
	esil_set(sb, x, x->args.f, false);
}

INST_HANDLER(BSF) {
	op->type = RZ_ANALYSIS_OP_TYPE_OR;
	ef("0x%x,", 1 << x->args.b);
	esil_get(sb, x, x->args.f);
	e("|,");
	esil_set(sb, x, x->args.f, false);
}

INST_HANDLER(BTFSC) {
	esil_conditional_skip(op, x);
	ef("0x%x,", 1 << x->args.b);
	esil_get(sb, x, x->args.f);
	e("&,!,");
	esil_skip(sb, x);
}

INST_HANDLER(BTFSS) {
	esil_conditional_skip(op, x);
	ef("0x%x,", 1 << x->args.b);
	esil_get(sb, x, x->args.f);
	e("&,");
	esil_skip(sb, x);
}

INST_HANDLER(BRA) {
	op->type = RZ_ANALYSIS_OP_TYPE_JMP;
	op->jump = NEXT_PC + 2 * x->args.k;
	ef("0x%" PFMT64x ",pc,=,", op->jump);
}

INST_HANDLER(BRW) {
	op->type = RZ_ANALYSIS_OP_TYPE_UJMP;
	ef("2,wreg,*,0x%" PFMT64x ",+,pc,=,", NEXT_PC);
}

INST_HANDLER(SUBWF) {
	op->type = RZ_ANALYSIS_OP_TYPE_SUB;
	esil_arithmetic_f(sb, x, true, "1");
}

INST_HANDLER(DECFSZ) {
	esil_conditional_skip(op, x);
	esil_step_skip(sb, x, 0xff);
}

INST_HANDLER(INCFSZ) {
	esil_conditional_skip(op, x);
	esil_step_skip(sb, x, 1);
}

INST_HANDLER(INCF) {
	op->type = RZ_ANALYSIS_OP_TYPE_ADD;
	esil_step_f(sb, x, 1);
	esil_result_z(sb, x);
}

INST_HANDLER(DECF) {
	op->type = RZ_ANALYSIS_OP_TYPE_SUB;
	esil_step_f(sb, x, 0xff);
	esil_result_z(sb, x);
}

INST_HANDLER(IORWF) {
	op->type = RZ_ANALYSIS_OP_TYPE_OR;
	esil_logic_f(sb, x, "|");
}

INST_HANDLER(ANDWF) {
	op->type = RZ_ANALYSIS_OP_TYPE_AND;
	esil_logic_f(sb, x, "&");
}

INST_HANDLER(XORWF) {
	op->type = RZ_ANALYSIS_OP_TYPE_XOR;
	esil_logic_f(sb, x, "^");
}

INST_HANDLER(ADDWF) {
	op->type = RZ_ANALYSIS_OP_TYPE_ADD;
	esil_arithmetic_f(sb, x, false, "0");
}

INST_HANDLER(SUBLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_SUB;
	esil_arithmetic_k(sb, x, true);
}

INST_HANDLER(ADDLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_ADD;
	esil_arithmetic_k(sb, x, false);
}

INST_HANDLER(IORLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_OR;
	esil_logic_k(sb, x, "|");
}

INST_HANDLER(ANDLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_AND;
	esil_logic_k(sb, x, "&");
}

INST_HANDLER(XORLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_XOR;
	esil_logic_k(sb, x, "^");
}

INST_HANDLER(MOVLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
	ef("0x%x,wreg,=,", x->args.k);
}

INST_HANDLER(RETLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_RET;
	ef("0x%x,wreg,=,", x->args.k);
	esil_return(sb);
}

INST_HANDLER(MOVLP) {
	op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
	ef("0x%x,pclath,=,", x->args.k);
}

INST_HANDLER(MOVLB) {
	op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
	ef("0x%x,bsr,=,", x->args.k);
}

INST_HANDLER(CALLW) {
	op->type = RZ_ANALYSIS_OP_TYPE_UCALL;
	esil_page(sb, x, 0x7f);
	e("wreg,|,2,*,pc,=,");
	esil_push_next_pc(sb, x);
}

INST_HANDLER(MOVWF) {
	op->type = RZ_ANALYSIS_OP_TYPE_STORE;
	e("0,wreg,+,");
	esil_set(sb, x, x->args.f, false);
}

INST_HANDLER(MOVF) {
	op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
	esil_get(sb, x, x->args.f);
	esil_result_z(sb, x);
}

INST_HANDLER(SWAPF) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
	esil_binary_f(sb, x, "0xf0,4", "<<,&");
	esil_binary_f(sb, x, "4", ">>");
	e("|,");
	esil_set_dest(sb, x, false);
}

INST_HANDLER(LSLF) {
	op->type = RZ_ANALYSIS_OP_TYPE_SHL;
	esil_binary_f(sb, x, "7", ">>");
	esil_binary_f(sb, x, "0xff,1", "<<,&");
	esil_result_z(sb, x);
	e("c,=,");
}

INST_HANDLER(LSRF) {
	op->type = RZ_ANALYSIS_OP_TYPE_SHR;
	esil_binary_f(sb, x, "1", "&");
	esil_binary_f(sb, x, "1", ">>");
	esil_result_z(sb, x);
	e("c,=,");
}

INST_HANDLER(ASRF) {
	op->type = RZ_ANALYSIS_OP_TYPE_SHR;
	esil_binary_f(sb, x, "1", "&");
	esil_binary_f(sb, x, "0x80", "&");
	esil_binary_f(sb, x, "1", ">>");
	e("|,");
	esil_result_z(sb, x);
	e("c,=,");
}

INST_HANDLER(RRF) {
	op->type = RZ_ANALYSIS_OP_TYPE_ROR;
	esil_binary_f(sb, x, "1", "&");
	esil_binary_f(sb, x, "7,c,<<,1", ">>");
	e("|,");
	esil_set_dest(sb, x, true);
	e("c,=,");
}

INST_HANDLER(RLF) {
	op->type = RZ_ANALYSIS_OP_TYPE_ROL;
	esil_binary_f(sb, x, "7", ">>");
	esil_binary_f(sb, x, "0xff,c,1", "<<");
	e("|,&,");
	esil_set_dest(sb, x, true);
	e("c,=,");
}

INST_HANDLER(COMF) {
	op->type = RZ_ANALYSIS_OP_TYPE_CPL;
	esil_binary_f(sb, x, "0xff", "^");
	esil_result_z(sb, x);
}

INST_HANDLER(RESET) {
	op->type = RZ_ANALYSIS_OP_TYPE_JMP;
	op->jump = 0;
	e("0x0,pc,=,");
	e("0x1f,stkptr,=,");
}

INST_HANDLER(ADDFSR) {
	op->type = RZ_ANALYSIS_OP_TYPE_ADD;
	esil_set_fsr(sb, x, x->args.k);
}

INST_HANDLER(CLRWDT) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
	e("1,to,=,");
	e("1,pd,=,");
}

INST_HANDLER(SLEEP) {
	op->type = RZ_ANALYSIS_OP_TYPE_SWI;
	e("1,to,=,");
	e("0,pd,=,");
}

INST_HANDLER(SUBWFB) {
	op->type = RZ_ANALYSIS_OP_TYPE_SUB;
	esil_arithmetic_f(sb, x, true, "c");
}

INST_HANDLER(ADDWFC) {
	op->type = RZ_ANALYSIS_OP_TYPE_ADD;
	esil_arithmetic_f(sb, x, false, "c");
}

INST_HANDLER(MOVIW_1) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
	if (!fsr_steps_after_access(x)) {
		esil_set_fsr(sb, x, fsr_step(x));
	}
	esil_fsr_address(sb, x, 0);
	e("[1],");
	esil_result_z(sb, x);
	if (fsr_steps_after_access(x)) {
		esil_set_fsr(sb, x, fsr_step(x));
	}
}

INST_HANDLER(MOVWI_1) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
	if (!fsr_steps_after_access(x)) {
		esil_set_fsr(sb, x, fsr_step(x));
	}
	e("wreg,");
	esil_fsr_address(sb, x, 0);
	e("=[1],");
	if (fsr_steps_after_access(x)) {
		esil_set_fsr(sb, x, fsr_step(x));
	}
}

INST_HANDLER(MOVIW_2) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
	esil_fsr_address(sb, x, x->args.k);
	e("[1],");
	esil_result_z(sb, x);
}

INST_HANDLER(MOVWI_2) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
	e("wreg,");
	esil_fsr_address(sb, x, x->args.k);
	e("=[1],");
}

INST_HANDLER(CLRF) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
}

INST_HANDLER(CLRW) {
	op->type = RZ_ANALYSIS_OP_TYPE_MOV;
}
