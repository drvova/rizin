// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

static void pic_highend_cond_branch_esil(RzAnalysisOp *aop, const char *flag) {
	rz_strbuf_setf(&aop->esil, "%s,?{,0x%" PFMT64x ",pc,=,}", flag, aop->jump);
}

/** \brief `k - W`, the carries are inverted borrows. All flags are pushed before W changes. */
static void pic_highend_sublw_esil(RzAnalysisOp *aop, ut32 k) {
	rz_strbuf_setf(&aop->esil,
		"4,1,0xf,0xff,wreg,^,&,+,0x%x,+,>>,"
		"8,1,0xff,wreg,^,+,0x%x,+,>>,"
		"1,7,wreg,0x%x,-,0x%x,^,wreg,0x%x,^,&,>>,&,"
		"0xff,wreg,0x%x,-,&,"
		"DUP,!,SWAP,DUP,7,SWAP,>>,SWAP,"
		"wreg,=,n,=,z,=,ov,=,c,=,dc,=,",
		k & 0xf, k, k, k, k, k);
}

static void pic_highend_esil(
	RzAnalysisOp *aop, const PicHighendOp *op) {
	switch (op->code) {
	case PIC_HIGHEND_OPCODE_BRA: // bra
		rz_strbuf_setf(&aop->esil, "0x%" PFMT64x ",pc,=", aop->jump);
		break;
	case PIC_HIGHEND_OPCODE_BZ: // bz
		pic_highend_cond_branch_esil(aop, "z");
		break;
	case PIC_HIGHEND_OPCODE_BNZ: // bnz
		pic_highend_cond_branch_esil(aop, "z,!");
		break;
	case PIC_HIGHEND_OPCODE_BNC: // bnc
		pic_highend_cond_branch_esil(aop, "c,!");
		break;
	case PIC_HIGHEND_OPCODE_BOV: // bov
		pic_highend_cond_branch_esil(aop, "ov");
		break;
	case PIC_HIGHEND_OPCODE_BNOV: // bnov
		pic_highend_cond_branch_esil(aop, "ov,!");
		break;
	case PIC_HIGHEND_OPCODE_BN: // bn
		pic_highend_cond_branch_esil(aop, "n");
		break;
	case PIC_HIGHEND_OPCODE_BNN: // bnn
		pic_highend_cond_branch_esil(aop, "n,!");
		break;
	case PIC_HIGHEND_OPCODE_BC: // bc
		pic_highend_cond_branch_esil(aop, "c");
		break;
	case PIC_HIGHEND_OPCODE_GOTO: // goto
		rz_strbuf_setf(&aop->esil, "0x%" PFMT64x ",pc,=", aop->jump);
		break;
	case PIC_HIGHEND_OPCODE_ADDLW: // addlw
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",wreg,+=,$z,z,:=,7,$s,n,:=,3,$c,dc,:=,7,$c,c,:=,7,$o,ov,:=,", op->k);
		break;
	case PIC_HIGHEND_OPCODE_MOVLW: // movlw
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",wreg,=,", op->k);
		break;
	case PIC_HIGHEND_OPCODE_MULLW: // mullw
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",wreg,*,prod,=", op->k);
		break;
	case PIC_HIGHEND_OPCODE_RETLW: // retlw
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",wreg,=,tos,pc,=,", op->k);
		break;
	case PIC_HIGHEND_OPCODE_ANDLW: // andlw
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",wreg,&=,$z,z,:=,7,$s,n,:=,", op->k);
		break;
	case PIC_HIGHEND_OPCODE_XORLW: // xorlw
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",wreg,^=,$z,z,:=,7,$s,n,:=,", op->k);
		break;
	case PIC_HIGHEND_OPCODE_IORLW: // iorlw
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",wreg,|=,$z,z,:=,7,$s,n,:=,", op->k);
		break;
	case PIC_HIGHEND_OPCODE_SUBLW: // sublw
		pic_highend_sublw_esil(aop, op->k);
		break;
	case PIC_HIGHEND_OPCODE_MOVLB: // movlb
		rz_strbuf_setf(&aop->esil, "0x%" PFMT32x ",bsr,=,", op->k);
		break;
	case PIC_HIGHEND_OPCODE_RETURN: // return
		rz_strbuf_setf(&aop->esil, "tos,pc,=,");
		break;
	case PIC_HIGHEND_OPCODE_NOP: // nop
		rz_strbuf_setf(&aop->esil, ",");
		break;
	default: break;
	}
}
