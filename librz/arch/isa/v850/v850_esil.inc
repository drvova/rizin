// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The flags of the result of the last assignment
static void update_flags(RzStrBuf *out, int flags) {
	if (flags & V850_FLAG_CY) {
		rz_strbuf_append(out, ",31,$c,cy,:=");
	}
	if (flags & V850_FLAG_OV) {
		rz_strbuf_append(out, ",31,$o,ov,:=");
	}
	if (flags & V850_FLAG_S) {
		rz_strbuf_append(out, ",31,$s,s,:=");
	}
	if (flags & V850_FLAG_Z) {
		rz_strbuf_append(out, ",$z,z,:=");
	}
}

// The borrow is set in the same way as the carry, but it needs an own operation
static void update_subtraction_flags(RZ_INOUT RzStrBuf *out) {
	rz_strbuf_append(out, ",32,$b,cy,:=,32,$b,31,$b,^,ov,:=");
	update_flags(out, V850_FLAG_S | V850_FLAG_Z);
}

static void update_logic_flags(RZ_INOUT RzStrBuf *out) {
	update_flags(out, V850_FLAG_S | V850_FLAG_Z);
	rz_strbuf_append(out, ",0,ov,:=");
}

// r0 is always zero. This is the last operation, because the flags need the result.
static void restore_zero(RZ_INOUT RzStrBuf *out, ut8 written) {
	if (written == V850_ZERO) {
		rz_strbuf_appendf(out, ",0,%s,:=", GR_get(V850_ZERO));
	}
}

#define R1 GR_get(get_reg1(x))
#define R2 GR_get(get_reg2(x))
#define R3 GR_get(get_reg3(x))

/**
 * \brief Shift reg2, CY is the last bit which was shifted out
 */
static void append_shift(RZ_INOUT RzStrBuf *out, const V850_Inst *x, RZ_NONNULL const char *op) {
	const bool is_left = x->id == V850_SHL;
	const ut8 dst = x->format == XI_extended3 ? get_reg3(x) : get_reg2(x);
	char distance[16];
	if (x->format == II_imm_reg) {
		rz_strf(distance, "%u", x->imm);
	} else {
		rz_strf(distance, "31,%s,&", R1);
	}
	rz_strbuf_appendf(out, "%s,?{,1,", distance);
	rz_strbuf_appendf(out, is_left ? "%s,32,-" : "1,%s,-", distance);
	rz_strbuf_appendf(out, ",%s,>>,&,}{,0,},cy,:=,%s,%s,%s,%s,=", R2, distance, R2, op, GR_get(dst));
	update_logic_flags(out);
	restore_zero(out, dst);
}

/**
 * \brief Store \p src at \p offset from the address of the instruction
 *
 * The offset has no sign, so that variables on the stack are found.
 */
static void append_store(RZ_INOUT RzStrBuf *out, const V850_Inst *x, ut8 src, st32 offset, ut8 size) {
	const st64 disp = (st64)x->sdisp + offset;
	rz_strbuf_appendf(out, "%s,0x%x,%s,%c,0xffffffff,&,=[%u]",
		GR_get(src), (ut32)RZ_ABS(disp), R1, disp < 0 ? '-' : '+', size);
}

/**
 * \brief Clear or invert one bit of a byte. Z is set if the bit was zero.
 */
static void append_bit(RZ_INOUT RzStrBuf *out, const V850_Inst *x) {
	char address[48], mask[24];
	if (x->format == VIII_bit) {
		rz_strf(address, "%d,%s,+,0xffffffff,&", x->sdisp, R1);
		rz_strf(mask, "%u", 1u << viii_bit(x));
	} else {
		rz_strf(address, "%s", R1);
		rz_strf(mask, "7,%s,&,1,<<", R2);
	}
	rz_strbuf_appendf(out, "%s,%s,[1],&,!,z,:=,", mask, address);
	if (x->id == V850_CLR1) {
		rz_strbuf_appendf(out, "%s,0xff,^,%s,[1],&,%s,=[1]", mask, address, address);
	} else {
		rz_strbuf_appendf(out, "%s,%s,[1],^,%s,=[1]", mask, address, address);
	}
}

static void v850_esil(RzStrBuf *out, const V850_Inst *x) {
	const ut8 reg2 = get_reg2(x);
	switch (x->id) {
	case V850_MOV:
		if (x->format == I_reg_reg) {
			rz_strbuf_appendf(out, "%s,%s,=", R1, R2);
		} else if (x->format == II_imm_reg) {
			rz_strbuf_appendf(out, "%" PFMT64d ",%s,=", (st64)(x->imm), R2);
		}
		break;
	case V850_MOVEA:
		rz_strbuf_appendf(out, "%d,%s,+,%s,=", (st32)x->imm, R1, R2);
		break;
	case V850_STB:
	case V850_STH:
	case V850_STW: {
		const ut8 src = x->format == XIV_load_store48 ? get_reg3(x) : reg2;
		append_store(out, x, src, 0, x->id == V850_STB ? 1 : x->id == V850_STH ? 2
										       : 4);
		break;
	}
	case V850_STDW:
		if (get_reg3(x) & 1) {
			// The pairs of registers start with an even one
			break;
		}
		append_store(out, x, get_reg3(x), 0, 4);
		rz_strbuf_append(out, ",");
		append_store(out, x, get_reg3(x) + 1, 4, 4);
		break;

	case V850_NOT:
		rz_strbuf_appendf(out, "%s,0xffffffff,^,%s,=", R1, R2);
		update_logic_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_DIVH:
		rz_strbuf_appendf(out, "0xffff,%s,&,0xffff,^,%s,0x80000000,^,|,!,0xffff,%s,&,!,|,ov,:=,", R1, R2, R1);
		if (x->format == XI_extended3) {
			// If both registers are the same, it holds the remainder
			rz_strbuf_appendf(out, "16,%s,~,32,%s,~,~%%,", R1, R2);
		}
		rz_strbuf_appendf(out, "16,%s,~,32,%s,~,~/,%s,=", R1, R2, R2);
		update_flags(out, V850_FLAG_S | V850_FLAG_Z);
		if (x->format == XI_extended3) {
			rz_strbuf_appendf(out, ",%s,:=", R3);
		}
		if (reg2 == V850_ZERO || (x->format == XI_extended3 && get_reg3(x) == V850_ZERO)) {
			restore_zero(out, V850_ZERO);
		}
		break;
	case V850_JMP:
		if (x->format == I_reg_reg) {
			rz_strbuf_appendf(out, "0xfffffffe,%s,&,pc,=", R1);
		} else {
			rz_strbuf_appendf(out, "0x%x,%s,+,0xfffffffe,&,pc,=", x->disp, R1);
		}
		break;
	case V850_JARL: {
		const ut32 next = x->addr + x->byte_size;
		switch (x->format) {
		case XI_extended3:
			rz_strbuf_appendf(out, "0x%x,%s,=,%s,pc,=", next, R3, R1);
			break;
		case VI_3operand:
			rz_strbuf_appendf(out, "0x%x,%s,=,0x%" PFMT64x ",pc,=", next, R1, V850_target(x));
			break;
		default:
			rz_strbuf_appendf(out, "0x%x,%s,=,0x%" PFMT64x ",pc,=", next, R2, V850_target(x));
			break;
		}
		break;
	}
	case V850_OR:
		rz_strbuf_appendf(out, "%s,%s,|=", R1, R2);
		update_logic_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_ORI:
		rz_strbuf_appendf(out, "%u,%s,|,%s,=", x->imm, R1, R2);
		update_logic_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_XOR:
		rz_strbuf_appendf(out, "%s,%s,^=", R1, R2);
		update_logic_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_XORI:
		rz_strbuf_appendf(out, "%u,%s,^,%s,=", x->imm, R1, R2);
		update_logic_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_AND:
		rz_strbuf_appendf(out, "%s,%s,&=", R1, R2);
		update_logic_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_ANDI:
		rz_strbuf_appendf(out, "%u,%s,&,%s,=", x->imm, R1, R2);
		update_logic_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_CMP:
		if (x->format == I_reg_reg) {
			rz_strbuf_appendf(out, "%s,%s,==", R1, R2);
		} else {
			rz_strbuf_appendf(out, "%d,%s,==", (st32)x->imm, R2);
		}
		update_subtraction_flags(out);
		break;
	case V850_TST:
		rz_strbuf_appendf(out, "0,%s,%s,&,==", R1, R2);
		update_logic_flags(out);
		break;
	case V850_SUB:
		rz_strbuf_appendf(out, "%s,%s,-=", R1, R2);
		update_subtraction_flags(out);
		restore_zero(out, reg2);
		break;
	case V850_SUBR:
		// The comparison is for the flags, which need the minuend
		rz_strbuf_appendf(out, "%s,%s,==", R2, R1);
		update_subtraction_flags(out);
		rz_strbuf_appendf(out, ",%s,%s,-,%s,=", R2, R1, R2);
		restore_zero(out, reg2);
		break;
	case V850_ADD:
		if (x->format == I_reg_reg) {
			rz_strbuf_appendf(out, "%s,%s,+=", R1, R2);
		} else {
			rz_strbuf_appendf(out, "%d,%s,+=", (st32)x->imm, R2);
		}
		update_flags(out, -1);
		restore_zero(out, reg2);
		break;
	case V850_ADDI:
		rz_strbuf_appendf(out, "%s,%s,=,%d,%s,+=", R1, R2, (st32)x->imm, R2);
		update_flags(out, -1);
		restore_zero(out, reg2);
		break;
	case V850_BCOND:
		switch (get_cond(x)) {
		case V850_COND_BV:
			rz_strbuf_append(out, "ov");
			break;
		case V850_COND_BL:
			rz_strbuf_append(out, "cy");
			break;
		case V850_COND_BE:
			rz_strbuf_append(out, "z");
			break;
		case V850_COND_BNH:
			rz_strbuf_append(out, "cy,z,|");
			break;
		case V850_COND_BN:
			rz_strbuf_append(out, "s");
			break;
		case V850_COND_BR: // Always
			rz_strbuf_append(out, "1");
			break;
		case V850_COND_BLT:
			rz_strbuf_append(out, "s,ov,^");
			break;
		case V850_COND_BLE:
			rz_strbuf_append(out, "s,ov,^,z,|");
			break;
		case V850_COND_BSA:
			rz_strbuf_append(out, "sat");
			break;
		case V850_COND_BNV:
			rz_strbuf_append(out, "ov,!");
			break;
		case V850_COND_BNL:
			rz_strbuf_append(out, "cy,!");
			break;
		case V850_COND_BNE:
			rz_strbuf_append(out, "z,!");
			break;
		case V850_COND_BH:
			rz_strbuf_append(out, "cy,z,|,!");
			break;
		case V850_COND_BP:
			rz_strbuf_append(out, "s,!");
			break;
		case V850_COND_BGE:
			rz_strbuf_append(out, "s,ov,^,!");
			break;
		case V850_COND_BGT:
			rz_strbuf_append(out, "s,ov,^,z,|,!");
			break;
		}
		rz_strbuf_appendf(out, ",?{,0x%" PFMT64x ",pc,=,}", V850_target(x));
		break;
	case V850_CLR1:
	case V850_NOT1:
		append_bit(out, x);
		break;
	case V850_SHL:
		append_shift(out, x, "<<");
		break;
	case V850_SHR:
		append_shift(out, x, ">>");
		break;
	case V850_SAR:
		append_shift(out, x, ">>>>");
		break;
	default: break;
	}
}
