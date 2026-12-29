// SPDX-FileCopyrightText: 2015-2018 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_asm.h>
#include <rz_lib.h>
#include <string.h>
#include "snes.h"
#include "snes_op_table.h"

#define SAVED_BITS 3

/** \brief Get the widths as a number with SNES_WIDTHS_BITS bits */
RZ_IPI ut64 snes_widths_pack(RZ_NONNULL const SnesWidths *widths) {
	return (ut64)widths->carry << 18 | (ut64)widths->emulation << 17 | (ut64)widths->saved << 2 |
		(ut64)widths->X << 1 | widths->M;
}

/** \brief Get the widths of a number from snes_widths_pack(), other bits are ignored */
RZ_IPI SnesWidths snes_widths_unpack(ut64 packed) {
	return (SnesWidths){
		.M = packed & 1,
		.X = packed >> 1 & 1,
		.saved = packed >> 2 & SNES_WIDTHS_SAVED_MASK,
		.emulation = packed >> 17 & 1,
		.carry = packed >> 18 & 3,
	};
}

/**
 * \brief Apply the complete instruction in \p buf to the widths.
 *
 * The mode after xce is only certain if the previous instruction set the carry. In emulation mode both
 * widths are 8 bits, and they stay so when it is left.
 */
RZ_IPI void snes_widths_step(RZ_NONNULL RZ_INOUT SnesWidths *widths, RZ_NONNULL const ut8 *buf) {
	const SnesCarry carry = widths->carry;
	widths->carry = SNES_CARRY_UNKNOWN;
	switch (buf[0]) {
	case 0x18: // clc
		widths->carry = SNES_CARRY_CLEAR;
		break;
	case 0x38: // sec
		widths->carry = SNES_CARRY_SET;
		break;
	case 0xfb: // xce
		widths->emulation = carry == SNES_CARRY_SET;
		break;
	case 0x08: // php
		widths->saved = (widths->saved << SAVED_BITS | widths->X << 2 | widths->M << 1 | 1) & SNES_WIDTHS_SAVED_MASK;
		break;
	case 0x28: // plp
		if (widths->saved & 1) {
			widths->M = widths->saved >> 1 & 1;
			widths->X = widths->saved >> 2 & 1;
			widths->saved >>= SAVED_BITS;
		}
		break;
	case 0xc2: // rep
	case 0xe2: // sep
		if (buf[1] & 0x10) {
			widths->X = buf[0] == 0xe2;
		}
		if (buf[1] & 0x20) {
			widths->M = buf[0] == 0xe2;
		}
		break;
	default:
		break;
	}
	if (widths->emulation) {
		widths->M = true;
		widths->X = true;
	}
}

RZ_IPI int snesDisass(int M_flag, int X_flag, ut64 pc, RzAsmOp *op, const ut8 *buf, int len) {
	if (len < 1) {
		return 0;
	}
	snes_op_t *s_op = &snes_op[buf[0]];
	int op_len = snes_op_get_size(M_flag, X_flag, s_op);
	if (len < op_len) {
		return 0;
	}
	switch (s_op->len) {
	case SNES_OP_8BIT:
		rz_asm_op_set_asm(op, s_op->name);
		break;
	case SNES_OP_16BIT:
		if (len < 2) {
			return 0;
		}
		if (*buf % 0x20 == 0x10 || *buf == 0x80) { // relative branch
			rz_asm_op_setf_asm(op, s_op->name, (ut32)(pc + 2 + (st8)buf[1]));
		} else {
			rz_asm_op_setf_asm(op, s_op->name, buf[1]);
		}
		break;
	case SNES_OP_24BIT:
		if (len < 3) {
			return 0;
		}
		if (*buf == 0x44 || *buf == 0x54) { // mvp and mvn
			rz_asm_op_setf_asm(op, s_op->name, buf[1], buf[2]);
		} else if (*buf == 0x82) { // brl
			rz_asm_op_setf_asm(op, s_op->name, (ut32)(pc + 3 + (st16)rz_read_le16(buf + 1)));
		} else {
			rz_asm_op_setf_asm(op, s_op->name, rz_read_le16(buf + 1));
		}
		break;
	case SNES_OP_32BIT:
		if (len < 4) {
			return 0;
		}
		rz_asm_op_setf_asm(op, s_op->name, buf[1] | buf[2] << 8 | buf[3] << 16);
		break;
	case SNES_OP_IMM_M:
		if (M_flag) {
			if (len < 2) {
				return 0;
			}
			rz_asm_op_setf_asm(op, "%s #0x%02x", s_op->name, buf[1]);
		} else {
			if (len < 1) {
				return 0;
			}
			rz_asm_op_setf_asm(op, "%s #0x%04x", s_op->name, rz_read_le16(buf + 1));
		}
		break;
	case SNES_OP_IMM_X:
		if (X_flag) {
			if (len < 2) {
				rz_asm_op_set_asm(op, "invalid");
				break;
			}
			rz_asm_op_setf_asm(op, "%s #0x%02x", s_op->name, buf[1]);
		} else {
			if (len < 3) {
				rz_asm_op_set_asm(op, "invalid");
				break;
			}
			rz_asm_op_setf_asm(op, "%s #0x%04x", s_op->name, rz_read_le16(buf + 1));
		}
		break;
	default:
		rz_asm_op_set_asm(op, "invalid");
		break;
	}
	return op_len;
}
