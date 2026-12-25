// SPDX-FileCopyrightText: 2009-2019 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 h4ng3r
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"

#include <dalvik/opcode.h>

/**
 * \brief Disassemble the tables of the switch instructions and of `fill-array-data`
 * \return The size without the entries of the table, 0 if it is a `nop` and -1 if it is cut off
 */
static int disassemble_payload(RzAsmOp *op, const ut8 *buf, int len) {
	const ut16 ident = len < 2 ? 0 : rz_read_le16(buf);
	const int header_size = ident == 0x200 ? 4 : 8;
	ut64 payload;
	if (ident != 0x100 && ident != 0x200 && ident != 0x300) {
		return 0;
	}
	if (len < header_size) {
		rz_asm_op_set_asm(op, "invalid");
		return -1;
	}
	const ut16 count = rz_read_at_le16(buf, 2);
	switch (ident) {
	case 0x100: // ushort size, int first_key, int[size] relative offsets
		rz_asm_op_setf_asm(op, "packed-switch-payload %d, %d", count, (st32)rz_read_at_le32(buf, 4));
		payload = (ut64)count * 4;
		break;
	case 0x200: // ushort size, int[size] keys, int[size] relative offsets
		rz_asm_op_setf_asm(op, "sparse-switch-payload %d", count);
		payload = (ut64)count * 8;
		break;
	default: { // ushort element width, uint size, data which is padded to code units
		const ut32 array_size = rz_read_at_le32(buf, 4);
		rz_asm_op_setf_asm(op, "fill-array-data-payload %d, %u", count, array_size);
		payload = ((ut64)count * array_size + 1) & ~1ULL;
		if (payload > ST32_MAX - header_size) {
			rz_asm_op_set_asm(op, "invalid");
			return -1;
		}
		break;
	}
	}
	op->payload = (int)payload;
	op->size = header_size + op->payload;
	return header_size;
}

static void append_registers(RzStrBuf *sb, const ut8 *regs, int count) {
	rz_strbuf_append(sb, " {");
	for (int i = 0; i < count; i++) {
		rz_strbuf_appendf(sb, "%sv%i", i ? ", " : "", regs[i]);
	}
	rz_strbuf_append(sb, "}");
}

/**
 * \brief Append the name of the item \p index of the table \p type, or \p fallback with the index
 */
static void append_name(const RzAsm *a, RzStrBuf *sb, int type, const char *fallback, int index) {
	char *name = RZ_ASM_GET_NAME(a, type, index);
	if (RZ_STR_ISNOTEMPTY(name)) {
		rz_strbuf_appendf(sb, ", %s", name);
	} else {
		rz_strbuf_appendf(sb, ", %s+%i", fallback, index);
	}
	free(name);
}

static void append_address(const RzAsm *a, RzStrBuf *sb, st64 code_units) {
	rz_strbuf_appendf(sb, " 0x%08" PFMT64x, a->pc + (ut64)code_units * 2);
}

static int dalvik_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	rz_return_val_if_fail(a && op && buf && len > 0, -1);

	const ut8 opcode = buf[0];
	if (opcode == 0x00) {
		if (len < 2) {
			return -1;
		}
		int size = disassemble_payload(op, buf, len);
		if (size) {
			return size;
		}
	}

	const struct dalvik_opcodes_t *desc = &dalvik_opcodes[opcode];
	RzStrBuf *sb = &op->buf_asm;
	op->payload = 0;
	if (desc->len > len) {
		rz_strbuf_set(sb, "invalid");
		op->size = len;
		return len;
	}
	op->size = desc->len;
	rz_strbuf_set(sb, desc->name);

	// The operands at their usual places, in instructions which have them.
	const int nibble_a = desc->len > 1 ? buf[1] & 0x0f : 0;
	const int nibble_b = desc->len > 1 ? buf[1] >> 4 : 0;
	const int byte_a = desc->len > 1 ? buf[1] : 0;
	const int word_b = desc->len > 3 ? rz_read_le16(buf + 2) : 0;
	const int word_c = desc->len > 5 ? rz_read_le16(buf + 4) : 0;
	const ut32 dword_b = desc->len > 5 ? rz_read_le32(buf + 2) : 0;
	// {vC, vD, vE, vF, vG}
	const ut8 regs[] = { word_c & 0xf, (word_c >> 4) & 0xf, (word_c >> 8) & 0xf, word_c >> 12, nibble_a };
	const int regs_count = nibble_b <= 5 ? nibble_b : 0;

	ut64 offset = 0;
	switch (desc->fmt) {
	case fmtop:
		break;
	case fmtopvAvB:
		rz_strbuf_appendf(sb, " v%i, v%i", nibble_a, nibble_b);
		break;
	case fmtopvAAvBBBB:
		rz_strbuf_appendf(sb, " v%i, v%i", byte_a, word_b);
		break;
	case fmtopvAAAAvBBBB:
		rz_strbuf_appendf(sb, " v%i, v%i", word_b, word_c);
		break;
	case fmtopvAA:
		rz_strbuf_appendf(sb, " v%i", byte_a);
		break;
	case fmtopvAcB:
		rz_strbuf_appendf(sb, " v%i, %#x", nibble_a, nibble_b);
		break;
	case fmtopvAAcBBBB:
		rz_strbuf_appendf(sb, " v%i, %#04x", byte_a, word_b);
		break;
	case fmtopvAAcBBBBBBBB:
		if (opcode == 0x17) { // const-wide/32
			rz_strbuf_appendf(sb, " v%i:v%i, 0x%08x", byte_a, byte_a + 1, dword_b);
		} else { // const
			rz_strbuf_appendf(sb, " v%i, 0x%08x", byte_a, dword_b);
		}
		break;
	case fmtopvAAcBBBB0000:
		if (opcode == 0x19) { // const-wide/high16
			rz_strbuf_appendf(sb, " v%i:v%i, 0x%08x", byte_a, byte_a + 1, (ut32)word_b << 16);
		} else {
			rz_strbuf_appendf(sb, " v%i, 0x%08x", byte_a, (ut32)word_b << 16);
		}
		break;
	case fmtopvAAcBBBBBBBBBBBBBBBB:
		rz_strbuf_appendf(sb, " v%i:v%i, 0x%" PFMT64x, byte_a, byte_a + 1, rz_read_le64(buf + 2));
		break;
	case fmtopvAAvBBvCC:
		rz_strbuf_appendf(sb, " v%i, v%i, v%i", byte_a, buf[2], buf[3]);
		break;
	case fmtopvAAvBBcCC:
		rz_strbuf_appendf(sb, " v%i, v%i, %#x", byte_a, buf[2], buf[3]);
		break;
	case fmtopvAvBcCCCC:
		rz_strbuf_appendf(sb, " v%i, v%i, %#x", nibble_a, nibble_b, word_b);
		break;
	case fmtoppAA:
		append_address(a, sb, (st8)buf[1]);
		break;
	case fmtoppAAAA:
		append_address(a, sb, (st16)word_b);
		break;
	case fmtoppAAAAAAAA:
		append_address(a, sb, (st32)dword_b);
		break;
	case fmtopvAApBBBB: // if-*z
		rz_strbuf_appendf(sb, " v%i,", byte_a);
		append_address(a, sb, (st16)word_b);
		break;
	case fmtopvAvBpCCCC: // if-*
		rz_strbuf_appendf(sb, " v%i, v%i,", nibble_a, nibble_b);
		append_address(a, sb, (st16)word_b);
		break;
	case fmtopvAApBBBBBBBB:
		rz_strbuf_appendf(sb, " v%i,", byte_a);
		append_address(a, sb, (st32)dword_b);
		break;
	case fmtoptinlineI:
		append_registers(sb, regs, regs_count);
		// an index in the table of the inlined methods, which has no names
		rz_strbuf_appendf(sb, ", method+%i", word_b);
		break;
	case fmtoptinlineIR:
		rz_strbuf_appendf(sb, " {v%i..v%i}, method+%i", word_c, word_c + byte_a - 1, word_b);
		break;
	case fmtoptinvokeVS:
		append_registers(sb, regs, regs_count);
		rz_strbuf_appendf(sb, ", [%04x]", word_b);
		break;
	case fmtoptinvokeVSR:
		rz_strbuf_appendf(sb, " {v%i..v%i}, [%04x]", word_c, word_c + byte_a - 1, word_b);
		break;
	case fmtopvAAtBBBB:
		rz_strbuf_appendf(sb, " v%i", byte_a);
		if (opcode == 0x1a) { // const-string
			offset = RZ_ASM_GET_OFFSET(a, 's', word_b);
			if (offset == UT64_MAX) {
				rz_strbuf_appendf(sb, ", string+%i", word_b);
			} else {
				rz_strbuf_appendf(sb, ", 0x%" PFMT64x, offset);
			}
		} else if (opcode == 0x1c || opcode == 0x1f || opcode == 0x22) {
			append_name(a, sb, 'c', "class", word_b);
		} else {
			append_name(a, sb, 'f', "field", word_b);
		}
		break;
	case fmtoptopvAvBoCCCC:
		offset = RZ_ASM_GET_OFFSET(a, 'o', word_b);
		rz_strbuf_appendf(sb, " v%i, v%i", nibble_a, nibble_b);
		if (offset == UT64_MAX) {
			rz_strbuf_appendf(sb, ", [obj+%04x]", word_b);
		} else {
			rz_strbuf_appendf(sb, ", [0x%" PFMT64x "]", offset);
		}
		break;
	case fmtopAAtBBBB:
		offset = RZ_ASM_GET_OFFSET(a, 't', word_b);
		if (offset == UT64_MAX) {
			rz_strbuf_appendf(sb, " v%i, thing+%i", byte_a, word_b);
		} else {
			rz_strbuf_appendf(sb, " v%i, 0x%" PFMT64x, byte_a, offset);
		}
		break;
	case fmtopvAvBtCCCC:
		rz_strbuf_appendf(sb, " v%i, v%i", nibble_a, nibble_b);
		if (opcode == 0x20 || opcode == 0x23) { // instance-of & new-array
			append_name(a, sb, 'c', "class", word_b);
		} else {
			append_name(a, sb, 'f', "field", word_b);
		}
		break;
	case fmtopvAAtBBBBBBBB: // const-string/jumbo
		offset = RZ_ASM_GET_OFFSET(a, 's', dword_b);
		if (offset == UT64_MAX) {
			rz_strbuf_appendf(sb, " v%i, string+%u", byte_a, dword_b);
		} else {
			rz_strbuf_appendf(sb, " v%i, 0x%" PFMT64x, byte_a, offset);
		}
		break;
	case fmtopvCCCCmBBBB:
	case fmtopvXtBBBB:
		if (desc->fmt == fmtopvXtBBBB) {
			append_registers(sb, regs, regs_count);
		} else {
			rz_strbuf_appendf(sb, " {v%i..v%i}", word_c, word_c + byte_a - 1);
		}
		if (opcode == 0x24 || opcode == 0x25) { // filled-new-array
			append_name(a, sb, 'c', "class", word_b);
		} else if (opcode == 0xfc || opcode == 0xfd) { // invoke-custom
			append_name(a, sb, 's', "call_site", word_b);
		} else { // invoke-kind
			append_name(a, sb, 'm', "method", word_b);
		}
		break;
	case fmtop45CC:
		if (regs_count) {
			append_registers(sb, regs, regs_count);
		} else {
			rz_strbuf_appendf(sb, " %d", regs[0]);
		}
		append_name(a, sb, 'm', "method", word_b);
		append_name(a, sb, 'p', "proto", rz_read_le16(buf + 6));
		break;
	case fmtop4RCC:
		rz_strbuf_appendf(sb, " {v%i..v%i}", word_c, word_c + byte_a - 1);
		append_name(a, sb, 'm', "method", word_b);
		append_name(a, sb, 'p', "proto", rz_read_le16(buf + 6));
		break;
	default: // unused opcodes
		rz_strbuf_set(sb, "invalid");
		break;
	}
	return op->size;
}

static int dalvik_assemble(const RzAsm *a, RzAsmOp *op, const char *buf) {
	// Only the opcode is supported, the operands are 0.
	ut8 bytes[10] = { 0 };
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(dalvik_opcodes); i++) {
		if (dalvik_opcodes[i].fmt == fmt00 || strcmp(dalvik_opcodes[i].name, buf)) {
			continue;
		}

		bytes[0] = (ut8)i;
		op->size = dalvik_opcodes[i].len;
		rz_strbuf_setbin(&op->buf, bytes, op->size);
		return op->size;
	}

	return 0;
}

RzAsmPlugin rz_asm_plugin_dalvik = {
	.name = "dalvik",
	.arch = "dalvik",
	.license = "LGPL3",
	.desc = "Dalvik (Android VM) bytecode disassembler",
	.bits = 32 | 64,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.disassemble = &dalvik_disassemble,
	.assemble = &dalvik_assemble,
};
