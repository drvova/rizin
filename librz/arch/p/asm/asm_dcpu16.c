// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"
#include <dcpu16/dcpu16.h>

static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	char buf_asm[96];
	if (len < 2) {
		return -1; // at least 2 bytes!
	}
	op->size = dcpu16_disasm(buf_asm, sizeof(buf_asm), buf, len);
	rz_strbuf_set(&op->buf_asm, buf_asm);
	return op->size;
}

static int assemble(const RzAsm *a, RzAsmOp *op, const char *buf) {
	ut8 bytes[DCPU16_MAX_SIZE];
	int len = dcpu16_assemble(bytes, buf);
	if (len > 0) {
		rz_asm_op_set_buf(op, bytes, len);
	}
	return len;
}

RzAsmPlugin rz_asm_plugin_dcpu16 = {
	.name = "dcpu16",
	.arch = "dcpu16",
	.bits = 16,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.desc = "Mojang's DCPU-16 disassembler",
	.license = "PD",
	.disassemble = &disassemble,
	.assemble = &assemble
};
