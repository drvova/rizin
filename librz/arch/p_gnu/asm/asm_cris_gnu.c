// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#if 0

Documentation
-------------
http://developer.axis.com/old/documentation/hw/etraxfs/des_ref/des_ref.pdf
http://developer.axis.com/old/documentation/hw/etraxfs/iop_howto/iop_howto.pdf

#endif

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include <rz_asm.h>
#include <rz_types.h>
#include <rz_lib.h>
#include <cris/cris_context.h>

static void generic_print_address_func(bfd_vma address, void *data, struct disassemble_info *info) {
	CrisContext *ctx = (CrisContext *)data;
	if (!ctx->buf_global) {
		return;
	}
	rz_strbuf_appendf(ctx->buf_global, "0x%08" PFMT64x, (ut64)address & UT32_MAX);
}

static int generic_fprintf_func(void *stream, void *data, const char *format, ...) {
	CrisContext *ctx = (CrisContext *)data;
	int ret;
	va_list ap;
	if (!ctx->buf_global || !format) {
		return 0;
	}
	va_start(ap, format);
	ret = rz_strbuf_vappendf(ctx->buf_global, format, ap);
	va_end(ap);
	return ret;
}

static int cris_gnu_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	CrisContext *ctx = (CrisContext *)a->plugin_data;
	if (len < 2) {
		return -1;
	}
	ctx->buf_global = &op->buf_asm;

	/* prepare disassembler */
	struct disassemble_info disasm_obj = { 0 };
	disasm_obj.print_address_func = &generic_print_address_func;
	disasm_obj.fprintf_func = &generic_fprintf_func;
	disasm_obj.stream = stdout;

	op->size = cris_print_insn(a->pc, buf, len, &disasm_obj, ctx, cris_family(a->cpu), a->syntax == RZ_ASM_SYNTAX_ATT);
	if (op->size == -1) {
		rz_strbuf_set(&op->buf_asm, "(data)");
	}
	return op->size;
}

static bool cris_gnu_init(void **user) {
	CrisContext *ctx = RZ_NEW0(CrisContext);
	rz_return_val_if_fail(ctx, false);
	*user = ctx;
	return true;
}

static bool cris_gnu_fini(void *p) {
	CrisContext *ctx = (CrisContext *)p;
	if (ctx) {
		cris_opcode_tables_fini(&ctx->tables);
		free(ctx);
	}
	return true;
}

RzAsmPlugin rz_asm_plugin_cris_gnu = {
	.name = "cris",
	.arch = "cris",
	.cpus = "v0,v10,v32",
	.license = "GPL3",
	.author = "pancake",
	.bits = 32,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.desc = "Axis Communications 32-bit embedded processor disassembler",
	.disassemble = &cris_gnu_disassemble,
	.init = &cris_gnu_init,
	.fini = &cris_gnu_fini
};
