// SPDX-FileCopyrightText: 2012-2015 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2012-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_asm.h>
#include "asm_private.h"
#include <rz_lib.h>
#include <snes/snes_op_table.h>
#include <snes/snes.h>

typedef struct {
	SnesWidths widths; ///< On entry of the instruction at next
	ut64 next; ///< Address behind the instruction which was disassembled last
} SnesAsmContext;

/**
 * \brief Get the widths on entry of the instruction at the PC.
 *
 * The ones which the analysis found take precedence, so its sizes and the text agree.
 */
static SnesWidths snes_asm_widths(const RzAsm *a, const SnesAsmContext *ctx) {
	SnesWidths widths = { 0 };
	const RzAnalysis *analysis = rz_asm_to_rz_analysis(a);
	if (analysis && analysis->cur == &rz_analysis_plugin_snes && snes_widths_at(analysis->plugin_data, a->pc, &widths)) {
		return widths;
	}
	return a->pc == ctx->next ? ctx->widths : widths;
}

static int dis(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	SnesAsmContext *ctx = a->plugin_data;
	SnesWidths widths = snes_asm_widths(a, ctx);
	int dlen = snesDisass(widths.M, widths.X, a->pc, op, buf, len);
	op->size = dlen;
	if (dlen < 1) {
		return 0;
	}
	snes_widths_step(&widths, buf);
	ctx->widths = widths;
	ctx->next = a->pc + dlen;
	return dlen;
}

static bool snes_asm_init(void **user) {
	*user = RZ_NEW0(SnesAsmContext);
	return *user != NULL;
}

static bool snes_asm_fini(void *user) {
	rz_return_val_if_fail(user, false);
	free(user);
	return true;
}

RzAsmPlugin rz_asm_plugin_snes = {
	.name = "snes",
	.desc = "SuperNES CPU disassembler",
	.arch = "snes",
	.bits = 8 | 16,
	.init = snes_asm_init,
	.fini = snes_asm_fini,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.license = "LGPL3",
	.disassemble = &dis
};
