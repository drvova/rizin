// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_lib.h>
#include <rz_analysis.h>

#include "java/jvm.h"

// A function is analyzed recursively, so that other switches can come between a switch and its cases.
#define MAX_PENDING_SWITCHES 64

typedef struct java_analysis_context_t {
	JavaSwitch switches[MAX_PENDING_SWITCHES]; ///< the last ones, unused ones have the length 0
	ut32 next; ///< index of the oldest switch
} JavaAnalysisContext;

static const JavaSwitch *java_analysis_find_switch(const JavaAnalysisContext *ctx, ut64 addr) {
	for (ut32 i = 1; i <= MAX_PENDING_SWITCHES; i++) {
		const JavaSwitch *sw = &ctx->switches[(ctx->next - i) % MAX_PENDING_SWITCHES];
		if (java_switch_has_case(sw, addr)) {
			return sw;
		}
	}
	return NULL;
}

/**
 * \brief Forget the switches which are not there anymore, because an instruction overlaps them.
 */
static void java_analysis_drop_switches(JavaAnalysisContext *ctx, ut64 addr, ut64 size) {
	for (ut32 i = 0; i < MAX_PENDING_SWITCHES; i++) {
		JavaSwitch *sw = &ctx->switches[i];
		if (sw->length && (addr - sw->pc < sw->start - sw->pc || sw->pc - addr < size)) {
			sw->length = 0;
		}
	}
}

static ut64 java_analysis_find_method(RzAnalysis *a, ut64 addr) {
	if (!a->binb.bin) {
		return addr;
	}

	RzBinSection *sec;
	void **it;
	RzBinObject *obj = rz_bin_cur_object(a->binb.bin);
	const RzPVector *vec = obj ? a->binb.get_sections(obj) : NULL;

	rz_pvector_foreach (vec, it) {
		sec = *it;
		ut64 from = sec->vaddr;
		ut64 to = from + sec->vsize;
		if (!(sec->perm & RZ_PERM_X) || addr < from || addr > to) {
			continue;
		}
		return sec->paddr;
	}

	return addr;
}

static int java_analysis(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, RzAnalysisOpMask mask) {
	JavaAnalysisContext *ctx = (JavaAnalysisContext *)analysis->plugin_data;

	const JavaSwitch *pending = java_analysis_find_switch(ctx, addr);
	if (pending) {
		if (len < pending->case_size) {
			RZ_LOG_ERROR("[!] java_analysis: no enough data for lookupswitch case.\n");
			return -1;
		}
		op->size = pending->case_size;
		op->jump = java_switch_target(pending, buf);
		op->fail = addr + op->size;
		op->type = RZ_ANALYSIS_OP_TYPE_CJMP;
		return op->size;
	}

	JavaVM vm = { 0 };
	Bytecode bc = { 0 };

	ut64 section = java_analysis_find_method(analysis, addr);
	if (!jvm_init(&vm, buf, len, addr, section)) {
		RZ_LOG_ERROR("[!] java_analysis: bad or invalid data.\n");
		return -1;
	}

	op->fail = UT64_MAX;
	op->jump = UT64_MAX;
	op->size = 1;
	if (jvm_fetch(&vm, &bc)) {
		op->size = bc.size;
		op->type = bc.atype;
		switch (bc.atype) {
		case RZ_ANALYSIS_OP_TYPE_CALL:
		case RZ_ANALYSIS_OP_TYPE_JMP:
			op->jump = bc.pc + bc.args[0];
			break;
		case RZ_ANALYSIS_OP_TYPE_CJMP:
			op->jump = bc.pc + bc.args[0];
			op->fail = addr + bc.size;
			break;
		case RZ_ANALYSIS_OP_TYPE_RET:
		case RZ_ANALYSIS_OP_TYPE_ILL:
			op->eob = true;
			break;
		default:
			break;
		}
		java_analysis_drop_switches(ctx, addr, bc.size);
		JavaSwitch sw = { 0 };
		if (java_switch_init(&sw, &bc)) {
			ctx->switches[ctx->next] = sw;
			ctx->next = (ctx->next + 1) % MAX_PENDING_SWITCHES;
		}
		bytecode_clean(&bc);
	} else {
		RZ_LOG_ERROR("[!] java_analysis: jvm fetch failed.\n");
		return -1;
	}
	return op->size;
}

static char *get_reg_profile(RzAnalysis *analysis) {
	const char *p =
		"=PC	pc\n"
		"=SP	garbage\n"
		"=SR	garbage\n"
		"=A0	garbage\n"
		"=A1	garbage\n"
		"=A2	garbage\n"
		"=A3	garbage\n"
		"=A4	garbage\n"
		"=A5	garbage\n"
		"=A6	garbage\n"
		"gpr	pc	    .32 0  0\n"
		"gpr	garbage	.32 32 0\n";
	return rz_str_dup(p);
}

static int archinfo(RzAnalysis *a, RzAnalysisInfoType query) {
	switch (query) {
	case RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE:
		return 1;
	case RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE:
		return 16;
	case RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN:
		/* fall-thru */
	case RZ_ANALYSIS_ARCHINFO_DATA_ALIGN:
		return 1;
	case RZ_ANALYSIS_ARCHINFO_CAN_USE_POINTERS:
		return false;
	default:
		return -1;
	}
}

static bool java_analysis_init(void **user) {
	JavaAnalysisContext *ctx = RZ_NEW0(JavaAnalysisContext);
	if (!ctx) {
		return false;
	}
	*user = ctx;
	return true;
}

static bool java_analysis_fini(void *user) {
	if (!user) {
		return false;
	}
	free(user);
	return true;
}

RzAnalysisPlugin rz_analysis_plugin_java = {
	.name = "java",
	.desc = "Java analysis plugin",
	.arch = "java",
	.license = "LGPL3",
	.bits = 32,
	.op = &java_analysis,
	.archinfo = archinfo,
	.init = java_analysis_init,
	.fini = java_analysis_fini,
	.get_reg_profile = &get_reg_profile,
};
