// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_asm.h>
#include "librz/arch/analysis_private.h"
#include "librz/arch/asm_private.h"
#include "minunit.h"

#if __UNIX__
#include <sys/mman.h>
#include <unistd.h>

#define MAX_LEN 8

static bool is_skipped(const char *name) {
	// These read too much as well.
	static const char *defective[] = { "6502", "c166", "sh", "z80" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(defective); i++) {
		if (RZ_STR_EQ(name, defective[i])) {
			return true;
		}
	}
	// It needs an RzCore.
	return RZ_STR_EQ(name, "hexagon");
}

/**
 * \brief Disassembles and analyses the \p len bytes at \p code with the current plugins and settings.
 */
static void decode(RzAsm *a, RzAnalysis *analysis, const ut8 *code, int len) {
	RzAsmOp asm_op;
	rz_asm_op_init(&asm_op);
	if (a->cur && a->cur->disassemble) {
		a->cur->disassemble(a, &asm_op, code, len);
	}
	rz_asm_op_fini(&asm_op);
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	if (analysis->cur && analysis->cur->op) {
		analysis->cur->op(analysis, &op, 0x1000, code, len, RZ_ANALYSIS_OP_MASK_ALL);
	}
	rz_analysis_op_fini(&op);
}

/**
 * \brief Decodes instructions which are cut off at \p end, where reading is not possible.
 */
static void decode_truncated(RzAsm *a, RzAnalysis *analysis, ut8 *end) {
	static const ut8 fill[] = { 0x00, 0xff, 0x5a };
	for (int len = 1; len <= MAX_LEN; len++) {
		ut8 *code = end - len;
		for (int first = 0; first < 0x100; first++) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(fill); i++) {
				// the opcode can be at either end of the first word
				memset(code, fill[i], len);
				code[0] = first;
				decode(a, analysis, code, len);
				memset(code, fill[i], len);
				code[RZ_MIN(len, 2) - 1] = first;
				decode(a, analysis, code, len);
			}
		}
	}
}

// A plugin that reads more than it was given crashes here.
bool test_arch_truncated_instructions(void) {
	const size_t page = sysconf(_SC_PAGESIZE);
	ut8 *map = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	mu_assert_true(map != MAP_FAILED, "map");
	mu_assert_eq(mprotect(map + page, page, PROT_NONE), 0, "protect");

	RzAsm *list = rz_asm_new();
	RzIterator it;
	mu_assert_true(ht_sp_as_iter(rz_asm_get_plugins(list), &it), "plugins");
	RzAsmPlugin **plugin;
	rz_iterator_foreach(&it, plugin) {
		const char *name = (*plugin)->name;
		if (is_skipped(name)) {
			continue;
		}
		static const int sizes[] = { 8, 16, 32, 64 };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
			if (!((*plugin)->bits & sizes[i])) {
				continue;
			}
			RzAsm *a = rz_asm_new();
			RzAnalysis *analysis = rz_analysis_new(NULL);
			rz_asm_use(a, name);
			rz_asm_set_bits(a, sizes[i]);
			rz_analysis_use(analysis, name);
			rz_analysis_set_bits(analysis, sizes[i]);
			decode_truncated(a, analysis, map + page);
			rz_analysis_free(analysis);
			rz_asm_free(a);
		}
	}
	rz_iterator_fini(&it);
	rz_asm_free(list);
	munmap(map, page * 2);
	mu_end;
}
#endif

int all_tests(void) {
#if __UNIX__
	mu_run_test(test_arch_truncated_instructions);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
