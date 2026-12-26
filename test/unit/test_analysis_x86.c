// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_asm.h>
#include <rz_parse.h>
#include "minunit.h"

#if __UNIX__
#include <fcntl.h>
#include <sys/resource.h>
#endif

/* The accesses are those of the Intel SDM, volume 2: the operands of the
 * instructions, and the registers and the memory which "Operation" changes. */

static RzAnalysis *x86_analysis(int bits) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	if (!analysis) {
		return NULL;
	}
	if (!rz_analysis_use(analysis, "x86") || !rz_analysis_set_bits(analysis, bits)) {
		rz_analysis_free(analysis);
		return NULL;
	}
	return analysis;
}

static bool decode(RzAnalysis *analysis, RzAnalysisOp *op, const char *hex, ut64 addr) {
	rz_return_val_if_fail(analysis && op && hex, false);
	ut8 bytes[16];
	int size = rz_hex_str2bin(hex, bytes);
	return size > 0 && rz_analysis_op(analysis, op, addr, bytes, size, RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_OPEX) == size;
}

static bool test_x86_access_registers(void) {
	static const struct {
		int bits;
		const char *hex;
		const char *read; ///< registers which are read, in the order of their operands
		const char *written;
	} cases[] = {
		{ 64, "4801d8", "rax,rbx", "rip,rax,rflags" }, /* add rax, rbx */
		{ 64, "50", "rax,rsp", "rip,rsp" }, /* push rax */
		{ 64, "58", "rsp", "rip,rax,rsp" }, /* pop rax */
		{ 64, "48f7e1", "rcx,rax", "rip,rax,rdx,rflags" }, /* mul rcx */
		{ 64, "a4", "rdi,rsi,rflags", "rip,rdi,rsi" }, /* movsb */
		{ 64, "480f44c1", "rcx,rflags", "rip,rax" }, /* cmovz rax, rcx */
		{ 64, "9c", "rsp,rflags", "rip,rsp" }, /* pushfq */
		{ 32, "01d8", "eax,ebx", "eip,eax,eflags" }, /* add eax, ebx */
		{ 32, "e800000000", "esp", "eip,esp" }, /* call 5 */
		{ 16, "01d8", "ax,bx", "ip,ax,flags" }, /* add ax, bx */
		{ 16, "50", "ax,sp", "ip,sp" }, /* push ax */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0), cases[i].hex);
		RzStrBuf read, written;
		rz_strbuf_init(&read);
		rz_strbuf_init(&written);
		RzListIter *iter;
		RzAnalysisValue *value;
		rz_list_foreach (op.access, iter, value) {
			if (value->type != RZ_ANALYSIS_VAL_REG) {
				continue;
			}
			mu_assert_notnull(value->reg, cases[i].hex);
			if (value->access & RZ_ANALYSIS_ACC_R) {
				rz_strbuf_appendf(&read, "%s%s", rz_strbuf_is_empty(&read) ? "" : ",", value->reg->name);
			}
			if (value->access & RZ_ANALYSIS_ACC_W) {
				rz_strbuf_appendf(&written, "%s%s", rz_strbuf_is_empty(&written) ? "" : ",", value->reg->name);
			}
		}
		mu_assert_streq(rz_strbuf_get(&read), cases[i].read, cases[i].hex);
		mu_assert_streq(rz_strbuf_get(&written), cases[i].written, cases[i].hex);
		rz_strbuf_fini(&read);
		rz_strbuf_fini(&written);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

static bool test_x86_access_memory(void) {
	static const struct {
		int bits;
		const char *hex;
		RzAnalysisValueAccess access;
		const char *base;
		const char *segment;
		st64 delta;
		int size;
	} cases[] = {
		{ 64, "890424", RZ_ANALYSIS_ACC_W, "rsp", NULL, 0, 4 }, /* mov dword [rsp], eax */
		{ 64, "830001", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W, "rax", NULL, 0, 4 }, /* add dword [rax], 1 */
		{ 64, "8b0510000000", RZ_ANALYSIS_ACC_R, "rip", NULL, 0x16, 4 }, /* mov eax, dword [rip+0x10] */
		{ 64, "890510000000", RZ_ANALYSIS_ACC_W, "rip", NULL, 0x16, 4 }, /* mov dword [rip+0x10], eax */
		{ 64, "0fb108", RZ_ANALYSIS_ACC_R | RZ_ANALYSIS_ACC_W, "rax", NULL, 0, 4 }, /* cmpxchg dword [rax], ecx */
		{ 64, "50", RZ_ANALYSIS_ACC_W, "rsp", NULL, -8, 8 }, /* push rax */
		{ 64, "6650", RZ_ANALYSIS_ACC_W, "rsp", NULL, -2, 2 }, /* push ax */
		{ 64, "9c", RZ_ANALYSIS_ACC_W, "rsp", NULL, -8, 8 }, /* pushfq */
		{ 64, "e800000000", RZ_ANALYSIS_ACC_W, "rsp", NULL, -8, 8 }, /* call 5 */
		{ 64, "58", RZ_ANALYSIS_ACC_R, "rsp", NULL, 0, 8 }, /* pop rax */
		{ 64, "64890424", RZ_ANALYSIS_ACC_W, "rsp", "fs_base", 0, 4 }, /* mov dword fs:[rsp], eax */
		{ 32, "60", RZ_ANALYSIS_ACC_W, "esp", NULL, -32, 32 }, /* pushad */
		{ 32, "e800000000", RZ_ANALYSIS_ACC_W, "esp", NULL, -4, 4 }, /* call 5 */
		{ 16, "50", RZ_ANALYSIS_ACC_W, "sp", NULL, -2, 2 }, /* push ax */
		{ 16, "e80000", RZ_ANALYSIS_ACC_W, "sp", NULL, -2, 2 }, /* call 3 */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0), cases[i].hex);
		size_t count = 0;
		RzListIter *iter;
		RzAnalysisValue *value;
		rz_list_foreach (op.access, iter, value) {
			if (value->type != RZ_ANALYSIS_VAL_MEM) {
				continue;
			}
			count++;
			mu_assert_eq(value->access, cases[i].access, cases[i].hex);
			mu_assert_notnull(value->reg, cases[i].hex);
			mu_assert_streq(value->reg->name, cases[i].base, cases[i].hex);
			mu_assert_streq(value->seg ? value->seg->name : NULL, cases[i].segment, cases[i].hex);
			mu_assert_eq(value->delta, cases[i].delta, cases[i].hex);
			mu_assert_eq(value->memref, cases[i].size, cases[i].hex);
		}
		mu_assert_eq(count, 1, cases[i].hex);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

static bool test_x86_far_target(void) {
	static const struct {
		int bits;
		const char *hex;
		int type;
		ut64 target;
	} cases[] = {
		{ 16, "ea34120080", RZ_ANALYSIS_OP_TYPE_JMP, 0x81234 }, /* jmp far 0x8000:0x1234 */
		{ 16, "9a34120080", RZ_ANALYSIS_OP_TYPE_UCALL, 0x81234 }, /* call far 0x8000:0x1234 */
		{ 32, "ea785634123300", RZ_ANALYSIS_OP_TYPE_JMP, 0x12345678 }, /* jmp far 0x33:0x12345678 */
		{ 32, "9a785634123300", RZ_ANALYSIS_OP_TYPE_UCALL, 0x12345678 }, /* call far 0x33:0x12345678 */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		rz_analysis_set_segment_granularity(analysis, 4);
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0x100), cases[i].hex);
		mu_assert_eq(op.type, cases[i].type, cases[i].hex);
		mu_assert_eq(op.jump, cases[i].target, cases[i].hex);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

/* The instruction pointer is cut to the operand size, and stays in its segment in real mode. */
static bool test_x86_near_target(void) {
	static const struct {
		int bits;
		const char *hex;
		ut64 addr;
		ut64 target;
	} cases[] = {
		{ 16, "ebfe", 0xf8010, 0xf8010 }, /* jmp $ */
		{ 16, "74fe", 0xf8010, 0xf8010 }, /* jz $ */
		{ 16, "e2fe", 0xf8010, 0xf8010 }, /* loop $ */
		{ 16, "e8fdff", 0xf8010, 0xf8010 }, /* call $ */
		{ 16, "e80080", 0xf8010, 0xf0013 }, /* call $+0x8003 */
		{ 32, "74fe", 0x20008010, 0x20008010 }, /* jz $ */
		{ 32, "e8fbffffff", 0x20008010, 0x20008010 }, /* call $ */
		{ 32, "6674fe", 0x20008010, 0x8011 }, /* data16 jz $+1 */
		{ 32, "66ebfe", 0x20008010, 0x8011 }, /* data16 jmp $+1 */
		{ 32, "66e80000", 0x20008010, 0x8014 }, /* data16 call $+4 */
		{ 64, "74fe", 0x120008010, 0x120008010 }, /* jz $ */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, cases[i].addr), cases[i].hex);
		mu_assert_eq(op.jump, cases[i].target, cases[i].hex);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

/* The addresses have the address size, the displacements in the instructions are signed. */
static bool test_x86_absolute_address(void) {
	static const struct {
		int bits;
		const char *hex;
		ut64 pointer;
	} cases[] = {
		{ 16, "a100a0", 0xa000 }, /* mov ax, [0xa000] */
		{ 16, "a300a0", 0xa000 }, /* mov [0xa000], ax */
		{ 16, "ff2600a0", 0xa000 }, /* jmp [0xa000] */
		{ 32, "a100204080", 0x80402000 }, /* mov eax, [0x80402000] */
		{ 32, "a300204000", 0x402000 }, /* mov [0x402000], eax */
		{ 32, "890d00204080", 0x80402000 }, /* mov [0x80402000], ecx */
		{ 32, "c7050020400005000000", 0x402000 }, /* mov dword [0x402000], 5 */
		{ 32, "830d0020400001", 0x402000 }, /* or dword [0x402000], 1 */
		{ 32, "833d0020408001", 0x80402000 }, /* cmp dword [0x80402000], 1 */
		{ 32, "ff3500204080", 0x80402000 }, /* push dword [0x80402000] */
		{ 32, "ff1500204080", 0x80402000 }, /* call dword [0x80402000] */
		{ 32, "ff24851020c080", 0x80c02010 }, /* jmp dword [eax*4+0x80c02010] */
		{ 64, "8b042500204080", 0xffffffff80402000 }, /* mov eax, [0xffffffff80402000] */
		{ 64, "678b042500204080", 0x80402000 }, /* mov eax, [dword 0x80402000] */
		{ 64, "a300204080ffffffff", 0xffffffff80402000 }, /* mov [0xffffffff80402000], eax */
		{ 64, "a30800000000000000", UT64_MAX }, /* mov [8], eax */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysis *analysis = x86_analysis(cases[i].bits);
		mu_assert_notnull(analysis, "analysis");
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0x1000), cases[i].hex);
		mu_assert_eq(op.ptr, cases[i].pointer, cases[i].hex);
		rz_analysis_op_fini(&op);
		rz_analysis_free(analysis);
	}
	mu_end;
}

/* The registers of the x87 have the offsets of edx and edi in a profile of 32 bits. */
static bool test_x86_esil_whole_register(void) {
	RzAnalysis *analysis = x86_analysis(32);
	mu_assert_notnull(analysis, "analysis");
	mu_assert_true(rz_reg_set_profile_string(rz_analysis_get_reg(analysis), "=PC eip\ngpr eip .32 0 0\ngpr edx .32 8 0\ngpr edi .32 16 0\nfpu frip .64 8 0\nfpu frdp .64 16 0\n"), "profile");
	static const char *cases[][2] = {
		{ "0fbcd7", "edx" }, /* bsf edx, edi */
		{ "0fbdfa", "edi" }, /* bsr edi, edx */
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 bytes[16];
		int size = rz_hex_str2bin(cases[i][0], bytes);
		RzAnalysisOp op = { 0 };
		mu_assert_eq(rz_analysis_op(analysis, &op, 0, bytes, size, RZ_ANALYSIS_OP_MASK_ESIL), size, cases[i][0]);
		char *assignment = rz_str_newf(",%s,=,", cases[i][1]);
		mu_assert_notnull(strstr(rz_strbuf_get(&op.esil), assignment), cases[i][0]);
		free(assignment);
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

/* Only an immediate is a value, and the address of a memory operand does not depend on it. */
static bool test_x86_pointer_and_value(void) {
	static const struct {
		const char *hex;
		ut64 pointer;
		ut64 value;
	} cases[] = {
		{ "890500000000", 0x1006, UT64_MAX }, /* mov dword [rip], eax */
		{ "890510000000", 0x1016, UT64_MAX }, /* mov dword [rip+0x10], eax */
		{ "c1e803", UT64_MAX, 3 }, /* shr eax, 3 */
		{ "d3e8", UT64_MAX, UT64_MAX }, /* shr eax, cl */
		{ "f30f5808", UT64_MAX, UT64_MAX }, /* addss xmm1, dword [rax] */
	};
	RzAnalysis *analysis = x86_analysis(64);
	mu_assert_notnull(analysis, "analysis");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisOp op = { 0 };
		mu_assert_true(decode(analysis, &op, cases[i].hex, 0x1000), cases[i].hex);
		mu_assert_eq(op.ptr, cases[i].pointer, cases[i].hex);
		mu_assert_eq(op.val, cases[i].value, cases[i].hex);
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_x86_pseudo(void) {
	static const struct {
		const char *text;
		const char *pseudo;
	} cases[] = {
		{ "jz 0x12", "if (!var) goto 0x12" },
		{ "jnz 0x12", "if (var) goto 0x12" },
		{ "jnl 0x12", "if (var >= 0) goto 0x12" },
		{ "jnle 0x12", "if (var > 0) goto 0x12" },
		{ "jnbe 0x12", "if (((unsigned) var) > 0) goto 0x12" },
		{ "setz cl", "cl = e" },
		{ "setnz cl", "cl = ne" },
		{ "cmovz ecx, edx", "if (!var) ecx = edx" },
		{ "fiadd word [ecx]", "st0 = st0 + word [ecx]" },
		{ "fimul word [ecx]", "st0 = st0 * word [ecx]" },
		{ "fidiv word [ecx]", "st0 = st0 / word [ecx]" },
		{ "fsub dword [ecx]", "st0 = st0 - dword [ecx]" },
		{ "fmul st1, st0", "st1 = st1 * st0" },
		{ "imul ecx, edx, 5", "ecx = edx * 5" },
		{ "mul ecx", "eax = eax * ecx" },
		{ "mul dl", "al = al * dl" },
		{ "mul dx", "ax = ax * dx" },
		{ "mul sil", "al = al * sil" },
		{ "mul r8d", "eax = eax * r8d" },
		{ "mul r9", "rax = rax * r9" },
		{ "mul byte [rcx]", "al = al * byte [rcx]" },
		{ "mulss xmm0, xmm1", "xmm0 = xmm0 * xmm1" },
		{ "mulsd xmm0, xmm1", "mulsd xmm0,xmm1 " },
		{ "vmulps xmm0, xmm1, xmm2", "vmulps xmm0,xmm1,xmm2 " },
	};
	RzParse *parse = rz_parse_new();
	mu_assert_notnull(parse, "parse");
	mu_assert_true(rz_parse_use(parse, "x86.pseudo"), "x86.pseudo");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char *pseudo = rz_parse_pseudocode(parse, cases[i].text);
		mu_assert_streq_free(pseudo, cases[i].pseudo, cases[i].text);
	}
	rz_parse_free(parse);
	mu_end;
}

#if __UNIX__
/* The first temporary file is closed and removed if the second one can not be opened. */
static bool test_x86_nasm_temporary_files(void) {
	char *parent = rz_file_tmpdir();
	char *dir = rz_str_newf("%s/rz_nasm_test.XXXXXX", parent);
	free(parent);
	mu_assert_notnull(mkdtemp(dir), "directory");
	char *old_dir = rz_sys_getenv("TMPDIR");
	rz_sys_setenv("TMPDIR", dir);

	RzAsm *rasm = rz_asm_new();
	mu_assert_notnull(rasm, "asm");
	mu_assert_true(rz_asm_use(rasm, "x86.nasm"), "x86.nasm");
	rz_asm_set_bits(rasm, 64);

	const int next = open("/dev/null", O_RDONLY);
	mu_assert_true(next >= 0, "descriptor");
	close(next);
	struct rlimit old_limit;
	mu_assert_eq(getrlimit(RLIMIT_NOFILE, &old_limit), 0, "getrlimit");
	struct rlimit limit = { .rlim_cur = next + 1, .rlim_max = old_limit.rlim_max };
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &limit), 0, "setrlimit");
	RzAsmOp op;
	rz_asm_op_init(&op);
	const int size = rz_asm_assemble(rasm, &op, "nop");
	rz_asm_op_fini(&op);
	const int next_after = open("/dev/null", O_RDONLY);
	if (next_after >= 0) {
		close(next_after);
	}
	setrlimit(RLIMIT_NOFILE, &old_limit);
	rz_sys_setenv("TMPDIR", old_dir);
	free(old_dir);
	rz_asm_free(rasm);

	mu_assert_true(size <= 0, "failure");
	mu_assert_eq(next_after, next, "the file is closed");
	mu_assert_eq(rmdir(dir), 0, "the file is removed");
	free(dir);
	mu_end;
}
#endif

static int all_tests(void) {
	mu_run_test(test_x86_access_registers);
	mu_run_test(test_x86_access_memory);
	mu_run_test(test_x86_far_target);
	mu_run_test(test_x86_near_target);
	mu_run_test(test_x86_absolute_address);
	mu_run_test(test_x86_esil_whole_register);
	mu_run_test(test_x86_pointer_and_value);
	mu_run_test(test_x86_pseudo);
#if __UNIX__
	mu_run_test(test_x86_nasm_temporary_files);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
