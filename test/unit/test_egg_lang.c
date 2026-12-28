// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include "minunit.h"

static bool test_egg_printf_large(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	char big[2500];
	memset(big, 'A', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';

	rz_egg_printf(egg, "%s", big);
	char *asm_out = rz_egg_get_assembly(egg);
	mu_assert_notnull(asm_out, "rz_egg_get_assembly");
	mu_assert_eq(strlen(asm_out), sizeof(big) - 1, "full length preserved without truncation");
	mu_assert_streq(asm_out, big, "exact content preserved");

	free(asm_out);
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_lang_mathop_and_cleanup(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	mu_assert_true(rz_egg_setup(egg, "x86", 32, 0, "linux"), "setup linux x86-32");

	// Exercise rz_egg_lang_include_path twice (non-empty EGG_INCDIR leak check)
	rz_egg_lang_include_path(egg, "/tmp");
	rz_egg_lang_include_path(egg, "/var/tmp");

	// Expressions with leading spaces, *, &, alias, inline, data, if/else, while,
	// custom @syscall body, @env, and @include
	const char *src =
		"MYENV@env(\"1\");\n"
		"@syscall() { : int 0x80\n }\n"
		"write@syscall(4);\n"
		"MYDIR@alias(\"/tmp\");\n"
		"nonexistent.r@include(MYDIR);\n"
		"mybuf@data(1) { \"abc\" }\n"
		"myinl@inline() { : nop\n }\n"
		"main@global(128, 128) {\n"
		"  .var0 = 2 - 1 & 3 - 2 - 1;\n"
		"  .var0 = - 1 + 1 & 2 + 3 & 4 - 5 & 6 ^ 7 + 8;\n"
		"  .var8 = *.var0 + 1 ^ &.var0 + 1 - 4;\n"
		"  .var16 = .var8 + .var0;\n"
		"  myinl();\n"
		"  if (.var0 < .var8) {\n"
		"    write(1, \"hi\", 2);\n"
		"  } else {\n"
		"    write(1, \"lo\", 2);\n"
		"  }\n"
		"  while (.var0 < .var8) {\n"
		"    .var0 = 4 + .var0;\n"
		"  }\n"
		"}\n";
	rz_egg_load(egg, src, 0);
	mu_assert_true(rz_egg_compile(egg), "compile mathop/alias/data/inline/if-else/while");
	char *asm_code = rz_egg_get_assembly(egg);
	mu_assert_notnull(asm_code, "assembly generated");
	mu_assert_true(strstr(asm_code, "main:") != NULL, "main label emitted");
	free(asm_code);

	// Unclosed @data block exercises dstval != syscallbody free in rz_egg_lang_free
	rz_egg_reset(egg);
	rz_egg_load(egg, "unclosed@data(1) { \"abc\"", 0);
	mu_assert_false(rz_egg_compile(egg), "unclosed @data fails cleanly without leak");

	// Unsupported while(); syntax exercises free(str) early return
	rz_egg_reset(egg);
	rz_egg_load(egg, "main@global(16) { while(1); }", 0);
	mu_assert_true(rz_egg_compile(egg), "unsupported while syntax handled without leak");

	// Extra closing brace must not underflow context or OOB-read nested[-1]
	rz_egg_reset(egg);
	const char *extra_brace =
		"main@global(16) {\n"
		"  .var0 = 1;\n"
		"}\n"
		"}\n";
	rz_egg_load(egg, extra_brace, 0);
	mu_assert_true(rz_egg_compile(egg), "extra brace handled without crash/OOB");
	mu_assert_eq(egg->context, 0, "context did not underflow");

	// Lone quote in mkvar must not underflow len to -1
	char mkbuf[64];
	char *mk = rz_egg_lang_mkvar(egg, mkbuf, "\"", 0);
	mu_assert_notnull(mk, "lone quote handled without len underflow");
	free(mk);

	// Trailing comparison operators in condition strings must not be evaluated by rz_num_math
	char *mk_eq = rz_egg_lang_mkvar(egg, mkbuf, ".var0 == .var8", 0);
	char *mk_gt = rz_egg_lang_mkvar(egg, mkbuf, ".var16 > .var0", 0);
	mu_assert_streq(mk_eq, "[ebp+4]", ".var0 in == condition resolves to .var0 (not .var1)");
	mu_assert_streq(mk_gt, "[ebp+20]", ".var16 in > condition resolves to .var16 (not .var1)");
	free(mk_eq);
	free(mk_gt);

	// Verify LHS assignment is preserved when call arguments include an inline string literal
	rz_egg_reset(egg);
	const char *call_str_lhs =
		"callee@global(16, 16) { .ret = 7; }\n"
		"main@global(64, 64) { .var0 = callee(\"hi\"); }\n";
	rz_egg_load(egg, call_str_lhs, 0);
	mu_assert_true(rz_egg_compile(egg), "compile call with inline string arg and LHS var");
	asm_code = rz_egg_get_assembly(egg);
	mu_assert_notnull(asm_code, "assembly for call_str_lhs");
	mu_assert_true(strstr(asm_code, "mov [ebp+68], eax") != NULL,
		"return value stored into .var0 after inline string arg");
	free(asm_code);

	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_emit_trace_and_arm(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	// Trace emitter: while loop (get_while_end must not read uninit str), .arg0, .var0, if, syscall, break
	mu_assert_true(rz_egg_setup(egg, "trace", 64, 0, "linux"), "setup trace");
	const char *trace_src =
		"write@syscall(4);\n"
		"noframe@global() {\n"
		"  .ret = .arg0;\n"
		"}\n"
		"main@global(64) {\n"
		"  .var0 = .arg0;\n"
		"  while (.var0 < 4) {\n"
		"    .var0 = .var0 + 1;\n"
		"  }\n"
		"  if (.var0 == 4) {\n"
		"    write(1, .var0, 1);\n"
		"    break;\n"
		"  }\n"
		"}\n";
	rz_egg_load(egg, trace_src, 0);
	mu_assert_true(rz_egg_compile(egg), "compile trace emitter");
	char *trace_asm = rz_egg_get_assembly(egg);
	mu_assert_notnull(trace_asm, "trace assembly");
	mu_assert_true(strstr(trace_asm, "get_while_end (") != NULL, "trace get_while_end emitted");
	mu_assert_true(strstr(trace_asm, "fp,$") != NULL, "trace frame arg emitted");
	mu_assert_true(strstr(trace_asm, "trap\n") != NULL, "trace trap emitted");
	free(trace_asm);

	// ARM32 emitter: .arg0, load ('l' and 'b'), do-while (while_end), >16 call args guard
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "linux"), "setup arm-32");
	const char *arm_src =
		"noframe@global() {\n"
		"  .ret = .arg0;\n"
		"}\n"
		"helper@global(32) {\n"
		"  .var0 = .arg0;\n"
		"  .var4 = *.var0;\n"
		"  .var8 = *.var0:1;\n"
		"  do {\n"
		"    .var0 = .var0 - 1;\n"
		"  } while (.var0);\n"
		"}\n"
		"main@global(64) {\n"
		"  helper(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18);\n"
		"  helper(1);\n"
		"}\n";
	rz_egg_load(egg, arm_src, 0);
	mu_assert_true(rz_egg_compile(egg), "compile arm32 emitter");
	char *arm_asm = rz_egg_get_assembly(egg);
	mu_assert_notnull(arm_asm, "arm32 assembly");
	mu_assert_true(strstr(arm_asm, "ldr r7, [r7]") != NULL, "arm32 word load uses ldr");
	mu_assert_true(strstr(arm_asm, "ldrb r7, [r7]") != NULL, "arm32 byte load uses ldrb");
	mu_assert_true(strstr(arm_asm, "cmp r7, 0\n  bne ") != NULL, "arm32 while_end compares against 0");
	mu_assert_true(strstr(arm_asm, "fp, ") != NULL, "arm32 frame arg emitted");
	free(arm_asm);

	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup x86-64");
	rz_egg_load(egg, "main@global(16) {\n  .var0 = .rarg0;\n}\n", 0);
	mu_assert_true(rz_egg_compile(egg), "compile x86-64 .rarg0");

	rz_egg_free(egg);
	mu_end;
}

/**
 * \brief Compile a program and return its assembly, which the caller frees.
 */
static char *compile(RzEgg *egg, const char *arch, int bits, const char *src) {
	rz_egg_reset(egg);
	if (!rz_egg_setup(egg, arch, bits, 0, "linux")) {
		return NULL;
	}
	rz_egg_load(egg, src, 0);
	rz_egg_compile(egg);
	return rz_egg_get_assembly(egg);
}

static const struct {
	const char *arch;
	int bits;
} emitters[] = { { "x86", 32 }, { "x86", 64 }, { "arm", 32 }, { "trace", 64 } };

static size_t count(const char *text, const char *part) {
	size_t n = 0;
	for (; (text = strstr(text, part)); text++) {
		n++;
	}
	return n;
}

static bool test_egg_lang_context_limit(void) {
	RzEgg *egg = rz_egg_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(emitters); i++) {
		// the 32nd block does not fit
		char *text = compile(egg, emitters[i].arch, emitters[i].bits,
			"main@global(64,64) {{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{ foo(1);\n");
		mu_assert_notnull(text, "assembly");
		mu_assert_eq(egg->context, 0, "too deep blocks are dropped");
		free(text);
		text = compile(egg, emitters[i].arch, emitters[i].bits,
			"main@global(64,64) {{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{ foo(1);\n"
			"}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}");
		mu_assert_notnull(text, "assembly");
		mu_assert_eq(egg->context, 0, "31 blocks are closed");
		mu_assert_notnull(strstr(text, "__begin_0_30_"), "31 blocks fit");
		mu_assert_notnull(strstr(text, "foo"), "statement in the innermost block");
		free(text);
	}
	// an unfinished inline block, followed by the end of a block which was not opened
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "x86", 32, 0, "linux"), "setup");
	rz_egg_load(egg, "a@inline() {", 0);
	mu_assert_false(rz_egg_compile(egg), "block is not closed");
	// compiles the first line again
	rz_egg_load(egg, "\n}\n}\nb@inline() }\n", 0);
	mu_assert_true(rz_egg_compile(egg), "blocks are closed");
	mu_assert_eq(egg->context, 0, "context did not underflow");
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_lang_long_elements(void) {
	mu_assert_eq(RZ_EGG_WHILE_END_SIZE, 1280, "WHILE_END_SIZE in librz/egg/odin/emit.odin");
	RzEgg *egg = rz_egg_new();
	char *file = NULL;
	int fd = rz_file_mkstemp("egg", &file);
	mu_assert_neq(fd, -1, "temporary file");
	close(fd);
	char name[3001];
	memset(name, 'x', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	mu_assert_true(rz_file_dump(file, (const ut8 *)name, sizeof(name) - 1, false), "write include");
	char *dir = rz_file_dirname(file);
	char *include = rz_str_newf("%s@include(\"%s\");\nmain@global(64) {}\n", rz_file_basename(file), dir);
	char *body = rz_str_newf("a@inline() {%s\n}\nmain@global(64) { a(); }\n", name);
	char *condition = rz_str_newf("main@global(64) {\n while (%.1000s) {\n }\n}\n", name);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(emitters); i++) {
		char *text = compile(egg, emitters[i].arch, emitters[i].bits, include);
		mu_assert_notnull(text, "assembly");
		mu_assert_null(strstr(text, "main"), "compilation stopped in the include");
		mu_assert_streq(egg->lang.file, "stdin", "state is intact");
		free(text);
		text = compile(egg, emitters[i].arch, emitters[i].bits, body);
		mu_assert_notnull(text, "assembly");
		mu_assert_streq(egg->lang.file, "stdin", "state is intact");
		free(text);
		// the end of a loop has the whole condition
		text = compile(egg, emitters[i].arch, emitters[i].bits, condition);
		mu_assert_notnull(text, "assembly");
		name[1000] = '\0';
		char *last = (char *)rz_str_rstr(text, name);
		name[1000] = 'x';
		mu_assert_notnull(last, "condition");
		mu_assert_notnull(strstr(last, "__begin_0_1_0"), "condition is not cut");
		free(text);
	}
	free(condition);
	free(body);
	free(include);
	free(dir);
	rz_file_rm(file);
	free(file);
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_lang_recursion(void) {
	RzEgg *egg = rz_egg_new();
	char *file = NULL;
	int fd = rz_file_mkstemp("egg", &file);
	mu_assert_neq(fd, -1, "temporary file");
	close(fd);
	char *dir = rz_file_dirname(file);
	char *include = rz_str_newf("%s@include(\"%s\");\nmain@global(64) {}\n", rz_file_basename(file), dir);
	mu_assert_true(rz_file_dump(file, (const ut8 *)include, strlen(include), false), "write include");
	const char *inlines =
		"a@inline() { a(); a();\n }\n"
		"main@global(64) { a();\n foo(); }\n";
	const char *syscalls =
		"@syscall() { w(1); w(1);\n }\n"
		"w@syscall(4);\n"
		"main@global(64) { w(1);\n foo(); }\n";
	for (size_t i = 0; i < RZ_ARRAY_SIZE(emitters); i++) {
		char *text = compile(egg, emitters[i].arch, emitters[i].bits, include);
		mu_assert_notnull(text, "assembly");
		mu_assert_eq(count(text, "main:"), 1, "nested includes are aborted");
		free(text);
		text = compile(egg, emitters[i].arch, emitters[i].bits, inlines);
		mu_assert_notnull(text, "assembly");
		mu_assert_true(count(text, "# inline\n") < 100, "inline is aborted");
		mu_assert_notnull(strstr(text, "foo"), "the program goes on");
		free(text);
		text = compile(egg, emitters[i].arch, emitters[i].bits, syscalls);
		mu_assert_notnull(text, "assembly");
		mu_assert_true(count(text, "# syscall\n") < 100, "syscall is aborted");
		mu_assert_notnull(strstr(text, "foo"), "the program goes on");
		free(text);
		// the body replaces itself
		text = compile(egg, emitters[i].arch, emitters[i].bits,
			"@syscall() {\n@syscall(\n }\n"
			"w@syscall(4);\n"
			"main@global(64) {\n w(1) }\n;\n");
		mu_assert_notnull(text, "assembly");
		free(text);
	}
	free(include);
	free(dir);
	rz_file_rm(file);
	free(file);
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_lang_damaged_expressions(void) {
	RzEgg *egg = rz_egg_new();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(emitters); i++) {
		char *text = compile(egg, emitters[i].arch, emitters[i].bits,
			"main@global(64,64) {\n"
			" .var0 = ;\n"
			" foo(\"a\\x\");\n"
			" foo(\"a\\x4\");\n"
			" foo(.var2147483647);\n"
			"}\n");
		mu_assert_notnull(text, "assembly");
		free(text);
		// a loop which ends after the function is not supported
		text = compile(egg, emitters[i].arch, emitters[i].bits,
			"main@global(64) {\n while(1) }\n;\n");
		mu_assert_notnull(text, "assembly");
		mu_assert_null(strstr(text, "__begin"), "no jump to an unknown label");
		free(text);
	}
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_emit_missing_registers(void) {
	RzEgg *egg = rz_egg_new();
	// more arguments than registers
	char *text = compile(egg, "arm", 32,
		"w@syscall(4);\nmain@global(64,64) { w(1,2,3,4,5,6); }\n");
	mu_assert_notnull(text, "assembly");
	mu_assert_eq(count(text, "  ldr r4, [sp, "), 1, "last register");
	mu_assert_eq(count(text, "  ldr r0, [sp, 0]\n"), 1, "first register");
	mu_assert_eq(count(text, "  ldr r"), 5, "all registers");
	free(text);
	text = compile(egg, "arm", 32, "main@global(64) { foo(.reg-1); }\n");
	mu_assert_notnull(strstr(text, "  mov r0, r0\n"), "negative register");
	free(text);
	text = compile(egg, "trace", 64, "main@global(64) { foo(.reg-1); }\n");
	mu_assert_notnull(strstr(text, "=a0\n"), "negative register");
	free(text);

	// variables without an operand
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "linux"), "setup");
	char buf[32];
	memset(buf, 'A', sizeof(buf));
	char *operand = rz_egg_lang_mkvar(egg, buf, ".rarg0", 0);
	mu_assert_streq_free(operand, "", "no register for arguments");
	memset(buf, 'A', sizeof(buf));
	operand = rz_egg_lang_mkvar(egg, buf, ".arg", 0);
	mu_assert_streq_free(operand, "", "no syscall");
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_lang_free_forgotten_syscalls(void) {
	RzEgg *egg = rz_egg_new();
	char *text = compile(egg, "x86", 32, "w@syscall(4);\n");
	free(text);
	mu_assert_eq(egg->lang.nsyscalls, 1, "syscall is defined");
	egg->lang.nsyscalls = 0;
	rz_egg_lang_free(egg);
	mu_assert_null(egg->lang.syscalls[0].name, "syscall is released");
	rz_egg_free(egg);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_egg_printf_large);
	mu_run_test(test_egg_lang_mathop_and_cleanup);
	mu_run_test(test_egg_emit_trace_and_arm);
	mu_run_test(test_egg_lang_context_limit);
	mu_run_test(test_egg_lang_long_elements);
	mu_run_test(test_egg_lang_recursion);
	mu_run_test(test_egg_lang_damaged_expressions);
	mu_run_test(test_egg_emit_missing_registers);
	mu_run_test(test_egg_lang_free_forgotten_syscalls);
	return tests_passed != tests_run;
}

mu_main(all_tests)
