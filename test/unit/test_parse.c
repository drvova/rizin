// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_parse.h>
#include <rz_util.h>
#include <limits.h>
#include "minunit.h"

// Mimic rz_print_colorize_asm_str(): wrap a single token in its own truecolor
// SGR escape, exactly as the disassembler does before the operand is handed to
// rz_parse_filter(). A demangled C++ symbol tokenizes into dozens of such
// tokens, so the colorized operand balloons well past the fixed operand buffer.
static void append_colored_token(RzStrBuf *sb, const char *tok) {
	rz_strbuf_appendf(sb, "\x1b[38;2;204;204;204m%s\x1b[0m", tok);
}

// Return true if `s` (scanned up to `max` bytes, stopping at NUL) contains a CSI
// escape "\x1b[" whose parameter/intermediate bytes are not followed by a final
// byte (0x40-0x7e), i.e. a truncated/garbled escape. Emitting such a fragment is
// what made the terminal answer with a Device-Attributes reply in issue #3831.
static bool has_unterminated_csi(const char *s, size_t max) {
	for (size_t i = 0; i < max && s[i]; i++) {
		if ((unsigned char)s[i] != 0x1b) {
			continue;
		}
		if (i + 1 >= max || s[i + 1] != '[') {
			return true; // lone/unknown ESC
		}
		size_t j = i + 2;
		// CSI parameter (0x30-0x3f) and intermediate (0x20-0x2f) bytes
		while (j < max && s[j] && (unsigned char)s[j] >= 0x20 && (unsigned char)s[j] <= 0x3f) {
			j++;
		}
		if (j >= max || !s[j] || !((unsigned char)s[j] >= 0x40 && (unsigned char)s[j] <= 0x7e)) {
			return true; // no final byte before end -> truncated escape
		}
		i = j;
	}
	return false;
}

// Regression for https://github.com/rizinorg/rizin/issues/3831
// A colored operand longer than the destination buffer must be truncated
// without splitting an ANSI escape and must stay NUL-terminated inside the
// buffer. The plain strncpy() used before neither terminated the buffer (so the
// operand bled into the adjacent strsub[] buffer) nor respected escape
// boundaries (so the cut could land inside "\x1b[38;2;.." and, followed by the
// bled bytes, form a stray "\x1b[..c" Device-Attributes query).
bool test_rz_parse_filter_ansi_truncation_no_partial_escape(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	// No analysis/flags are bound in this isolated test; keep the substitution
	// branches from consulting them so only the final copy path is exercised.
	p->minval = INT_MAX;

	const int len = 1024; // == sizeof(ds->str) in librz/core/disasm.c
	// 1020 filler bytes followed by a fresh color escape, so that the cut at
	// len-1 deterministically lands inside the "\x1b[38;2;.." parameters.
	RzStrBuf *sb = rz_strbuf_new("");
	for (int i = 0; i < 1020; i++) {
		rz_strbuf_append(sb, "A");
	}
	rz_strbuf_append(sb, "\x1b[38;2;204;204;204mTAIL\x1b[0m");
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) > (size_t)len, "precondition: colored operand overflows the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len); // no stale NUL, so a missing terminator is detectable

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_notnull(memchr(str, 0, len), "filtered string must be NUL-terminated within the buffer");
	mu_assert_false(has_unterminated_csi(str, len), "filtered string must not contain a partial ANSI escape");
	mu_assert_true(strlen(str) <= (size_t)(len - 1), "length stays within the buffer");
	mu_assert_memeq((const ut8 *)str, (const ut8 *)data, strlen(str), "result is a verbatim prefix of the input (no bleed)");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// Same regression, driven by a realistic colorized libc++ demangled operand
// (the kind `pdf` produces with bin.demangle=true and truecolor).
bool test_rz_parse_filter_ansi_truncation_realistic_symbol(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	p->minval = INT_MAX;

	const int len = 1024;
	static const char *toks[] = {
		"call", "  ", "std", "::", "__1", "::", "vector", "<", "std", "::",
		"__1", "::", "basic_string", "<", "char", ",", " ", "std", "::", "__1",
		"::", "char_traits", "<", "char", ">", ">", ">", "::", "method", "(",
		"std", "::", "__1", "::", "allocator", "<", "char", ">", ")"
	};
	RzStrBuf *sb = rz_strbuf_new("");
	while (rz_strbuf_length(sb) <= (size_t)(len + 64)) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(toks); i++) {
			append_colored_token(sb, toks[i]);
		}
	}
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) > (size_t)len, "precondition: colored operand overflows the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_notnull(memchr(str, 0, len), "filtered string must be NUL-terminated within the buffer");
	mu_assert_false(has_unterminated_csi(str, len), "filtered string must not contain a partial ANSI escape");
	mu_assert_memeq((const ut8 *)str, (const ut8 *)data, strlen(str), "result is a verbatim prefix of the input (no bleed)");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// A colored operand that fits within the buffer must be copied through
// unchanged (and NUL-terminated): the fix must not alter the common case.
bool test_rz_parse_filter_ansi_short_passthrough(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	p->minval = INT_MAX;

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "call");
	append_colored_token(sb, "  ");
	append_colored_token(sb, "sym.imp.puts");
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) < (size_t)len, "precondition: colored operand fits in the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_streq(str, data, "short colored operand must be copied unchanged");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// Shared setup for the substitution tests: a parser bound to a real (x86)
// analysis and a flag space holding one flag at 0x8000 whose name contains a
// dot (so filter()'s isvalidflag() accepts it).
typedef struct {
	RzAnalysis *analysis;
	RzFlag *flags;
	RzParse *p;
} FilterSubstCtx;

static bool filter_subst_ctx_init(FilterSubstCtx *ctx) {
	ctx->analysis = rz_analysis_new(NULL);
	ctx->flags = rz_flag_new();
	ctx->p = rz_parse_new();
	if (!ctx->analysis || !ctx->flags || !ctx->p) {
		return false;
	}
	rz_analysis_use(ctx->analysis, "x86");
	rz_analysis_set_bits(ctx->analysis, 64);
	rz_analysis_bind(ctx->analysis, &ctx->p->analb);
	ctx->p->flag_get = rz_flag_get_i;
	ctx->p->minval = 0x100;
	rz_parse_use(ctx->p, "x86.pseudo");
	mu_assert_notnull(rz_flag_set(ctx->flags, "loc.sub_8000", 0x8000, 1),
		"set flag at 0x8000");
	return true;
}

static void filter_subst_ctx_fini(FilterSubstCtx *ctx) {
	rz_parse_free(ctx->p);
	rz_flag_free(ctx->flags);
	rz_analysis_free(ctx->analysis);
}

// A genuine standalone number in a colored operand must still be substituted
// with the flag at that address (positive control: the identifier-exclusion
// rule must not disable ansi-mode number matching altogether).
bool test_rz_parse_filter_ansi_number_substituted(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "mov");
	append_colored_token(sb, " ");
	append_colored_token(sb, "eax");
	append_colored_token(sb, ", ");
	append_colored_token(sb, "0x8000");
	char *data = rz_strbuf_drain(sb);

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_notnull(strstr(str, "loc.sub_8000"),
		"standalone colored number 0x8000 must be substituted with the flag name");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// The default stack-variable naming scheme produces identifiers like
// "var_78h" or "arg_10h" whose hex-offset tail ("78h") is NOT a numeric
// literal. When the disassembler colorizes such an operand, each of "var",
// "_" and "78h" becomes its own SGR-wrapped segment, so "78h" directly
// follows an escape sequence. Picking it up as a number would both evaluate a
// name fragment (potentially substituting a flag in the middle of the
// identifier) and trigger RzNum's deprecated trailing-'h' suffix warning on
// every colored disassembly line. The hex tail must stay untouched.
bool test_rz_parse_filter_ansi_varname_hex_tail_not_number(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "lea");
	append_colored_token(sb, "   ");
	append_colored_token(sb, "rax");
	append_colored_token(sb, ", ");
	append_colored_token(sb, "qword");
	append_colored_token(sb, " [");
	append_colored_token(sb, "var");
	append_colored_token(sb, "_");
	append_colored_token(sb, "8000h");
	append_colored_token(sb, "]");
	char *data = rz_strbuf_drain(sb);

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_streq(str, data,
		"hex-offset tail of a colored stack var name must not be treated as a number");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// Same as above, but for the uncolorized operand: the plain-text regex has
// always excluded numbers preceded by '\w' (see issue #4238), so the var name
// must pass through untouched here as well.
bool test_rz_parse_filter_plain_varname_hex_tail_not_number(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	char *data = rz_str_dup("lea   rax, qword [var_8000h]");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_streq(str, data,
		"hex-offset tail of a plain stack var name must not be treated as a number");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_maxflagnamelen_lea_no_oob(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const char *long_name = "sym.very_long_namespace::inner::leaf";
	mu_assert_notnull(rz_flag_set(ctx.flags, long_name, 0x9000, 1),
		"set long flag at 0x9000");
	ctx.p->subrel = true;
	ctx.p->subrel_addr = 0x9000;
	ctx.p->maxflagnamelen = 16;

	char *data = rz_str_dup("lea rax, qword [0x9000]");
	const int len = 40;
	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);
	mu_assert_streq(str, "lea rax, qword (cxx)::leaf",
		"shortened lea flag strips brackets using actual shortened length");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_lea_truncated_output_no_oob(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const char *long_name = "sym.very_long_namespace_symbol_without_delimiters";
	mu_assert_notnull(rz_flag_set(ctx.flags, long_name, 0x9000, 1),
		"set long flag at 0x9000");
	ctx.p->subrel = true;
	ctx.p->subrel_addr = 0x9000;

	char *data = rz_str_dup("lea rax, qword [0x9000]");
	const int len = 24;
	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);
	mu_assert_eq(strlen(str), (size_t)(len - 1),
		"truncated lea output stays bounded within buffer");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

static bool filter_is(FilterSubstCtx *ctx, RzFlag *flags, RzAnalysisHint *hint, ut64 addr, const char *operand, const char *expected) {
	// An exact allocation, so that writing past its end is found.
	char *data = rz_str_dup(operand);
	char str[256] = "";
	rz_parse_filter(ctx->p, addr, flags, hint, data, str, sizeof(str), false);
	free(data);
	mu_assert_streq(str, expected, operand);
	return true;
}

// The operand is replaced by a longer one, whose capacity is not known.
bool test_rz_parse_filter_registers(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	ctx.p->subreg = true;
	mu_assert_true(filter_is(&ctx, NULL, NULL, 0, "mov rdi, rsi", "mov A0, A1"), "x86");
	// The register R0 has the role R0, and A has the role A0.
	rz_analysis_use(ctx.analysis, "bpf");
	mu_assert_true(filter_is(&ctx, NULL, NULL, 0, "mov R0, 1", "mov R0, 1"), "role with the name of its register");
	rz_analysis_use(ctx.analysis, "cbpf");
	mu_assert_true(filter_is(&ctx, NULL, NULL, 0, "tax A", "tax R00"), "role which contains its register");
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_relative(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	ctx.p->subtail = true;
	ctx.p->minval = 0;
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 5, "jmp 5", "jmp $$"), "replacement is longer");
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0x100000005, "cmp 0x100000001, eax", "cmp ..1, eax"), "replacement is shorter");
	// The rest of the operand is searched, not the remains of the longer one.
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0x100000005, "cmp 0x100000001,1,0x8000", "cmp ..1,..1,loc.sub_8000"), "number after a replacement");
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_brackets(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	ctx.p->subrel_addr = 0x8000;
	rz_parse_use(ctx.p, "arm.pseudo");
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "ldr r0, [0x8000]", "ldr r0, loc.sub_8000"), "ldr");
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "0x8000]", "loc.sub_8000"), "no bracket before the number");
	rz_parse_use(ctx.p, "x86.pseudo");
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "lea rax, [0x8000]", "lea rax, loc.sub_8000"), "lea");
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "lea x\x1b, [0x8000]", "lea x\x1b, loc.sub_8000"), "escape character before the bracket");
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_labels_and_spaces(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	ctx.p->label_get = rz_analysis_function_get_label_at;
	RzAnalysisFunction *fcn = rz_analysis_create_function(ctx.analysis, "fcn.x", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *block = rz_analysis_create_block(ctx.analysis, 0x1000, 0x20);
	rz_analysis_function_add_block(fcn, block);
	rz_analysis_block_unref(block);
	rz_analysis_function_set_label(fcn, "lab", 0x1010);
	mu_assert_true(filter_is(&ctx, NULL, NULL, 0, "call 0x1000", "call fcn.x"), "function without flags");

	RzSpace *space = rz_flag_space_set(ctx.flags, "ports");
	mu_assert_notnull(rz_flag_set(ctx.flags, "port.a", 0x2000, 1), "flag in a space");
	ctx.p->flagspace = space;
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "jmp 0x1010", "jmp 0x1010"), "label is not in the space");
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "jmp 0x2000", "jmp port.a"), "flag in the space");
	ctx.p->notin_flagspace = space;
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "jmp 0x1010", "jmp .lab"), "label is not in the excluded space");
	mu_assert_true(filter_is(&ctx, ctx.flags, NULL, 0, "jmp 0x2000", "jmp 0x2000"), "flag in the excluded space");
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_hint_without_analysis(void) {
	RzParse *p = rz_parse_new();
	p->minval = INT_MAX;
	RzAnalysisHint hint = { .immbase = 10 };
	char data[] = "mov eax, 0x10";
	char str[32];
	rz_parse_filter(p, 0, NULL, &hint, data, str, sizeof(str), false);
	mu_assert_streq(str, "mov eax, 16", "decimal");
	char *dup = rz_parse_filter_dup(p, 0, "mov eax, 0x10");
	mu_assert_streq_free(dup, "mov eax, 0x10", "operand is returned without a plugin which filters");
	rz_parse_free(p);
	mu_end;
}

static bool upper_assemble(RzParse *p, char *data, char *str) {
	strcpy(data, str);
	rz_str_case(data, true);
	return true;
}

bool test_rz_parse_assemble(void) {
	RzParsePlugin plugin = { .name = "upper", .assemble = upper_assemble };
	RzParse *p = rz_parse_new();
	rz_parse_plugin_add(p, &plugin);
	mu_assert_true(rz_parse_use(p, "upper"), "use plugin");
	char data[64] = "";
	char str[] = "ab;c;def;g";
	mu_assert_true(rz_parse_assemble(p, data, str), "assemble");
	mu_assert_streq(data, "AB\nC\nDEF\nG", "all parts");
	rz_parse_free(p);
	mu_end;
}

static bool check_chip8(RzParse *p, const char *text, const char *expect) {
	char *r = rz_parse_pseudocode(p, text);
	mu_assert_streq_free(r, expect, text);
	return true;
}

bool test_rz_parse_chip8_pseudo(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	mu_assert_true(rz_parse_use(p, "chip8.pseudo"), "use chip8.pseudo");
	mu_assert_true(check_chip8(p, "drw v3, v4, 0x8", "draw(v3, v4, 0x8)"), "drw");
	mu_assert_true(check_chip8(p, "jp 0x240", "goto 0x240"), "jp");
	// the address is relative to v0
	mu_assert_true(check_chip8(p, "jp v0, 0x200", "goto v0 + 0x200"), "jp v0");
	// more operands than any instruction has
	mu_assert_true(check_chip8(p, "add v0, v1, v2, v3, v4, v5, v6, v7", "add v0, v1, v2, v3, v4, v5, v6, v7"), "operands");
	// only separators
	mu_assert_true(check_chip8(p, " ", " "), "blank");
	char text[2048];
	memset(text, 'x', sizeof(text) - 1);
	text[sizeof(text) - 1] = '\0';
	mu_assert_true(check_chip8(p, text, text), "long text");
	// a long operand is not cut off
	char *jump = rz_str_newf("jp %s", text);
	char *expect = rz_str_newf("goto %s", text);
	mu_assert_true(check_chip8(p, jump, expect), "long operand");
	free(jump);
	free(expect);
	rz_parse_free(p);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_parse_filter_ansi_truncation_no_partial_escape);
	mu_run_test(test_rz_parse_filter_ansi_truncation_realistic_symbol);
	mu_run_test(test_rz_parse_filter_ansi_short_passthrough);
	mu_run_test(test_rz_parse_filter_ansi_number_substituted);
	mu_run_test(test_rz_parse_filter_ansi_varname_hex_tail_not_number);
	mu_run_test(test_rz_parse_filter_plain_varname_hex_tail_not_number);
	mu_run_test(test_rz_parse_filter_maxflagnamelen_lea_no_oob);
	mu_run_test(test_rz_parse_filter_lea_truncated_output_no_oob);
	mu_run_test(test_rz_parse_filter_registers);
	mu_run_test(test_rz_parse_filter_relative);
	mu_run_test(test_rz_parse_filter_brackets);
	mu_run_test(test_rz_parse_filter_labels_and_spaces);
	mu_run_test(test_rz_parse_filter_hint_without_analysis);
	mu_run_test(test_rz_parse_assemble);
	mu_run_test(test_rz_parse_chip8_pseudo);
	return tests_passed != tests_run;
}

mu_main(all_tests)
