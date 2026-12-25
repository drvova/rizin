// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_syscall.h>
#include <rz_util.h>
#include "minunit.h"

static RzAsm *asm_x86_new(void) {
	RzAsm *a = rz_asm_new();
	rz_asm_use(a, "x86");
	rz_asm_set_bits(a, 32);
	return a;
}

/**
 * \brief Assemble \p code for x86 with these system calls: write is 4, writev is 146.
 * \return The bytes in hexadecimal, or NULL on failure.
 */
static char *assemble(const char *code, bool use_spp) {
	RzAsm *a = asm_x86_new();
	RzSyscall *syscall = rz_syscall_new();
	sdb_set(syscall->db, "_", "0x80");
	sdb_set(syscall->db, "write", "0x80,4,3,ipi");
	sdb_set(syscall->db, "writev", "0x80,146,3,ipi");
	rz_asm_set_syscall(a, syscall);
	RzAsmCode *acode = rz_asm_rasm_assemble(a, code, use_spp);
	char *hex = acode ? rz_asm_code_get_hex(acode) : NULL;
	rz_asm_code_free(acode);
	rz_asm_free(a);
	return hex;
}

#define mu_assert_assembled(code, expected, message) \
	do { \
		char *hex_ = assemble(code, false); \
		mu_assert_streq_free(hex_, expected, message); \
	} while (0)

bool test_rz_asm_directive_byte(void) {
	mu_assert_assembled(".byte 1,2,3", "010203", "all values");
	mu_assert_assembled("nop;.byte 0x10, 0x20 ;nop", "90102090", "values with spaces");
	mu_assert_assembled("a:;.int8 1,2;nop", "010290", "values after a label");
	mu_end;
}

bool test_rz_asm_directive_int(void) {
	mu_assert_assembled(".int16 0x1122", "2211", "2 bytes");
	mu_assert_assembled(".int32 0x11223344", "44332211", "4 bytes");
	mu_assert_assembled("nop;.int64 0x1122334455667788;nop", "90887766554433221190", "8 bytes");
	mu_assert_assembled(".big_endian;.short 0x1122", "2211", "x86 has no big endian");
	mu_end;
}

bool test_rz_asm_directive_string(void) {
	mu_assert_assembled(".ascii \"ab\"", "6162", "ascii");
	mu_assert_assembled(".asciz \"ab\"", "616200", "asciz");
	mu_assert_assembled(".string \"ab\"", "616200", "string");
	mu_assert_assembled(".ascii \"a\\x00b\"", "610062", "a zero byte in the string");
	mu_assert_assembled(".ascii \"\\\\x41\"", "5c783431", "an escaped backslash is evaluated once");
	mu_assert_assembled(".asciz \"\"", "00", "empty asciz");
	// The argument is missing, nothing after the end of the line is read.
	mu_assert_assembled("nop;.ascii", "90", "ascii without argument");
	mu_assert_assembled("nop;.asciz", "90", "asciz without argument");
	mu_assert_assembled("nop;.align", "90", "align without argument");

	// The zero byte is behind the bytes which were allocated before.
	RzStrBuf *code = rz_strbuf_new(".string \"");
	RzStrBuf *expected = rz_strbuf_new("");
	for (size_t i = 0; i < 98; i++) {
		rz_strbuf_append(code, "b");
		rz_strbuf_append(expected, "62");
	}
	rz_strbuf_append(code, "\"");
	rz_strbuf_append(expected, "00");
	mu_assert_assembled(rz_strbuf_get(code), rz_strbuf_get(expected), "long string");
	rz_strbuf_free(code);
	rz_strbuf_free(expected);
	mu_end;
}

bool test_rz_asm_directive_ignored(void) {
	mu_assert_assembled("nop;.section .text;nop", "9090", "section has no bytes");
	mu_assert_assembled("nop;.size a,b;nop", "9090", "size has no bytes");
	mu_assert_assembled("a:\t.section;nop", "90", "directive after a label and a tab");
	mu_end;
}

bool test_rz_asm_directive_incbin(void) {
	char *path = NULL;
	int fd = rz_file_mkstemp("asm_incbin", &path);
	mu_assert_neq(fd, -1, "temporary file");
	close(fd);
	const ut8 data[] = { 0x41, 0x00, 0x42, 0x43, 0xff };
	mu_assert_true(rz_file_dump(path, data, sizeof(data), false), "write file");
	const struct {
		const char *arg;
		const char *expected;
	} cases[] = {
		{ "", "9041004243ff90" },
		{ " 2", "904243ff90" },
		{ " 2 1", "904290" },
		{ ",1,3", "9000424390" },
		{ " 1 5", "9090" },
		{ " 9", "9090" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char *code = rz_str_newf("nop;.incbin %s%s;nop", path, cases[i].arg);

		mu_assert_assembled(code, cases[i].expected, "bytes of the file");
		free(code);
	}
	rz_file_rm(path);
	free(path);
	mu_end;
}

bool test_rz_asm_lines(void) {
	mu_assert_assembled("/* a\nb\n*/\nnop\nnop", "9090", "comment of several lines");
	mu_assert_assembled("nop;/* a;b */;nop", "9090", "comment between instructions");
	mu_assert_assembled("nop;/* a */;nop", "9090", "no hole for a comment");
	mu_assert_assembled("nop\nnop;nop", "909090", "new line before a semicolon");
	mu_assert_assembled("nop # a\nnop;nop", "909090", "comment ends with its line");
	mu_end;
}

bool test_rz_asm_syscall(void) {
	mu_assert_assembled("mov eax, $sys.write\nnop", "b80400000090", "name before a new line");
	mu_assert_assembled("mov eax, $sys.write", "b804000000", "name at the end");
	mu_assert_assembled("mov eax, $sys.write;mov eax, $sys.writev;nop", "b804000000b89200000090", "one name starts with the other");
	mu_assert_assembled("nop;push $sys.write\n", "906a04", "code becomes shorter");
	mu_assert_null(assemble("mov ebx, $sys.nosuch\n", false), "unknown name");
	mu_end;
}

bool test_rz_asm_spp_directive_at_end(void) {
	char *hex = assemble("nop\n.if 0\nnop\n.endif", true);
	mu_assert_notnull(hex, "directive in the last line without a new line");
	free(hex);
	mu_end;
}

bool test_rz_asm_spp_unterminated_tag(void) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	for (int i = 0; i < 1000; i++) {
		rz_strbuf_append(&sb, "<{ text of a tag without its end\n");
	}
	free(assemble(rz_strbuf_get(&sb), true));
	rz_strbuf_fini(&sb);
	mu_end;
}

bool test_rz_asm_unusual_bits(void) {
	// 1604 has the bit of a supported size
	RzAsm *a = asm_x86_new();
	rz_asm_set_bits(a, 1604);
	RzAsmOp op = { 0 };
	rz_asm_disassemble(a, &op, (const ut8 *)"\x50\x90\x90\x90", 4);
	mu_assert_streq(rz_asm_op_get_asm(&op), "invalid", "no instruction");
	rz_asm_op_fini(&op);
	rz_asm_free(a);
	mu_end;
}

bool test_rz_asm_massemble_source(void) {
	RzAsm *a = asm_x86_new();
	RzAsmCode *acode = rz_asm_massemble(a, "mov eax, 33;nop");
	mu_assert_notnull(acode, "code");
	mu_assert_streq(acode->assembly, "mov eax, 33;nop", "complete source");
	rz_asm_code_free(acode);
	// There are no system calls to set up.
	acode = rz_asm_massemble(a, ".os linux;nop");
	mu_assert_notnull(acode, "code");
	mu_assert_eq(acode->len, 1, "length");
	rz_asm_code_free(acode);
	rz_asm_free(a);
	mu_end;
}

bool test_rz_asm_massemble_without_plugin(void) {
	RzAsm *a = rz_asm_new();
	mu_assert_null(rz_asm_massemble(a, "nop"), "no plugin which assembles");
	RzAsmCode *acode = rz_asm_massemble(a, ".byte 1,2");
	mu_assert_notnull(acode, "a directive needs no plugin");
	mu_assert_memeq(acode->bytes, (const ut8 *)"\x01\x02", 2, "bytes");
	rz_asm_code_free(acode);
	rz_asm_free(a);
	mu_end;
}

bool test_rz_asm_from_string(void) {
	RzAsm *a = asm_x86_new();
	int len = 0;
	ut8 *bytes = rz_asm_from_string(a, 0, "nop;nop", &len);
	mu_assert_eq(len, 2, "length");
	mu_assert_memeq(bytes, (const ut8 *)"\x90\x90", 2, "bytes belong to the caller");
	free(bytes);
	rz_asm_free(a);
	mu_end;
}

bool test_rz_asm_disassemble_invalid_short(void) {
	RzAsm *a = asm_x86_new();
	rz_asm_set_invalid_as_hex_flag(a, true);
	ut8 *buf = malloc(1);
	buf[0] = 0x0f;
	RzAsmOp op;
	rz_asm_disassemble(a, &op, buf, 1);
	mu_assert_streq(rz_asm_op_get_asm(&op), ".dword 0x0000000f", "32 bits");
	rz_asm_op_fini(&op);
	rz_asm_set_bits(a, 16);
	rz_asm_disassemble(a, &op, buf, 1);
	mu_assert_streq(rz_asm_op_get_asm(&op), ".word 0x000f", "16 bits");
	rz_asm_op_fini(&op);
	free(buf);
	rz_asm_free(a);
	mu_end;
}

bool test_rz_asm_mdisassemble_truncated(void) {
	RzAsm *a = rz_asm_new();
	rz_asm_use(a, "mips");
	rz_asm_set_bits(a, 32);
	const ut8 buf[] = { 0x00, 0x00, 0x00, 0x00, 0x3f };
	RzAsmCode *code = rz_asm_mdisassemble(a, buf, sizeof(buf));
	mu_assert_notnull(code, "code");
	mu_assert_eq(code->len, 5, "length of the bytes");
	char *hex = rz_asm_code_get_hex(code);
	mu_assert_streq_free(hex, "000000003f", "bytes");
	rz_asm_code_free(code);
	rz_asm_free(a);
	mu_end;
}

// Without the fixes, these leak memory.
bool test_rz_asm_ownership(void) {
	RzAsm *a = asm_x86_new();
	rz_asm_set_platforms(a, "platform");
	mu_assert_true(rz_asm_sub_names_input(a, "x86.pseudo"), "input filter");
	mu_assert_true(rz_asm_sub_names_output(a, "x86.pseudo"), "output filter");
	char *name = rz_asm_mnemonics(a, 5, false);
	if (name) {
		mu_assert_eq(rz_asm_mnemonics_byname(a, name), 5, "index of a mnemonic");
		free(name);
	}
	rz_asm_free(a);

	RzAsmOp *op = rz_asm_op_new();
	op->buf_inc = rz_buf_new_with_bytes((const ut8 *)"abc", 3);
	rz_asm_op_fini(op);
	mu_assert_null(op->buf_inc, "released");
	rz_asm_op_free(op);
	mu_end;
}

// The list is available before anything was disassembled, and names can be
// converted in both directions.
bool test_rz_asm_mnemonics(void) {
	static const char *with_mnemonics[] = {
		"arm", "bpf", "cbpf", "m680x", "m68k", "mips", "ppc", "riscv", "sparc", "sysz", "x86", "xcore"
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(with_mnemonics); i++) {
		const char *arch = with_mnemonics[i];
		RzAsm *a = rz_asm_new();
		if (!rz_asm_use(a, arch)) {
			rz_asm_free(a);
			continue;
		}
		char *all = rz_asm_mnemonics(a, -1, false);
		mu_assert_true(all && strchr(all, '\n'), arch);
		char *end = strchr(all, '\n');
		*end = '\0';
		mu_assert_streq_free(rz_asm_mnemonics(a, 1, false), all, arch);
		mu_assert_eq(rz_asm_mnemonics_byname(a, all), 1, arch);
		free(all);
		char *json = rz_asm_mnemonics(a, -1, true);
		mu_assert_true(json && rz_str_startswith(json, "[\"") && rz_str_endswith(json, "\"]\n"), arch);
		free(json);
		rz_asm_free(a);
	}
	mu_end;
}

// The bytes can be the ones which op has already.
bool test_rz_asm_op_set_buf_shorten(void) {
	ut8 bytes[40];
	memset(bytes, 0x5a, sizeof(bytes));
	RzAsmOp *op = rz_asm_op_new();
	rz_asm_op_set_buf(op, bytes, sizeof(bytes));
	rz_asm_op_set_buf(op, rz_asm_op_get_buf(op), 20);
	char *hex = rz_asm_op_get_hex(op);
	mu_assert_streq_free(hex, "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", "first bytes");
	rz_asm_op_free(op);
	mu_end;
}

static int plugin_users = 0;

static bool plugin_init(void **user) {
	plugin_users++;
	*user = &plugin_users;
	return true;
}

static bool plugin_init_fail(void **user) {
	return false;
}

static bool plugin_fini(void *user) {
	if (user != &plugin_users) {
		return false;
	}
	plugin_users--;
	return true;
}

bool test_rz_asm_use_same_arch(void) {
	RzAsmPlugin first = { .name = "first", .arch = "test", .bits = 32, .init = plugin_init, .fini = plugin_fini };
	RzAsmPlugin second = { .name = "second", .arch = "test", .bits = 32, .init = plugin_init, .fini = plugin_fini };
	RzAsmPlugin failing = { .name = "failing", .arch = "other", .bits = 32, .init = plugin_init_fail };
	RzAsm *a = rz_asm_new();
	rz_asm_plugin_add(a, &first);
	rz_asm_plugin_add(a, &second);
	rz_asm_plugin_add(a, &failing);
	plugin_users = 0;
	mu_assert_true(rz_asm_use(a, "first"), "first plugin");
	mu_assert_eq(plugin_users, 1, "first plugin is used");
	mu_assert_true(rz_asm_use(a, "second"), "second plugin");
	mu_assert_eq(plugin_users, 1, "first plugin is released");
	mu_assert_false(rz_asm_use(a, "failing"), "plugin which fails");
	mu_assert_eq(plugin_users, 0, "second plugin is released");
	mu_assert_null(rz_asm_plugin_current(a), "a released plugin is not used");
	rz_asm_free(a);
	mu_assert_eq(plugin_users, 0, "no plugin is released twice");
	mu_end;
}

// `call_pal bpt` in the byte order of the code
bool test_rz_asm_software_breakpoint_alpha(void) {
	RzAsm *a = rz_asm_new();
	if (!rz_asm_use(a, "alpha")) {
		// built without this architecture
		rz_asm_free(a);
		mu_end;
	}
	static const char *expected[] = { "80000000", "00000080" };
	for (size_t big_endian = 0; big_endian < RZ_ARRAY_SIZE(expected); big_endian++) {
		rz_asm_set_big_endian(a, big_endian);
		RzAsmOp original = { 0 }, breakpoint;
		mu_assert_true(rz_asm_software_breakpoint(a, 0, &original, &breakpoint), "breakpoint");
		char *hex = rz_asm_op_get_hex(&breakpoint);
		mu_assert_streq_free(hex, expected[big_endian], "bytes");
		rz_asm_op_fini(&breakpoint);
	}
	rz_asm_free(a);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_asm_directive_byte);
	mu_run_test(test_rz_asm_directive_int);
	mu_run_test(test_rz_asm_directive_string);
	mu_run_test(test_rz_asm_directive_ignored);
	mu_run_test(test_rz_asm_directive_incbin);
	mu_run_test(test_rz_asm_lines);
	mu_run_test(test_rz_asm_syscall);
	mu_run_test(test_rz_asm_spp_directive_at_end);
	mu_run_test(test_rz_asm_spp_unterminated_tag);
	mu_run_test(test_rz_asm_unusual_bits);
	mu_run_test(test_rz_asm_massemble_source);
	mu_run_test(test_rz_asm_massemble_without_plugin);
	mu_run_test(test_rz_asm_from_string);
	mu_run_test(test_rz_asm_disassemble_invalid_short);
	mu_run_test(test_rz_asm_mdisassemble_truncated);
	mu_run_test(test_rz_asm_ownership);
	mu_run_test(test_rz_asm_mnemonics);
	mu_run_test(test_rz_asm_op_set_buf_shorten);
	mu_run_test(test_rz_asm_use_same_arch);
	mu_run_test(test_rz_asm_software_breakpoint_alpha);
	return tests_passed != tests_run;
}

mu_main(all_tests)
