// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_core.h>
#include <rz_egg.h>
#include "minunit.h"

static bool test_egg_shellcode_variants_and_leaks(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	// Linux x86-32 exec shellcode
	mu_assert_true(rz_egg_setup(egg, "x86", 32, 0, "linux"), "setup linux x86-32");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux x86-32 exec");
	mu_assert_true(rz_egg_assemble(egg), "assemble linux x86-32 exec");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), 24, "linux x86-32 exec size");

	// Linux x86-64 exec with suid (ignored on linux, must not leak) and custom cmd
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup linux x86-64");
	rz_egg_option_set(egg, "suid", "true");
	rz_egg_option_set(egg, "cmd", "/bin/id");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux x86-64 exec custom cmd");
	mu_assert_true(rz_egg_assemble(egg), "assemble linux x86-64 exec custom cmd");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), 27, "linux x86-64 exec size");
	ut8 neg_cmd[8] = { 0 };
	mu_assert_eq(rz_buf_read_at(rz_egg_get_bin(egg), 4, neg_cmd, sizeof(neg_cmd)), 8, "read negated cmd");
	const ut8 expected_neg_cmd[8] = { 0xd1, 0x9d, 0x96, 0x91, 0xd0, 0x96, 0x9b, 0xff };
	mu_assert_memeq(neg_cmd, expected_neg_cmd, sizeof(expected_neg_cmd), "negated /bin/id immediate has no trailing NUL");

	// Linux x86-64 exec with overly long cmd falls back cleanly
	rz_egg_reset(egg);
	rz_egg_option_set(egg, "suid", "false");
	rz_egg_option_set(egg, "cmd", "/usr/bin/too_long_cmd");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux x86-64 exec long cmd fallback");

	// Linux ARM 32 & Thumb 16
	rz_egg_reset(egg);
	rz_egg_option_set(egg, "cmd", "");
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "linux"), "setup linux arm-32");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux arm-32 exec");
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 16, 0, "linux"), "setup linux arm-16");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux arm-16 exec");

	// Darwin x86-64 with suid=true and custom cmd
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "darwin"), "setup darwin x86-64");
	rz_egg_option_set(egg, "suid", "true");
	rz_egg_option_set(egg, "cmd", "/bin/id");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "darwin x86-64 suid exec");

	// Unsupported OS and unsupported arch/bits must fail cleanly (return false)
	rz_egg_reset(egg);
	rz_egg_option_set(egg, "suid", "false");
	rz_egg_option_set(egg, "cmd", "");
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "freebsd"), "setup freebsd x86-64");
	mu_assert_false(rz_egg_shellcode(egg, "exec"), "freebsd exec unsupported");

	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "mips", 32, 0, "linux"), "setup linux mips-32");
	mu_assert_false(rz_egg_shellcode(egg, "exec"), "linux mips-32 exec unsupported");

	rz_egg_free(egg);
	mu_end;
}

static bool verify_x86_xor_decode_in_esil(int bits, const ut8 *raw_payload, size_t payload_len, const char *key_str) {
	const ut64 code_addr = 0x1000;
	const ut8 guard_byte = 0xaa;
	RzEgg *egg = rz_egg_new();
	if (!egg || !rz_egg_setup(egg, "x86", bits, 0, "linux")) {
		rz_egg_free(egg);
		return false;
	}
	bool ok = false;
	RzCore *core = NULL;
	if (!rz_egg_raw(egg, raw_payload, (int)payload_len) || !rz_egg_assemble(egg)) {
		goto beach;
	}
	rz_egg_option_set(egg, "key", key_str);
	if (!rz_egg_encode(egg, "xor")) {
		goto beach;
	}
	ut64 enc_sz = 0;
	const ut8 *enc = rz_buf_data(rz_egg_get_bin(egg), &enc_sz);
	size_t hdr_len = payload_len <= 0x7f ? 24 : 25;
	if (!enc || enc_sz != hdr_len + payload_len) {
		goto beach;
	}
	for (ut64 i = 0; i < enc_sz; i++) {
		if (enc[i] == 0x00) {
			goto beach;
		}
	}

	core = rz_core_new();
	if (!core || !rz_io_open_at(core->io, "malloc://0x8000", RZ_PERM_RWX, 0644, 0, NULL)) {
		goto beach;
	}
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", bits);
	if (!rz_io_write_at(core->io, code_addr, enc, (int)enc_sz) ||
		!rz_io_write_at(core->io, code_addr + enc_sz, &guard_byte, 1)) {
		goto beach;
	}
	rz_core_analysis_esil_reinit(core);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
	rz_core_seek(core, code_addr, true);
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	const char *pc_name = bits == 64 ? "rip" : "eip";
	rz_reg_setv(reg, pc_name, code_addr);
	ut64 target_pc = code_addr + hdr_len;
	size_t max_steps = 32 + payload_len * 8;
	bool reached = false;
	for (size_t step = 0; step < max_steps; step++) {
		if (rz_reg_getv(reg, pc_name) == target_pc) {
			reached = true;
			break;
		}
		rz_core_esil_step(core, UT64_MAX, NULL, NULL, false);
	}
	if (!reached) {
		goto beach;
	}
	ut8 *decoded = malloc(payload_len + 1);
	if (!decoded) {
		goto beach;
	}
	int nread = rz_io_nread_at(core->io, target_pc, decoded, (int)(payload_len + 1));
	ok = nread == (int)(payload_len + 1) && memcmp(decoded, raw_payload, payload_len) == 0 &&
		decoded[payload_len] == guard_byte;
	free(decoded);

beach:
	rz_core_free(core);
	rz_egg_free(egg);
	return ok;
}

static bool test_egg_xor_encoder_validation(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	const ut8 payload[] = { 0x90, 0xc3 };

	// Wrapped key > 0xff (0x122 -> 0x22) succeeds on x86
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup x86-64");
	mu_assert_true(rz_egg_raw(egg, payload, sizeof(payload)), "raw");
	mu_assert_true(rz_egg_assemble(egg), "assemble");
	rz_egg_option_set(egg, "key", "0x122");
	mu_assert_true(rz_egg_encode(egg, "xor"), "wrapped key 0x122 succeeds");
	ut64 sz = 0;
	const ut8 *enc = rz_buf_data(rz_egg_get_bin(egg), &sz);
	mu_assert_eq(sz, 26, "encoded length");
	mu_assert_eq(enc[sz - 2], 0x90 ^ 0x22, "first payload byte xored");
	mu_assert_eq(enc[sz - 1], 0xc3 ^ 0x22, "second payload byte xored");

	// Execute polyglot x86-32 and x86-64 XOR decoder stubs in ESIL for <= 127B and > 127B payloads
	const ut8 short_sc[] = { 0x31, 0xc0, 0x90, 0xc3 };
	mu_assert_true(verify_x86_xor_decode_in_esil(32, short_sc, sizeof(short_sc), "0x55"),
		"x86-32 xor stub decodes 4B payload without clobbering trailing byte");
	mu_assert_true(verify_x86_xor_decode_in_esil(64, short_sc, sizeof(short_sc), "0x55"),
		"x86-64 xor stub decodes 4B payload without clobbering trailing byte");

	ut8 long_sc[132];
	for (size_t i = 0; i < sizeof(long_sc) - 1; i++) {
		long_sc[i] = (ut8)(0x41 + (i % 26));
	}
	long_sc[sizeof(long_sc) - 1] = 0xc3;
	mu_assert_true(verify_x86_xor_decode_in_esil(32, long_sc, sizeof(long_sc), "0x33"),
		"x86-32 xor stub decodes >127B payload without imm8 sign-extension");
	mu_assert_true(verify_x86_xor_decode_in_esil(64, long_sc, sizeof(long_sc), "0x33"),
		"x86-64 xor stub decodes >127B payload without imm8 sign-extension");

	// Wrapped key == 0 (0x100 -> 0) fails cleanly
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_raw(egg, payload, sizeof(payload)), "raw");
	mu_assert_true(rz_egg_assemble(egg), "assemble");
	rz_egg_option_set(egg, "key", "0x100");
	mu_assert_false(rz_egg_encode(egg, "xor"), "key 0x100 wraps to 0 and fails");

	// Non-x86 arch must fail without wiping egg->bin (CLI error path covered in db/tools/rz_gg_plugins)
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "linux"), "setup arm-32");
	mu_assert_true(rz_egg_raw(egg, payload, sizeof(payload)), "raw arm");
	mu_assert_true(rz_egg_assemble(egg), "assemble arm");
	rz_egg_option_set(egg, "key", "0x22");
	mu_assert_false(rz_egg_encode(egg, "xor"), "xor on arm fails");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), sizeof(payload), "egg->bin preserved on failure");

	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_arm64_unsupported_os(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	// Darwin ARM 32-bit exec is unsupported (Linux/Darwin ARM64 exec covered in db/cmd/egg_plugins)
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "darwin"), "setup darwin arm32");
	mu_assert_false(rz_egg_shellcode(egg, "exec"), "darwin arm32 exec unsupported");

	rz_egg_free(egg);
	mu_end;
}

static char last_log[1024];

static void keep_log(const char *output, const char *funcname, const char *filename, ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	rz_str_ncpy(last_log, output, sizeof(last_log));
}

static bool test_egg_without_emitter(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	mu_assert_true(rz_egg_setup(egg, "x86", 32, 0, "linux"), "setup linux x86-32");
	// The emitter returns a new string
	rz_egg_syscall(egg, "exit");

	mu_assert_true(rz_egg_setup(egg, "mips", 32, 0, "linux"), "setup linux mips-32");
	mu_assert_null(egg->remit, "mips has no emitter");
	char *assemblers[] = { "x86", "x86.nz", NULL };
	mu_assert_true(rz_egg_assemble_asm(egg, assemblers), "nothing to assemble");
	rz_egg_syscall(egg, "exit");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), 0, "no machine code");
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_unknown_assembler(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	mu_assert_true(rz_egg_setup(egg, "x86", 32, 0, "linux"), "setup linux x86-32");
	rz_egg_load(egg, "nop\n", 'a');
	char *assemblers[] = { "x86", "unknown", NULL };
	mu_assert_false(rz_egg_assemble_asm(egg, assemblers), "the assembler does not exist");
	mu_assert_true(rz_egg_assemble(egg), "default assembler");
	mu_assert_false(rz_egg_assemble_asm(egg, assemblers), "the assembler does not exist, but another one is in use");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), 1, "one instruction");
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_padding(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	mu_assert_true(rz_egg_padding(egg, "A2n1T1s1"), "valid padding");
	const ut8 expected[] = { 0x00, 0x90, 0x41, 0x41, 0xcc };
	ut8 bin[sizeof(expected)] = { 0 };
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), sizeof(expected), "size of the padding");
	mu_assert_eq(rz_buf_read_at(rz_egg_get_bin(egg), 0, bin, sizeof(bin)), sizeof(bin), "read the padding");
	mu_assert_memeq(bin, expected, sizeof(expected), "padding");
	char *assembly = rz_egg_get_assembly(egg);
	mu_assert_streq_free(assembly, ".hex 00\n.hex 90\n.hex 4141\n.hex cc\n", "assembly of the padding");

	rz_log_add_callback(keep_log);
	const char *too_long[] = { "A0", "A-1", "A", "A1100000000", "A4294967297", "a99999999999999999999" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(too_long); i++) {
		mu_assert_false(rz_egg_padding(egg, too_long[i]), too_long[i]);
	}
	mu_assert_false(rz_egg_padding(egg, "x5A3"), "unknown kind of padding");
	mu_assert_notnull(strstr(last_log, "Invalid padding format (x)"), "the message has the unknown kind");
	rz_log_del_callback(keep_log);
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), sizeof(expected), "nothing was added");

	mu_assert_false(rz_egg_raw(egg, expected, -1), "negative length");
	mu_assert_false(rz_egg_raw(egg, expected, INT_MAX / 2 + 1), "too many digits for an int");
	rz_egg_free(egg);
	mu_end;
}

static ut64 broken_size(RzBuffer *b) {
	return 16;
}

static st64 broken_seek(RzBuffer *b, st64 addr, int whence) {
	return addr;
}

static st64 broken_write(RzBuffer *b, const ut8 *buf, ut64 len) {
	return -1;
}

static bool test_egg_patch(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	const ut8 bytes[] = { 1, 2, 3, 4 };
	rz_buf_append_bytes(rz_egg_get_bin(egg), bytes, sizeof(bytes));
	mu_assert_true(rz_egg_patch(egg, 1, (const ut8 *)"\xaa", 1), "patch");
	mu_assert_true(rz_egg_patch_num(egg, 2, 0x1234, 16), "patch a number");
	mu_assert_true(rz_egg_patch_num(egg, -1, 0x55, 8), "append a number");
	rz_egg_finalize(egg);
	const ut8 expected[] = { 0x01, 0xaa, 0x34, 0x12, 0x55 };
	ut8 bin[sizeof(expected)] = { 0 };
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), sizeof(expected), "size after the patches");
	mu_assert_eq(rz_buf_read_at(rz_egg_get_bin(egg), 0, bin, sizeof(bin)), sizeof(bin), "read the bytes");
	mu_assert_memeq(bin, expected, sizeof(expected), "patched bytes");

	// A buffer which can't be written, for example of an encoder
	const RzBufferMethods broken = { .get_size = broken_size, .seek = broken_seek, .write = broken_write };
	rz_buf_free(egg->bin);
	egg->bin = rz_buf_new_with_methods(&broken, NULL, RZ_BUFFER_CUSTOM);
	mu_assert_notnull(egg->bin, "broken buffer");
	last_log[0] = '\0';
	rz_log_add_callback(keep_log);
	rz_egg_finalize(egg);
	rz_log_del_callback(keep_log);
	mu_assert_notnull(strstr(last_log, "egg: error during patch\n"), "the failure is reported");
	rz_egg_free(egg);
	mu_end;
}

#if __UNIX__
// Keeps what it is given in its own directory
static const char *const fake_compiler =
	"#!/bin/sh\n"
	"dir=$(dirname \"$0\")\n"
	"action=link\n"
	"while [ $# -gt 0 ]; do\n"
	"	case \"$1\" in\n"
	"	-o) out=$2; shift ;;\n"
	"	-include) include=$2; shift ;;\n"
	"	-z) shift ;;\n"
	"	-S) action=compile ;;\n"
	"	-DEXTRA) : > \"$dir/extra\" ;;\n"
	"	-*) ;;\n"
	"	*) in=$1 ;;\n"
	"	esac\n"
	"	shift\n"
	"done\n"
	"if [ $action = compile ]; then\n"
	"	cat \"$in\" > \"$dir/source\" && cat \"$include\" > \"$dir/header\" || exit 1\n"
	"	printf '.section .rodata\\nmain:\\n\\tcall __x86.get_pc_thunk.bx\\n\\tret\\n' > \"$out\"\n"
	"else\n"
	"	cat \"$in\" > \"$dir/assembly\"\n"
	"	: > \"$out\"\n"
	"fi\n";

static const char *const fake_objcopy =
	"#!/bin/sh\n"
	"for out; do :; done\n"
	"printf '\\220\\303' > \"$out\"\n";

static bool write_file(const char *path, const char *text, bool is_executable) {
	return rz_file_dump(path, (const ut8 *)text, strlen(text), false) && (!is_executable || !chmod(path, 0755));
}

static bool has_text(const char *path, const char *text) {
	size_t size = 0;
	char *content = rz_file_slurp(path, &size);
	bool ok = content && size == strlen(text) && !strcmp(content, text);
	free(content);
	return ok;
}

static bool test_egg_compile_c(void) {
	char *old_dir = rz_sys_getdir();
	char *dir = rz_file_temp("test_egg's");
	mu_assert_true(rz_sys_mkdir(dir) && !chdir(dir) && rz_sys_mkdir("tmp"), "create the directories");
	mu_assert_true(write_file("cc", fake_compiler, true), "fake compiler");
	mu_assert_true(write_file("objcopy", fake_objcopy, true), "fake objcopy");
	mu_assert_true(write_file("sflib.h", "sflib", false), "fake header");

	const char *variables[] = { "CC", "OBJCOPY", "SFLIBPATH", "TMPDIR", "CFLAGS", "LDFLAGS" };
	const char *values[] = { "cc", "objcopy", "sflib.h", "tmp", NULL, NULL };
	char *old_values[RZ_ARRAY_SIZE(variables)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(variables); i++) {
		old_values[i] = rz_sys_getenv(variables[i]);
		char *path = values[i] ? rz_file_path_join(dir, values[i]) : NULL;
		rz_sys_setenv(variables[i], path);
		free(path);
	}

	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup linux x86-64");

	const char *names[] = { "plain.c", "it's $HOME `id` \\ \"{}\" #1; & 2 > 3.c", "a'\n: > injected\n'.c", "@response.c", "-S.c" };
	const char *suffixes[] = { "", ".tmp", ".s", ".o", ".text" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		// None of these files may change. The content of the source is its name.
		for (size_t j = 0; j < RZ_ARRAY_SIZE(suffixes); j++) {
			char *path = rz_str_newf("%s%s", names[i], suffixes[j]);
			mu_assert_true(write_file(path, path, false), "write the source and its neighbours");
			free(path);
		}
		mu_assert_true(rz_egg_load_file(egg, names[i]), names[i]);
		char *assembly = rz_egg_get_assembly(egg);
		mu_assert_streq_free(assembly, ".hex 90c3\n", "machine code");
		mu_assert_true(has_text("source", names[i]), "the compiler gets the source");
		mu_assert_true(has_text("header", "sflib"), "the compiler gets the header");
		mu_assert_true(has_text("assembly", "\n.section .text\n.globl  main\njmp main\n"
						    "              \nmain:\n\tcall __x86.__getesp__\n\tret\n"),
			"the assembler gets text");
		mu_assert_false(rz_file_exists("injected"), "the name is not a command");
		for (size_t j = 0; j < RZ_ARRAY_SIZE(suffixes); j++) {
			char *path = rz_str_newf("%s%s", names[i], suffixes[j]);
			mu_assert_true(has_text(path, path), "the files next to the source are not changed");
			rz_file_rm(path);
			free(path);
		}
		// Fails if there are files in it
		mu_assert_true(rz_file_rm("tmp") && rz_sys_mkdir("tmp"), "no temporary files are left");
	}

	mu_assert_true(write_file("plain.c", "", false), "write the source");
	mu_assert_false(rz_file_exists("extra"), "no arguments before");
	rz_sys_setenv("CC", "./cc -DEXTRA");
	mu_assert_true(rz_egg_load_file(egg, "plain.c"), "compiler with arguments");
	mu_assert_true(rz_file_exists("extra"), "arguments of the compiler");
	rz_sys_setenv("CC", "false");
	mu_assert_false(rz_egg_load_file(egg, "plain.c"), "the compiler fails");
	mu_assert_true(rz_file_rm("tmp"), "no temporary files are left after a failure");
	mu_assert_false(rz_egg_load_file(egg, "plain.c"), "no directory for temporary files");
	// Uses a compiler in PATH, which fails because of the header
	rz_sys_setenv("CC", "");
	mu_assert_false(rz_egg_load_file(egg, "plain.c"), "empty variable");
	rz_egg_free(egg);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(variables); i++) {
		rz_sys_setenv(variables[i], old_values[i]);
		free(old_values[i]);
	}
	const char *files[] = { "cc", "objcopy", "sflib.h", "plain.c", "source", "header", "assembly", "extra" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(files); i++) {
		rz_file_rm(files[i]);
	}
	mu_assert_eq(chdir(old_dir), 0, "restore the directory");
	mu_assert_true(rz_file_rm(dir), "nothing else was created");
	free(dir);
	free(old_dir);
	mu_end;
}
#endif

static bool test_egg_layout(void) {
	mu_assert_eq(sizeof(RzEggPlugin), 4 * sizeof(void *), "size of RzEggPlugin");
	mu_assert_eq(offsetof(RzEggPlugin, build), 3 * sizeof(void *), "offset of build");
	mu_assert_eq(sizeof(RzEggEmit), 28 * sizeof(void *), "size of RzEggEmit");
	mu_assert_eq(offsetof(RzEggEmit, retvar), 2 * sizeof(void *), "offset of retvar");
	mu_assert_eq(offsetof(RzEggEmit, syscall), 10 * sizeof(void *), "offset of syscall");
	mu_assert_eq(offsetof(RzEggEmit, comment), 13 * sizeof(void *), "offset of comment");
	mu_assert_eq(offsetof(RzEggEmit, get_var), 20 * sizeof(void *), "offset of get_var");
	mu_assert_eq(offsetof(RzEggEmit, get_while_end), 27 * sizeof(void *), "offset of get_while_end");
	mu_assert_eq(offsetof(RzEgg, lang), 5 * sizeof(void *), "offset of lang");
	mu_assert_eq(offsetof(RzAsmCode, bytes), sizeof(void *), "offset of the bytes of RzAsmCode");
	mu_assert_eq(offsetof(RzBinOptions, obj_opts), sizeof(ut64), "offset of obj_opts");
#if UINTPTR_MAX == UINT64_MAX
	mu_assert_eq(sizeof(RzEggLang), 22608, "size of RzEggLang");
	mu_assert_eq(offsetof(RzEggLang, conditionstr), 16, "offset of conditionstr");
	mu_assert_eq(offsetof(RzEggLang, commentmode), 56, "offset of commentmode");
	mu_assert_eq(offsetof(RzEggLang, elem), 100, "offset of elem");
	mu_assert_eq(offsetof(RzEggLang, elem_n), 1128, "offset of elem_n");
	mu_assert_eq(offsetof(RzEggLang, callname), 1136, "offset of callname");
	mu_assert_eq(offsetof(RzEggLang, file), 1408, "offset of file");
	mu_assert_eq(offsetof(RzEggLang, ifelse_table), 1440, "offset of ifelse_table");
	mu_assert_eq(offsetof(RzEggLang, ndstval), 9632, "offset of ndstval");
	mu_assert_eq(offsetof(RzEggLang, inlines), 9672, "offset of inlines");
	mu_assert_eq(offsetof(RzEggLang, ninlines), 13768, "offset of ninlines");
	mu_assert_eq(offsetof(RzEggLang, syscalls), 13776, "offset of syscalls");
	mu_assert_eq(offsetof(RzEggLang, aliases), 17872, "offset of aliases");
	mu_assert_eq(offsetof(RzEggLang, nested), 21968, "offset of nested");
	mu_assert_eq(offsetof(RzEggLang, nestedi), 22480, "offset of nestedi");
	mu_assert_eq(sizeof(RzEgg), 22720, "size of RzEgg");
	mu_assert_eq(offsetof(RzEgg, db), 22648, "offset of db");
	mu_assert_eq(offsetof(RzEgg, sys_path), 22672, "offset of sys_path");
	mu_assert_eq(offsetof(RzEgg, arch), 22696, "offset of arch");
	mu_assert_eq(offsetof(RzEgg, os), 22708, "offset of os");
	mu_assert_eq(offsetof(RzEgg, context), 22712, "offset of context");
	mu_assert_eq(sizeof(RzBinObjectLoadOptions), 32, "size of RzBinObjectLoadOptions");
	mu_assert_eq(offsetof(RzBinObjectLoadOptions, patch_relocs), 24, "offset of patch_relocs");
	mu_assert_eq(sizeof(RzBinOptions), 64, "size of RzBinOptions");
	mu_assert_eq(offsetof(RzBinOptions, sz), 40, "offset of sz");
	mu_assert_eq(offsetof(RzBinFile, buf), 24, "offset of buf");
	mu_assert_eq(offsetof(RzBinFile, o), 40, "offset of o");
	mu_assert_eq(offsetof(RzBinSection, paddr), 32, "offset of paddr");
#endif
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_egg_shellcode_variants_and_leaks);
	mu_run_test(test_egg_arm64_unsupported_os);
	mu_run_test(test_egg_xor_encoder_validation);
	mu_run_test(test_egg_layout);
	mu_run_test(test_egg_without_emitter);
	mu_run_test(test_egg_unknown_assembler);
	mu_run_test(test_egg_padding);
	mu_run_test(test_egg_patch);
#if __UNIX__
	mu_run_test(test_egg_compile_c);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
