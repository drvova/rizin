// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz-test, the runner of the regression tests. The object
// exports only main() and is linked by the C compiler. See doc/odin.md for the
// porting rules.
package rz_test

import "core:c"
import util "rz:util/odin"

// The console setup, the conversion of commands and line endings, and the shell
// syntax for Windows are only in the C version.
when ODIN_OS != .Linux {
	#panic("rz-test is only ported to Linux")
}

TEST_OS :: "linux"

// Mirrors RZ_TEST_ARCH in rz_test.h.
when ODIN_ARCH == .i386 {
	TEST_ARCH :: "x86"
} else when ODIN_ARCH == .amd64 {
	TEST_ARCH :: "x64"
} else when ODIN_ARCH == .arm32 {
	TEST_ARCH :: "arm"
} else when ODIN_ARCH == .arm64 {
	TEST_ARCH :: "arm64"
} else {
	TEST_ARCH :: "unknown"
}

TEST_ARCH_OS :: TEST_OS + "-" + TEST_ARCH

// All strings of a test are owned C strings unless noted otherwise.

Text_Key :: enum {
	Name,
	File,
	Args,
	Tool,
	Envs,
	Source,
	Cmds,
	Expect,
	Expect_Err,
	Regexp_Filter_Out,
	Regexp_Filter_Err,
}

Flag_Key :: enum {
	Broken,
	Color,
	Utf8,
}

Number_Key :: enum {
	Timeout,
	Exit_Status,
}

// The value is nil if the test does not have the key. It is in the lines from
// line_begin to line_end, which is exclusive.
Text :: struct {
	value:      cstring,
	line_begin: u64,
	line_end:   u64,
}

Flag :: struct {
	value: bool,
	set:   bool,
	line:  u64,
}

Number :: struct {
	value: u64,
	set:   bool,
	line:  u64,
}

Cmd_Test :: struct {
	texts:        [Text_Key]Text,
	flags:        [Flag_Key]Flag,
	numbers:      [Number_Key]Number,
	run_line:     u64,
	load_plugins: bool,
}

Asm_Mode :: enum {
	Assemble,
	Disassemble,
	Big_Endian,
	Broken,
}

Asm_Test :: struct {
	line:       u64,
	// Both are owned by the pool of the database. cpu may be nil.
	arch, cpu:  cstring,
	bits:       c.int,
	mode:       bit_set[Asm_Mode],
	offset:     u64,
	disasm:     cstring,
	bytes:      [^]u8,
	bytes_size: int,
	// nil if the test does not check the IL.
	il:         cstring,
}

Json_Test :: struct {
	cmd:          cstring,
	broken:       bool,
	load_plugins: bool,
}

Fuzz_Test :: struct {
	file: cstring,
}

Test :: struct {
	// Owned by the pool of the database, so tests of the same file have the same
	// pointer.
	path: cstring,
	body: union {
		Cmd_Test,
		Asm_Test,
		Json_Test,
		Fuzz_Test,
	},
}

Database :: struct {
	// Owned ^Test
	tests:   util.Pointer_Vector,
	strings: util.String_Const_Pool,
}

Run_Config :: struct {
	// nil to search the programs in PATH.
	bin_path:       cstring,
	json_test_file: cstring,
	timeout:        u64,
}

// What rz-asm did for one of the modes of a test.
Asm_Phase :: struct {
	// nil if there is no valid result.
	text:      [^]u8,
	error:     [^]u8,
	// max(c.int) if there is no exit status.
	status:    c.int,
	timed_out: bool,
}

Asm_Output :: struct {
	assembly:    Asm_Phase,
	disassembly: Asm_Phase,
	il:          Asm_Phase,
	// The decoded text of assembly, or nil if it is not valid.
	bytes:       [^]u8,
	bytes_size:  int,
}

Verdict :: enum {
	Ok,
	Failed,
	Broken,
	Fixed,
}

Result :: struct {
	test:       ^Test,
	verdict:    Verdict,
	timed_out:  bool,
	// The program could not be started. The output is nil then.
	run_failed: bool,
	// In microseconds.
	elapsed:    u64,
	output:     union {
		^util.Subprocess_Output,
		Asm_Output,
	},
}

elements :: #force_inline proc "contextless" ($T: typeid, vector: ^util.Pointer_Vector) -> []T {
	return ([^]T)(vector.v.a)[:vector.v.len]
}

push :: proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) -> bool {
	pointer := pointer
	return util.rz_vector_push(&vector.v, &pointer) != nil
}

push_text :: proc "contextless" (vector: ^util.Pointer_Vector, text: cstring) -> bool {
	return push(vector, rawptr(text))
}

is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

has_prefix :: #force_inline proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

has_suffix :: #force_inline proc "contextless" (text, suffix: string) -> bool {
	return len(text) >= len(suffix) && text[len(text) - len(suffix):] == suffix
}

// The caller owns the result.
test_name :: proc "contextless" (test: ^Test) -> cstring {
	switch &body in test.body {
	case Cmd_Test:
		name := body.texts[.Name].value
		return util.rz_str_dup(name if name != nil else "<unnamed>")
	case Asm_Test:
		return util.rz_str_newf("<asm> %s", body.disasm)
	case Json_Test:
		return util.rz_str_newf("<json> %s", body.cmd)
	case Fuzz_Test:
		return util.rz_str_newf("<fuzz> %s", body.file)
	}
	return nil
}

is_expected_to_fail :: proc "contextless" (test: ^Test) -> bool {
	switch &body in test.body {
	case Cmd_Test:
		return body.flags[.Broken].value
	case Asm_Test:
		return .Broken in body.mode
	case Json_Test:
		return body.broken
	case Fuzz_Test:
	}
	return false
}
