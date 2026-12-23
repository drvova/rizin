// SPDX-FileCopyrightText: 2011-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_egg, exported through the C ABI declared in
// librz/include/rz_egg.h. See doc/odin.md for the porting rules.
package rz_egg

import "core:c"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("The configuration of the compiler and the default system are only ported for Linux")
}

// Mirrors the values of RZ_SYS_ARCH_* in rz_types.h which are used here.
ARCH_NONE :: 0
ARCH_X86 :: 1
ARCH_ARM :: 2
ARCH_MIPS :: 6

// Mirrors RZ_EGG_OS_*: the hash of the name, see rz_str_djb2_hash().
OS_LINUX :: 0x5ca62a43
OS_OSX :: 0x0ad593a1
OS_DARWIN :: 0xd86d1ae2
OS_WATCHOS :: 0x14945c70
OS_IOS :: 0x0ad58830
OS_MACOS :: 0x5cb23c16
OS_W32 :: 0x0ad5fbb3
OS_WINDOWS :: 0x05b7de9a
OS_BEOS :: 0x506108be
OS_FREEBSD :: 0x73a72944
OS_DEFAULT :: OS_LINUX

// Mirrors RZ_EGG_PLUGIN_*.
PLUGIN_SHELLCODE :: 0
PLUGIN_ENCODER :: 1

// Mirrors RzEggPlugin.
Plugin :: struct {
	name:  cstring,
	desc:  cstring,
	type:  c.int,
	// Returns a new buffer or nil. egg is declared as void * in C.
	build: proc "c" (egg: ^Egg) -> ^util.Buffer,
}

Inline :: struct {
	name: cstring,
	body: cstring,
}

Syscall_Definition :: struct {
	name: cstring,
	arg:  cstring,
}

Alias :: struct {
	name:    cstring,
	content: cstring,
}

// Mirrors RzEggLang, the state of the parser.
Lang :: struct {
	pushargs:        c.int,
	nalias:          c.int,
	nsyscalls:       c.int,
	conditionstr:    cstring,
	// May be the same string as dstval.
	syscallbody:     cstring,
	includefile:     cstring,
	setenviron:      cstring,
	mathline:        cstring,
	commentmode:     c.int,
	varsize:         c.int,
	varxs:           c.int,
	lastctxdelta:    c.int,
	nargs:           c.int,
	docall:          c.int,
	nfunctions:      c.int,
	nbrackets:       c.int,
	slurpin:         c.int,
	slurp:           c.int,
	line:            c.int,
	elem:            [1024]u8,
	attsyntax:       c.int,
	elem_n:          c.int,
	callname:        cstring,
	endframe:        cstring,
	ctxpush:         [32]cstring,
	// Not owned.
	file:            cstring,
	dstvar:          cstring,
	dstval:          cstring,
	includedir:      cstring,
	ifelse_table:    [32][32]cstring,
	ndstval:         c.int,
	skipline:        c.int,
	quoteline:       c.int,
	quotelinevar:    c.int,
	stackframe:      c.int,
	stackfixed:      c.int,
	oc:              c.int,
	mode:            c.int,
	inlinectr:       c.int,
	inlines:         [256]Inline,
	ninlines:        c.int,
	syscalls:        [256]Syscall_Definition,
	aliases:         [256]Alias,
	nested:          [32]cstring,
	nested_callname: [32]cstring,
	nestedi:         [32]c.int,
}

// Mirrors RzEgg.
Egg :: struct {
	// Source, assembly and machine code.
	src:          ^util.Buffer,
	buf:          ^util.Buffer,
	bin:          ^util.Buffer,
	rasm:         ^Asm,
	syscall:      ^syscall.Syscall,
	lang:         Lang,
	db:           ^util.Sdb,
	// Name to ^Plugin
	plugins:      ^util.HtSP,
	// ^Patch, see payload.odin
	patches:      ^util.List,
	sys_path:     ^util.Path,
	// nil if the architecture has no emitter.
	remit:        ^Emit,
	// Data of remit, which its init and fini create and release.
	emit_context: rawptr,
	arch:         c.int,
	endian:       c.int,
	bits:         c.int,
	os:           u32,
	// Depth of the nested blocks of the parser.
	context_:     c.int,
}

// Mirrors RzEggEmit. The order of the fields is the one of the C structure.
Emit :: struct {
	arch:          cstring,
	// Bytes of a register.
	size:          c.int,
	retvar:        cstring,
	regs:          proc "c" (egg: ^Egg, index: c.int) -> cstring,
	// init, fini and some others may be nil.
	init:          proc "c" (egg: ^Egg, context_: ^rawptr),
	begin:         proc "c" (egg: ^Egg),
	fini:          proc "c" (egg: ^Egg, context_: rawptr),
	call:          proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int),
	jmp:           proc "c" (egg: ^Egg, address: cstring, is_pointer: c.int),
	frame:         proc "c" (egg: ^Egg, size: c.int),
	// The caller frees the result.
	syscall:       proc "c" (egg: ^Egg, number: c.int) -> cstring,
	trap:          proc "c" (egg: ^Egg),
	frame_end:     proc "c" (egg: ^Egg, size, context_: c.int),
	comment:       proc "c" (egg: ^Egg, format: cstring, #c_vararg args: ..any),
	push_arg:      proc "c" (egg: ^Egg, xs, number: c.int, text: cstring),
	set_string:    proc "c" (egg: ^Egg, destination, text: cstring, length: c.int),
	equ:           proc "c" (egg: ^Egg, key, value: cstring),
	get_result:    proc "c" (egg: ^Egg, destination: cstring),
	restore_stack: proc "c" (egg: ^Egg, size: c.int),
	syscall_args:  proc "c" (egg: ^Egg, count: c.int),
	get_var:       proc "c" (egg: ^Egg, type: c.int, output: [^]u8, index: c.int),
	get_ar:        proc "c" (egg: ^Egg, output: [^]u8, index: c.int),
	while_end:     proc "c" (egg: ^Egg, label: cstring),
	load:          proc "c" (egg: ^Egg, text: cstring, size: c.int),
	load_ptr:      proc "c" (egg: ^Egg, text: cstring),
	branch:        proc "c" (egg: ^Egg, b, g, e, n: [^]u8, size: c.int, destination: cstring),
	mathop:        proc "c" (egg: ^Egg, operation, size, type: c.int, destination, source: cstring),
	get_while_end: proc "c" (egg: ^Egg, output: [^]u8, condition, label: cstring),
}

// The part of rz_arch and rz_bin, which are in C, that is used here.
Asm :: struct {}

// Mirrors the prefix of RzAsmCode.
Asm_Code :: struct {
	len:   c.int,
	bytes: [^]u8,
}

ASM_SYNTAX_INTEL :: 1

Bin :: struct {}

Bin_Object :: struct {}

// Mirrors RzBinObjectLoadOptions.
Bin_Object_Load_Options :: struct {
	force_elf_to_use_baddr: c.bool,
	baseaddr:               u64,
	loadaddr:               u64,
	patch_relocs:           c.bool,
	big_endian:             c.bool,
	elf_load_sections:      c.bool,
	elf_checks_sections:    c.bool,
	elf_checks_segments:    c.bool,
}

// Mirrors RzBinOptions.
Bin_Options :: struct {
	pluginname: cstring,
	obj_opts:   Bin_Object_Load_Options,
	sz:         u64,
	xtr_idx:    c.int,
	fd:         c.int,
	filename:   cstring,
}

// Mirrors the prefix of RzBinFile.
Bin_File :: struct {
	file:   cstring,
	fd:     c.int,
	size:   c.int,
	id:     u32,
	buf:    ^util.Buffer,
	offset: u64,
	o:      ^Bin_Object,
}

// Mirrors the prefix of RzBinSection.
Bin_Section :: struct {
	name:  cstring,
	size:  u64,
	vsize: u64,
	vaddr: u64,
	paddr: u64,
}

@(default_calling_convention = "c")
foreign _ {
	rz_asm_new :: proc() -> ^Asm ---
	rz_asm_free :: proc(assembler: ^Asm) ---
	rz_asm_use :: proc(assembler: ^Asm, name: cstring) -> c.bool ---
	rz_asm_set_bits :: proc(assembler: ^Asm, bits: c.int) -> c.int ---
	rz_asm_set_big_endian :: proc(assembler: ^Asm, big_endian: c.bool) -> c.bool ---
	rz_asm_set_syntax :: proc(assembler: ^Asm, syntax: c.int) ---
	rz_asm_massemble :: proc(assembler: ^Asm, text: cstring) -> ^Asm_Code ---
	rz_asm_code_free :: proc(code: ^Asm_Code) -> rawptr ---

	rz_bin_new :: proc() -> ^Bin ---
	rz_bin_free :: proc(bin: ^Bin) ---
	rz_bin_options_init :: proc(options: ^Bin_Options, fd: c.int, base, load: u64, patch_relocs: c.bool) ---
	rz_bin_open_buf :: proc(bin: ^Bin, buffer: ^util.Buffer, options: ^Bin_Options) -> ^Bin_File ---
	// The elements are ^Bin_Section.
	rz_bin_object_get_sections_all :: proc(object: ^Bin_Object) -> ^util.Pointer_Vector ---
}

// test_egg_layout checks the C side of the same layouts.
#assert(size_of(Plugin) == 4 * size_of(rawptr))
#assert(offset_of(Plugin, build) == 3 * size_of(rawptr))
#assert(size_of(Emit) == 28 * size_of(rawptr))
#assert(offset_of(Emit, retvar) == 2 * size_of(rawptr))
#assert(offset_of(Emit, syscall) == 10 * size_of(rawptr))
#assert(offset_of(Emit, comment) == 13 * size_of(rawptr))
#assert(offset_of(Emit, get_var) == 20 * size_of(rawptr))
#assert(offset_of(Emit, get_while_end) == 27 * size_of(rawptr))
#assert(offset_of(Egg, lang) == 5 * size_of(rawptr))
#assert(offset_of(Asm_Code, bytes) == size_of(rawptr))
#assert(offset_of(Bin_Options, obj_opts) == size_of(u64))
when size_of(rawptr) == 8 {
	#assert(size_of(Lang) == 22608)
	#assert(offset_of(Lang, conditionstr) == 16)
	#assert(offset_of(Lang, commentmode) == 56)
	#assert(offset_of(Lang, elem) == 100)
	#assert(offset_of(Lang, elem_n) == 1128)
	#assert(offset_of(Lang, callname) == 1136)
	#assert(offset_of(Lang, file) == 1408)
	#assert(offset_of(Lang, ifelse_table) == 1440)
	#assert(offset_of(Lang, ndstval) == 9632)
	#assert(offset_of(Lang, inlines) == 9672)
	#assert(offset_of(Lang, ninlines) == 13768)
	#assert(offset_of(Lang, syscalls) == 13776)
	#assert(offset_of(Lang, aliases) == 17872)
	#assert(offset_of(Lang, nested) == 21968)
	#assert(offset_of(Lang, nestedi) == 22480)
	#assert(size_of(Egg) == 22720)
	#assert(offset_of(Egg, db) == 22648)
	#assert(offset_of(Egg, sys_path) == 22672)
	#assert(offset_of(Egg, arch) == 22696)
	#assert(offset_of(Egg, os) == 22708)
	#assert(offset_of(Egg, context_) == 22712)
	#assert(size_of(Bin_Object_Load_Options) == 32)
	#assert(offset_of(Bin_Object_Load_Options, patch_relocs) == 24)
	#assert(size_of(Bin_Options) == 64)
	#assert(offset_of(Bin_Options, sz) == 40)
	#assert(offset_of(Bin_File, buf) == 24)
	#assert(offset_of(Bin_File, o) == 40)
	#assert(offset_of(Bin_Section, paddr) == 32)
}

@(export)
rz_egg_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}
