// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Mirrors the types of rz_asm.h, rz_parse.h, rz_arch.h, rz_platform.h and
// librz/arch/asm_private.h. test_arch_layout.c checks the C side.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Mirrors RzAsmSyntax.
Asm_Syntax :: enum c.uint {
	None      = 0,
	Intel     = 1,
	Att       = 2,
	Masm      = 3,
	Regnum    = 4,
	Jz        = 5,
	Enum_Size = 6,
}

// Mirrors RzAsmOp.
Asm_Op :: struct {
	size:     c.int,
	// Instruction size in bits (or 0 if fits in 8bit bytes) // why this field is dup?
	bitsize:  c.int,
	// Size of payload (opsize = (size-payload))
	payload:  c.int,
	buf:      util.String_Buffer,
	buf_asm:  util.String_Buffer,
	buf_inc:  ^util.Buffer,
	// Tokenized asm string.
	asm_toks: ^util.Asm_Token_String,
}

// Mirrors RzAsmCode.
Asm_Code :: struct {
	len:         c.int,
	bytes:       [^]u8,
	assembly:    cstring,
	// Of ^Asm_Equ
	equs:        ^util.List,
	code_offset: u64,
	data_offset: u64,
	code_align:  c.int,
}

// Mirrors RzAsmEqu.
Asm_Equ :: struct {
	key:   cstring,
	value: cstring,
}

// Mirrors RzAsm.
Asm :: struct {
	// Should not be used.
	core:             rawptr,
	ptr_alignment_I:  u8,
	plugin_data:      rawptr,
	ptr_alignment_II: u8,
	cpu:              cstring,
	bits:             c.int,
	big_endian:       c.int,
	syntax:           c.int,
	pc:               u64,
	cur:              ^Asm_Plugin,
	acur:             ^Asm_Plugin,
	// Of ^Asm_Plugin
	plugins:          ^util.HtSP,
	binb:             binary.Bin_Bind,
	ifilter:          ^Parse,
	ofilter:          ^Parse,
	pair:             ^util.Sdb,
	syscall:          ^syscall.Syscall,
	// Pointer to util.Path, contains path prefix of the system
	sdb_opcodes_path: ^util.Path,
	features:         cstring,
	platforms:        cstring,
	// Invalid instructions displayed in hex
	invhex:           c.int,
	pcalign:          c.int,
	bitshift:         c.int,
	// Print signed immediates as negative values, not their unsigned representation.
	immsign:          c.bool,
	// Display immediates with # symbol (for arm architectures). false = show hashs
	immdisp:          c.bool,
	// Flag for plugins: Use utf-8 characters.
	utf8:             c.bool,
	flags:            ^util.HtSS,
	seggrn:           c.int,
	pseudo:           c.bool,
}

// Mirrors RzAsmPlugin.
Asm_Plugin :: struct {
	name:          cstring,
	arch:          cstring,
	author:        cstring,
	version:       cstring,
	cpus:          cstring,
	desc:          cstring,
	license:       cstring,
	bits:          c.int,
	endian:        c.int,
	init:          proc "c" (^rawptr) -> c.bool,
	fini:          proc "c" (rawptr) -> c.bool,
	disassemble:   proc "c" (^Asm, ^Asm_Op, [^]u8, c.int) -> c.int,
	assemble:      proc "c" (^Asm, ^Asm_Op, cstring) -> c.int,
	mnemonics:     proc "c" (^Asm, c.int, c.bool) -> cstring,
	get_config:    proc "c" (rawptr) -> ^config.Config,
	features:      cstring,
	platforms:     cstring,
	get_cpu_desc:  proc "c" () -> [^]cstring,
	sw_breakpoint: proc "c" (^Asm, u64, ^Asm_Op, ^Asm_Op) -> c.bool,
}

// Mirrors RzParse.
Parse :: struct {
	user:                    rawptr,
	flagspace:               ^util.Space,
	notin_flagspace:         ^util.Space,
	pseudo:                  c.bool,
	// Replace registers with their respective alias/role name (rdi=A0, ...)
	subreg:                  c.bool,
	// Replace rip relative expressions in instruction
	subrel:                  c.bool,
	// Replace any immediate relative to current address with .. prefix syntax
	subtail:                 c.bool,
	// If true use only the local variable name (e.g. [local_10h] instead of [ebp + local10h])
	localvar_only:           c.bool,
	subrel_addr:             u64,
	maxflagnamelen:          c.int,
	minval:                  c.int,
	retleave_asm:            cstring,
	cur:                     ^Parse_Plugin,
	// Of ^Parse_Plugin
	parsers:                 ^util.List,
	var_expr_for_reg_access: proc "c" (^Analysis_Function, u64, cstring, i64) -> cstring,
	analb:                   Analysis_Bind,
	flag_get:                Flag_Get_At,
	label_get:               Analysis_Label_At,
}

// Mirrors RzParsePlugin.
Parse_Plugin :: struct {
	name:     cstring,
	desc:     cstring,
	init:     proc "c" (^Parse, rawptr) -> c.bool,
	fini:     proc "c" (^Parse, rawptr) -> c.int,
	parse:    proc "c" (^Parse, cstring, ^util.String_Buffer) -> c.bool,
	assemble: proc "c" (^Parse, cstring, cstring) -> c.bool,
	filter:   proc "c" (^Parse, u64, ^flag.Flag, cstring, cstring, c.int, c.bool) -> c.int,
	subvar:   proc "c" (^Parse, ^Analysis_Function, ^Analysis_Op, cstring, cstring, c.int) -> c.bool,
	replace:  proc "c" (c.int, [^]cstring, cstring) -> c.int,
}

// Mirrors RzArchPlugin.
Arch_Plugin :: struct {
	// Assembly Plugin
	p_asm:      ^Asm_Plugin,
	// Analysis Plugin
	p_analysis: ^Analysis_Plugin,
	// Parse Plugin
	p_parse:    ^Parse_Plugin,
}

// Mirrors RzPlatformProfile.
Platform_Profile :: struct {
	rom_size:              u64,
	ram_size:              u64,
	rom_address:           u64,
	eeprom_size:           u64,
	io_size:               u64,
	sram_start:            u64,
	sram_size:             u64,
	pc:                    u64,
	page_size:             u64,
	interrupt_vector_size: u64,
	// Of u64 , cstring
	registers_mmio:        ^util.HtUP,
	// Of u64 , cstring
	registers_extended:    ^util.HtUP,
}

// Mirrors RzPlatformTarget.
Platform_Target :: struct {
	cpu:     cstring,
	arch:    cstring,
	profile: ^Platform_Profile,
}

// Mirrors RzPlatformItem.
Platform_Item :: struct {
	name:    cstring,
	comment: cstring,
}

// Mirrors RzPlatformTargetIndex.
Platform_Target_Index :: struct {
	// Of u64 , Platform_Item
	platforms: ^util.HtUP,
	// Path used to load the platforms, used to avoid reloading
	path:      cstring,
}
