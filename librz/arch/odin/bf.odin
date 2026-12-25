// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for Brainfuck.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

// The command of a byte
Bf_Command :: enum u8 {
	// A comment
	Nop,
	Loop_Begin,
	Loop_End,
	Left,
	Right,
	Increment,
	Decrement,
	Input,
	Output,
	// The bytes 0x00 and 0xff, which are not in valid code
	Trap,
}

bf_command :: proc "contextless" (byte: u8) -> Bf_Command {
	switch byte {
	case '[':
		return .Loop_Begin
	case ']':
		return .Loop_End
	case '<':
		return .Left
	case '>':
		return .Right
	case '+':
		return .Increment
	case '-':
		return .Decrement
	case ',':
		return .Input
	case '.':
		return .Output
	case 0x00, 0xff:
		return .Trap
	}
	return .Nop
}

@(private = "file")
Command_Info :: struct {
	text:          cstring,
	// The type in the tokens of the disassembler differs from the one of the
	// analysis for the input and the output.
	token_type:    u32,
	analysis_type: u32,
	id:            c.int,
}

@(rodata, private = "file")
COMMANDS := [Bf_Command]Command_Info {
	.Nop        = {"nop", OP_TYPE_NOP, OP_TYPE_NOP, 0},
	.Loop_Begin = {"while [ptr]", OP_TYPE_CJMP, OP_TYPE_CJMP, 1},
	.Loop_End   = {"loop", OP_TYPE_UJMP, OP_TYPE_UJMP, 2},
	.Left       = {"dec ptr", OP_TYPE_SUB, OP_TYPE_SUB, 3},
	.Right      = {"inc ptr", OP_TYPE_ADD, OP_TYPE_ADD, 4},
	.Increment  = {"inc [ptr]", OP_TYPE_ADD, OP_TYPE_ADD, 5},
	.Decrement  = {"dec [ptr]", OP_TYPE_SUB, OP_TYPE_SUB, 6},
	.Input      = {"in [ptr]", OP_TYPE_STORE, OP_TYPE_LOAD, 7},
	.Output     = {"out [ptr]", OP_TYPE_LOAD, OP_TYPE_STORE, 8},
	.Trap       = {"trap", OP_TYPE_TRAP, OP_TYPE_TRAP, 0},
}

@(private = "file")
TRAP_BYTE :: 0xff

// The state of a disassembler
@(private = "file")
State :: struct {
	// Of ^Asm_Token_Pattern, nil until it is needed. Compiled only once.
	token_patterns: ^util.Pointer_Vector,
}

@(private = "file")
Pattern :: struct {
	type:    util.Asm_Token_Type,
	pattern: cstring,
}

@(rodata, private = "file")
TOKEN_PATTERNS := [?]Pattern {
	{.Mnemonic, "^(while|inc|dec|out|in|trap|nop|invalid|loop)"},
	{.Register, "ptr"},
	{.Operator, "\\[|\\]"},
	{.Separator, "\\s+"},
}

@(private = "file")
new_token_patterns :: proc "contextless" () -> ^util.Pointer_Vector {
	patterns := util.rz_pvector_new(rz_asm_token_pattern_free)
	if patterns == nil {
		return nil
	}
	for source in TOKEN_PATTERNS {
		pattern := (^Asm_Token_Pattern)(util.calloc(1, size_of(Asm_Token_Pattern)))
		if pattern == nil {
			util.rz_pvector_free(patterns)
			return nil
		}
		pattern.type = source.type
		pattern.pattern = util.rz_str_dup(source.pattern)
		element := rawptr(pattern)
		util.rz_vector_push(&patterns.v, &element)
	}
	return patterns
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	state := (^State)(util.calloc(1, size_of(State)))
	if state == nil {
		return false
	}
	user^ = state
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	state := (^State)(user)
	if state != nil {
		util.rz_pvector_free(state.token_patterns)
		util.free(state)
	}
	return true
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	info := &COMMANDS[bf_command(data[0])]
	util.rz_strbuf_set(&op.buf_asm, info.text)
	op.size = 1

	state := (^State)(a.plugin_data)
	if state.token_patterns == nil {
		state.token_patterns = new_token_patterns()
		if state.token_patterns == nil {
			return op.size
		}
	}
	op.asm_toks = rz_asm_tokenize_asm_regex(&op.buf_asm, state.token_patterns)
	if op.asm_toks != nil {
		op.asm_toks.op_type = info.token_type
	}
	return op.size
}

@(private = "file")
Mnemonic :: struct {
	// Everything which begins with the name is this mnemonic
	name:             string,
	byte:             u8,
	// The byte if there is a memory operand in square brackets
	memory_byte:      u8,
	// Whether a number after a comma repeats the command
	can_be_repeated:  bool,
}

// The first name which fits is the right one.
@(rodata, private = "file")
MNEMONICS := [?]Mnemonic {
	{"trap", TRAP_BYTE, TRAP_BYTE, true},
	// Any byte without a meaning is possible, this one is nop for x86.
	{"nop", 0x90, 0x90, true},
	{"inc", '>', '+', false},
	{"dec", '<', '-', false},
	{"sub", '<', '-', true},
	{"add", '>', '+', true},
	{"while", '[', '[', false},
	{"loop", ']', ']', false},
	{"in", ',', ',', true},
	{"out", '.', '.', true},
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, source: cstring) -> c.int {
	text := string(source)
	// A mnemonic can be after a single character and a space.
	if len(text) > 1 && text[1] == ' ' {
		text = text[2:]
	}
	count: c.int = 1
	comma := strings.index_byte(text, ',')
	if comma >= 0 {
		count = libc.atoi(cstring(raw_data(text)[comma + 1:]))
		if count < 0 {
			return 0
		}
	}
	for mnemonic in MNEMONICS {
		if len(text) < len(mnemonic.name) || text[:len(mnemonic.name)] != mnemonic.name {
			continue
		}
		if !mnemonic.can_be_repeated {
			count = 1
		}
		has_memory := strings.index_byte(text, '[') >= 0
		bytes := ([^]u8)(util.malloc(max(c.size_t(count), 1)))
		if bytes == nil {
			return 0
		}
		defer util.free(bytes)
		for &byte in bytes[:count] {
			byte = mnemonic.memory_byte if has_memory else mnemonic.byte
		}
		util.rz_strbuf_setbin(&op.buf, bytes, c.size_t(count))
		return count
	}
	return 0
}

@(private = "file")
sw_breakpoint :: proc "c" (a: ^Asm, address: u64, original, breakpoint: ^Asm_Op) -> c.bool {
	byte: u8 = TRAP_BYTE
	rz_asm_op_set_buf(breakpoint, &byte, 1)
	return true
}

// How far to search for the other bracket of a loop
@(private = "file")
MAX_LOOP_SIZE :: 2048

// Returns the address after the matching bracket, where both commands of a loop
// continue, or max(u64) if there is none. The direction is 1 or max(u64).
@(private = "file")
find_loop_target :: proc "contextless" (analysis: ^Analysis, start: u64, direction: u64) -> u64 {
	if analysis.cb.read_at == nil {
		return max(u64)
	}
	level := direction
	address := start
	for _ in 0 ..< MAX_LOOP_SIZE {
		address += direction
		byte: u8
		if address == max(u64) || !analysis.cb.read_at(analysis, address, &byte, 1) {
			break
		}
		#partial switch bf_command(byte) {
		case .Loop_Begin:
			level += 1
		case .Loop_End:
			level -= 1
		case .Trap:
			return max(u64)
		case:
			continue
		}
		if level == 0 {
			return address + 1
		}
	}
	return max(u64)
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if !util.precondition(analysis != nil && op != nil) {
		return -1
	}
	if length < 1 {
		return 0
	}
	command := bf_command(data[0])
	info := &COMMANDS[command]
	op.size = 1
	op.id = info.id
	op.addr = address
	op.type = info.analysis_type
	#partial switch command {
	case .Loop_Begin:
		op.jump = find_loop_target(analysis, address, 1)
		op.fail = address + 1
	case .Loop_End:
		op.jump = find_loop_target(analysis, address, max(u64))
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = bf_lift(command, op.jump)
	}
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = util.rz_str_dup(info.text)
	}
	return op.size
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	pc\n" +
		"=BP	ptr\n" +
		"=SP	ptr\n" +
		"=A0	ptr\n" +
		"=A1	ptr\n" +
		"=A2	ptr\n" +
		"=A3	ptr\n" +
		// The data pointer
		"gpr	ptr	.64	0	0\n" +
		"gpr	pc	.64	8	0\n",
	)
}

@(export)
rz_asm_plugin_bf: Asm_Plugin = {
	name          = "bf",
	author        = "pancake, nibble",
	version       = "4.0.0",
	arch          = "bf",
	license       = "LGPL3",
	bits          = 16 | 32 | 64,
	endian        = SYSTEM_ENDIAN_NONE,
	desc          = "Brainfuck",
	init          = init,
	fini          = fini,
	disassemble   = disassemble,
	assemble      = assemble,
	sw_breakpoint = sw_breakpoint,
}

@(export)
rz_analysis_plugin_bf: Analysis_Plugin = {
	name            = "bf",
	desc            = "brainfuck code analysis plugin",
	license         = "LGPL3",
	arch            = "bf",
	// The RzIL code and the registers use 64 bit values.
	bits            = 64,
	op              = analyze,
	get_reg_profile = reg_profile,
	il_config       = bf_il_config,
}
