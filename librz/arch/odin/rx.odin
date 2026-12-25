// SPDX-FileCopyrightText: 2024 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Renesas RX family.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
Operand_Kind :: enum u8 {
	None,
	Immediate,
	Register,
	Flag,
	Condition,
}

@(private = "file")
Step :: enum u8 {
	None,
	Increment,
	Decrement,
}

@(private = "file")
Operand :: struct {
	kind:        Operand_Kind,
	// The number of the register, the flag or the condition
	number:      u8,
	index:       u8,
	is_control:  bool,
	is_indirect: bool,
	is_indexed:  bool,
	step:        Step,
	// The size of a memory operand, or nil
	extension:   cstring,
	// The bits of the value, which are 0 if there is no displacement
	width:       u8,
	// The immediate, the displacement or the distance of a branch
	value:       u32,
}

@(private = "file")
Instruction :: struct {
	opcode:   RX_Opcode,
	operands: [3]Operand,
	// The size after the mnemonic, or nil
	size:     cstring,
}

@(rodata, private = "file")
SIZES := [4]cstring{"B", "W", "L", "UW"}

@(rodata, private = "file")
CONDITIONS := [14]cstring{"eq", "ne", "geu", "ltu", "gtu", "leu", "pz", "n", "ge", "lt", "gt", "le", "o", "no"}

@(rodata, private = "file")
FLAGS := [16]cstring{0 = "C", 1 = "Z", 2 = "S", 3 = "O", 8 = "I", 9 = "U"}

@(rodata, private = "file")
REGISTERS := [16]cstring {
	"r0",
	"r1",
	"r2",
	"r3",
	"r4",
	"r5",
	"r6",
	"r7",
	"r8",
	"r9",
	"r10",
	"r11",
	"r12",
	"r13",
	"r14",
	"r15",
}

@(rodata, private = "file")
CONTROL_REGISTERS := [16]cstring {
	0  = "psw",
	1  = "pc",
	2  = "usp",
	3  = "fpsw",
	8  = "bpsw",
	9  = "bpc",
	10 = "isp",
	11 = "fintv",
	12 = "intb",
}

// Bits of an instruction, which are consumed from the highest one on.
@(private = "file")
Bits :: struct {
	value: u64,
	count: u8,
}

@(private = "file")
peek :: #force_inline proc "contextless" (bits: Bits, count: u8, skip: u8 = 0) -> u32 {
	return u32((bits.value << (bits.count + skip)) >> (64 - count))
}

// Consume a little endian number.
@(private = "file")
take_data :: proc "contextless" (bits: ^Bits, count: u8) -> u32 {
	if count == 0 {
		return 0
	}
	value := intrinsics.byte_swap(peek(bits^, count)) >> (32 - count)
	bits.count += count
	return value
}

@(private = "file")
is_register_allowed :: proc "contextless" (opcode: RX_Opcode, operand: u8, register: u32) -> bool {
	#partial switch opcode {
	case .Pushm, .Popm:
		return register >= 1 && register <= 14 if operand == 0 else register >= 2
	case .Emul, .Emulu, .Emul_Ub, .Emulu_Ub:
		return register <= 14
	case .Rtsd:
		return register >= 1
	}
	return true
}

@(private = "file")
parse_token :: #force_inline proc "contextless" (instruction: ^Instruction, token: ^RX_Token, bits: ^Bits) -> bool {
	operand := &instruction.operands[token.operand]
	value := peek(bits^, token.bits) if token.bits != 0 else 0
	switch token.kind {
	case .None, .Ignore:
	case .Code:
		if value != token.value {
			return false
		}
	case .Limited_Register, .Register, .Control_Register:
		if token.kind == .Limited_Register && !is_register_allowed(instruction.opcode, token.operand, value) {
			return false
		}
		operand.kind = .Register
		operand.number = u8(value)
		operand.is_control = token.kind == .Control_Register
	case .Index_Register:
		operand.is_indirect = true
		operand.is_indexed = true
		operand.index = u8(value)
	case .Immediate:
		operand.kind = .Immediate
		operand.value = value
	case .Immediate_Length:
		operand.width = 32 if value == 0 else u8(value) * 8
	case .Displacement_Length, .Displacement_Only:
		if value == 3 {
			if token.kind == .Displacement_Only {
				return false
			}
			break
		}
		operand.is_indirect = true
		operand.width = u8(value) * 8
	case .Displacement_Split:
		low_bits := u8(token.value)
		operand.is_indirect = true
		operand.width = token.bits + low_bits
		operand.value = value << low_bits | peek(bits^, low_bits, token.bits + 3)
	case .Condition:
		if value >= len(CONDITIONS) {
			return false
		}
		operand.kind = .Condition
		operand.number = u8(value)
	case .Short_Branch:
		operand.width = 3
		operand.value = value + 8 if value < 3 else value
	case .Jump:
		operand.kind = .Condition
		return true
	case .Extension:
		if instruction.opcode == .Adc && value != 2 {
			return false
		}
		operand.extension = SIZES[value]
	case .Size:
		if value == 3 {
			return false
		}
		instruction.size = SIZES[value]
	case .Addressing:
		// Only the source of a movu can be in the memory.
		if instruction.opcode == .Movu && value < 2 {
			return false
		}
		memory := &instruction.operands[0 if value >= 2 else 1]
		memory.is_indirect = true
		memory.step = .Decrement if value & 1 != 0 else .Increment
	case .Direction:
		source, destination := &instruction.operands[0], &instruction.operands[1]
		return(
			(destination.kind != .Register || source.step == .None) &&
			(source.kind != .Register || destination.step == .None) \
		)
	case .Flag:
		if FLAGS[value] == nil {
			return false
		}
		operand.kind = .Flag
		operand.number = u8(value)
	case .Immediate_Data, .Displacement_Data, .Branch_Data:
		if token.bits != 0 {
			operand.width = token.bits
		}
		if token.kind == .Immediate_Data {
			operand.kind = .Immediate
		}
		operand.value = take_data(bits, operand.width)
		return true
	}
	bits.count += token.bits
	return true
}

// Returns the size of the instruction, or 0 if data does not start with a whole
// valid one.
@(private = "file")
decode :: proc "contextless" (data: []u8) -> (instruction: Instruction, size: c.int) {
	value: u64
	for byte, i in data[:min(len(data), 8)] {
		value |= u64(byte) << uint(56 - 8 * i)
	}
	next: for &description in RX_DESCRIPTIONS {
		// Most of the descriptions do not match with their first token.
		code := &description.tokens[0]
		if u32(value >> (64 - code.bits)) != code.value {
			continue
		}
		bits := Bits{value, code.bits}
		instruction = {
			opcode = description.opcode,
		}
		for &token in description.tokens[1:] {
			if token.kind == .None {
				break
			}
			if !parse_token(&instruction, &token, &bits) {
				continue next
			}
		}
		size = c.int(bits.count / 8)
		return instruction, size if int(size) <= len(data) else 0
	}
	return {}, 0
}

@(private = "file")
append_register :: proc "contextless" (text: ^util.String_Buffer, operand: ^Operand) {
	if operand.width != 0 {
		util.rz_strbuf_appendf(text, "0x%x", operand.value)
	}
	if operand.is_indirect {
		util.rz_strbuf_append(text, "[")
	}
	if operand.step == .Decrement {
		util.rz_strbuf_append(text, "-")
	}
	if operand.is_indexed {
		util.rz_strbuf_append(text, REGISTERS[operand.index])
		util.rz_strbuf_append(text, ",")
	}
	name := CONTROL_REGISTERS[operand.number] if operand.is_control else REGISTERS[operand.number]
	util.rz_strbuf_append(text, name if name != nil else "invalid")
	if operand.step == .Increment {
		util.rz_strbuf_append(text, "+")
	}
	if operand.is_indirect {
		util.rz_strbuf_append(text, "]")
	}
	if operand.extension != nil {
		util.rz_strbuf_append(text, ".")
		util.rz_strbuf_append(text, operand.extension)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	instruction, size := decode(data[:max(length, 0)])
	text := &op.buf_asm
	if size == 0 {
		util.rz_strbuf_set(text, "invalid")
		return 0
	}
	mnemonic := RX_OPERATIONS[instruction.opcode].mnemonic
	#partial switch instruction.opcode {
	case .Bcnd_S, .Bcnd_B, .Bcnd_W, .Bmcnd, .Sccond:
		util.rz_strbuf_appendf(text, mnemonic, CONDITIONS[instruction.operands[0].number])
	case:
		util.rz_strbuf_append(text, mnemonic)
	}
	if instruction.size != nil {
		util.rz_strbuf_append(text, ".")
		util.rz_strbuf_append(text, instruction.size)
	}
	util.rz_strbuf_append(text, " ")
	for &operand, i in instruction.operands {
		switch operand.kind {
		case .None:
			continue
		case .Immediate:
			util.rz_strbuf_appendf(text, "#0x%x", operand.value)
		case .Register:
			append_register(text, &operand)
		case .Flag:
			util.rz_strbuf_append(text, FLAGS[operand.number])
		case .Condition:
			if operand.width == 0 {
				continue
			}
			util.rz_strbuf_appendf(text, " #0x%x", operand.value)
		}
		if i < 2 {
			util.rz_strbuf_append(text, ", ")
		}
	}
	op.size = size
	return size
}

// The stack grows with a positive stackptr.
@(private = "file")
grow_stack :: proc "contextless" (op: ^Analysis_Op, size: i64) {
	op.stackop = .Inc
	op.stackptr = size
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	op.addr = address
	instruction, size := decode(data[:max(length, 0)])
	if size == 0 {
		op.type = OP_TYPE_ILL
		return 0
	}
	op.size = size
	operation := &RX_OPERATIONS[instruction.opcode]
	op.type = operation.type
	if operation.family != .Cpu {
		op.family = operation.family
	}
	first, second, third := instruction.operands[0], instruction.operands[1], instruction.operands[2]
	#partial switch instruction.opcode {
	case .Bsr_A, .Bsr_W, .Bcnd_W, .Bcnd_B, .Bcnd_S, .Bra_A, .Bra_B, .Bra_S, .Bra_W:
		distance := u64(first.value)
		if first.width >= 8 {
			// The 3 bits of the short branches are unsigned.
			shift := 64 - first.width
			distance = u64(i64(distance << shift) >> shift)
		}
		op.jump = address + distance
		op.fail = address + u64(size)
	case .Rts, .Pop, .Popc:
		grow_stack(op, -4)
	case .Push, .Pushc:
		grow_stack(op, 4)
	case .Pushm:
		grow_stack(op, 4 * (i64(second.number) - i64(first.number) + 1))
	case .Popm:
		grow_stack(op, -4 * (i64(second.number) - i64(first.number) + 1))
	case .Add, .Sub, .Mov:
		is_stack_changed :=
			first.kind == .Immediate && second.kind == .Register && second.number == 0 && third.kind == .None
		if !is_stack_changed {
			break
		}
		grow_stack(op, i64(first.value))
		if instruction.opcode == .Add {
			op.stackptr = -op.stackptr
		} else if instruction.opcode == .Mov {
			op.stackop = .Set
		}
	}
	return size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 8
	}
	return -1
}

@(export)
rz_asm_plugin_rx: Asm_Plugin = {
	name        = "rx",
	arch        = "rx",
	desc        = "Renesas RX Family disassembler",
	author      = "Heersin",
	license     = "LGPL3",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_rx: Analysis_Plugin = {
	name            = "rx",
	arch            = "rx",
	desc            = "Renesas RX Family analysis",
	license         = "LGPL3",
	bits            = 32,
	op              = analyze,
	archinfo        = get_info,
	get_reg_profile = get_register_profile,
}

// The calling convention is described in
// https://www.renesas.com/us/en/document/mat/cc-rx-compiler-users-manual
@(private = "file")
REGISTER_PROFILE :: `=PC    pc
=SP    r0
=ZF    zf
=CF    cf
=SF    sf
=OF    of
=R0    r1
=A0    r1
=A1    r2
=A2    r3
=A3    r4
gpr    r0   .32    0    0
gpr    r1   .32    4    0
gpr    r2   .32    8    0
gpr    r3   .32    12    0
gpr    r4   .32    16    0
gpr    r5   .32    20    0
gpr    r6   .32    24    0
gpr    r7   .32    28    0
gpr    r8   .32    32    0
gpr    r9   .32    36    0
gpr    r10   .32    40    0
gpr    r11   .32    44    0
gpr    r12   .32    48    0
gpr    r13   .32    52    0
gpr    r14   .32    56    0
gpr    r15   .32    60    0
gpr    isp   .32    64    0
gpr    usp   .32    68    0
gpr    intb  .32    72    0
gpr    pc    .32    76    0
gpr    psw   .32    80    0
flg    ipl   .4     .644  0
flg    pm    .1     .651  0
flg    u     .1     .654  0
flg    i     .1     .655  0
flg    of    .1     .668  0
flg    sf    .1     .669  0
flg    zf    .1     .670  0
flg    cf    .1     .671  0
gpr    bpc   .32    84    0
gpr    bpsw  .32    88    0
gpr    fintv .32    92    0
gpr    fpsw  .32    96    0
flg    fsf   .1     .768  0
flg    fxf   .1     .769  0
flg    fuf   .1     .770  0
flg    fzf   .1     .771  0
flg    fof   .1     .772  0
flg    fvf   .1     .773  0
flg    rmode   .2   .798  0
`
