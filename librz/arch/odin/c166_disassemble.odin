// SPDX-FileCopyrightText: 2023 Jairus Martin <frmdstryr@protonmail.com>
// SPDX-FileCopyrightText: 2025 Alexandru Aioanei <alex03aioanei@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Decodes and prints the instructions of the C166, see "Instruction Set Manual
// for the C166 Family" and "C166S V2 User Manual" of Infineon.
package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

// The operations on bytes end with a b. The order is the one which the ranges of
// the tables of types need.
C166_Operation :: enum u8 {
	Unused,
	Add,
	Addb,
	Addc,
	Addcb,
	Sub,
	Subb,
	Subc,
	Subcb,
	Mul,
	Mulu,
	Div,
	Divu,
	Divl,
	Divlu,
	And,
	Andb,
	Or,
	Orb,
	Xor,
	Xorb,
	Neg,
	Cpl,
	Cplb,
	Negb,
	Prior,
	Cmp,
	Cmpb,
	Cmpd1,
	Cmpd2,
	Cmpi1,
	Cmpi2,
	Shl,
	Shr,
	Ashr,
	Rol,
	Ror,
	Mov,
	Movb,
	Movbs,
	Movbz,
	Bmov,
	Bmovn,
	Bcmp,
	Band,
	Bor,
	Bxor,
	Bclr,
	Bset,
	Bfldl,
	Bfldh,
	Jmpr,
	Jmpa,
	Jmps,
	Jb,
	Jbc,
	Jnb,
	Jnbs,
	Jmpi,
	Callr,
	Calls,
	Pcall,
	Calla,
	Calli,
	Trap,
	Ret,
	Rets,
	Retp,
	Reti,
	Push,
	Pop,
	Scxt,
	Nop,
	// ATOMIC and EXTR
	Atomic,
	// EXTP(R) and EXTS(R)
	Extend,
	Sbrk,
	Srst,
	Idle,
	Pwrdn,
	Srvwdt,
	Diswdt,
	Enwdt,
	Einit,
	Stallam,
	Stallew,
	// The instructions of the MAC unit, the third byte selects the function.
	Mac,
	Mac_Move,
	Mac_Store,
}

// The operands in the order of the text. Gpr is a register by 4 bits, Reg and
// Memory are short and long addresses, Bit is a bit of a word by a short address.
C166_Format :: enum u8 {
	None,
	Gpr,
	Gpr_Gpr,
	Gpr_Byte_Gpr,
	// [Rwi+], [Rwi] or 3 bits of data
	Gpr_Short,
	Gpr_Data4,
	Gpr_Data16,
	Gpr_Memory,
	Gpr_Indirect,
	Gpr_Postincrement,
	Gpr_Displacement,
	Indirect_Gpr,
	Predecrement_Gpr,
	Displacement_Gpr,
	Indirect_Indirect,
	Postincrement_Indirect,
	Indirect_Postincrement,
	Indirect_Memory,
	Memory_Indirect,
	Reg,
	Reg_Memory,
	Memory_Reg,
	Reg_Data,
	Reg_Address,
	Bit,
	Bit_Bit,
	Bit_Relative,
	Bit_Field,
	Relative,
	Condition_Relative,
	Condition_Indirect,
	Condition_Address,
	Segment_Address,
	Trap,
	Atomic,
	Extend,
	Extend_Gpr,
	Stall,
	Mac,
	// An unknown function of the MAC unit
	Words,
}

// The 5 bit code (xcc) of JMPA and CALLA. The 4 bit code of the other
// instructions is its upper part, only the even ones exist there.
C166_Condition :: enum u8 {
	Always             = 0x00,
	Not_User_0         = 0x01,
	Not_Equal_Not_End  = 0x02,
	Not_User_1         = 0x03,
	Equal              = 0x04,
	User_0             = 0x05,
	Not_Equal          = 0x06,
	User_1             = 0x07,
	Overflow           = 0x08,
	Not_Overflow       = 0x0a,
	Negative           = 0x0c,
	Not_Negative       = 0x0e,
	Carry              = 0x10,
	Not_Carry          = 0x12,
	Signed_Greater     = 0x14,
	Signed_Not_Above   = 0x16,
	Signed_Less        = 0x18,
	Signed_Not_Below   = 0x1a,
	Unsigned_Greater   = 0x1c,
	Unsigned_Not_Above = 0x1e,
}

@(private = "file")
Condition_Description :: struct {
	// nil if the code is reserved.
	name: cstring,
	type: types.Condition,
}

@(rodata, private = "file")
CONDITIONS := [32]Condition_Description {
	0x00 = {"cc_UC", .Al},
	0x01 = {"cc_NUSR0", .Exception},
	0x02 = {"cc_NET", .Ne},
	0x03 = {"cc_NUSR1", .Exception},
	0x04 = {"cc_Z/EQ", .Eq},
	0x05 = {"cc_USR0", .Exception},
	0x06 = {"cc_NZ/NE", .Ne},
	0x07 = {"cc_USR1", .Exception},
	0x08 = {"cc_V", .Vs},
	0x0a = {"cc_NV", .Vc},
	0x0c = {"cc_N", .Mi},
	0x0e = {"cc_NN", .Pl},
	0x10 = {"cc_C/ULT", .Lo},
	0x12 = {"cc_NC/UGE", .Hs},
	0x14 = {"cc_SGT", .Gt},
	0x16 = {"cc_SLE", .Le},
	0x18 = {"cc_SLT", .Lt},
	0x1a = {"cc_SGE", .Ge},
	0x1c = {"cc_UGT", .Hi},
	0x1e = {"cc_ULE", .Ls},
}

C166_Instruction :: struct {
	operation:    C166_Operation,
	format:       C166_Format,
	// Of the conditional jumps and calls.
	condition:    C166_Condition,
	size:         c.int,
	address:      u32,
	// The ones after the size are zero.
	bytes:        [4]u8,
	// The source of CoSTORE.
	mac_register: u16,
	// What is active for this instruction.
	extension:    C166_Extension,
}

@(rodata)
C166_WORD_REGISTERS := [16]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
}

@(rodata)
C166_BYTE_REGISTERS := [16]cstring {
	"rl0", "rh0", "rl1", "rh1", "rl2", "rh2", "rl3", "rh3", "rl4", "rh4", "rl5", "rh5", "rl6", "rh6", "rl7", "rh7",
}

@(rodata, private = "file")
MNEMONICS := #partial [C166_Operation]cstring {
	.Add       = "add",
	.Addb      = "addb",
	.Addc      = "addc",
	.Addcb     = "addcb",
	.Sub       = "sub",
	.Subb      = "subb",
	.Subc      = "subc",
	.Subcb     = "subcb",
	.Mul       = "mul",
	.Mulu      = "mulu",
	.Div       = "div",
	.Divu      = "divu",
	.Divl      = "divl",
	.Divlu     = "divlu",
	.And       = "and",
	.Andb      = "andb",
	.Or        = "or",
	.Orb       = "orb",
	.Xor       = "xor",
	.Xorb      = "xorb",
	.Neg       = "neg",
	.Cpl       = "cpl",
	.Cplb      = "cplb",
	.Negb      = "negb",
	.Prior     = "prior",
	.Cmp       = "cmp",
	.Cmpb      = "cmpb",
	.Cmpd1     = "cmpd1",
	.Cmpd2     = "cmpd2",
	.Cmpi1     = "cmpi1",
	.Cmpi2     = "cmpi2",
	.Shl       = "shl",
	.Shr       = "shr",
	.Ashr      = "ashr",
	.Rol       = "rol",
	.Ror       = "ror",
	.Mov       = "mov",
	.Movb      = "movb",
	.Movbs     = "movbs",
	.Movbz     = "movbz",
	.Bmov      = "bmov",
	.Bmovn     = "bmovn",
	.Bcmp      = "bcmp",
	.Band      = "band",
	.Bor       = "bor",
	.Bxor      = "bxor",
	.Bclr      = "bclr",
	.Bset      = "bset",
	.Bfldl     = "bfldl",
	.Bfldh     = "bfldh",
	.Jmpr      = "jmpr",
	.Jmpa      = "jmpa",
	.Jmps      = "jmps",
	.Jb        = "jb",
	.Jbc       = "jbc",
	.Jnb       = "jnb",
	.Jnbs      = "jnbs",
	.Jmpi      = "jmpi",
	.Callr     = "callr",
	.Calls     = "calls",
	.Pcall     = "pcall",
	.Calla     = "calla",
	.Calli     = "calli",
	.Trap      = "trap",
	.Ret       = "ret",
	.Rets      = "rets",
	.Retp      = "retp",
	.Reti      = "reti",
	.Push      = "push",
	.Pop       = "pop",
	.Scxt      = "scxt",
	.Nop       = "nop",
	.Srst      = "srst",
	.Idle      = "idle",
	.Pwrdn     = "pwrdn",
	.Srvwdt    = "srvwdt",
	.Diswdt    = "diswdt",
	.Enwdt     = "enwdt",
	.Einit     = "einit",
	.Stallam   = "stallam",
	.Stallew   = "stallew",
	.Mac_Move  = "CoMOV",
	.Mac_Store = "CoSTORE",
}

// By the upper 2 bits of the second byte, see EXTENSION_PAGE_BIT.
@(rodata, private = "file")
EXTEND_MNEMONICS := [4]cstring{"exts", "extp", "extsr", "extpr"}

@(private = "file")
EXTENSION_PAGE_BIT :: 0x40
@(private = "file")
EXTENSION_REGISTER_BIT :: 0x80

C166_OPCODE_MAC_INDIRECT :: 0x83
C166_OPCODE_MAC_INDEX :: 0x93
C166_OPCODE_MAC_REGISTER :: 0xa3
C166_OPCODE_MAC_STORE_INDIRECT :: 0xb3

// The upper 4 bits of an operand which has two of them.
c166_high :: #force_inline proc "contextless" (byte: u8) -> u8 {
	return byte >> 4
}

c166_low :: #force_inline proc "contextless" (byte: u8) -> u8 {
	return byte & 0xf
}

// The second word of the instruction.
c166_word :: #force_inline proc "contextless" (instruction: ^C166_Instruction) -> u16 {
	return u16(instruction.bytes[2]) | u16(instruction.bytes[3]) << 8
}

// The short addresses from 0xf0 on are the general purpose registers.
c166_is_gpr :: #force_inline proc "contextless" (short_address: u8) -> bool {
	return short_address >= 0xf0
}

// The short addresses of bits below 0x80 are in the internal RAM.
c166_is_ram :: #force_inline proc "contextless" (short_address: u8) -> bool {
	return short_address < 0x80
}

// Address of the operand `reg`, which is no general purpose register.
c166_reg_address :: proc "contextless" (extension: C166_Extension, short_address: u8) -> u16 {
	base: u16 = 0xf000 if extension.has_extended_registers else 0xfe00
	return base + 2 * u16(short_address)
}

// Address of the word of the operand `bitoff`, which is no general purpose register.
c166_bit_address :: proc "contextless" (extension: C166_Extension, short_address: u8) -> u16 {
	if c166_is_ram(short_address) {
		return 0xfd00 + 2 * u16(short_address)
	}
	base: u16 = 0xf100 if extension.has_extended_registers else 0xff00
	return base + 2 * u16(short_address & 0x7f)
}

// Address of the DPP register which the upper 2 bits of a long address select.
c166_dpp_address :: proc "contextless" (address: u16) -> u16 {
	return 0xfe00 + 2 * (address >> 14)
}

c166_condition_type :: proc "contextless" (condition: C166_Condition) -> types.Condition {
	return CONDITIONS[condition].type
}

c166_is_byte_operation :: proc "contextless" (operation: C166_Operation) -> bool {
	#partial switch operation {
	case .Addb, .Addcb, .Subb, .Subcb, .Andb, .Orb, .Xorb, .Cplb, .Negb, .Cmpb, .Movb, .Movbs, .Movbz:
		return true
	}
	return false
}

// Target of a relative jump or call. Not masked to the segment.
c166_relative_target :: proc "contextless" (instruction: ^C166_Instruction, address: u64) -> u64 {
	offset := instruction.bytes[2 if instruction.format == .Bit_Relative else 1]
	return address + u64(instruction.size) + u64(2 * i64(i8(offset)))
}

// Address of the register of the MAC unit which CoSTORE reads, 0xffff if it is unknown.
c166_decode_mac_register :: proc "contextless" (instruction: ^C166_Instruction) -> u16 {
	code := instruction.bytes[2] >> 3
	switch code {
	case 0b00000:
		return 0xffde // MSW
	case 0b00001:
		return 0xfe5e // MAH
	case 0b00010:
		return 0xffff // MAS, the limited MAH has no address
	case 0b00100:
		return 0xfe5c // MAL
	case 0b00101:
		return 0xffdc // MCW
	case 0b00110:
		return 0xffda // MRW
	}
	util.rz_log(#procedure, #file, #line, .Info, nil, "Unknown bits: 0x%02x.\n", c.int(code))
	return 0xffff
}

c166_instruction_size :: proc "contextless" (opcode: u8) -> c.int {
	entry := C166_OPCODES[opcode]
	if entry.operation == .Unused || entry.format == .Stall {
		return 2
	}
	switch opcode & 0xf {
	case 0x2 ..= 0x7, 0xa:
		return 4
	}
	return 2
}

@(private = "file")
is_known_mac_function :: proc "contextless" (instruction: ^C166_Instruction) -> bool {
	function := instruction.bytes[2]
	form: C166_Mac_Form
	switch instruction.bytes[0] {
	case C166_OPCODE_MAC_INDIRECT:
		form = .Indirect
	case C166_OPCODE_MAC_INDEX:
		form = .Index
	case C166_OPCODE_MAC_REGISTER:
		form = .Register
	case:
		return instruction.operation == .Mac_Store || function == 0
	}
	return form in C166_MAC_FUNCTIONS[function].forms
}

// The sequence which ATOMIC, EXTR, EXTP(R) or EXTS(R) starts.
@(private = "file")
decode_extension :: proc "contextless" (instruction: ^C166_Instruction) -> C166_Extension {
	operand := instruction.bytes[1]
	extension := C166_Extension {
		has_extended_registers = operand & EXTENSION_REGISTER_BIT != 0,
		remaining              = ((operand >> 4) & 3) + 1,
	}
	is_page := operand & EXTENSION_PAGE_BIT != 0
	#partial switch instruction.format {
	case .Atomic:
		extension.mode = .None if extension.has_extended_registers else .Atomic
	case .Extend:
		extension.mode = .Page if is_page else .Segment
		extension.value = c166_word(instruction) & (0x3ff if is_page else 0xff)
	case .Extend_Gpr:
		extension.mode = .Page_Register if is_page else .Segment_Register
		extension.value = u16(c166_low(operand))
	}
	return extension
}

// Not ok if the instruction is invalid, or does not fit into the code. An
// instruction which starts an EXT sequence changes the state.
c166_decode :: proc "contextless" (
	state: ^C166_State,
	address: u32,
	code: []u8,
) -> (
	instruction: C166_Instruction,
	ok: bool,
) {
	if len(code) < 1 {
		return
	}
	size := c166_instruction_size(code[0])
	if len(code) < int(size) {
		return
	}
	entry := C166_OPCODES[code[0]]
	instruction.operation = entry.operation
	instruction.format = entry.format
	instruction.size = size
	instruction.address = address
	copy(instruction.bytes[:size], code)
	instruction.extension = state.extension
	operand := instruction.bytes[1]

	#partial switch entry.format {
	case .None:
		if entry.operation == .Unused || entry.operation == .Sbrk {
			return
		}
	case .Gpr:
		#partial switch entry.operation {
		case .Neg, .Cpl:
			if c166_low(operand) != 0 {
				return
			}
		case .Div, .Divu, .Divl, .Divlu:
			if c166_low(operand) != c166_high(operand) {
				return
			}
		}
	case .Condition_Relative:
		instruction.condition = C166_Condition(c166_high(code[0]) << 1)
	case .Condition_Indirect:
		instruction.condition = C166_Condition(c166_high(operand) << 1)
	case .Condition_Address:
		instruction.condition = C166_Condition(operand >> 3)
		if CONDITIONS[instruction.condition].name == nil {
			return
		}
	case .Atomic:
		if operand & EXTENSION_PAGE_BIT != 0 {
			return
		}
		c166_start_extension(state, address, decode_extension(&instruction))
	case .Extend, .Extend_Gpr:
		c166_start_extension(state, address, decode_extension(&instruction))
	case .Mac:
		if entry.operation == .Mac_Store {
			instruction.mac_register = c166_decode_mac_register(&instruction)
		}
		if !is_known_mac_function(&instruction) {
			if entry.operation == .Mac {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Info,
					nil,
					"Unknown extID 0x%02x [0x%02x].\n",
					c.int(code[0]),
					c.int(instruction.bytes[2]),
				)
			}
			instruction.format = .Words
		}
	}
	return instruction, true
}

// Append the bytes as words, in the order in which they are stored.
c166_print_words :: proc "contextless" (buffer: ^util.String_Buffer, bytes: []u8) {
	for i := 0; i + 1 < len(bytes); i += 2 {
		format: cstring = ".word 0x%02x%02x" if i == 0 else " .word 0x%02x%02x"
		util.rz_strbuf_appendf(buffer, format, c.int(bytes[i]), c.int(bytes[i + 1]))
	}
}

@(private = "file")
print_mnemonic :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^C166_Instruction) {
	mnemonic := MNEMONICS[instruction.operation]
	#partial switch instruction.format {
	case .Atomic:
		mnemonic = "extr" if instruction.bytes[1] & EXTENSION_REGISTER_BIT != 0 else "atomic"
	case .Extend, .Extend_Gpr:
		mnemonic = EXTEND_MNEMONICS[instruction.bytes[1] >> 6]
	case .Condition_Address:
		// The lowest bit predicts that the branch is not taken
		util.rz_strbuf_append(buffer, mnemonic)
		mnemonic = "-" if instruction.bytes[1] & 1 != 0 else "+"
	case .Mac:
		// The instruction is repeated until the counter is zero
		switch instruction.bytes[3] >> 5 {
		case 2:
			util.rz_strbuf_append(buffer, "- USR0 ")
		case 3:
			util.rz_strbuf_append(buffer, "- USR1 ")
		}
		if instruction.operation == .Mac {
			mnemonic = C166_MAC_FUNCTIONS[instruction.bytes[2]].name
		}
	}
	util.rz_strbuf_append(buffer, mnemonic)
}

@(private = "file")
print_memory :: proc "contextless" (buffer: ^util.String_Buffer, address: u16) {
	util.rz_strbuf_appendf(buffer, "0x%04x:0x%04x", c.int(c166_dpp_address(address)), c.int(address & 0x3fff))
}

@(private = "file")
print_reg :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^C166_Instruction) {
	reg := instruction.bytes[1]
	if c166_is_gpr(reg) {
		util.rz_strbuf_append(buffer, gpr_name(instruction, c166_low(reg)))
		return
	}
	util.rz_strbuf_appendf(buffer, "0x%04x", c.int(c166_reg_address(instruction.extension, reg)))
}

@(private = "file")
print_bit_offset :: proc "contextless" (
	buffer: ^util.String_Buffer,
	instruction: ^C166_Instruction,
	short_address: u8,
) {
	if c166_is_gpr(short_address) {
		util.rz_strbuf_append(buffer, C166_WORD_REGISTERS[c166_low(short_address)])
		return
	}
	util.rz_strbuf_appendf(buffer, "0x%04x", c.int(c166_bit_address(instruction.extension, short_address)))
}

@(private = "file")
gpr_name :: proc "contextless" (instruction: ^C166_Instruction, index: u8) -> cstring {
	return C166_BYTE_REGISTERS[index] if c166_is_byte_operation(instruction.operation) else C166_WORD_REGISTERS[index]
}

// [IDXi*]
@(private = "file")
print_mac_index :: proc "contextless" (buffer: ^util.String_Buffer, operand: u8) {
	@(rodata, static)
	FORMATS := [8]cstring {
		"[0x%04x]",
		"[0x%04x]",
		"[0x%04x+]",
		"[0x%04x-]",
		"[0x%04x+QX0]",
		"[0x%04x-QX0]",
		"[0x%04x+QX1]",
		"[0x%04x-QX1]",
	}
	address: c.int = 0xff0a if operand & 0x80 != 0 else 0xff08
	util.rz_strbuf_appendf(buffer, FORMATS[(operand >> 4) & 7], address)
}

// [Rwm*]
@(private = "file")
print_mac_pointer :: proc "contextless" (buffer: ^util.String_Buffer, mode, index: u8) {
	@(rodata, static)
	FORMATS := [8]cstring {
		"[r%i]",
		"[r%i]",
		"[r%i+]",
		"[r%i-]",
		"[r%i+QR0]",
		"[r%i-QR0]",
		"[r%i+QR1]",
		"[r%i-QR1]",
	}
	util.rz_strbuf_appendf(buffer, FORMATS[mode & 7], c.int(index))
}

@(private = "file")
print_mac_operands :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^C166_Instruction) {
	registers, function, mode := instruction.bytes[1], instruction.bytes[2], instruction.bytes[3]
	n, m := c166_high(registers), c166_low(registers)
	#partial switch instruction.operation {
	case .Mac_Move:
		util.rz_strbuf_append(buffer, " ")
		print_mac_index(buffer, registers)
		util.rz_strbuf_append(buffer, ", ")
		print_mac_pointer(buffer, mode, m)
		return
	case .Mac_Store:
		util.rz_strbuf_append(buffer, " ")
		if instruction.bytes[0] == C166_OPCODE_MAC_STORE_INDIRECT {
			print_mac_pointer(buffer, mode, n)
		} else {
			util.rz_strbuf_append(buffer, C166_WORD_REGISTERS[n])
		}
		util.rz_strbuf_appendf(buffer, ", 0x%04x", c.int(instruction.mac_register))
		return
	}
	// The odd functions round the result
	is_rounded := function & 1 != 0
	switch instruction.bytes[0] {
	case C166_OPCODE_MAC_INDEX:
		util.rz_strbuf_append(buffer, " ")
		print_mac_index(buffer, registers)
		util.rz_strbuf_append(buffer, ", ")
		print_mac_pointer(buffer, mode, m)
	case C166_OPCODE_MAC_INDIRECT:
		util.rz_strbuf_append(buffer, " ")
		switch function {
		case 0x8a, 0x9a, 0xaa, 0xba:
			is_rounded = function == 0xba
		case:
			util.rz_strbuf_append(buffer, C166_WORD_REGISTERS[n])
			util.rz_strbuf_append(buffer, ", ")
		}
		print_mac_pointer(buffer, mode, m)
	case C166_OPCODE_MAC_REGISTER:
		switch function {
		case 0x1a, 0x32:
			return
		case 0x72:
			util.rz_strbuf_append(buffer, " rnd")
			return
		case 0x82, 0x92, 0xa2:
			util.rz_strbuf_append(buffer, " #data5")
		case 0xb2:
			util.rz_strbuf_append(buffer, " #data5")
			is_rounded = true
		case 0x8a, 0x9a, 0xaa, 0xba:
			util.rz_strbuf_append(buffer, " ")
			util.rz_strbuf_append(buffer, C166_WORD_REGISTERS[n])
			is_rounded = function == 0xba
		case:
			util.rz_strbuf_append(buffer, " ")
			util.rz_strbuf_append(buffer, C166_WORD_REGISTERS[n])
			util.rz_strbuf_append(buffer, ", ")
			if is_rounded {
				print_mac_pointer(buffer, mode, m)
			} else {
				util.rz_strbuf_append(buffer, C166_WORD_REGISTERS[m])
			}
		}
	}
	if is_rounded {
		util.rz_strbuf_append(buffer, ", rnd")
	}
}

@(private = "file")
print_registers :: proc "contextless" (buffer: ^util.String_Buffer, format: cstring, first, second: cstring) {
	util.rz_strbuf_appendf(buffer, format, first, second)
}

// Append the text of an instruction which c166_decode() has returned.
c166_print :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^C166_Instruction) {
	if instruction.format == .Words {
		c166_print_words(buffer, instruction.bytes[:])
		return
	}
	print_mnemonic(buffer, instruction)
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	word := c166_word(instruction)
	is_byte := c166_is_byte_operation(instruction.operation)
	if instruction.format != .None && instruction.format != .Mac {
		util.rz_strbuf_append(buffer, " ")
	}

	switch instruction.format {
	case .None, .Words:
	case .Mac:
		print_mac_operands(buffer, instruction)
	case .Gpr:
		util.rz_strbuf_append(buffer, gpr_name(instruction, n))
	case .Gpr_Gpr:
		print_registers(buffer, "%s, %s", gpr_name(instruction, n), gpr_name(instruction, m))
	case .Gpr_Byte_Gpr:
		print_registers(buffer, "%s, %s", C166_WORD_REGISTERS[m], C166_BYTE_REGISTERS[n])
	case .Gpr_Short:
		name, pointer := gpr_name(instruction, n), C166_WORD_REGISTERS[m & 3]
		switch {
		case m >= 0xc:
			print_registers(buffer, "%s, [%s+]", name, pointer)
		case m >= 0x8:
			print_registers(buffer, "%s, [%s]", name, pointer)
		case is_byte:
			util.rz_strbuf_appendf(buffer, "%s, #0x%04x", name, c.int(m))
		case:
			util.rz_strbuf_appendf(buffer, "%s, #%i", name, c.int(m))
		}
	case .Gpr_Data4:
		format: cstring = "%s, #0x%04x" if is_byte else "%s, #0x%02x"
		util.rz_strbuf_appendf(buffer, format, gpr_name(instruction, m), c.int(n))
	case .Gpr_Data16:
		util.rz_strbuf_appendf(buffer, "%s, #0x%04x", C166_WORD_REGISTERS[m], c.int(word))
	case .Gpr_Memory:
		util.rz_strbuf_append(buffer, C166_WORD_REGISTERS[m])
		util.rz_strbuf_append(buffer, ", ")
		print_memory(buffer, word)
	case .Gpr_Indirect:
		print_registers(buffer, "%s, [%s]", gpr_name(instruction, n), C166_WORD_REGISTERS[m])
	case .Gpr_Postincrement:
		print_registers(buffer, "%s, [%s+]", gpr_name(instruction, n), C166_WORD_REGISTERS[m])
	case .Gpr_Displacement:
		util.rz_strbuf_appendf(
			buffer,
			"%s, [%s+#0x%04x]",
			gpr_name(instruction, n),
			C166_WORD_REGISTERS[m],
			c.int(word),
		)
	case .Indirect_Gpr:
		print_registers(buffer, "[%s], %s", C166_WORD_REGISTERS[m], gpr_name(instruction, n))
	case .Predecrement_Gpr:
		print_registers(buffer, "[-%s], %s", C166_WORD_REGISTERS[m], gpr_name(instruction, n))
	case .Displacement_Gpr:
		util.rz_strbuf_appendf(
			buffer,
			"[%s+#0x%04x], %s",
			C166_WORD_REGISTERS[m],
			c.int(word),
			gpr_name(instruction, n),
		)
	case .Indirect_Indirect:
		print_registers(buffer, "[%s], [%s]", C166_WORD_REGISTERS[n], C166_WORD_REGISTERS[m])
	case .Postincrement_Indirect:
		print_registers(buffer, "[%s+], [%s]", C166_WORD_REGISTERS[n], C166_WORD_REGISTERS[m])
	case .Indirect_Postincrement:
		print_registers(buffer, "[%s], [%s+]", C166_WORD_REGISTERS[n], C166_WORD_REGISTERS[m])
	case .Indirect_Memory:
		util.rz_strbuf_appendf(buffer, "[%s], ", C166_WORD_REGISTERS[m])
		print_memory(buffer, word)
	case .Memory_Indirect:
		print_memory(buffer, word)
		util.rz_strbuf_appendf(buffer, ", [%s]", C166_WORD_REGISTERS[m])
	case .Reg:
		print_reg(buffer, instruction)
	case .Reg_Memory:
		print_reg(buffer, instruction)
		util.rz_strbuf_append(buffer, ", ")
		print_memory(buffer, word)
	case .Memory_Reg:
		print_memory(buffer, word)
		util.rz_strbuf_append(buffer, ", ")
		print_reg(buffer, instruction)
	case .Reg_Data:
		print_reg(buffer, instruction)
		util.rz_strbuf_appendf(buffer, ", #0x%04x", c.int(word & 0xff if is_byte else word))
	case .Reg_Address:
		print_reg(buffer, instruction)
		util.rz_strbuf_appendf(buffer, ", 0x%04x", c.int(word))
	case .Bit:
		print_bit_offset(buffer, instruction, operand)
		util.rz_strbuf_appendf(buffer, ".%i", c.int(c166_high(instruction.bytes[0])))
	case .Bit_Bit:
		// The destination is the third byte
		bits := instruction.bytes[3]
		print_bit_offset(buffer, instruction, instruction.bytes[2])
		util.rz_strbuf_appendf(buffer, ".%i, ", c.int(c166_low(bits)))
		print_bit_offset(buffer, instruction, operand)
		util.rz_strbuf_appendf(buffer, ".%i", c.int(c166_high(bits)))
	case .Bit_Relative:
		print_bit_offset(buffer, instruction, operand)
		util.rz_strbuf_appendf(
			buffer,
			".%i, 0x%06x",
			c.int(c166_high(instruction.bytes[3])),
			u32(c166_relative_target(instruction, u64(instruction.address))),
		)
	case .Bit_Field:
		mask, data := c166_bit_field_operands(instruction)
		print_bit_offset(buffer, instruction, operand)
		util.rz_strbuf_appendf(buffer, ", #0x%02x, #0x%02x", c.int(mask), c.int(data))
	case .Relative:
		target := u32(c166_relative_target(instruction, u64(instruction.address)))
		util.rz_strbuf_appendf(buffer, "0x%04x", target)
	case .Condition_Relative:
		target := u32(c166_relative_target(instruction, u64(instruction.address)))
		util.rz_strbuf_appendf(buffer, "%s, 0x%06x", CONDITIONS[instruction.condition].name, target)
	case .Condition_Indirect:
		print_registers(buffer, "%s, [%s]", CONDITIONS[instruction.condition].name, C166_WORD_REGISTERS[m])
	case .Condition_Address:
		target := instruction.address & 0xff0000 | u32(word)
		util.rz_strbuf_appendf(buffer, "%s, 0x%06x", CONDITIONS[instruction.condition].name, target)
	case .Segment_Address:
		util.rz_strbuf_appendf(buffer, "0x%06x", u32(operand) << 16 | u32(word))
	case .Trap:
		// The number is in the upper 7 bits, its entry of the vector table has 4 bytes
		util.rz_strbuf_appendf(buffer, "#0x%04x", c.int(operand >> 1) * 4)
	case .Atomic:
		util.rz_strbuf_appendf(buffer, "#%x", c.int(decode_extension(instruction).remaining))
	case .Extend:
		extension := decode_extension(instruction)
		util.rz_strbuf_appendf(buffer, "#0x%04x, #%i", c.int(extension.value), c.int(extension.remaining))
	case .Extend_Gpr:
		remaining := c.int(decode_extension(instruction).remaining)
		util.rz_strbuf_appendf(buffer, "%s, #%i", C166_WORD_REGISTERS[m], remaining)
	case .Stall:
		util.rz_strbuf_appendf(buffer, "0x%02x", c.int(operand))
	}
}

// BFLDH has the two operands in the reverse order.
c166_bit_field_operands :: proc "contextless" (instruction: ^C166_Instruction) -> (mask, data: u8) {
	if instruction.operation == .Bfldh {
		return instruction.bytes[3], instruction.bytes[2]
	}
	return instruction.bytes[2], instruction.bytes[3]
}
