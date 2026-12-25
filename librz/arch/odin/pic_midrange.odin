// SPDX-FileCopyrightText: 2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the mid-range PIC. Those of the baseline are a subset with
// another encoding, so they are decoded to the same ones.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// An instruction has 12 or 14 bits, which take two bytes. The program counter
// counts instructions, so the addresses are the double of it.
PIC_MIDRANGE_SIZE :: 2

Pic_Midrange_Opcode :: enum u8 {
	Nop,
	Return,
	Retfie,
	Option,
	Sleep,
	Clrwdt,
	Clrf,
	Clrw,
	Tris,
	Movwf,
	Subwf,
	Decf,
	Iorwf,
	Andwf,
	Xorwf,
	Addwf,
	Movf,
	Comf,
	Incf,
	Decfsz,
	Rrf,
	Rlf,
	Swapf,
	Incfsz,
	Bcf,
	Bsf,
	Btfsc,
	Btfss,
	Call,
	Goto,
	Movlw,
	Retlw,
	Iorlw,
	Andlw,
	Xorlw,
	Sublw,
	Addlw,
	Reset,
	Callw,
	Brw,
	Moviw_Step,
	Movwi_Step,
	Movlb,
	Lslf,
	Lsrf,
	Asrf,
	Subwfb,
	Addwfc,
	Addfsr,
	Movlp,
	Bra,
	Moviw_Offset,
	Movwi_Offset,
}

// The operands and how they are printed.
Pic_Midrange_Format :: enum u8 {
	None,
	// The number of a port
	Port,
	File,
	// A file register, and whether it is the destination
	File_Destination,
	File_Bit,
	Literal,
	// A signed offset from the next instruction
	Branch,
	// An FSR and a signed number
	Fsr_Literal,
	// Memory at an FSR with a signed offset
	Fsr_Offset,
	// Memory at an FSR, which is changed before or after the access
	Fsr_Step,
}

// The file registers which are the same in all banks. The other ones have the
// numbers up to 0x7f.
Pic_Midrange_File :: enum u8 {
	Indf0,
	Indf1,
	Pcl,
	Status,
	Fsr0l,
	Fsr0h,
	Fsr1l,
	Fsr1h,
	Bsr,
	Wreg,
	Pclath,
	Intcon,
}

// First register of the RAM which is the same in all banks of the mid-range
PIC_MIDRANGE_COMMON_RAM :: Pic_Midrange_File(0x70)

// First register which has banks on the baseline
PIC_BASELINE_BANKED :: Pic_Midrange_File(0x10)

Pic_Midrange_Flag :: enum u8 {
	Carry,
	Digit_Carry,
	Zero,
	Power_Down,
	Time_Out,
}

Pic_Midrange_Flags :: bit_set[Pic_Midrange_Flag;u8]

PIC_MIDRANGE_ALU_FLAGS :: Pic_Midrange_Flags{.Carry, .Digit_Carry, .Zero}
PIC_MIDRANGE_READ_ONLY_FLAGS :: Pic_Midrange_Flags{.Power_Down, .Time_Out}

// The change of an FSR by an indirect access. The values are those of the encoding.
Pic_Fsr_Step :: enum u8 {
	Pre_Increment,
	Pre_Decrement,
	Post_Increment,
	Post_Decrement,
}

Pic_Midrange_Instruction :: struct {
	address:  u64,
	// A program address counts instructions
	literal:  i16,
	opcode:   Pic_Midrange_Opcode,
	format:   Pic_Midrange_Format,
	file:     Pic_Midrange_File,
	bit:      u8,
	fsr:      u8,
	step:     Pic_Fsr_Step,
	// The result goes to the file register, not to W
	to_file:  bool,
	// Decoded from a baseline instruction, which uses other special function registers
	baseline: bool,
}

@(rodata, private = "file")
MNEMONICS := [Pic_Midrange_Opcode]cstring {
	.Nop          = "nop",
	.Return       = "return",
	.Retfie       = "retfie",
	.Option       = "option",
	.Sleep        = "sleep",
	.Clrwdt       = "clrwdt",
	.Clrf         = "clrf",
	.Clrw         = "clrw",
	.Tris         = "tris",
	.Movwf        = "movwf",
	.Subwf        = "subwf",
	.Decf         = "decf",
	.Iorwf        = "iorwf",
	.Andwf        = "andwf",
	.Xorwf        = "xorwf",
	.Addwf        = "addwf",
	.Movf         = "movf",
	.Comf         = "comf",
	.Incf         = "incf",
	.Decfsz       = "decfsz",
	.Rrf          = "rrf",
	.Rlf          = "rlf",
	.Swapf        = "swapf",
	.Incfsz       = "incfsz",
	.Bcf          = "bcf",
	.Bsf          = "bsf",
	.Btfsc        = "btfsc",
	.Btfss        = "btfss",
	.Call         = "call",
	.Goto         = "goto",
	.Movlw        = "movlw",
	.Retlw        = "retlw",
	.Iorlw        = "iorlw",
	.Andlw        = "andlw",
	.Xorlw        = "xorlw",
	.Sublw        = "sublw",
	.Addlw        = "addlw",
	.Reset        = "reset",
	.Callw        = "callw",
	.Brw          = "brw",
	.Moviw_Step   = "moviw",
	.Movwi_Step   = "movwi",
	.Movlb        = "movlb",
	.Lslf         = "lslf",
	.Lsrf         = "lsrf",
	.Asrf         = "asrf",
	.Subwfb       = "subwfb",
	.Addwfc       = "addwfc",
	.Addfsr       = "addfsr",
	.Movlp        = "movlp",
	.Bra          = "bra",
	.Moviw_Offset = "moviw",
	.Movwi_Offset = "movwi",
}

// The names in bank 0. The mid-range prints them for every bank.
@(rodata, private = "file")
FILE_NAMES := [32]cstring {
	"indf0",
	"indf1",
	"pcl",
	"status",
	"fsr0l",
	"fsr0h",
	"fsr1l",
	"fsr1h",
	"bsr",
	"wreg",
	"pclath",
	"intcon",
	"porta",
	"portb",
	"portc",
	"portd",
	"porte",
	"pir1",
	"pir2",
	"pir3",
	"---",
	"tmr0",
	"tmr1l",
	"tmr1h",
	"t1con",
	"t1gcon",
	"tmr2",
	"pr2",
	"t2con",
	"---",
	"cpscon0",
	"cpscon1",
}

@(rodata, private = "file")
STEP_FORMATS := [Pic_Fsr_Step]cstring {
	.Pre_Increment  = " ++FSR%u",
	.Pre_Decrement  = " --FSR%u",
	.Post_Increment = " FSR%u++",
	.Post_Decrement = " FSR%u--",
}

pic_read_word :: #force_inline proc "contextless" (data: []u8) -> u16 {
	return u16(intrinsics.unaligned_load((^u16le)(raw_data(data))))
}

// The lowest bits of a word as a signed number.
pic_sign_extend :: #force_inline proc "contextless" (value: u16, $bits: uint) -> i16 {
	return i16(value << (16 - bits)) >> (16 - bits)
}

pic_midrange_decode :: proc "contextless" (
	data: []u8,
	address: u64,
) -> (
	instruction: Pic_Midrange_Instruction,
	ok: bool,
) {
	if len(data) < PIC_MIDRANGE_SIZE {
		return
	}
	instruction, ok = decode_word(pic_read_word(data) & 0x3fff)
	instruction.address = address
	return
}

pic_midrange_next :: #force_inline proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> u64 {
	return instruction.address + PIC_MIDRANGE_SIZE
}

// The address after the instruction which is skipped.
pic_midrange_skip :: #force_inline proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> u64 {
	return instruction.address + 2 * PIC_MIDRANGE_SIZE
}

pic_midrange_branch_target :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> u64 {
	return pic_midrange_next(instruction) + u64(i64(instruction.literal) * PIC_MIDRANGE_SIZE)
}

pic_midrange_steps_after_access :: #force_inline proc "contextless" (step: Pic_Fsr_Step) -> bool {
	return step == .Post_Increment || step == .Post_Decrement
}

pic_midrange_step_offset :: #force_inline proc "contextless" (step: Pic_Fsr_Step) -> i16 {
	return -1 if step == .Pre_Decrement || step == .Post_Decrement else 1
}

pic_midrange_print :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	util.rz_strbuf_append(text, MNEMONICS[instruction.opcode])
	switch instruction.format {
	case .None:
	case .Port:
		util.rz_strbuf_appendf(text, " 0x%x", c.uint(instruction.file))
	case .File:
		print_file(text, instruction)
	case .File_Destination:
		print_file(text, instruction)
		switch {
		case !instruction.baseline:
			util.rz_strbuf_append(text, ", 1" if instruction.to_file else ", 0")
		case instruction.to_file:
			util.rz_strbuf_append(text, ", f")
		case:
			util.rz_strbuf_append(text, ", w")
		}
	case .File_Bit:
		print_file(text, instruction)
		util.rz_strbuf_appendf(text, ", 0x%x" if instruction.baseline else ", %u", c.uint(instruction.bit))
	case .Literal:
		value := c.uint(instruction.literal)
		if instruction.opcode == .Call || instruction.opcode == .Goto {
			value *= PIC_MIDRANGE_SIZE
		}
		util.rz_strbuf_appendf(text, " 0x%x", value)
	case .Branch:
		print_signed(text, " %s%#x", instruction.literal)
	case .Fsr_Literal:
		util.rz_strbuf_appendf(text, " FSR%u", c.uint(instruction.fsr))
		print_signed(text, ", %s%#x", instruction.literal)
	case .Fsr_Offset:
		print_signed(text, " %s%#x", instruction.literal)
		util.rz_strbuf_appendf(text, "[FSR%u]", c.uint(instruction.fsr))
	case .Fsr_Step:
		util.rz_strbuf_appendf(text, STEP_FORMATS[instruction.step], c.uint(instruction.fsr))
	}
}

@(private = "file")
print_file :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	file := uint(instruction.file)
	if instruction.baseline || file >= len(FILE_NAMES) {
		util.rz_strbuf_appendf(text, " 0x%x", c.uint(file))
		return
	}
	util.rz_strbuf_append(text, " ")
	util.rz_strbuf_append(text, FILE_NAMES[file])
}

// The format has a string for the sign and the absolute value.
@(private = "file")
print_signed :: proc "contextless" (text: ^util.String_Buffer, format: cstring, value: i16) {
	sign := cstring("-") if value < 0 else cstring("")
	util.rz_strbuf_appendf(text, format, sign, c.uint(abs(i32(value))))
}

@(private = "file")
simple :: #force_inline proc "contextless" (opcode: Pic_Midrange_Opcode) -> (Pic_Midrange_Instruction, bool) {
	return {opcode = opcode}, true
}

@(private = "file")
file_only :: #force_inline proc "contextless" (
	opcode: Pic_Midrange_Opcode,
	word: u16,
) -> (
	Pic_Midrange_Instruction,
	bool,
) {
	return {opcode = opcode, format = .File, file = Pic_Midrange_File(word & 0x7f)}, true
}

@(private = "file")
file_destination :: #force_inline proc "contextless" (
	opcode: Pic_Midrange_Opcode,
	word: u16,
) -> (
	Pic_Midrange_Instruction,
	bool,
) {
	return {
			opcode = opcode,
			format = .File_Destination,
			file = Pic_Midrange_File(word & 0x7f),
			to_file = word & 0x80 != 0,
		},
		true
}

@(private = "file")
file_bit :: #force_inline proc "contextless" (
	opcode: Pic_Midrange_Opcode,
	word: u16,
) -> (
	Pic_Midrange_Instruction,
	bool,
) {
	return {
			opcode = opcode,
			format = .File_Bit,
			file = Pic_Midrange_File(word & 0x7f),
			bit = u8(word >> 7 & 7),
		},
		true
}

@(private = "file")
literal :: #force_inline proc "contextless" (
	opcode: Pic_Midrange_Opcode,
	value: u16,
) -> (
	Pic_Midrange_Instruction,
	bool,
) {
	return {opcode = opcode, format = .Literal, literal = i16(value)}, true
}

@(private = "file")
fsr_number :: #force_inline proc "contextless" (
	opcode: Pic_Midrange_Opcode,
	format: Pic_Midrange_Format,
	word: u16,
) -> (
	Pic_Midrange_Instruction,
	bool,
) {
	return {
			opcode = opcode,
			format = format,
			fsr = u8(word >> 6 & 1),
			literal = pic_sign_extend(word, 6),
		},
		true
}

@(private = "file")
fsr_step :: #force_inline proc "contextless" (
	opcode: Pic_Midrange_Opcode,
	word: u16,
) -> (
	Pic_Midrange_Instruction,
	bool,
) {
	return {opcode = opcode, format = .Fsr_Step, fsr = u8(word >> 2 & 1), step = Pic_Fsr_Step(word & 3)}, true
}

@(private = "file")
decode_word :: proc "contextless" (word: u16) -> (instruction: Pic_Midrange_Instruction, ok: bool) {
	switch word >> 8 {
	case 0x00:
		return decode_control(word)
	case 0x01:
		if word & 0x80 != 0 {
			return file_only(.Clrf, word)
		}
		if word & 0x40 != 0 {
			// devices with 64 banks have MOVLB with six bits in the place of a part of CLRW
			return literal(.Movlb, word & 0x3f)
		}
		return simple(.Clrw)
	case 0x02:
		return file_destination(.Subwf, word)
	case 0x03:
		return file_destination(.Decf, word)
	case 0x04:
		return file_destination(.Iorwf, word)
	case 0x05:
		return file_destination(.Andwf, word)
	case 0x06:
		return file_destination(.Xorwf, word)
	case 0x07:
		return file_destination(.Addwf, word)
	case 0x08:
		return file_destination(.Movf, word)
	case 0x09:
		return file_destination(.Comf, word)
	case 0x0a:
		return file_destination(.Incf, word)
	case 0x0b:
		return file_destination(.Decfsz, word)
	case 0x0c:
		return file_destination(.Rrf, word)
	case 0x0d:
		return file_destination(.Rlf, word)
	case 0x0e:
		return file_destination(.Swapf, word)
	case 0x0f:
		return file_destination(.Incfsz, word)
	case 0x10 ..= 0x13:
		return file_bit(.Bcf, word)
	case 0x14 ..= 0x17:
		return file_bit(.Bsf, word)
	case 0x18 ..= 0x1b:
		return file_bit(.Btfsc, word)
	case 0x1c ..= 0x1f:
		return file_bit(.Btfss, word)
	case 0x20 ..= 0x27:
		return literal(.Call, word & 0x7ff)
	case 0x28 ..= 0x2f:
		return literal(.Goto, word & 0x7ff)
	case 0x30:
		return literal(.Movlw, word & 0xff)
	case 0x31:
		if word & 0x80 != 0 {
			return literal(.Movlp, word & 0x7f)
		}
		return fsr_number(.Addfsr, .Fsr_Literal, word)
	case 0x32, 0x33:
		return {opcode = .Bra, format = .Branch, literal = pic_sign_extend(word, 9)}, true
	case 0x34:
		return literal(.Retlw, word & 0xff)
	case 0x35:
		return file_destination(.Lslf, word)
	case 0x36:
		return file_destination(.Lsrf, word)
	case 0x37:
		return file_destination(.Asrf, word)
	case 0x38:
		return literal(.Iorlw, word & 0xff)
	case 0x39:
		return literal(.Andlw, word & 0xff)
	case 0x3a:
		return literal(.Xorlw, word & 0xff)
	case 0x3b:
		return file_destination(.Subwfb, word)
	case 0x3c:
		return literal(.Sublw, word & 0xff)
	case 0x3d:
		return file_destination(.Addwfc, word)
	case 0x3e:
		return literal(.Addlw, word & 0xff)
	case 0x3f:
		return fsr_number(.Movwi_Offset if word & 0x80 != 0 else .Moviw_Offset, .Fsr_Offset, word)
	}
	return
}

// The instructions whose six upper bits are 0.
@(private = "file")
decode_control :: proc "contextless" (word: u16) -> (instruction: Pic_Midrange_Instruction, ok: bool) {
	switch word {
	case 0x00:
		return simple(.Nop)
	case 0x01:
		return simple(.Reset)
	case 0x08:
		return simple(.Return)
	case 0x09:
		return simple(.Retfie)
	case 0x0a:
		return simple(.Callw)
	case 0x0b:
		return simple(.Brw)
	case 0x10 ..= 0x17:
		return fsr_step(.Moviw_Step, word)
	case 0x18 ..= 0x1f:
		return fsr_step(.Movwi_Step, word)
	case 0x20 ..= 0x3f:
		return literal(.Movlb, word & 0x1f)
	case 0x62:
		return simple(.Option)
	case 0x63:
		return simple(.Sleep)
	case 0x64:
		return simple(.Clrwdt)
	case 0x65 ..= 0x67:
		return {opcode = .Tris, format = .Port, file = Pic_Midrange_File(word & 7)}, true
	case 0x80 ..= 0xff:
		return file_only(.Movwf, word)
	}
	return
}
