// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the high-end PIC, the PIC18.
package rz_arch

import "core:c"
import util "rz:util/odin"

PIC_HIGHEND_MIN_SIZE :: 2
PIC_HIGHEND_MAX_SIZE :: 4

Pic_Highend_Opcode :: enum u8 {
	Addlw,
	Addwf,
	Addwfc,
	Andwf,
	Andlw,
	Bcf,
	Bsf,
	Btg,
	Btfsc,
	Btfss,
	Bnn,
	Bn,
	Bnov,
	Bov,
	Bnc,
	Bc,
	Bnz,
	Bz,
	Bra,
	Comf,
	Call,
	Clrwdt,
	Clrf,
	Cpfsgt,
	Cpfseq,
	Cpfslt,
	Daw,
	Decf,
	Decfsz,
	Dcfsnz,
	Goto,
	Iorwf,
	Infsnz,
	Incf,
	Incfsz,
	Iorlw,
	Lfsr,
	Movf,
	Movwf,
	Mulwf,
	Movlb,
	Movff,
	Movlw,
	Mullw,
	Nop,
	Negf,
	Pop,
	Push,
	Return,
	Retfie,
	Rlncf,
	Rrncf,
	Rlcf,
	Rrcf,
	Rcall,
	Reset,
	Retlw,
	Sleep,
	Setf,
	Subwf,
	Subwfb,
	Subfwb,
	Swapf,
	Sublw,
	Tblrd,
	Tblrd_Pre_Increment,
	Tblrd_Post_Decrement,
	Tblrd_Post_Increment,
	Tblwt,
	Tblwt_Pre_Increment,
	Tblwt_Post_Decrement,
	Tblwt_Post_Increment,
	Tstfsz,
	Xorwf,
	Xorlw,
}

// The operands and how they are printed.
Pic_Highend_Format :: enum u8 {
	None,
	File,
	// A file register, and whether it is the destination
	File_Destination,
	File_Bit,
	File_To_File,
	Literal,
	// The address of an instruction
	Address,
	// An address, and whether the shadow registers are used
	Address_Fast,
	Fast,
	// A signed number of words after the instruction with 8 or 11 bits
	Branch_8,
	Branch_11,
	Fsr_Literal,
}

Pic_Highend_Instruction :: struct {
	address:      u64,
	mnemonic:     cstring,
	literal:      u32,
	displacement: i16,
	// Addresses of 12 bits
	source:       u16,
	target:       u16,
	opcode:       Pic_Highend_Opcode,
	format:       Pic_Highend_Format,
	size:         u8,
	file:         u8,
	bit:          u8,
	fsr:          u8,
	// The result goes to the file register, not to W
	to_file:      bool,
	// The file register is in the bank of the BSR, not in the access bank
	banked:       bool,
	// Save or restore the shadow registers
	fast:         bool,
}

// The words from first to last.
@(private = "file")
Encoding :: struct {
	first:    u16,
	last:     u16,
	opcode:   Pic_Highend_Opcode,
	mnemonic: cstring,
	format:   Pic_Highend_Format,
}

// In descending order.
@(rodata, private = "file")
ENCODINGS := [?]Encoding {
	{0xf000, 0xffff, .Nop, "nop", .None},
	{0xef00, 0xefff, .Goto, "goto", .Address},
	{0xee00, 0xee3f, .Lfsr, "lfsr", .Fsr_Literal},
	{0xec00, 0xedff, .Call, "call", .Address_Fast},
	{0xe700, 0xe7ff, .Bnn, "bnn", .Branch_8},
	{0xe600, 0xe6ff, .Bn, "bn", .Branch_8},
	{0xe500, 0xe5ff, .Bnov, "bnov", .Branch_8},
	{0xe400, 0xe4ff, .Bov, "bov", .Branch_8},
	{0xe300, 0xe3ff, .Bnc, "bnc", .Branch_8},
	{0xe200, 0xe2ff, .Bc, "bc", .Branch_8},
	{0xe100, 0xe1ff, .Bnz, "bnz", .Branch_8},
	{0xe000, 0xe0ff, .Bz, "bz", .Branch_8},
	{0xd800, 0xdfff, .Rcall, "rcall", .Branch_11},
	{0xd000, 0xd7ff, .Bra, "bra", .Branch_11},
	{0xc000, 0xcfff, .Movff, "movff", .File_To_File},
	{0xb000, 0xbfff, .Btfsc, "btfsc", .File_Bit},
	{0xa000, 0xafff, .Btfss, "btfss", .File_Bit},
	{0x9000, 0x9fff, .Bcf, "bcf", .File_Bit},
	{0x8000, 0x8fff, .Bsf, "bsf", .File_Bit},
	{0x7000, 0x7fff, .Btg, "btg", .File_Bit},
	{0x6e00, 0x6fff, .Movwf, "movwf", .File},
	{0x6c00, 0x6dff, .Negf, "negf", .File},
	{0x6a00, 0x6bff, .Clrf, "clrf", .File},
	{0x6800, 0x69ff, .Setf, "setf", .File},
	{0x6600, 0x67ff, .Tstfsz, "tstfsz", .File},
	{0x6400, 0x65ff, .Cpfsgt, "cpfsgt", .File},
	{0x6200, 0x63ff, .Cpfseq, "cpfseq", .File},
	{0x6000, 0x61ff, .Cpfslt, "cpfslt", .File},
	{0x5c00, 0x5fff, .Subwf, "subwf", .File_Destination},
	{0x5800, 0x5bff, .Subwfb, "subwfb", .File_Destination},
	{0x5400, 0x57ff, .Subfwb, "subfwb", .File_Destination},
	{0x5000, 0x53ff, .Movf, "movf", .File_Destination},
	{0x4c00, 0x4fff, .Dcfsnz, "dcfsnz", .File_Destination},
	{0x4800, 0x4bff, .Infsnz, "infsnz", .File_Destination},
	{0x4400, 0x47ff, .Rlncf, "rlncf", .File_Destination},
	{0x4000, 0x43ff, .Rrncf, "rrncf", .File_Destination},
	{0x3c00, 0x3fff, .Incfsz, "incfsz", .File_Destination},
	{0x3800, 0x3bff, .Swapf, "swapf", .File_Destination},
	{0x3400, 0x37ff, .Rlcf, "rlcf", .File_Destination},
	{0x3000, 0x33ff, .Rrcf, "rrcf", .File_Destination},
	{0x2c00, 0x2fff, .Decfsz, "decfsz", .File_Destination},
	{0x2800, 0x2bff, .Incf, "incf", .File_Destination},
	{0x2400, 0x27ff, .Addwf, "addwf", .File_Destination},
	{0x2000, 0x23ff, .Addwfc, "addwfc", .File_Destination},
	{0x1c00, 0x1fff, .Comf, "comf", .File_Destination},
	{0x1800, 0x1bff, .Xorwf, "xorwf", .File_Destination},
	{0x1400, 0x17ff, .Andwf, "andwf", .File_Destination},
	{0x1000, 0x13ff, .Iorwf, "iorwf", .File_Destination},
	{0x0f00, 0x0fff, .Addlw, "addlw", .Literal},
	{0x0e00, 0x0eff, .Movlw, "movlw", .Literal},
	{0x0d00, 0x0dff, .Mullw, "mullw", .Literal},
	{0x0c00, 0x0cff, .Retlw, "retlw", .Literal},
	{0x0b00, 0x0bff, .Andlw, "andlw", .Literal},
	{0x0a00, 0x0aff, .Xorlw, "xorlw", .Literal},
	{0x0900, 0x09ff, .Iorlw, "iorlw", .Literal},
	{0x0800, 0x08ff, .Sublw, "sublw", .Literal},
	{0x0400, 0x07ff, .Decf, "decf", .File_Destination},
	{0x0200, 0x03ff, .Mulwf, "mulwf", .File},
	{0x0100, 0x010f, .Movlb, "movlb", .Literal},
	{0x00ff, 0x00ff, .Reset, "reset", .None},
	{0x0012, 0x0013, .Return, "return", .Fast},
	{0x0010, 0x0011, .Retfie, "retfie", .Fast},
	{0x000f, 0x000f, .Tblwt_Pre_Increment, "tblwt+*", .None},
	{0x000e, 0x000e, .Tblwt_Post_Decrement, "tblwt*-", .None},
	{0x000d, 0x000d, .Tblwt_Post_Increment, "tblwt*+", .None},
	{0x000c, 0x000c, .Tblwt, "tblwt*", .None},
	{0x000b, 0x000b, .Tblrd_Pre_Increment, "tblrd+*", .None},
	{0x000a, 0x000a, .Tblrd_Post_Decrement, "tblrd*-", .None},
	{0x0009, 0x0009, .Tblrd_Post_Increment, "tblrd*+", .None},
	{0x0008, 0x0008, .Tblrd, "tblrd*", .None},
	{0x0007, 0x0007, .Daw, "daw", .None},
	{0x0006, 0x0006, .Pop, "pop", .None},
	{0x0005, 0x0005, .Push, "push", .None},
	{0x0004, 0x0004, .Clrwdt, "clrwdt", .None},
	{0x0003, 0x0003, .Sleep, "sleep", .None},
	{0x0000, 0x0000, .Nop, "nop", .None},
}

@(private = "file")
SFR_START :: 0xf80

// The special function registers from SFR_START on, those without a name are nil.
@(rodata, private = "file")
SFR_NAMES := [128]cstring {
	0x00 = "porta",
	0x01 = "portb",
	0x02 = "portc",
	0x03 = "portd",
	0x04 = "porte",
	0x09 = "lata",
	0x0a = "latb",
	0x0b = "latc",
	0x0c = "latd",
	0x0d = "late",
	0x12 = "trisa",
	0x13 = "trisb",
	0x14 = "trisc",
	0x15 = "trisd",
	0x16 = "trise",
	0x1d = "pie1",
	0x1e = "pir1",
	0x1f = "ipr1",
	0x20 = "pie2",
	0x21 = "pir2",
	0x22 = "ipr2",
	0x2b = "rcsta",
	0x2c = "txsta",
	0x2d = "txreg",
	0x2e = "rcreg",
	0x2f = "spbrg",
	0x31 = "t3con",
	0x32 = "tmr3l",
	0x33 = "tmr3h",
	0x3a = "ccp2con",
	0x3b = "ccpr2l",
	0x3c = "ccpr2h",
	0x3d = "ccp1con",
	0x3e = "ccpr1l",
	0x3f = "ccpr1h",
	0x41 = "adcon1",
	0x42 = "adcon0",
	0x43 = "adresl",
	0x44 = "adresh",
	0x45 = "sspcon2",
	0x46 = "sspcon1",
	0x47 = "sspstat",
	0x48 = "sspadd",
	0x49 = "sspbuf",
	0x4a = "t2con",
	0x4b = "pr2",
	0x4c = "tmr2",
	0x4d = "t1con",
	0x4e = "tmr1l",
	0x4f = "tmr1h",
	0x50 = "rcon",
	0x51 = "wdtcon",
	0x52 = "lvdcon",
	0x53 = "osccon",
	0x55 = "t0con",
	0x56 = "tmr0l",
	0x57 = "tmr0h",
	0x58 = "status",
	0x59 = "fsr2l",
	0x5a = "fsr2h",
	0x5b = "plusw2",
	0x5c = "preinc2",
	0x5d = "postdec2",
	0x5e = "postinc2",
	0x5f = "indf2",
	0x60 = "bsr",
	0x61 = "fsr1l",
	0x62 = "fsr1h",
	0x63 = "plusw1",
	0x64 = "preinc1",
	0x65 = "postdec1",
	0x66 = "postinc1",
	0x67 = "indf1",
	0x68 = "wreg",
	0x69 = "fsr0l",
	0x6a = "fsr0h",
	0x6b = "plusw0",
	0x6c = "preinc0",
	0x6d = "postdec0",
	0x6e = "postinc0",
	0x6f = "indf0",
	0x70 = "intcon3",
	0x71 = "intcon2",
	0x72 = "intcon",
	0x73 = "prodl",
	0x74 = "prodh",
	0x75 = "tablat",
	0x76 = "tblptrl",
	0x77 = "tblptrh",
	0x78 = "tblptru",
	0x79 = "pcl",
	0x7a = "pclath",
	0x7b = "pclatu",
	0x7c = "stkptr",
	0x7d = "tosl",
	0x7e = "tosh",
	0x7f = "tosu",
}

@(private = "file")
find_encoding :: proc "contextless" (word: u16) -> ^Encoding {
	for &encoding in ENCODINGS {
		if word >= encoding.first {
			return &encoding if word <= encoding.last else nil
		}
	}
	return nil
}

@(private = "file")
has_two_words :: proc "contextless" (format: Pic_Highend_Format) -> bool {
	#partial switch format {
	case .File_To_File, .Address, .Address_Fast, .Fsr_Literal:
		return true
	}
	return false
}

pic_highend_decode :: proc "contextless" (
	data: []u8,
	address: u64,
) -> (
	instruction: Pic_Highend_Instruction,
	ok: bool,
) {
	if len(data) < PIC_HIGHEND_MIN_SIZE {
		return
	}
	word := pic_read_word(data)
	encoding := find_encoding(word)
	if encoding == nil {
		return
	}
	instruction.address = address
	instruction.opcode = encoding.opcode
	instruction.mnemonic = encoding.mnemonic
	instruction.format = encoding.format
	instruction.size = PIC_HIGHEND_MIN_SIZE
	if has_two_words(encoding.format) {
		if len(data) < PIC_HIGHEND_MAX_SIZE {
			return
		}
		// the upper bits make the second word a NOP if it is executed alone
		second := pic_read_word(data[PIC_HIGHEND_MIN_SIZE:])
		if second >> 12 != 0xf {
			return
		}
		instruction.size = PIC_HIGHEND_MAX_SIZE
		ok = decode_two_words(&instruction, word, second & 0xfff)
		return
	}
	decode_operands(&instruction, word)
	return instruction, true
}

@(private = "file")
decode_operands :: proc "contextless" (instruction: ^Pic_Highend_Instruction, word: u16) {
	#partial switch instruction.format {
	case .File, .File_Destination, .File_Bit:
		instruction.file = u8(word)
		instruction.banked = word & 0x100 != 0
		instruction.to_file = instruction.format == .File_Destination && word & 0x200 != 0
		instruction.bit = u8(word >> 9 & 7)
	case .Literal:
		instruction.literal = u32(word & 0xff)
	case .Fast:
		instruction.fast = word & 1 != 0
	case .Branch_8:
		instruction.displacement = pic_sign_extend(word, 8)
	case .Branch_11:
		instruction.displacement = pic_sign_extend(word, 11)
	}
}

@(private = "file")
decode_two_words :: proc "contextless" (instruction: ^Pic_Highend_Instruction, first, second: u16) -> bool {
	#partial switch instruction.format {
	case .File_To_File:
		instruction.source = first & 0xfff
		instruction.target = second
	case .Address, .Address_Fast:
		instruction.literal = (u32(second) << 8 | u32(first & 0xff)) * PIC_HIGHEND_MIN_SIZE
		instruction.fast = instruction.format == .Address_Fast && first & 0x100 != 0
	case .Fsr_Literal:
		instruction.fsr = u8(first >> 4 & 3)
		instruction.literal = u32(first & 0xf) << 8 | u32(second & 0xff)
		return instruction.fsr < 3
	}
	return true
}

pic_highend_next :: #force_inline proc "contextless" (instruction: ^Pic_Highend_Instruction) -> u64 {
	return instruction.address + u64(instruction.size)
}

pic_highend_branch_target :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> u64 {
	return pic_highend_next(instruction) + u64(i64(instruction.displacement) * PIC_HIGHEND_MIN_SIZE)
}

pic_highend_print :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Highend_Instruction) {
	util.rz_strbuf_append(text, instruction.mnemonic)
	switch instruction.format {
	case .None:
	case .File:
		print_file(text, instruction)
		print_flag(text, instruction.banked)
	case .File_Destination:
		print_file(text, instruction)
		print_flag(text, instruction.to_file)
		print_flag(text, instruction.banked)
	case .File_Bit:
		print_file(text, instruction)
		util.rz_strbuf_appendf(text, ", %u", c.uint(instruction.bit))
		print_flag(text, instruction.banked)
	case .File_To_File:
		util.rz_strbuf_append(text, " ")
		print_address(text, instruction.source)
		util.rz_strbuf_append(text, ", ")
		print_address(text, instruction.target)
	case .Literal, .Address:
		util.rz_strbuf_appendf(text, " 0x%x", instruction.literal)
	case .Address_Fast:
		util.rz_strbuf_appendf(text, " 0x%x", instruction.literal)
		print_flag(text, instruction.fast)
	case .Fast:
		util.rz_strbuf_append(text, " 1" if instruction.fast else " 0")
	case .Branch_8:
		// the bits of the instruction, not the target
		util.rz_strbuf_appendf(text, " 0x%x", c.uint(u16(instruction.displacement) & 0xff))
	case .Branch_11:
		util.rz_strbuf_appendf(text, " 0x%x", c.uint(u16(instruction.displacement) & 0x7ff))
	case .Fsr_Literal:
		util.rz_strbuf_appendf(text, " fsr%u, %u", c.uint(instruction.fsr), instruction.literal)
	}
}

@(private = "file")
print_flag :: proc "contextless" (text: ^util.String_Buffer, value: bool) {
	util.rz_strbuf_append(text, ", 1" if value else ", 0")
}

@(private = "file")
print_file :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Highend_Instruction) {
	file := u16(instruction.file)
	util.rz_strbuf_append(text, " ")
	// the upper half is printed as in the access bank, even if the BSR is used
	print_address(text, file if file < 0x80 else 0xf00 | file)
}

// Print the name for a register in the access bank, and the number for all others.
@(private = "file")
print_address :: proc "contextless" (text: ^util.String_Buffer, address: u16) {
	switch {
	case address >= SFR_START && SFR_NAMES[address - SFR_START] != nil:
		util.rz_strbuf_append(text, SFR_NAMES[address - SFR_START])
	case address >= SFR_START || address < 0x80:
		util.rz_strbuf_appendf(text, "0x%02x", c.uint(address & 0xff))
	case:
		util.rz_strbuf_appendf(text, "0x%x", c.uint(address))
	}
}
