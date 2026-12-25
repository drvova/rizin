// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the 8-bit AVR. They are one word of 16 bits, or two if they
// contain an address.
package rz_arch

import "core:c"
import util "rz:util/odin"

Avr_Opcode :: enum u8 {
	Adc,
	Add,
	Adiw,
	And,
	Andi,
	Asr,
	Bld,
	Brcc,
	Brcs,
	Break,
	Breq,
	Brge,
	Brhc,
	Brhs,
	Brid,
	Brie,
	Brlt,
	Brmi,
	Brne,
	Brpl,
	Brtc,
	Brts,
	Brvc,
	Brvs,
	Bst,
	Call,
	Cbi,
	Clc,
	Clh,
	Cli,
	Cln,
	Clr,
	Cls,
	Clt,
	Clv,
	Clz,
	Com,
	Cp,
	Cpc,
	Cpi,
	Cpse,
	Dec,
	Des,
	Eicall,
	Eijmp,
	Elpm,
	Eor,
	Fmul,
	Fmuls,
	Fmulsu,
	Icall,
	Ijmp,
	In,
	Inc,
	Jmp,
	Lac,
	Las,
	Lat,
	Ld,
	Ldd,
	Ldi,
	Lds,
	Lpm,
	Lsl,
	Lsr,
	Mov,
	Movw,
	Mul,
	Muls,
	Mulsu,
	Neg,
	Nop,
	Or,
	Ori,
	Out,
	Pop,
	Push,
	Rcall,
	Ret,
	Reti,
	Rjmp,
	Rol,
	Ror,
	Sbc,
	Sbci,
	Sbi,
	Sbic,
	Sbis,
	Sbiw,
	Sbrc,
	Sbrs,
	Sec,
	Seh,
	Sei,
	Sen,
	Ser,
	Ses,
	Set,
	Sev,
	Sez,
	Sleep,
	Spm,
	St,
	Std,
	Sts,
	Sub,
	Subi,
	Swap,
	Tst,
	Wdr,
	Xch,
}

@(rodata, private = "file")
OPCODE_NAMES := [Avr_Opcode]cstring {
	.Adc    = "adc",
	.Add    = "add",
	.Adiw   = "adiw",
	.And    = "and",
	.Andi   = "andi",
	.Asr    = "asr",
	.Bld    = "bld",
	.Brcc   = "brcc",
	.Brcs   = "brcs",
	.Break  = "break",
	.Breq   = "breq",
	.Brge   = "brge",
	.Brhc   = "brhc",
	.Brhs   = "brhs",
	.Brid   = "brid",
	.Brie   = "brie",
	.Brlt   = "brlt",
	.Brmi   = "brmi",
	.Brne   = "brne",
	.Brpl   = "brpl",
	.Brtc   = "brtc",
	.Brts   = "brts",
	.Brvc   = "brvc",
	.Brvs   = "brvs",
	.Bst    = "bst",
	.Call   = "call",
	.Cbi    = "cbi",
	.Clc    = "clc",
	.Clh    = "clh",
	.Cli    = "cli",
	.Cln    = "cln",
	.Clr    = "clr",
	.Cls    = "cls",
	.Clt    = "clt",
	.Clv    = "clv",
	.Clz    = "clz",
	.Com    = "com",
	.Cp     = "cp",
	.Cpc    = "cpc",
	.Cpi    = "cpi",
	.Cpse   = "cpse",
	.Dec    = "dec",
	.Des    = "des",
	.Eicall = "eicall",
	.Eijmp  = "eijmp",
	.Elpm   = "elpm",
	.Eor    = "eor",
	.Fmul   = "fmul",
	.Fmuls  = "fmuls",
	.Fmulsu = "fmulsu",
	.Icall  = "icall",
	.Ijmp   = "ijmp",
	.In     = "in",
	.Inc    = "inc",
	.Jmp    = "jmp",
	.Lac    = "lac",
	.Las    = "las",
	.Lat    = "lat",
	.Ld     = "ld",
	.Ldd    = "ldd",
	.Ldi    = "ldi",
	.Lds    = "lds",
	.Lpm    = "lpm",
	.Lsl    = "lsl",
	.Lsr    = "lsr",
	.Mov    = "mov",
	.Movw   = "movw",
	.Mul    = "mul",
	.Muls   = "muls",
	.Mulsu  = "mulsu",
	.Neg    = "neg",
	.Nop    = "nop",
	.Or     = "or",
	.Ori    = "ori",
	.Out    = "out",
	.Pop    = "pop",
	.Push   = "push",
	.Rcall  = "rcall",
	.Ret    = "ret",
	.Reti   = "reti",
	.Rjmp   = "rjmp",
	.Rol    = "rol",
	.Ror    = "ror",
	.Sbc    = "sbc",
	.Sbci   = "sbci",
	.Sbi    = "sbi",
	.Sbic   = "sbic",
	.Sbis   = "sbis",
	.Sbiw   = "sbiw",
	.Sbrc   = "sbrc",
	.Sbrs   = "sbrs",
	.Sec    = "sec",
	.Seh    = "seh",
	.Sei    = "sei",
	.Sen    = "sen",
	.Ser    = "ser",
	.Ses    = "ses",
	.Set    = "set",
	.Sev    = "sev",
	.Sez    = "sez",
	.Sleep  = "sleep",
	.Spm    = "spm",
	.St     = "st",
	.Std    = "std",
	.Sts    = "sts",
	.Sub    = "sub",
	.Subi   = "subi",
	.Swap   = "swap",
	.Tst    = "tst",
	.Wdr    = "wdr",
	.Xch    = "xch",
}

// The operands and where they are in the instruction
Avr_Format :: enum u8 {
	None,
	// Without operands, the flag is in the word.
	Flag,
	// rd dddd rrrr
	Registers,
	// d dddd 0000
	Register,
	// 0ddd 0rrr for r16 to r23
	Multiply_Registers,
	// dddd rrrr for r16 to r31
	High_Registers,
	// dddd rrrr for even registers
	Register_Pairs,
	// KKKK dddd KKKK for r16 to r31
	Register_Immediate,
	// KKdd KKKK for r24, r26, r28 and r30
	Pair_Immediate,
	// d dddd 0bbb
	Register_Bit,
	// AAAA Abbb
	Port_Bit,
	// AAd dddd AAAA
	Register_Port,
	Port_Register,
	// kk kkkk ksss
	Branch,
	// kkkk kkkk kkkk
	Relative_Jump,
	// k kkkk 000k and the second word
	Long_Jump,
	// The number of a round of DES
	Round,
	// d dddd 0000 with an index register
	Load,
	Store,
	// q0 qq0d dddd 0qqq
	Load_Displaced,
	Store_Displaced,
	// d dddd 0000 and the address in the second word
	Load_Direct,
	Store_Direct,
	// The word is written to the address in Z, which is incremented.
	Store_Program,
}

// The bits of SREG
Avr_Flag :: enum u8 {
	Carry,
	Zero,
	Negative,
	Overflow,
	Sign,
	Half_Carry,
	Transfer,
	Interrupt,
}

Avr_Pointer :: enum u8 {
	None,
	X,
	Y,
	Z,
}

// The pointer is incremented after and decremented before the access.
Avr_Update :: enum u8 {
	None,
	Increment,
	Decrement,
}

Avr_Instruction :: struct {
	opcode:      Avr_Opcode,
	format:      Avr_Format,
	pointer:     Avr_Pointer,
	update:      Avr_Update,
	// In bytes
	size:        u8,
	cycles:      u8,
	// The first word without its operands
	mask:        u16,
	// The first operand, or the only one. The lower one of a pair.
	destination: u8,
	source:      u8,
	// An address of the I/O space
	port:        u8,
	bit:         u8,
	immediate:   u8,
	// Added to the pointer
	offset:      u8,
	// Changed, or tested by a branch, which is taken if it is equal to is_set
	flag:        Avr_Flag,
	is_set:      bool,
	// Of the direct loads and stores
	address:     u16,
	// Of the jumps, calls and branches with an immediate address
	target:      u64,
}

@(private = "file")
Encoding :: struct {
	mask:    u16,
	value:   u16,
	opcode:  Avr_Opcode,
	cycles:  u8,
	format:  Avr_Format,
	pointer: Avr_Pointer,
	update:  Avr_Update,
}

// The first match is used.
//
// The 16-bit forms of LDS and STS exist only in the reduced cores (ATtiny4/5/9/10/20/40), which are
// not supported. Everywhere else these words are LDD and STD with a displacement of 32 or more.
// The cycles are the ones of the AVRe core with a 16-bit program counter when no branch is taken.
@(rodata, private = "file")
ENCODINGS := [?]Encoding {
	{0xfc00, 0x1c00, .Adc, 1, .Registers, .None, .None},
	{0xfc00, 0x0c00, .Add, 1, .Registers, .None, .None},
	{0xff00, 0x9600, .Adiw, 2, .Pair_Immediate, .None, .None},
	{0xfc00, 0x2000, .And, 1, .Registers, .None, .None},
	{0xf000, 0x7000, .Andi, 1, .Register_Immediate, .None, .None},
	{0xfe0f, 0x9405, .Asr, 1, .Register, .None, .None},
	{0xfe08, 0xf800, .Bld, 1, .Register_Bit, .None, .None},
	{0xfc07, 0xf400, .Brcc, 1, .Branch, .None, .None},
	{0xfc07, 0xf000, .Brcs, 1, .Branch, .None, .None},
	{0xffff, 0x9598, .Break, 1, .None, .None, .None},
	{0xfc07, 0xf001, .Breq, 1, .Branch, .None, .None},
	{0xfc07, 0xf404, .Brge, 1, .Branch, .None, .None},
	{0xfc07, 0xf405, .Brhc, 1, .Branch, .None, .None},
	{0xfc07, 0xf005, .Brhs, 1, .Branch, .None, .None},
	{0xfc07, 0xf407, .Brid, 1, .Branch, .None, .None},
	{0xfc07, 0xf007, .Brie, 1, .Branch, .None, .None},
	{0xfc07, 0xf004, .Brlt, 1, .Branch, .None, .None},
	{0xfc07, 0xf002, .Brmi, 1, .Branch, .None, .None},
	{0xfc07, 0xf401, .Brne, 1, .Branch, .None, .None},
	{0xfc07, 0xf402, .Brpl, 1, .Branch, .None, .None},
	{0xfc07, 0xf406, .Brtc, 1, .Branch, .None, .None},
	{0xfc07, 0xf006, .Brts, 1, .Branch, .None, .None},
	{0xfc07, 0xf403, .Brvc, 1, .Branch, .None, .None},
	{0xfc07, 0xf003, .Brvs, 1, .Branch, .None, .None},
	{0xfe08, 0xfa00, .Bst, 1, .Register_Bit, .None, .None},
	{0xfe0e, 0x940e, .Call, 4, .Long_Jump, .None, .None},
	{0xff00, 0x9800, .Cbi, 2, .Port_Bit, .None, .None},
	{0xffff, 0x9488, .Clc, 1, .Flag, .None, .None},
	{0xffff, 0x94d8, .Clh, 1, .Flag, .None, .None},
	{0xffff, 0x94f8, .Cli, 1, .Flag, .None, .None},
	{0xffff, 0x94a8, .Cln, 1, .Flag, .None, .None},
	{0xffff, 0x94c8, .Cls, 1, .Flag, .None, .None},
	{0xffff, 0x94e8, .Clt, 1, .Flag, .None, .None},
	{0xffff, 0x94b8, .Clv, 1, .Flag, .None, .None},
	{0xffff, 0x9498, .Clz, 1, .Flag, .None, .None},
	{0xfe0f, 0x9400, .Com, 1, .Register, .None, .None},
	{0xfc00, 0x1400, .Cp, 1, .Registers, .None, .None},
	{0xfc00, 0x0400, .Cpc, 1, .Registers, .None, .None},
	{0xf000, 0x3000, .Cpi, 1, .Register_Immediate, .None, .None},
	{0xfc00, 0x1000, .Cpse, 1, .Registers, .None, .None},
	{0xfe0f, 0x940a, .Dec, 1, .Register, .None, .None},
	{0xff0f, 0x940b, .Des, 1, .Round, .None, .None},
	{0xffff, 0x9519, .Eicall, 4, .None, .None, .None},
	{0xffff, 0x9419, .Eijmp, 2, .None, .None, .None},
	{0xffff, 0x95d8, .Elpm, 3, .None, .None, .None},
	{0xfe0f, 0x9006, .Elpm, 3, .Load, .Z, .None},
	{0xfe0f, 0x9007, .Elpm, 3, .Load, .Z, .Increment},
	{0xfc00, 0x2400, .Eor, 1, .Registers, .None, .None},
	{0xff88, 0x0308, .Fmul, 2, .Multiply_Registers, .None, .None},
	{0xff88, 0x0380, .Fmuls, 2, .Multiply_Registers, .None, .None},
	{0xff88, 0x0388, .Fmulsu, 2, .Multiply_Registers, .None, .None},
	{0xffff, 0x9509, .Icall, 3, .None, .None, .None},
	{0xffff, 0x9409, .Ijmp, 2, .None, .None, .None},
	{0xf800, 0xb000, .In, 1, .Register_Port, .None, .None},
	{0xfe0f, 0x9403, .Inc, 1, .Register, .None, .None},
	{0xfe0e, 0x940c, .Jmp, 3, .Long_Jump, .None, .None},
	{0xfe0f, 0x9206, .Lac, 2, .Store, .Z, .None},
	{0xfe0f, 0x9205, .Las, 2, .Store, .Z, .None},
	{0xfe0f, 0x9207, .Lat, 2, .Store, .Z, .None},
	{0xfe0f, 0x900c, .Ld, 2, .Load, .X, .None},
	{0xfe0f, 0x900d, .Ld, 2, .Load, .X, .Increment},
	{0xfe0f, 0x900e, .Ld, 2, .Load, .X, .Decrement},
	{0xfe0f, 0x8008, .Ld, 2, .Load, .Y, .None},
	{0xfe0f, 0x9009, .Ld, 2, .Load, .Y, .Increment},
	{0xfe0f, 0x900a, .Ld, 2, .Load, .Y, .Decrement},
	{0xd208, 0x8008, .Ldd, 2, .Load_Displaced, .Y, .None},
	{0xfe0f, 0x8000, .Ld, 2, .Load, .Z, .None},
	{0xfe0f, 0x9001, .Ld, 2, .Load, .Z, .Increment},
	{0xfe0f, 0x9002, .Ld, 2, .Load, .Z, .Decrement},
	{0xd208, 0x8000, .Ldd, 2, .Load_Displaced, .Z, .None},
	{0xf000, 0xe000, .Ldi, 1, .Register_Immediate, .None, .None},
	{0xfe0f, 0x9000, .Lds, 2, .Load_Direct, .None, .None},
	{0xffff, 0x95c8, .Lpm, 3, .None, .None, .None},
	{0xfe0f, 0x9004, .Lpm, 3, .Load, .Z, .None},
	{0xfe0f, 0x9005, .Lpm, 3, .Load, .Z, .Increment},
	{0xfe0f, 0x9406, .Lsr, 1, .Register, .None, .None},
	{0xfc00, 0x2c00, .Mov, 1, .Registers, .None, .None},
	{0xff00, 0x0100, .Movw, 1, .Register_Pairs, .None, .None},
	{0xfc00, 0x9c00, .Mul, 2, .Registers, .None, .None},
	{0xff00, 0x0200, .Muls, 2, .High_Registers, .None, .None},
	{0xff88, 0x0300, .Mulsu, 2, .Multiply_Registers, .None, .None},
	{0xfe0f, 0x9401, .Neg, 1, .Register, .None, .None},
	{0xffff, 0x0000, .Nop, 1, .None, .None, .None},
	{0xfc00, 0x2800, .Or, 1, .Registers, .None, .None},
	{0xf000, 0x6000, .Ori, 1, .Register_Immediate, .None, .None},
	{0xf800, 0xb800, .Out, 1, .Port_Register, .None, .None},
	{0xfe0f, 0x900f, .Pop, 2, .Register, .None, .None},
	{0xfe0f, 0x920f, .Push, 2, .Register, .None, .None},
	{0xf000, 0xd000, .Rcall, 3, .Relative_Jump, .None, .None},
	{0xffff, 0x9508, .Ret, 4, .None, .None, .None},
	{0xffff, 0x9518, .Reti, 4, .None, .None, .None},
	{0xf000, 0xc000, .Rjmp, 2, .Relative_Jump, .None, .None},
	{0xfe0f, 0x9407, .Ror, 1, .Register, .None, .None},
	{0xfc00, 0x0800, .Sbc, 1, .Registers, .None, .None},
	{0xf000, 0x4000, .Sbci, 1, .Register_Immediate, .None, .None},
	{0xff00, 0x9a00, .Sbi, 2, .Port_Bit, .None, .None},
	{0xff00, 0x9900, .Sbic, 1, .Port_Bit, .None, .None},
	{0xff00, 0x9b00, .Sbis, 1, .Port_Bit, .None, .None},
	{0xff00, 0x9700, .Sbiw, 2, .Pair_Immediate, .None, .None},
	{0xfe08, 0xfc00, .Sbrc, 1, .Register_Bit, .None, .None},
	{0xfe08, 0xfe00, .Sbrs, 1, .Register_Bit, .None, .None},
	{0xffff, 0x9408, .Sec, 1, .Flag, .None, .None},
	{0xffff, 0x9458, .Seh, 1, .Flag, .None, .None},
	{0xffff, 0x9478, .Sei, 1, .Flag, .None, .None},
	{0xffff, 0x9428, .Sen, 1, .Flag, .None, .None},
	{0xffff, 0x9448, .Ses, 1, .Flag, .None, .None},
	{0xffff, 0x9468, .Set, 1, .Flag, .None, .None},
	{0xffff, 0x9438, .Sev, 1, .Flag, .None, .None},
	{0xffff, 0x9418, .Sez, 1, .Flag, .None, .None},
	{0xffff, 0x9588, .Sleep, 1, .None, .None, .None},
	{0xffff, 0x95e8, .Spm, 1, .None, .None, .None},
	{0xffff, 0x95f8, .Spm, 1, .Store_Program, .None, .None},
	{0xfe0f, 0x920c, .St, 2, .Store, .X, .None},
	{0xfe0f, 0x920d, .St, 2, .Store, .X, .Increment},
	{0xfe0f, 0x920e, .St, 2, .Store, .X, .Decrement},
	{0xfe0f, 0x8208, .St, 2, .Store, .Y, .None},
	{0xfe0f, 0x9209, .St, 2, .Store, .Y, .Increment},
	{0xfe0f, 0x920a, .St, 2, .Store, .Y, .Decrement},
	{0xd208, 0x8208, .Std, 2, .Store_Displaced, .Y, .None},
	{0xfe0f, 0x8200, .St, 2, .Store, .Z, .None},
	{0xfe0f, 0x9201, .St, 2, .Store, .Z, .Increment},
	{0xfe0f, 0x9202, .St, 2, .Store, .Z, .Decrement},
	{0xd208, 0x8200, .Std, 2, .Store_Displaced, .Z, .None},
	{0xfe0f, 0x9200, .Sts, 2, .Store_Direct, .None, .None},
	{0xfc00, 0x1800, .Sub, 1, .Registers, .None, .None},
	{0xf000, 0x5000, .Subi, 1, .Register_Immediate, .None, .None},
	{0xfe0f, 0x9402, .Swap, 1, .Register, .None, .None},
	{0xffff, 0x95a8, .Wdr, 1, .None, .None, .None},
	{0xfe0f, 0x9204, .Xch, 2, .Store, .Z, .None},
}

// The instructions which have another name if both registers are the same
@(private = "file")
alias_of :: proc "contextless" (opcode: Avr_Opcode) -> (alias: Avr_Opcode, ok: bool) {
	#partial switch opcode {
	case .Adc:
		return .Rol, true
	case .Add:
		return .Lsl, true
	case .And:
		return .Tst, true
	case .Eor:
		return .Clr, true
	}
	return
}

@(private = "file")
find_encoding :: proc "contextless" (word: u16) -> ^Encoding {
	for &encoding in ENCODINGS {
		if word & encoding.mask == encoding.value {
			return &encoding
		}
	}
	return nil
}

@(private = "file")
size_of_format :: proc "contextless" (format: Avr_Format) -> u8 {
	#partial switch format {
	case .Long_Jump, .Load_Direct, .Store_Direct:
		return 4
	}
	return 2
}

avr_read_word :: proc "contextless" (data: [^]u8, big_endian: bool) -> u16 {
	return u16(data[0]) << 8 | u16(data[1]) if big_endian else u16(data[1]) << 8 | u16(data[0])
}

avr_write_word :: proc "contextless" (data: []u8, word: u16, big_endian: bool) {
	low, high := u8(word), u8(word >> 8)
	data[0], data[1] = (high if big_endian else low), (low if big_endian else high)
}

// Returns 0 if there is no instruction which starts with the word.
avr_instruction_size :: proc "contextless" (word: u16) -> int {
	encoding := find_encoding(word)
	return int(size_of_format(encoding.format)) if encoding != nil else 0
}

// The encoded displacement is in words relative to the following instruction.
avr_relative_offset :: proc "contextless" (field: u16, bits: uint) -> i64 {
	sign := i64(1) << (bits - 1)
	return 2 * (1 + ((i64(field) ~ sign) - sign))
}

@(private = "file")
decode_operands :: proc "contextless" (instruction: ^Avr_Instruction, word, operand: u16, pc: u64, cpu: cstring) {
	// The fields which most formats share
	register := u8(word >> 4 & 0x1f)
	high_register := 16 + u8(word >> 4 & 0xf)
	low_bits := u8(word & 7)
	nibble := u8(word & 0xf)
	port := u8(word >> 5 & 0x30) | nibble
	immediate := u8(word >> 4 & 0xf0) | nibble

	switch instruction.format {
	case .None, .Store_Program:
	case .Flag:
		instruction.flag = Avr_Flag(word >> 4 & 7)
		instruction.is_set = word & 0x80 == 0
	case .Registers:
		instruction.destination = register
		instruction.source = u8(word >> 5 & 0x10) | nibble
		if instruction.destination == instruction.source {
			if alias, ok := alias_of(instruction.opcode); ok {
				instruction.opcode = alias
				instruction.format = .Register
			}
		}
	case .Register, .Load, .Store:
		instruction.destination = register
	case .Multiply_Registers:
		instruction.destination = 16 + u8(word >> 4 & 7)
		instruction.source = 16 + low_bits
	case .High_Registers:
		instruction.destination = high_register
		instruction.source = 16 + nibble
	case .Register_Pairs:
		instruction.destination = u8(word >> 3 & 0x1e)
		instruction.source = nibble * 2
	case .Register_Immediate:
		instruction.destination = high_register
		instruction.immediate = immediate
		if instruction.opcode == .Ldi && immediate == 0xff {
			instruction.opcode = .Ser
			instruction.format = .Register
		}
	case .Pair_Immediate:
		instruction.destination = 24 + u8(word >> 3 & 6)
		instruction.immediate = u8(word >> 2 & 0x30) | nibble
	case .Register_Bit:
		instruction.destination = register
		instruction.bit = low_bits
	case .Port_Bit:
		instruction.port = u8(word >> 3 & 0x1f)
		instruction.bit = low_bits
	case .Register_Port, .Port_Register:
		instruction.destination = register
		instruction.port = port
	case .Branch:
		instruction.flag = Avr_Flag(low_bits)
		instruction.is_set = word & 0x400 == 0
		instruction.target = avr_relative_target(pc, avr_relative_offset(word >> 3 & 0x7f, 7), cpu)
	case .Relative_Jump:
		instruction.target = avr_relative_target(pc, avr_relative_offset(word & 0xfff, 12), cpu)
	case .Long_Jump:
		high := word >> 3 & 0x3e | word & 1
		instruction.target = (u64(high) << 16 | u64(operand)) * 2
	case .Round:
		instruction.immediate = u8(word >> 4 & 0xf)
	case .Load_Displaced, .Store_Displaced:
		instruction.destination = register
		instruction.offset = u8(word >> 8 & 0x20) | u8(word >> 7 & 0x18) | low_bits
	case .Load_Direct, .Store_Direct:
		instruction.destination = register
		instruction.address = operand
	}
}

// needed is the size of the instruction, also if it does not fit in data, and 0 if
// it is unknown.
avr_decode :: proc "contextless" (
	data: []u8,
	pc: u64,
	cpu: cstring,
	big_endian: bool,
) -> (
	instruction: Avr_Instruction,
	needed: int,
	ok: bool,
) {
	if len(data) < 2 {
		return instruction, 2, false
	}
	word := avr_read_word(raw_data(data), big_endian)
	encoding := find_encoding(word)
	if encoding == nil {
		return
	}
	instruction = {
		opcode  = encoding.opcode,
		format  = encoding.format,
		pointer = encoding.pointer,
		update  = encoding.update,
		size    = size_of_format(encoding.format),
		cycles  = encoding.cycles,
		mask    = encoding.mask,
	}
	needed = int(instruction.size)
	if len(data) < needed {
		return
	}
	operand := avr_read_word(raw_data(data[2:]), big_endian) if needed > 2 else 0
	decode_operands(&instruction, word, operand, pc, cpu)
	return instruction, needed, true
}

@(private = "file")
Pointer_Text :: struct {
	prefix, name, suffix: cstring,
}

@(private = "file")
pointer_text :: proc "contextless" (instruction: ^Avr_Instruction) -> (text: Pointer_Text) {
	switch instruction.pointer {
	case .None:
	case .X:
		text.name = "X"
	case .Y:
		text.name = "Y"
	case .Z:
		text.name = "Z"
	}
	is_store := instruction.format == .Store
	text.prefix = "-" if instruction.update == .Decrement else ""
	text.suffix = ("+1" if is_store else "+") if instruction.update == .Increment else ""
	return
}

avr_print :: proc "contextless" (out: ^util.String_Buffer, instruction: ^Avr_Instruction) {
	name := OPCODE_NAMES[instruction.opcode]
	destination := c.uint(instruction.destination)
	source := c.uint(instruction.source)
	port := c.uint(instruction.port)
	bit := c.uint(instruction.bit)
	immediate := c.uint(instruction.immediate)
	offset := c.uint(instruction.offset)
	address := c.uint(instruction.address)

	switch instruction.format {
	case .None, .Flag:
		util.rz_strbuf_set(out, name)
	case .Registers, .Multiply_Registers, .High_Registers, .Register_Pairs:
		util.rz_strbuf_setf(out, "%s r%u, r%u", name, destination, source)
	case .Register:
		util.rz_strbuf_setf(out, "%s r%u", name, destination)
	case .Register_Immediate:
		util.rz_strbuf_setf(out, "%s r%u, 0x%02x", name, destination, immediate)
	case .Pair_Immediate:
		util.rz_strbuf_setf(out, "%s r%u:r%u, 0x%02x", name, destination + 1, destination, immediate)
	case .Register_Bit:
		util.rz_strbuf_setf(out, "%s r%u, %u", name, destination, bit)
	case .Port_Bit:
		util.rz_strbuf_setf(out, "%s 0x%02x, %u", name, port, bit)
	case .Register_Port:
		util.rz_strbuf_setf(out, "%s r%u, 0x%02x", name, destination, port)
	case .Port_Register:
		util.rz_strbuf_setf(out, "%s 0x%02x, r%u", name, port, destination)
	case .Branch, .Relative_Jump, .Long_Jump:
		util.rz_strbuf_setf(out, "%s 0x%llx", name, c.ulonglong(instruction.target))
	case .Round:
		util.rz_strbuf_setf(out, "%s 0x%02x", name, immediate)
	case .Load:
		text := pointer_text(instruction)
		util.rz_strbuf_setf(out, "%s r%u, %s%s%s", name, destination, text.prefix, text.name, text.suffix)
	case .Store:
		text := pointer_text(instruction)
		util.rz_strbuf_setf(out, "%s %s%s%s, r%u", name, text.prefix, text.name, text.suffix, destination)
	case .Load_Displaced:
		util.rz_strbuf_setf(out, "%s r%u, %s+%u", name, destination, pointer_text(instruction).name, offset)
	case .Store_Displaced:
		util.rz_strbuf_setf(out, "%s %s+%u, r%u", name, pointer_text(instruction).name, offset, destination)
	case .Load_Direct:
		util.rz_strbuf_setf(out, "%s r%u, 0x%02x", name, destination, address)
	case .Store_Direct:
		util.rz_strbuf_setf(out, "%s 0x%02x, r%u", name, address, destination)
	case .Store_Program:
		util.rz_strbuf_setf(out, "%s Z+", name)
	}
}

avr_disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	instruction: Avr_Instruction
	ok := util.precondition(data != nil && length != 0)
	if ok {
		instruction, _, ok = avr_decode(data[:max(length, 0)], a.pc, a.cpu, a.big_endian != 0)
	}
	if !ok {
		op.size = 2
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		return op.size
	}
	op.size = c.int(instruction.size)
	avr_print(&op.buf_asm, &instruction)
	return op.size
}
