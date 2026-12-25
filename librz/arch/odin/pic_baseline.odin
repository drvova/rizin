// SPDX-FileCopyrightText: 2018-2025 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The encoding of the baseline PIC, some of the 10Fxxx, 12Fxxx and 16Fxxx.
package rz_arch

@(private = "file")
FILE_MASK :: 0x1f

pic_baseline_decode :: proc "contextless" (
	data: []u8,
	address: u64,
) -> (
	instruction: Pic_Midrange_Instruction,
	ok: bool,
) {
	if len(data) < PIC_MIDRANGE_SIZE {
		return
	}
	word := pic_read_word(data)
	if word > 0xfff {
		return
	}
	instruction, ok = decode_word(word)
	instruction.address = address
	instruction.baseline = true
	return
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
	return {opcode = opcode, format = .File, file = Pic_Midrange_File(word & FILE_MASK)}, true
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
			file = Pic_Midrange_File(word & FILE_MASK),
			to_file = word & 0x20 != 0,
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
			file = Pic_Midrange_File(word & FILE_MASK),
			bit = u8(word >> 5 & 7),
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
decode_word :: proc "contextless" (word: u16) -> (instruction: Pic_Midrange_Instruction, ok: bool) {
	switch word >> 6 {
	case 0x00:
		return decode_control(word)
	case 0x01:
		if word & 0x20 != 0 {
			return file_only(.Clrf, word)
		}
		if word & FILE_MASK == 0 {
			return simple(.Clrw)
		}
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
	case 0x20 ..= 0x23:
		return literal(.Retlw, word & 0xff)
	case 0x24 ..= 0x27:
		return literal(.Call, word & 0xff)
	case 0x28 ..= 0x2f:
		return literal(.Goto, word & 0x1ff)
	case 0x30 ..= 0x33:
		return literal(.Movlw, word & 0xff)
	case 0x34 ..= 0x37:
		return literal(.Iorlw, word & 0xff)
	case 0x38 ..= 0x3b:
		return literal(.Andlw, word & 0xff)
	case 0x3c ..= 0x3f:
		return literal(.Xorlw, word & 0xff)
	}
	return
}

// The instructions whose six upper bits are 0.
@(private = "file")
decode_control :: proc "contextless" (word: u16) -> (instruction: Pic_Midrange_Instruction, ok: bool) {
	switch word {
	case 0x00:
		return simple(.Nop)
	case 0x02:
		return simple(.Option)
	case 0x03:
		return simple(.Sleep)
	case 0x04:
		return simple(.Clrwdt)
	case 0x01, 0x05 ..= 0x07:
		return {opcode = .Tris, format = .Port, file = Pic_Midrange_File(word)}, true
	case 0x10 ..= 0x17:
		return literal(.Movlb, word & 7)
	case 0x1e:
		return simple(.Return)
	case 0x1f:
		return simple(.Retfie)
	case 0x20 ..= 0x3f:
		return file_only(.Movwf, word)
	}
	return
}
