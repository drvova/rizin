// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Decodes the instructions of the TMS320C28x.
//
// Only the addressing modes of AMODE = 0 are known; a location byte from 0x80 to
// 0xbf means the same with AMODE = 1.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:encoding/endian"
import "core:math/bits"
import util "rz:util/odin"

// The core addresses words of 16 bits, Rizin addresses bytes.
C28X_WORD_BYTES :: 2

// Always, also if an instruction has no condition.
C28X_CONDITION_UNC :: 0xf

// Only the top four bits are fixed in every row. By its top twelve bits an
// opcode has about one candidate on average and a few dozen at most.
@(private = "file")
KEY_BITS :: 12

@(private = "file")
KEYS :: 1 << KEY_BITS

@(private = "file")
KEY_SHIFT :: 32 - KEY_BITS

// The numbers of the candidates of all keys follow, in the order of the table for
// each key.
@(private = "file")
Index :: struct {
	// The first candidate of each key, and the end of the last ones.
	start: [KEYS + 1]u16,
}

@(private = "file")
candidates_of :: proc "contextless" (index: ^Index) -> [^]u16 {
	return ([^]u16)(([^]Index)(index)[1:])
}

// Visits the keys of the opcodes which a row can match, starting with rest = 0.
@(private = "file")
next_key :: proc "contextless" (row: ^C28x_Row, rest: ^u32) -> (key: u32, ok: bool) {
	if rest^ >= KEYS {
		return
	}
	free := ~(row.mask >> KEY_SHIFT) & (KEYS - 1)
	key = row.match >> KEY_SHIFT | rest^
	rest^ = KEYS if rest^ == free else (rest^ - free) & free
	return key, true
}

@(export)
c28x_index_new :: proc "c" () -> rawptr {
	start: [KEYS + 1]u16
	for &row in C28X_ROWS {
		rest: u32
		for key in next_key(&row, &rest) {
			start[key + 1] += 1
		}
	}
	for key in 0 ..< KEYS {
		start[key + 1] += start[key]
	}
	index := (^Index)(libc.malloc(size_of(Index) + size_of(u16) * uint(start[KEYS])))
	if index == nil {
		return nil
	}
	index.start = start
	candidates := candidates_of(index)
	for &row, number in C28X_ROWS {
		rest: u32
		for key in next_key(&row, &rest) {
			candidates[start[key]] = u16(number)
			start[key] += 1
		}
	}
	return index
}

@(export)
c28x_index_free :: proc "c" (index: rawptr) {
	libc.free(index)
}

@(private = "file")
find_row :: proc "contextless" (index: ^Index, opcode: u32) -> (best: ^C28x_Row) {
	key := opcode >> KEY_SHIFT
	fixed: u32
	for number in candidates_of(index)[index.start[key]:index.start[key + 1]] {
		row := &C28X_ROWS[number]
		if opcode & row.mask == row.match && bits.count_ones(row.mask) > fixed {
			best = row
			fixed = bits.count_ones(row.mask)
		}
	}
	return
}

// A register which 16 and 32 bit accesses name by the same three bits.
@(private = "file")
Location_Register :: struct {
	narrow: C28x_Register,
	wide:   C28x_Register,
}

// The locations 0xa8 to 0xad. A 32 bit access ignores the lowest bit of the
// halves. 0xad has no meaning for it.
@(rodata, private = "file")
LOCATION_REGISTERS := [6]Location_Register{{.Ah, .Acc}, {.Al, .Acc}, {.Ph, .P}, {.Pl, .P}, {.T, .Xt}, {.Sp, .None}}

@(rodata, private = "file")
XAR_MODES := [4]C28x_Address_Mode{.Xar_Postinc, .Xar_Predec, .Xar_Ar0, .Xar_Ar1}

// The locations 0xb8 to 0xbf.
@(rodata, private = "file")
POINTER_MODES := [8]C28x_Address_Mode {
	.Arp,
	.Arp_Postinc,
	.Arp_Postdec,
	.Arp_Idx_Inc,
	.Arp_Idx_Dec,
	.Sp_Postinc,
	.Sp_Predec,
	.Circ,
}

// loc16 and loc32, see SPRU430F Table 5-1.
@(private = "file")
decode_location :: proc "contextless" (location: u8, wide: bool, operand: ^C28x_Operand) {
	low := location & 7
	middle := location >> 3 & 7
	operand.kind = .Mem
	operand.wide = wide
	switch location >> 6 {
	case 0:
		operand.mode = .Dp
		operand.off = location & 0x3f
	case 1:
		operand.mode = .Sp
		operand.off = location & 0x3f
	case 3:
		operand.mode = .Xar_Imm
		operand.arn = low
		operand.off = middle
	case:
		switch middle {
		case 0 ..= 3:
			operand.mode = XAR_MODES[middle]
			operand.arn = low
		case 4:
			operand.mode = .Reg
			operand.reg = (C28x_Register.Xar0 if wide else C28x_Register.Ar0) + C28x_Register(low)
		case 5:
			if low >= 6 {
				operand.mode = .Arp_Br_Inc if low == 6 else .Arp_Br_Dec
				return
			}
			registers := LOCATION_REGISTERS[low]
			operand.reg = registers.wide if wide else registers.narrow
			operand.mode = .None if operand.reg == .None else .Reg
		case 6:
			operand.mode = .Arp_Set
			operand.arn = low
		case:
			operand.mode = POINTER_MODES[low]
		}
	}
}

@(private = "file")
bits_at :: #force_inline proc "contextless" (opcode: u32, low, width: u8) -> u32 {
	return opcode >> low & (1 << width - 1)
}

@(private = "file")
sign_extend :: proc "contextless" (value: u32, width: u8) -> i64 {
	sign := i64(1) << (width - 1)
	return (i64(value) ~ sign) - sign
}

// How many registers a field can name whose value 0 is the given one. The other
// values are reserved, dis2000 prints no operand for them.
@(private = "file")
selectable_registers :: proc "contextless" (first: C28x_Register) -> u32 {
	#partial switch first {
	case .Vr0:
		return 9
	case .R4h, .R4l:
		return 4
	case .Vt0:
		return 2
	}
	return 8
}

@(private = "file")
decode_operand :: proc "contextless" (field: C28x_Field, opcode: u32, address: u64, operand: ^C28x_Operand) {
	value := bits_at(opcode, field.low, field.width)
	parameter := field.parameter
	operand.imm = i64(value)
	switch field.kind {
	case .Register, .Register_Low, .Register_High:
		first := C28x_Register(parameter)
		operand.imm = 0
		if field.width != 0 && value >= selectable_registers(first) {
			operand.kind = .None
			return
		}
		operand.kind = .Reg_Low if field.kind == .Register_Low else .Reg_High if field.kind == .Register_High else .Reg
		operand.reg = first + C28x_Register(value)
	case .Vcu_Split:
		// The lowest bit of the register is in the first word.
		high := bits_at(opcode, u8(parameter), 3 - field.width)
		operand.kind = .Reg
		operand.reg = .Vr0 + C28x_Register(value | high << field.width)
		operand.imm = 0
	case .Ax:
		// SPRU430F does not say which value is AH. The compiled code does: the ABI
		// returns 16 bit values in AL, and the code for that has a 0.
		operand.kind = .Reg
		operand.reg = .Ah if value != 0 else .Al
		operand.byte_sel = u8(parameter)
		operand.imm = 0
	case .Arp:
		operand.kind = .Reg
		operand.reg = .Arp
	case .Location:
		decode_location(u8(value), parameter != 0, operand)
		operand.imm = 0
	case .Indirect:
		operand.kind = .Mem
		operand.mode = C28x_Address_Mode(parameter)
		operand.arn = u8(value) if field.width != 0 else field.low
		operand.imm = 0
	case .Unsigned:
		operand.kind = .Imm
	case .Signed:
		operand.kind = .Imm
		operand.is_signed = true
		operand.imm = sign_extend(value, field.width)
	case .Split_Unsigned:
		high := bits_at(opcode, u8(parameter), 16 - field.width)
		operand.kind = .Imm
		operand.imm = i64(high << field.width | value)
	case .Constant:
		operand.kind = .Imm
		operand.imm = i64(parameter)
	case .Decimal:
		operand.kind = .Immdec
	case .Decimal_Suffix:
		operand.kind = .Immcolon
	case .Shift, .Constant_Shift:
		operand.kind = .Shift
		operand.imm += i64(parameter)
	case .Vcu_Shift_Left:
		operand.kind = .Vshl
	case .Vcu_Shift_Right:
		operand.kind = .Vshr
	case .Product_Shift:
		operand.kind = .Imm
		operand.is_signed = true
		operand.imm = 1 - i64(value)
	case .Condition:
		operand.kind = .Cond
		operand.imm += i64(parameter)
	case .Relative:
		operand.kind = .Pcrel
		operand.imm = i64(address) + sign_extend(value, field.width) * C28X_WORD_BYTES
	case .Program_Address, .Program_Data, .Program_Data_Paged, .Data_Address:
		#partial switch field.kind {
		case .Program_Address:
			operand.kind = .Pma
		case .Program_Data:
			operand.kind = .Pma_Ind
		case .Program_Data_Paged:
			operand.kind = .Pma_Dp
		case:
			operand.kind = .Dma
		}
		operand.imm = i64(u32(parameter) << 16 | value) * C28X_WORD_BYTES
	case .Port:
		operand.kind = .Port
	case .Mode_Bits:
		operand.kind = .Mode
	case .Interrupt:
		operand.kind = .Intr
	case .Fpu_Condition:
		// dis2000 prints nothing for the reserved codes 6 to 9.
		operand.kind = .None if value >= 6 && value <= 9 else .Fcond
	case .Fpu_Flags:
		operand.kind = .Fflags
	case .Fpu_Flag_Values:
		operand.kind = .Fsetflg
		operand.mask = u16(bits_at(opcode, u8(parameter), field.width))
	case .Float_Zero:
		operand.kind = .Fzero
	case .Parallel:
		operand.kind = .Par
		operand.imm = i64(parameter)
	case .Vsm_Pair:
		operand.kind = .Vsmpair
	}
}

// The address of the instruction in bytes is the base of relative targets.
@(export)
c28x_decode :: proc "c" (index: rawptr, code: [^]u8, length: c.int, address: u64, instruction: ^C28x_Instruction) -> c.bool {
	if !util.precondition(index != nil && code != nil && instruction != nil) || length < C28X_WORD_BYTES {
		return false
	}
	instruction^ = {
		cond = C28X_CONDITION_UNC,
	}
	opcode := u32(endian.unchecked_get_u16le(code[:2])) << 16
	if length >= 4 {
		// A word which does not belong to the instruction does no harm, as no row
		// for a single word looks at it.
		opcode |= u32(endian.unchecked_get_u16le(code[2:4]))
	}
	row := find_row((^Index)(index), opcode)
	if row == nil || c.int(row.size) > length {
		return false
	}
	instruction.word = opcode if row.size > C28X_WORD_BYTES else opcode & 0xffff0000
	instruction.size = u32(row.size)
	instruction.id = row.id
	instruction.mnemonic = C28X_MNEMONICS[row.id]
	instruction.op_type = c.int(row.type)
	instruction.nops = row.count
	instruction.repeatable = row.repeatable
	for field, i in row.operands[:row.count] {
		operand := &instruction.ops[i]
		decode_operand(field, opcode, address, operand)
		if operand.kind == .Cond {
			instruction.cond = u8(operand.imm)
		}
	}
	return true
}

// The caller frees the vector, but not the names in it.
@(export)
c28x_mnemonics :: proc "c" () -> ^util.Pointer_Vector {
	names := util.rz_pvector_new(nil)
	if names == nil {
		return nil
	}
	for &name, id in C28X_MNEMONICS {
		if id != .Invalid {
			util.rz_vector_push(&names.v, &name)
		}
	}
	return names
}
