// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The relocations of the TMS320C6000 are instructions of a stack machine, see
// "Common Object File Format" (SPRAAO8). Several of them calculate a value, and
// the last one stores it in a field.

// Mirrors COFF_REL_C6000_*. The other types do not change data, but end an
// expression.
@(private = "file")
Operation :: enum u16 {
	// Add the symbol to a field, without the stack.
	Relative_8          = 0x000f,
	Relative_16         = 0x0010,
	Relative_32         = 0x0011,
	Add                 = 0x4000,
	Subtract            = 0x4001,
	Negate              = 0x4002,
	Multiply            = 0x4003,
	Divide              = 0x4004,
	Modulo              = 0x4005,
	Shift_Right         = 0x4006,
	Shift_Right_Signed  = 0x4007,
	Shift_Left          = 0x4008,
	And                 = 0x4009,
	Or                  = 0x400a,
	Xor                 = 0x400b,
	Not                 = 0x400c,
	Store_Unsigned      = 0x400f,
	Store_Signed        = 0x4010,
	Push_Symbol         = 0x4011,
	Push_Signed         = 0x4012,
	Push_Unsigned       = 0x4013,
	Store_Word          = 0x4016,
}

// The bits of a word in which a value is stored.
@(private = "file")
Field :: struct {
	start:     u8,
	size:      u8,
	// The number of bits of the word.
	container: u8,
	reserved:  u8,
}

@(private = "file")
STACK_SIZE :: 16

@(private = "file")
Expression :: struct {
	stack:         [STACK_SIZE]u64,
	depth:         int,
	// The last one, or nil.
	symbol:        ^Bin_Symbol,
	// Whether one of the symbols has no address.
	is_unresolved: bool,
}

@(private = "file")
reset :: #force_inline proc "contextless" (expression: ^Expression) {
	expression.depth = 0
	expression.symbol = nil
	expression.is_unresolved = false
}

// Values are lost if the stack is full.
@(private = "file")
push :: proc "contextless" (expression: ^Expression, value: u64) {
	if expression.depth < STACK_SIZE {
		expression.stack[expression.depth] = value
		expression.depth += 1
	}
}

@(private = "file")
combine :: proc "contextless" (a, b: u64, operation: Operation) -> u64 {
	#partial switch operation {
	case .Add:
		return a + b
	case .Subtract:
		return a - b
	case .Multiply:
		return a * b
	case .Divide:
		return a / b if b != 0 else 0
	case .Modulo:
		return a % b if b != 0 else 0
	case .Shift_Right:
		return a >> b
	case .Shift_Right_Signed:
		return u64(i64(a) >> b) if b < 64 else 0
	case .Shift_Left:
		return a << b
	case .And:
		return a & b
	case .Or:
		return a | b
	case .Xor:
		return a ~ b
	}
	return 0
}

// Calculates with the values on the stack. Nothing happens if there are too few.
@(private = "file")
calculate :: proc "contextless" (expression: ^Expression, operation: Operation) {
	depth := expression.depth
	#partial switch operation {
	case .Negate, .Not:
		if depth >= 1 {
			top := &expression.stack[depth - 1]
			top^ = -top^ if operation == .Negate else ~top^
		}
	case:
		if depth >= 2 {
			first := &expression.stack[depth - 2]
			first^ = combine(first^, expression.stack[depth - 1], operation)
			expression.depth -= 1
		}
	}
}

@(private = "file")
replace_bits :: proc "contextless" (
	object: ^Coff_Object,
	paddr: u64,
	field: Field,
	value: u64,
	$T: typeid,
) -> Coff_Patch {
	word: T
	if !buffer_read(object.buffer, paddr, &word) {
		return {}
	}
	big_endian := bool(object.big_endian)
	mask := u64(1) << field.size - 1
	word = coff_byte_order(word, big_endian) &~ T(mask << field.start) | T((value & mask) << field.start)
	return coff_patch(word, big_endian)
}

// Returns the new bytes of the word with the field, none if the field is invalid
// or the word is not in the file.
@(private = "file")
store_field :: proc "contextless" (object: ^Coff_Object, paddr: u64, field: Field, value: u64) -> Coff_Patch {
	if field.size == 0 || int(field.start) + int(field.size) > int(field.container) {
		return {}
	}
	switch field.container {
	case 32:
		return replace_bits(object, paddr, field, value, u32)
	case 16:
		return replace_bits(object, paddr, field, value, u16)
	case 8:
		return replace_bits(object, paddr, field, value, u8)
	}
	return {}
}

@(private = "file")
type_of_container :: proc "contextless" (container: u8) -> Bin_Reloc_Type {
	switch container {
	case 16:
		return .Bits_16
	case 8:
		return .Bits_8
	}
	return .Bits_32
}

// Stores the last value on the stack, which ends the expression.
@(private = "file")
emit_store :: proc "contextless" (
	object: ^Coff_Object,
	sink: Coff_Reloc_Sink,
	section: int,
	entry: Coff_Reloc,
	expression: ^Expression,
) {
	if expression.depth == 0 {
		return
	}
	value := expression.stack[expression.depth - 1]
	symbol := expression.symbol
	field := transmute(Field)entry.symbol
	reloc := Bin_Reloc {
		symbol       = symbol,
		target_vaddr = symbol.vaddr if symbol != nil else value,
		type         = type_of_container(field.container),
		print_name   = "R_C6000_STFLD",
	}
	coff_set_reloc_address(object, &reloc, section, entry.vaddr)
	patch := store_field(object, reloc.paddr, field, value)
	if expression.is_unresolved {
		patch.size = 0
	}
	coff_emit_reloc(sink, &reloc, &patch)
	reset(expression)
}

@(private = "file")
read_addend :: proc "contextless" (object: ^Coff_Object, paddr: u64, $T: typeid) -> i64 {
	value: T
	return i64(coff_byte_order(value, bool(object.big_endian))) if buffer_read(object.buffer, paddr, &value) else 0
}

// Adds the symbol to a field that is a whole word.
@(private = "file")
emit_relative :: proc "contextless" (
	object: ^Coff_Object,
	sink: Coff_Reloc_Sink,
	section: int,
	entry: Coff_Reloc,
	operation: Operation,
) {
	symbol := (^Bin_Symbol)(util.ht_up_find(object.bin_symbols, u64(entry.symbol), nil))
	if symbol == nil {
		return
	}
	reloc := Bin_Reloc {
		symbol       = symbol,
		target_vaddr = symbol.vaddr,
		additive     = true,
	}
	coff_set_reloc_address(object, &reloc, section, entry.vaddr)
	bits: u8
	#partial switch operation {
	case .Relative_32:
		bits = 32
		reloc.print_name = "R_C6000_RELLONG"
		reloc.addend = read_addend(object, reloc.paddr, u32)
	case .Relative_16:
		bits = 16
		reloc.print_name = "R_C6000_RELWORD"
		reloc.addend = read_addend(object, reloc.paddr, u16)
	case .Relative_8:
		bits = 8
		reloc.print_name = "R_C6000_RELBYTE"
		reloc.addend = read_addend(object, reloc.paddr, u8)
	}
	reloc.type = type_of_container(bits)
	patch := store_field(object, reloc.paddr, {size = bits, container = bits}, symbol.vaddr + u64(reloc.addend))
	if symbol.vaddr == max(u64) {
		patch.size = 0
	}
	coff_emit_reloc(sink, &reloc, &patch)
}

@(private = "file")
emit_section :: proc "contextless" (object: ^Coff_Object, sink: Coff_Reloc_Sink, index: int) {
	section := &coff_section_headers(object)[index]
	expression: Expression
	offset := u64(section.relocs_offset)
	for _ in 0 ..< section.reloc_count {
		entry, ok := coff_read_reloc(object, &offset)
		if !ok {
			return
		}
		operation := Operation(entry.type)
		switch operation {
		case .Push_Symbol:
			symbol := (^Bin_Symbol)(util.ht_up_find(object.bin_symbols, u64(entry.symbol), nil))
			push(&expression, symbol.vaddr if symbol != nil else 0)
			if symbol != nil {
				expression.symbol = symbol
				expression.is_unresolved |= symbol.vaddr == max(u64)
			}
		case .Push_Unsigned:
			push(&expression, u64(entry.symbol))
		case .Push_Signed:
			push(&expression, u64(i64(i32(entry.symbol))))
		case .Add ..= .Not:
			calculate(&expression, operation)
		case .Store_Unsigned, .Store_Signed, .Store_Word:
			emit_store(object, sink, index, entry, &expression)
		case .Relative_8, .Relative_16, .Relative_32:
			reset(&expression)
			emit_relative(object, sink, index, entry, operation)
		case:
			reset(&expression)
		}
	}
}

coff_emit_c6000_relocs :: proc "contextless" (object: ^Coff_Object, sink: Coff_Reloc_Sink) {
	if object.section_vaddrs == nil {
		return
	}
	for &section, i in coff_section_headers(object) {
		if section.reloc_count != 0 && coff_has_relocs_in_file(object, &section) {
			emit_section(object, sink, i)
		}
	}
}
