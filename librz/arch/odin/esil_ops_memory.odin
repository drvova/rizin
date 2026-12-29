// SPDX-FileCopyrightText: 2014-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The operators of ESIL which access memory.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The operations of Esil_Operation in the same order, and those with one operand.
Esil_Memory_Operator :: enum {
	And,
	Or,
	Xor,
	Shift_Left,
	Shift_Right,
	Add,
	Subtract,
	Multiply,
	Divide,
	Modulo,
	Increment,
	Decrement,
}

#assert(int(Esil_Memory_Operator.Modulo) == int(Esil_Operation.Modulo))

@(rodata, private = "file")
failure_messages := [Esil_Memory_Operator]cstring {
	.And         = "esil_mem_andeq_n: invalid parameters\n",
	.Or          = "esil_mem_oreq_n: invalid parameters\n",
	.Xor         = "esil_mem_xoreq_n: invalid parameters\n",
	.Shift_Left  = "esil_mem_lsleq_n: invalid parameters\n",
	.Shift_Right = "esil_mem_lsreq_n: invalid parameters\n",
	.Add         = "esil_mem_addeq_n: invalid parameters\n",
	.Subtract    = "esil_mem_subeq_n: invalid parameters\n",
	.Multiply    = "esil_mem_muleq_n: invalid parameters\n",
	.Divide      = "esil_mem_diveq_n: invalid parameters\n",
	.Modulo      = "esil_mem_modeq_n: invalid parameters\n",
	.Increment   = "esil_mem_inceq_n: invalid parameters\n",
	.Decrement   = "esil_mem_deceq_n: invalid parameters\n",
}

@(private = "file")
load_u64 :: #force_inline proc "contextless" (bytes: [8]u8, big_endian: bool) -> u64 {
	return u64(transmute(u64be)bytes) if big_endian else u64(transmute(u64le)bytes)
}

// Reads a number from the first bytes, at most 8.
@(private = "file")
load_number :: #force_inline proc "contextless" (bytes: [8]u8, big_endian: bool, count: c.int) -> u64 {
	if count < 1 {
		return 0
	}
	if big_endian {
		return load_u64(bytes, true) >> uint(64 - count * 8)
	}
	return load_u64(bytes, false) & esil_mask(count * 8 - 1)
}

// Same as rz_write_ble(), which only knows some widths.
@(private = "file")
store_number :: #force_inline proc "contextless" (
	bytes: ^[8]u8,
	number: u64,
	big_endian: bool,
	width: c.int,
) {
	switch width {
	case 8, 16, 24, 32, 64:
	case:
		return
	}
	count := int(width / 8)
	source :=
		transmute([8]u8)u64be(number << uint(64 - width)) if big_endian else transmute([8]u8)u64le(number)
	for i in 0 ..< count {
		bytes[i] = source[i]
	}
}

// width is 0 for the bits of the analysis.
@(private = "file")
actual_width :: #force_inline proc "contextless" (esil: ^Esil, width: c.int) -> c.int {
	return width if width != 0 else esil_analysis(esil).bits
}

@(private = "file")
poke_packed :: proc "contextless" (esil: ^Esil, operands: Esil_Operands) -> bool {
	addr := esil_operand(esil, operands.target) or_return
	if operands.source == nil {
		return false
	}
	low, high := esil_packed_operand(esil, operands.source) or_return
	bytes: [16]u8
	if bool(esil_analysis(esil).big_endian) {
		bytes = transmute([16]u8)[2]u64be{u64be(high), u64be(low)}
	} else {
		bytes = transmute([16]u8)[2]u64le{u64le(low), u64le(high)}
	}
	rz_analysis_esil_mem_write(esil, addr, raw_data(&bytes), len(bytes))
	return true
}

// Hot. Writes a number and sets the values for the flags. 128 bits are two numbers.
@(private = "file")
poke :: proc "contextless" (esil: ^Esil, width: c.int) -> bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	if width % 8 != 0 {
		return false
	}
	if width == 128 {
		return poke_packed(esil, operands)
	}
	number := esil_operand(esil, operands.source) or_return
	addr := esil_operand(esil, operands.target) or_return
	count := min(8, width / 8) if width >= 0 else 8
	bytes: [8]u8
	// Hooks must not see this read of the old value.
	hook := esil.cb.hook_mem_read
	esil.cb.hook_mem_read = nil
	rz_analysis_esil_mem_read(esil, addr, raw_data(&bytes), count)
	esil.cb.hook_mem_read = hook
	big_endian := bool(esil_analysis(esil).big_endian)
	esil.old = load_number(bytes, big_endian, count)
	esil.cur = number
	esil.lastsz = u8(width)
	store_number(&bytes, number, big_endian, width)
	rz_analysis_esil_mem_write(esil, addr, raw_data(&bytes), count)
	return true
}

// Hot. Pushes a number from memory, or two for 128 bits.
@(private = "file")
peek :: proc "contextless" (esil: ^Esil, width: c.int) -> bool {
	if width & 7 != 0 {
		return false
	}
	text := rz_analysis_esil_pop(esil)
	if text == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot peek memory without specifying an address (esil address: 0x%08llx)\n",
			esil.address,
		)
		return false
	}
	defer util.free(rawptr(text))
	addr := esil_register_or_number(esil, text) or_return
	if width == 128 {
		numbers: [2][8]u8
		rz_analysis_esil_mem_read(esil, addr, ([^]u8)(&numbers), size_of(numbers))
		big_endian := bool(esil_analysis(esil).big_endian)
		low, high := numbers[0], numbers[1]
		if big_endian {
			low, high = high, low
		}
		rz_analysis_esil_pushnum(esil, load_u64(low, big_endian))
		rz_analysis_esil_pushnum(esil, load_u64(high, big_endian))
		return true
	}
	bytes: [8]u8
	count := width / 8
	rz_analysis_esil_mem_read(esil, addr, raw_data(&bytes), count)
	number := load_number(bytes, bool(esil_analysis(esil).big_endian), count)
	rz_analysis_esil_pushnum(esil, number)
	esil.lastsz = u8(width)
	return true
}

@(private = "file")
modify_with_source :: proc "contextless" (esil: ^Esil, operation: Esil_Operation, width: c.int) -> bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	source := esil_operand(esil, operands.source) or_return
	#partial switch operation {
	case .Divide, .Modulo:
		if source == 0 {
			esil_log(
				esil,
				"esil_mem_diveq8: Division by zero!\n" if operation == .Divide else "esil_mem_modeq4: Division by zero!\n",
			)
			esil_divide_by_zero(esil)
			return false
		}
	case .Shift_Left:
		if source > 64 {
			esil_log(esil, "esil_mem_lsleq_n: shift is too big\n")
			return false
		}
	}
	rz_analysis_esil_push(esil, operands.target)
	is_read := peek(esil, width)
	old := esil_pop_operand(esil) or_return
	rz_analysis_esil_pushnum(esil, esil_compute(operation, old, source))
	rz_analysis_esil_push(esil, operands.target)
	return poke(esil, width) && is_read
}

@(private = "file")
modify_by_one :: proc "contextless" (esil: ^Esil, is_increment: bool, width: c.int) -> bool {
	target := rz_analysis_esil_pop(esil)
	if target == nil {
		return false
	}
	defer util.free(rawptr(target))
	rz_analysis_esil_push(esil, target)
	is_read := peek(esil, width)
	old := esil_pop_operand(esil) or_return
	new := old + 1 if is_increment else old - 1
	if is_increment {
		esil.old = old
		esil.cur = new
		esil.lastsz = u8(width)
	}
	rz_analysis_esil_pushnum(esil, new)
	rz_analysis_esil_push(esil, target)
	return poke(esil, width) && is_read
}

@(private = "file")
modify :: proc "contextless" (esil: ^Esil, operator: Esil_Memory_Operator, width: c.int) -> bool {
	ok: bool
	#partial switch operator {
	case .Increment, .Decrement:
		ok = modify_by_one(esil, operator == .Increment, width)
	case:
		ok = modify_with_source(esil, Esil_Operation(operator), width)
	}
	if !ok {
		esil_log(esil, failure_messages[operator])
	}
	return ok
}

// Returns the callback of an operator which changes a number in memory.
esil_memory_operator :: proc "contextless" ($OPERATOR: Esil_Memory_Operator, $WIDTH: c.int) -> Esil_Op_Callback {
	return proc "c" (esil: ^Esil) -> c.bool {
		width := actual_width(esil, WIDTH)
		when OPERATOR == .Multiply {
			switch width {
			case 8, 16, 32, 64:
			case:
				return false
			}
		}
		return c.bool(modify(esil, OPERATOR, width))
	}
}

esil_poke_operator :: proc "contextless" ($WIDTH: c.int) -> Esil_Op_Callback {
	return proc "c" (esil: ^Esil) -> c.bool {
		return c.bool(poke(esil, actual_width(esil, WIDTH)))
	}
}

esil_peek_operator :: proc "contextless" ($WIDTH: c.int) -> Esil_Op_Callback {
	return proc "c" (esil: ^Esil) -> c.bool {
		return c.bool(peek(esil, actual_width(esil, WIDTH)))
	}
}

// =[*] writes registers one after the other. The elements are the address, their
// number and their names.
esil_poke_registers :: proc "c" (esil: ^Esil) -> c.bool {
	target := rz_analysis_esil_pop(esil)
	defer util.free(rawptr(target))
	// Elements which are neither a number nor a register have the size of the one
	// before.
	_, size, is_valid := esil_sized_operand(esil, target)
	if !is_valid {
		return false
	}
	addr, _ := esil_register_or_number(esil, target)
	count_text := rz_analysis_esil_pop(esil)
	if count_text == nil {
		return false
	}
	defer util.free(rawptr(count_text))
	count, _ := esil_register_or_number(esil, count_text)
	bytes: [8]u8
	for _ in 0 ..< count {
		text := rz_analysis_esil_pop(esil)
		if text == nil {
			break
		}
		unused: u64
		rz_analysis_esil_get_parm_size(esil, text, &unused, &size)
		number, _ := esil_register_or_number(esil, text)
		util.free(rawptr(text))
		length := size / 8
		if length > size_of(bytes) {
			if esil.config.verbose != 0 {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Warn,
					nil,
					"Cannot poke a register of %d bits\n",
					size,
				)
			}
			return false
		}
		store_number(&bytes, number, bool(esil_analysis(esil).big_endian), size)
		if rz_analysis_esil_mem_write(esil, addr, raw_data(&bytes), length) != length {
			esil.trap = 1
		}
		addr += u64(length)
	}
	return true
}

// [*] reads registers of 4 bytes, with the same elements as =[*].
esil_peek_registers :: proc "c" (esil: ^Esil) -> c.bool {
	target := rz_analysis_esil_pop(esil)
	if target == nil {
		return false
	}
	defer util.free(rawptr(target))
	addr, _ := esil_register_or_number(esil, target)
	count_text := rz_analysis_esil_pop(esil)
	if count_text == nil {
		return false
	}
	defer util.free(rawptr(count_text))
	count, _ := esil_register_or_number(esil, count_text)
	for _ in 0 ..< count {
		bytes: [4]u8
		name := rz_analysis_esil_pop(esil)
		if name == nil {
			esil_log(esil, "Cannot pop in peek\n")
			return false
		}
		if rz_analysis_esil_mem_read(esil, addr, raw_data(&bytes), size_of(bytes)) == size_of(bytes) {
			big_endian := esil_analysis(esil).big_endian
			number := u32(transmute(u32be)bytes) if bool(big_endian) else u32(transmute(u32le)bytes)
			rz_analysis_esil_reg_write(esil, name, u64(number))
		} else if esil.config.verbose != 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Cannot peek from 0x%08llx\n", addr)
		}
		addr += size_of(bytes)
		util.free(rawptr(name))
	}
	return true
}
