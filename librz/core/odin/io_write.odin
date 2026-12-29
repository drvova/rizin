// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Writing of numbers, texts, instructions and blocks.
package rz_core

import "base:intrinsics"
import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RzCoreWriteOp.
Write_Operation :: enum c.int {
	Byte_Swap_2,
	Byte_Swap_4,
	Byte_Swap_8,
	Add,
	Sub,
	Div,
	Mul,
	And,
	Or,
	Xor,
	Shift_Left,
	Shift_Right,
}

@(private = "file")
store_number :: #force_inline proc "contextless" (data: [^]u8, value: u64, size: int, is_big_endian: bool) {
	for i in 0 ..< size {
		position := size - 1 - i if is_big_endian else i
		data[i] = u8(value >> uint(8 * position))
	}
}

@(private = "file")
load_number :: #force_inline proc "contextless" (data: [^]u8, size: int, is_big_endian: bool) -> (value: u64) {
	for i in 0 ..< size {
		position := size - 1 - i if is_big_endian else i
		value |= u64(data[i]) << uint(8 * position)
	}
	return value
}

// Writes the bytes of the hexadecimal text and returns their number, or a negative number on
// failure.
@(export)
rz_core_write_hexpair :: proc "c" (core: ^Core, addr: u64, pairs: cstring) -> c.int {
	if !util.precondition(core != nil && pairs != nil) {
		return 0
	}
	data := ([^]u8)(util.malloc(c.size_t(len(pairs) + 1)))
	if data == nil {
		return 0
	}
	size := util.rz_hex_str2bin(([^]u8)(pairs), data)
	if size < 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not convert hexpair '%s' to bin data\n",
			pairs,
		)
	} else if !rz_core_write_at(core, addr, data, size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not write hexpair '%s' at %llx\n", pairs, addr)
		size = -1
	}
	util.free(data)
	return size
}

// Repeats the data until the block is full.
@(export)
rz_core_write_block :: proc "c" (core: ^Core, addr: u64, data: [^]u8, size: c.size_t) -> c.bool {
	if !util.precondition(core != nil && data != nil) {
		return false
	}
	block_size := c.int(core.blocksize)
	block := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
	if block == nil {
		return false
	}
	util.rz_mem_copyloop(block, data, block_size, c.int(size))
	ok := rz_core_write_at(core, addr, block, block_size)
	if !ok {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not write cyclic data (%d bytes) at %llx\n",
			block_size,
			addr,
		)
	}
	util.free(block)
	return ok
}

@(private = "file")
write_code :: proc "contextless" (core: ^Core, code: ^arch.Asm_Code) -> c.int {
	if rz_core_write_at(core, core.offset, code.bytes, code.len) {
		return code.len
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Cannot write %d bytes at 0x%llx address\n",
		code.len,
		core.offset,
	)
	core.num.value = 1
	return -1
}

// Writes the instructions to the current offset. Returns the number of bytes, or -1 on failure.
@(export)
rz_core_write_assembly :: proc "c" (core: ^Core, addr: u64, instructions: cstring) -> c.int {
	if !util.precondition(core != nil && instructions != nil) {
		return -1
	}
	arch.rz_asm_set_pc(core.rasm, core.offset)
	code := arch.rz_asm_massemble(core.rasm, instructions)
	if code == nil {
		return -1
	}
	result := write_code(core, code) if code.len > 0 else 0
	arch.rz_asm_code_free(code)
	return result
}

// Replaces the instruction at the current offset and fills the rest of its bytes with nop.
// Returns the number of bytes, or -1 on failure, which includes instructions that do not fit.
@(export)
rz_core_write_assembly_fill :: proc "c" (core: ^Core, addr: u64, instructions: cstring) -> c.int {
	if !util.precondition(core != nil && instructions != nil) {
		return -1
	}
	arch.rz_asm_set_pc(core.rasm, core.offset)
	code := arch.rz_asm_massemble(core.rasm, instructions)
	if code == nil {
		return -1
	}
	if code.len <= 0 {
		arch.rz_asm_code_free(code)
		return 0
	}

	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	size := arch.rz_analysis_op(
		core.analysis,
		&op,
		core.offset,
		loaded_block(core),
		u64(core.blocksize),
		arch.OP_MASK_BASIC,
	)
	result: c.int = -1
	if size < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid instruction at %llx\n", core.offset)
	} else if op.size < code.len {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Instructions do not fit at %llx\n", core.offset)
	} else {
		rz_core_hack(core, "nop")
		result = write_code(core, code)
	}
	arch.rz_analysis_op_fini(&op)
	arch.rz_asm_code_free(code)
	return result
}

// Writes a number of 1, 2, 4 or 8 bytes. The size 0 stands for 4 bytes, or 8 if the value needs
// them.
@(export)
rz_core_write_value_at :: proc "c" (core: ^Core, addr, value: u64, size: c.int) -> c.bool {
	if !util.precondition(size == 0 || size == 1 || size == 2 || size == 4 || size == 8) {
		return false
	}
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	core.num.value = 0
	used_size := size
	if used_size == 0 {
		used_size = 8 if value > u64(max(u32)) else 4
	}
	data: [8]u8
	store_number(&data[0], value, int(used_size), is_big_endian)
	if !rz_core_write_at(core, addr, &data[0], used_size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not write %d bytes at %llx\n", used_size, addr)
		core.num.value = 1
		return false
	}
	return true
}

// Adds to the number of 1, 2, 4 or 8 bytes at the address.
@(export)
rz_core_write_value_inc_at :: proc "c" (core: ^Core, addr: u64, addend: i64, size: c.int) -> c.bool {
	if !util.precondition(size == 1 || size == 2 || size == 4 || size == 8) {
		return false
	}
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	data: [8]u8
	if !io.rz_io_read_at_mapped(core.io, addr, &data[0], c.size_t(size)) {
		return false
	}
	value := load_number(&data[0], int(size), is_big_endian)
	store_number(&data[0], value + u64(addend), int(size), is_big_endian)
	if !rz_core_write_at(core, addr, &data[0], size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not write %d bytes at %llx\n", size, addr)
		return false
	}
	return true
}

// Writes the unescaped text and extra bytes of its terminator.
@(private = "file")
write_text :: proc "contextless" (core: ^Core, addr: u64, text: cstring, extra: c.int) -> c.bool {
	unescaped := ([^]u8)(util.rz_str_dup(text))
	if unescaped == nil {
		return false
	}
	size := util.rz_str_unescape(unescaped)
	ok := rz_core_write_at(core, addr, unescaped, size + extra)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not write '%s' at %llx\n", text, addr)
	}
	util.free(unescaped)
	return ok
}

@(export)
rz_core_write_string_at :: proc "c" (core: ^Core, addr: u64, text: cstring) -> c.bool {
	if !util.precondition(core != nil && text != nil) {
		return false
	}
	return write_text(core, addr, text, 0)
}

@(export)
rz_core_write_string_zero_at :: proc "c" (core: ^Core, addr: u64, text: cstring) -> c.bool {
	if !util.precondition(core != nil && text != nil) {
		return false
	}
	return write_text(core, addr, text, 1)
}

// Writes the unescaped text with two bytes for each character, and its terminator.
@(export)
rz_core_write_string_wide_at :: proc "c" (core: ^Core, addr: u64, text: cstring) -> c.bool {
	if !util.precondition(core != nil && text != nil) {
		return false
	}
	unescaped := ([^]u8)(util.rz_str_dup(text))
	if unescaped == nil {
		return false
	}
	size := util.rz_str_unescape(unescaped)
	ok: c.bool
	if size >= 1 {
		count := int(size) + 1
		wide := ([^]u8)(util.calloc(c.size_t(count), 2))
		if wide != nil {
			for i in 0 ..< count {
				wide[2 * i] = unescaped[i]
			}
			ok = rz_core_write_at(core, addr, wide, c.int(2 * count))
			if !ok {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"Could not write wide string '%s' at %llx\n",
					text,
					addr,
				)
			}
			util.free(wide)
		}
	}
	util.free(unescaped)
	return ok
}

// Writes a byte with the length of the unescaped text before it.
@(export)
rz_core_write_length_string_at :: proc "c" (core: ^Core, addr: u64, text: cstring) -> c.bool {
	if !util.precondition(core != nil && text != nil) {
		return false
	}
	unescaped := ([^]u8)(util.rz_str_dup(text))
	if unescaped == nil {
		return false
	}
	size := util.rz_str_unescape(unescaped)
	length := u8(size)
	ok := rz_core_write_at(core, addr, &length, 1) && rz_core_write_at(core, addr + 1, unescaped, size)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not write length+'%s' at %llx\n", text, addr)
	}
	util.free(unescaped)
	return ok
}

// Writes the bytes of the hexadecimal text as base64.
@(export)
rz_core_write_base64_at :: proc "c" (core: ^Core, addr: u64, pairs: cstring) -> c.bool {
	if !util.precondition(core != nil && pairs != nil) {
		return false
	}
	size := c.size_t(len(pairs) + 1)
	data := ([^]u8)(util.malloc(size))
	if data == nil {
		return false
	}
	data_size := util.rz_hex_str2bin(([^]u8)(pairs), data)
	if data_size <= 0 {
		util.free(data)
		return false
	}
	encoded := ([^]u8)(util.calloc(size + 1, 4))
	if encoded == nil {
		util.free(data)
		return false
	}
	length := util.rz_base64_encode(encoded, data, c.size_t(data_size))
	util.free(data)
	ok: c.bool
	if length != 0 {
		ok = rz_core_write_at(core, addr, encoded, c.int(length))
		if !ok {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Could not write base64 encoded string '%s' at %llx\n",
				pairs,
				addr,
			)
		}
	}
	util.free(encoded)
	return ok
}

@(export)
rz_core_write_base64d_at :: proc "c" (core: ^Core, addr: u64, text: cstring) -> c.bool {
	if !util.precondition(core != nil && text != nil) {
		return false
	}
	data := ([^]u8)(util.malloc(c.size_t(len(text) + 1)))
	if data == nil {
		return false
	}
	size := util.rz_base64_decode(data, ([^]u8)(text), -1)
	ok: c.bool
	if size >= 0 {
		ok = rz_core_write_at(core, addr, data, c.int(size))
		if !ok {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Could not write base64 decoded string '%s' at %llx\n",
				text,
				addr,
			)
		}
	}
	util.free(data)
	return ok
}

@(export)
rz_core_write_random_at :: proc "c" (core: ^Core, addr: u64, size: c.size_t) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	data := ([^]u8)(util.malloc(size))
	if data == nil {
		return false
	}
	util.rz_num_irand()
	util.rz_interrupt_break_push(core.intr, nil, nil)
	for i := c.size_t(0); i < size && !util.rz_interrupt_is_breaked(core.intr); i += 1 {
		data[i] = u8(util.rz_num_rand32(256))
	}
	is_interrupted := util.rz_interrupt_is_breaked(core.intr)
	util.rz_interrupt_break_pop(core.intr)
	if is_interrupted {
		util.free(data)
		return false
	}
	ok := rz_core_write_at(core, addr, data, c.int(size))
	if !ok {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not write random data of length %zd at %llx\n",
			i64(size),
			addr,
		)
	}
	util.free(data)
	return ok
}

@(private = "file")
swap_numbers :: proc "contextless" (data: []u8, $T: typeid) {
	for i := 0; i + size_of(T) <= len(data); i += size_of(T) {
		number := (^T)(&data[i])
		intrinsics.unaligned_store(number, intrinsics.byte_swap(intrinsics.unaligned_load(number)))
	}
}

// Reads the block at the address and applies the operation. The operands are repeated for all
// bytes. Returns the owned block and its size.
@(export)
rz_core_transform_op :: proc "c" (
	core: ^Core,
	addr: u64,
	operation: Write_Operation,
	operands: [^]u8,
	operand_count: c.size_t,
	size: ^c.size_t,
) -> [^]u8 {
	if !util.precondition(core != nil) || !util.precondition(size != nil) {
		return nil
	}
	if operation >= .Add && operation <= .Shift_Right && !util.precondition(operands != nil) {
		return nil
	}
	block := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
	if block == nil {
		return nil
	}
	length := io.rz_io_nread_at(core.io, addr, block, c.size_t(core.blocksize))
	if length < 0 {
		util.free(block)
		return nil
	}
	size^ = c.size_t(length)

	data := block[:length]
	switch operation {
	case .Byte_Swap_2:
		swap_numbers(data, u16)
	case .Byte_Swap_4:
		swap_numbers(data, u32)
	case .Byte_Swap_8:
		swap_numbers(data, u64)
	case .Add, .Sub, .Div, .Mul, .And, .Or, .Xor, .Shift_Left, .Shift_Right:
		count := max(int(operand_count), 1)
		index := 0
		for &value in data {
			operand := operands[index]
			index = index + 1 if index + 1 < count else 0
			#partial switch operation {
			case .Add:
				value += operand
			case .Sub:
				value -= operand
			case .Div:
				value = value / operand if operand != 0 else 0
			case .Mul:
				value *= operand
			case .And:
				value &= operand
			case .Or:
				value |= operand
			case .Xor:
				value ~= operand
			case .Shift_Left:
				value <<= operand
			case .Shift_Right:
				value >>= operand
			}
		}
	case:
		util.warn_if_reached()
	}
	return block
}

// Applies the operation to the block at the address, see rz_core_transform_op().
@(export)
rz_core_write_block_op_at :: proc "c" (
	core: ^Core,
	addr: u64,
	operation: Write_Operation,
	operands: [^]u8,
	operand_count: c.size_t,
) -> c.bool {
	size: c.size_t
	block := rz_core_transform_op(core, addr, operation, operands, operand_count, &size)
	if block == nil {
		return false
	}
	ok := rz_core_write_at(core, addr, block, c.int(size))
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not write block operation at %llx\n", addr)
	}
	util.free(block)
	return ok
}

// Fills the block with numbers of 1, 2, 4 or 8 bytes. They start with from, differ by step and
// start again behind to. Without a to above from they only wrap at their size. If the last one
// does not fit into the block, only its first bytes are written.
@(export)
rz_core_write_seq_at :: proc "c" (core: ^Core, addr, from, to, step: u64, value_size: c.int) -> c.bool {
	if !util.precondition(core != nil) ||
	   !util.precondition(value_size == 1 || value_size == 2 || value_size == 4 || value_size == 8) {
		return false
	}
	largest := max(u64) >> uint(64 - 8 * value_size)
	if !util.precondition(from <= largest) || !util.precondition(to <= largest) {
		return false
	}
	size := int(value_size)
	block_size := int(core.blocksize)
	block := ([^]u8)(util.calloc(c.size_t(block_size + size_of(u64)), 1))
	if block == nil {
		return false
	}
	// 0 for all numbers of 8 bytes
	count := largest + 1 if to <= from else to - from + 1
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	delta: u64
	for i := 0; i < block_size; i += size {
		store_number(block[i:], from + delta, size, is_big_endian)
		delta += step
		if count != 0 {
			delta %= count
		}
	}
	ok := rz_core_write_at(core, addr, block, c.int(block_size))
	if !ok {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not write sequence [%lld, %lld] step=%lld,value_size=%d at %llx\n",
			from,
			to,
			step,
			value_size,
			addr,
		)
	}
	util.free(block)
	return ok
}

@(export)
rz_core_write_duplicate_at :: proc "c" (core: ^Core, addr, from: u64, size: c.int) -> c.bool {
	if !util.precondition(core != nil) || !util.precondition(size >= 0) {
		return false
	}
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return false
	}
	read := io.rz_io_nread_at(core.io, from, data, c.size_t(size))
	ok: c.bool
	if read < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read data from %llx.\n", from)
	} else {
		ok = rz_core_write_at(core, addr, data, read)
		if !ok {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot write %d bytes to %llx.\n", read, addr)
		}
	}
	util.free(data)
	return ok
}
