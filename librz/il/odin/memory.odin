// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import "core:c"
import util "rz:util/odin"

// Buffers have addresses of 64 bits.
@(private = "file")
MAX_KEY_SIZE :: 64

// Buffers consist of bytes.
@(private = "file")
VALUE_SIZE :: 8

// Returns nil for unsupported key sizes, which are no violation of a
// precondition.
@(private = "file")
new_memory :: proc "contextless" (buffer: ^util.Buffer, key_size: u32) -> ^Memory {
	if key_size > MAX_KEY_SIZE {
		return nil
	}
	memory := (^Memory)(util.calloc(1, size_of(Memory)))
	if memory != nil {
		memory.buffer = buffer
		memory.key_size = key_size
	}
	return memory
}

// The memory takes the reference of the caller to the buffer, unless it fails.
@(export)
rz_il_mem_new_owned :: proc "c" (buffer: ^util.Buffer, key_size: u32) -> ^Memory {
	if !util.precondition(buffer != nil && key_size != 0) {
		return nil
	}
	return new_memory(buffer, key_size)
}

// The memory adds its own reference to the buffer.
@(export)
rz_il_mem_new_borrowed :: proc "c" (buffer: ^util.Buffer, key_size: u32) -> ^Memory {
	if !util.precondition(buffer != nil && key_size != 0) {
		return nil
	}
	memory := new_memory(buffer, key_size)
	if memory != nil {
		util.rz_buf_ref(buffer)
	}
	return memory
}

@(export)
rz_il_mem_free :: proc "c" (memory: ^Memory) {
	if memory == nil {
		return
	}
	util.rz_buf_free(memory.buffer)
	util.free(memory)
}

@(export)
rz_il_mem_key_len :: proc "c" (memory: ^Memory) -> u32 {
	return memory.key_size
}

// The number of bits of a single value, for all keys.
@(export)
rz_il_mem_value_len :: proc "c" (memory: ^Memory) -> u32 {
	return VALUE_SIZE
}

@(private = "file")
key_size_matches :: #force_inline proc "contextless" (memory: ^Memory, key: ^util.Bit_Vector, procedure: cstring) -> bool {
	if key.len == memory.key_size {
		return true
	}
	util.rz_log(
		procedure,
		#file,
		#line,
		.Error,
		nil,
		"RzIL: Memory key size mismatch (expected size = %u, but got %u)\n",
		memory.key_size,
		key.len,
	)
	return false
}

// Returns zero if the address can't be read.
@(export)
rz_il_mem_load :: proc "c" (memory: ^Memory, key: ^util.Bit_Vector) -> ^util.Bit_Vector {
	if !util.precondition(memory != nil && key != nil) {
		return nil
	}
	if !key_size_matches(memory, key, #procedure) {
		return nil
	}
	value: u8
	util.rz_buf_read_at(memory.buffer, util.rz_bv_to_ut64(key), &value, 1)
	return util.rz_bv_new_from_ut64(VALUE_SIZE, u64(value))
}

@(export)
rz_il_mem_store :: proc "c" (memory: ^Memory, key, value: ^util.Bit_Vector) -> c.bool {
	if !util.precondition(memory != nil && key != nil && value != nil) {
		return false
	}
	if !key_size_matches(memory, key, #procedure) {
		return false
	}
	if value.len != VALUE_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"RzIL: Memory write value size mismatch (expected size = %u, but got %u)\n",
			u32(VALUE_SIZE),
			value.len,
		)
		return false
	}
	data := util.rz_bv_to_ut8(value)
	return util.rz_buf_write_at(memory.buffer, util.rz_bv_to_ut64(key), &data, 1) == 1
}

// Read n_bits at the address into result, without a change of the position of
// the buffer.
@(export)
rz_il_loadw_into :: proc "c" (
	buffer: ^util.Buffer,
	result: ^util.Bit_Vector,
	key: ^util.Bit_Vector,
	n_bits: u32,
	big_endian: c.bool,
) -> c.bool {
	if !util.precondition(buffer != nil && result != nil && key != nil) {
		return false
	}
	address := util.rz_bv_to_ut64(key)
	position := i64(util.rz_buf_tell(buffer))
	defer util.rz_buf_seek(buffer, position, util.BUFFER_SEEK_SET)
	if u64(util.rz_buf_seek(buffer, i64(address), util.BUFFER_SEEK_SET)) != address {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"rz_il_loadw_into: OOB read from invalid address: 0x%llx\n",
			address,
		)
		return false
	}
	util.rz_bv_set_from_buffer_ble(result, buffer, n_bits, big_endian)
	return true
}

@(export)
rz_il_storew :: proc "c" (buffer: ^util.Buffer, key, value: ^util.Bit_Vector, big_endian: c.bool) -> c.bool {
	if !util.precondition(buffer != nil && key != nil && value != nil) {
		return false
	}
	size := util.rz_bv_len_bytes(value)
	inline_data: [32]u8
	data := raw_data(inline_data[:])
	if size > len(inline_data) {
		data = ([^]u8)(util.calloc(c.size_t(size), 1))
		if data == nil {
			return false
		}
	}
	util.rz_bv_set_to_bytes_ble(value, data, big_endian)
	written := util.rz_buf_write_at(buffer, util.rz_bv_to_ut64(key), data, u64(size))
	if size > len(inline_data) {
		util.free(data)
	}
	return written == i64(size)
}

// Returns zero if the address is out of the range of a buffer.
@(export)
rz_il_mem_loadw :: proc "c" (
	memory: ^Memory,
	key: ^util.Bit_Vector,
	n_bits: u32,
	big_endian: c.bool,
) -> ^util.Bit_Vector {
	if !util.precondition(memory != nil && key != nil && n_bits != 0) {
		return nil
	}
	if !key_size_matches(memory, key, #procedure) {
		return nil
	}
	value := util.rz_bv_new(n_bits)
	if value == nil {
		util.warn_if_reached()
		return nil
	}
	if util.rz_buf_seek(memory.buffer, i64(util.rz_bv_to_ut64(key)), util.BUFFER_SEEK_SET) < 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Attempted read beyond ST64_MAX. See issue #5806.",
		)
		return value
	}
	util.rz_bv_set_from_buffer_ble(value, memory.buffer, n_bits, big_endian)
	return value
}

@(export)
rz_il_mem_loadw_into :: proc "c" (
	memory: ^Memory,
	result: ^util.Bit_Vector,
	key: ^util.Bit_Vector,
	n_bits: u32,
	big_endian: c.bool,
) -> c.bool {
	if !util.precondition(memory != nil && key != nil && n_bits != 0) {
		return false
	}
	if !key_size_matches(memory, key, #procedure) {
		return false
	}
	return rz_il_loadw_into(memory.buffer, result, key, n_bits, big_endian)
}

@(export)
rz_il_mem_storew :: proc "c" (memory: ^Memory, key, value: ^util.Bit_Vector, big_endian: c.bool) -> c.bool {
	if !util.precondition(memory != nil && key != nil && value != nil) {
		return false
	}
	if !key_size_matches(memory, key, #procedure) {
		return false
	}
	return rz_il_storew(memory.buffer, key, value, big_endian)
}
