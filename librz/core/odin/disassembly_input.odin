// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The bytes which a listing decodes. The caller supplies the first ones and the others are
// read from the IO.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private)
Disassembly_Input :: struct {
	// The start of the listing
	addr:            u64,
	// Supplied by the caller, borrowed. They can differ from what the IO returns.
	bytes:           []u8,
	// Whether the listing ends with these bytes
	is_limited:      bool,
	max_op_size:     c.int,
	// The bytes which were read ahead
	window:          [^]u8,
	window_addr:     u64,
	window_length:   c.int,
	window_capacity: c.int,
}

// Fills data with the bytes at an address.
@(private)
read_listing_bytes :: proc "contextless" (ds: ^Disassembly, addr: u64, data: []u8) {
	input := &ds.input
	data := data
	addr := addr
	offset := addr - input.addr
	if offset < u64(len(input.bytes)) {
		count := copy(data, input.bytes[offset:])
		data = data[count:]
		addr += u64(count)
	}
	if len(data) > 0 {
		util.memset(raw_data(data), ds.core.io.overflow_byte, uint(len(data)))
		io.rz_io_read_at_mapped(ds.core.io, addr, raw_data(data), uint(len(data)))
	}
}

// At least the needed bytes at an address, or as many as a limited listing has there. nil if
// there are none.
@(private = "file")
listing_bytes :: proc "contextless" (ds: ^Disassembly, addr: u64, needed: c.int) -> []u8 {
	input := &ds.input
	offset := addr - input.addr
	if offset < u64(len(input.bytes)) {
		bytes := input.bytes[offset:]
		if input.is_limited || len(bytes) >= int(needed) {
			return bytes
		}
	}
	if input.is_limited {
		return nil
	}
	offset = addr - input.window_addr
	if offset < u64(input.window_length) && input.window_length - c.int(offset) >= needed {
		return input.window[offset:input.window_length]
	}
	return read_window(ds, addr, needed)
}

@(private = "file")
read_window :: proc "contextless" (ds: ^Disassembly, addr: u64, needed: c.int) -> []u8 {
	SMALLEST :: 256
	input := &ds.input
	size := max(SMALLEST, needed)
	if addr == input.window_addr && size > input.window_capacity && input.window_capacity <= max(c.int) / 2 {
		// The same bytes were not enough before
		size = max(size, 2 * input.window_capacity)
	}
	if u64(size - 1) > max(u64) - addr {
		size = c.int(max(u64) - addr) + 1
	}
	if size > input.window_capacity {
		window := ([^]u8)(util.realloc(input.window, uint(size)))
		if window == nil {
			return nil
		}
		input.window = window
		input.window_capacity = size
	}
	read_listing_bytes(ds, addr, input.window[:size])
	input.window_addr = addr
	input.window_length = size
	return input.window[:size]
}

// Decodes the operation at an address, with as many bytes as the architecture asks for.
// Returns the bytes from there on, or nil if there are none.
@(private)
decode_operation :: proc "contextless" (
	ds: ^Disassembly,
	addr: u64,
	op: ^arch.Analysis_Op,
	mask: c.uint,
) -> []u8 {
	is_limited := ds.input.is_limited
	mask := mask if is_limited else mask | arch.OP_MASK_INPUT_SIZE
	needed := ds.input.max_op_size
	for {
		bytes := listing_bytes(ds, addr, needed)
		if bytes == nil {
			return nil
		}
		length := c.int(len(bytes))
		size := arch.rz_analysis_op(ds.core.analysis, op, addr, raw_data(bytes), u64(length), mask)
		// Less than -1 is the negative number of bytes which are needed
		if size >= -1 || size == min(c.int) || is_limited || -size <= length || length < needed {
			return bytes
		}
		needed = -size
		arch.rz_analysis_op_fini(op)
	}
}

@(private)
decode_for_reference_lines :: proc "c" (user: rawptr, addr: u64, op: ^arch.Analysis_Op) -> c.int {
	ds := (^Disassembly)(user)
	if decode_operation(ds, addr, op, arch.OP_MASK_BASIC | arch.OP_MASK_HINT) == nil {
		return 0
	}
	return max(op.size, 1)
}
