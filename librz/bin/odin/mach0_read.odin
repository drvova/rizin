// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The buffer from which structures are read and their byte order.
Mach0_Source :: struct {
	buffer:     ^util.Buffer,
	big_endian: bool,
}

// Consecutive members of a structure with the same width in bytes: 1, 2, 4 or 8.
Mach0_Run :: struct {
	width: u32,
	count: u32,
}

mach0_source :: #force_inline proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) -> Mach0_Source {
	return {buffer, bool(object.big_endian)}
}

@(private = "file")
swap_run :: proc "contextless" (bytes: [^]u8, run: Mach0_Run) {
	swap_values :: #force_inline proc "contextless" (bytes: [^]u8, count: u32, $T: typeid) {
		for i in 0 ..< int(count) {
			value := intrinsics.unaligned_load((^T)(bytes[i * size_of(T):]))
			intrinsics.unaligned_store((^T)(bytes[i * size_of(T):]), intrinsics.byte_swap(value))
		}
	}
	switch run.width {
	case 2:
		swap_values(bytes, run.count, u16)
	case 4:
		swap_values(bytes, run.count, u32)
	case 8:
		swap_values(bytes, run.count, u64)
	}
}

// Whether one read of several members gives the same result as a read of each of
// them. A read of a sparse buffer succeeds with a gap in it, but not with one at
// its end.
mach0_reads_records :: #force_inline proc "contextless" (buffer: ^util.Buffer) -> bool {
	return buffer.type != .Sparse
}

// Reads the members one by one. The members before the first one that cannot be
// read are set in the destination, the rest keeps its value.
@(private = "file")
read_members :: #force_no_inline proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	destination: [^]u8,
	runs: []Mach0_Run,
) -> bool {
	position := 0
	for run in runs {
		for _ in 0 ..< run.count {
			value: [8]u8
			if util.rz_buf_read_at(source.buffer, offset^, raw_data(value[:]), u64(run.width)) != i64(run.width) {
				return false
			}
			if source.big_endian {
				swap_run(raw_data(value[:]), {run.width, 1})
			}
			intrinsics.mem_copy_non_overlapping(destination[position:], raw_data(value[:]), int(run.width))
			position += int(run.width)
			offset^ += u64(run.width)
		}
	}
	return true
}

@(private = "file")
read_runs :: proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	destination: [^]u8,
	runs: []Mach0_Run,
) -> bool {
	STAGE_SIZE :: 512
	size := 0
	for run in runs {
		size += int(run.width * run.count)
	}
	stage: [STAGE_SIZE]u8 = ---
	if size > STAGE_SIZE ||
	   !mach0_reads_records(source.buffer) ||
	   util.rz_buf_read_at(source.buffer, offset^, raw_data(stage[:]), u64(size)) != i64(size) {
		return read_members(source, offset, destination, runs)
	}
	if source.big_endian {
		position := 0
		for run in runs {
			swap_run(raw_data(stage[position:]), run)
			position += int(run.width * run.count)
		}
	}
	intrinsics.mem_copy_non_overlapping(destination, raw_data(stage[:]), size)
	offset^ += u64(size)
	return true
}

// Reads the members described by the runs, which start at the beginning of the
// value and have no padding, and moves the offset after them. If this fails, the
// value has the members before the end of the data.
mach0_read :: #force_inline proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	value: ^$T,
	runs: ..Mach0_Run,
) -> bool {
	return read_runs(source, offset, ([^]u8)(value), runs)
}

// mach0_read() for a value which consists only of members of 32 bits.
mach0_read_words :: #force_inline proc "contextless" (source: Mach0_Source, offset: ^u64, value: ^$T) -> bool {
	#assert(size_of(T) % 4 == 0)
	return mach0_read(source, offset, value, Mach0_Run{4, size_of(T) / 4})
}

// mach0_read() for a value which consists only of members of 64 bits.
mach0_read_longs :: #force_inline proc "contextless" (source: Mach0_Source, offset: ^u64, value: ^$T) -> bool {
	#assert(size_of(T) % 8 == 0)
	return mach0_read(source, offset, value, Mach0_Run{8, size_of(T) / 8})
}

// Hot path for the symbol table. Reads elements whose members are described by
// the runs. The contents of the elements are undefined if this fails.
mach0_read_elements :: proc "contextless" (
	source: Mach0_Source,
	offset: u64,
	elements: []$T,
	runs: ..Mach0_Run,
) -> bool {
	size := u64(len(elements)) * size_of(T)
	if !mach0_reads_records(source.buffer) ||
	   util.rz_buf_read_at(source.buffer, offset, ([^]u8)(raw_data(elements)), size) != i64(size) {
		// The buffer can have the elements but return less than the requested size.
		cursor := offset
		for &element in elements {
			read_members(source, &cursor, ([^]u8)(&element), runs) or_return
		}
		return true
	}
	if source.big_endian {
		for &element in elements {
			position := 0
			for run in runs {
				swap_run(([^]u8)(&element)[position:], run)
				position += int(run.width * run.count)
			}
		}
	}
	return true
}

mach0_read_bytes :: #force_inline proc "contextless" (
	buffer: ^util.Buffer,
	offset: u64,
	bytes: [^]u8,
	size: u64,
) -> bool {
	return util.rz_buf_read_at(buffer, offset, bytes, size) == i64(size)
}

// Reads pieces of the given size and returns how many could be read. A buffer
// can return less than the requested size although there is more, so what one
// read does not return is read piece by piece.
mach0_read_pieces :: proc "contextless" (
	buffer: ^util.Buffer,
	offset: u64,
	bytes: [^]u8,
	piece_size: u64,
	count: u64,
) -> u64 {
	done := u64(max(util.rz_buf_read_at(buffer, offset, bytes, count * piece_size), 0)) / piece_size
	for done < count && mach0_read_bytes(buffer, offset + done * piece_size, bytes[done * piece_size:], piece_size) {
		done += 1
	}
	return done
}

// The text of a member which is not terminated if it uses all bytes.
mach0_fixed_text :: #force_inline proc "contextless" (text: ^[$N]u8) -> string {
	length := 0
	for length < N && text[length] != 0 {
		length += 1
	}
	return string(text[:length])
}

// Reads the number at the cursor. Returns max(u64) if it is malformed.
mach0_read_uleb128 :: proc "contextless" (cursor: ^[^]u8, end: [^]u8) -> u64 {
	remaining := int(uintptr(end)) - int(uintptr(cursor^))
	if remaining <= 0 {
		log_error("mach0: uleb128 out of bounds\n", "read_uleb128")
		return max(u64)
	}
	if cursor[0] < 0x80 {
		value := u64(cursor[0])
		cursor^ = cursor[1:]
		return value
	}
	// rz_uleb128() treats max(i32) as an unknown length.
	length := c.int(min(remaining, int(max(i32)) - 1))
	message: cstring
	value: u64
	next := util.rz_uleb128(cursor^, length, &value, &message)
	if next != nil {
		cursor^ = next
	}
	if message != nil {
		log_text(.Error, "mach0: %s", message, "read_uleb128")
		util.free(rawptr(message))
		return max(u64)
	}
	return value
}
