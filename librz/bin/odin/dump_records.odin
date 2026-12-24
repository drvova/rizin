// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Helpers for the little formats of dumps and firmware: minidumps, kernel dumps, MDT,
// MBN, MediaTek and XBE.
package rz_bin

import "base:intrinsics"
import util "rz:util/odin"

// Reads a little endian record without padding. It fails if not all of its bytes can be
// read, then the record can be changed.
dump_read :: #force_inline proc "contextless" (buffer: ^util.Buffer, offset: u64, record: ^$T) -> bool {
	return pe_read(buffer, offset, record) && dump_has_bytes(buffer, offset, size_of(T))
}

// One read succeeds in a sparse buffer although there are gaps before its end. Slices and
// buffers of other modules can refer to such a buffer.
dump_has_bytes :: proc "contextless" (buffer: ^util.Buffer, offset, size: u64) -> bool {
	#partial switch buffer.type {
	case .Sparse, .Ref, .Custom:
		for i in 0 ..< size {
			value: u8
			if util.rz_buf_read_at(buffer, offset + i, &value, 1) != 1 {
				return false
			}
		}
	}
	return true
}

// Adds a copy of the content to a vector of pointers. The strings of the content belong to
// the vector afterwards.
dump_append :: proc "contextless" (vector: ^util.Pointer_Vector, content: $T) -> bool {
	element := (^T)(util.malloc(size_of(T)))
	if element == nil {
		return false
	}
	element^ = content
	if !append_pointer(vector, element) {
		util.free(element)
		return false
	}
	return true
}

// An unsigned member of a record which is shown in the structure of the file.
Dump_Member :: struct {
	name:   cstring,
	offset: uintptr,
	// 1, 2, 4 or 8 bytes.
	size:   int,
	is_hex: bool,
}

dump_add_members :: proc "contextless" (output: ^util.Structured_Data, record: rawptr, members: []Dump_Member) {
	for &member in members {
		at := rawptr(uintptr(record) + member.offset)
		value: u64
		switch member.size {
		case 1:
			value = u64((^u8)(at)^)
		case 2:
			value = u64(intrinsics.unaligned_load((^u16)(at)))
		case 4:
			value = u64(intrinsics.unaligned_load((^u32)(at)))
		case:
			value = intrinsics.unaligned_load((^u64)(at))
		}
		util.rz_structured_data_map_add_unsigned(output, member.name, value, member.is_hex)
	}
}
