// SPDX-FileCopyrightText: 2008-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
Access :: enum {
	// Read the readable maps.
	Read,
	// Like Read, but stop at the first byte which can't be read.
	Read_Prefix,
	Write,
}

// The slice is invalid after a change of the maps.
@(private = "file")
visible_items :: #force_inline proc "contextless" (io: ^Io) -> []util.Skyline_Item {
	return ([^]util.Skyline_Item)(io.map_skyline.v.a)[:io.map_skyline.v.len]
}

// The index of the first item which contains addr or starts behind it.
@(private = "file")
find_item :: #force_inline proc "contextless" (items: []util.Skyline_Item, addr: u64) -> int {
	low, high := 0, len(items)
	for low < high {
		middle := low + (high - low) / 2
		interval := items[middle].interval
		if interval.addr + interval.size - 1 < addr {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

// Visits the maps in a range of virtual addresses, which continues at 0 behind
// the last address. Returns the number of bytes or a negative error for
// Read_Prefix. Otherwise it returns 1 if there is a map in the range and all
// operations were complete, and 0 if not.
@(private = "file")
access_maps :: proc "contextless" (io: ^Io, addr: u64, data: [^]u8, length: u64, $ACCESS: Access) -> i64 {
	IS_PREFIX :: ACCESS == .Read_Prefix
	PERM :: PERM_W when ACCESS == .Write else PERM_R

	// Only for the other modes
	is_mapped, is_complete := false, !IS_PREFIX
	offset: u64
	for i := find_item(visible_items(io), addr); offset < length; i += 1 {
		// A plugin or the handler of an event can have changed the maps.
		items := visible_items(io)
		if i >= len(items) {
			i = 0
		}
		if len(items) == 0 || items[i].interval.size == 0 {
			// An empty map at 0 is the only item, because it hides all others.
			break
		}
		interval := items[i].interval
		skipped := addr + offset - interval.addr
		if skipped >= interval.size {
			// Skip the gap up to the item.
			gap := -skipped
			if IS_PREFIX || gap >= length - offset {
				break
			}
			offset += gap
			skipped = 0
		}
		count := min(length - offset, interval.size - skipped)
		mapped := (^Map)(items[i].user)
		is_mapped = true
		if mapped.perm & PERM != PERM && io.p_cache == 0 {
			when IS_PREFIX {
				break
			} else {
				is_complete = false
				offset += count
				continue
			}
		}
		paddr := mapped.delta + addr + offset - mapped.interval.addr
		result: c.int
		when ACCESS == .Write {
			result = rz_io_fd_write_at(io, mapped.fd, paddr, data[offset:], c.size_t(count))
		} else {
			result = rz_io_fd_read_at(io, mapped.fd, paddr, data[offset:], c.size_t(count))
		}
		if i64(result) != i64(count) {
			when IS_PREFIX {
				return i64(result) if result < 0 else i64(offset) + i64(result)
			} else {
				is_complete = false
			}
		}
		offset += count
	}
	if IS_PREFIX {
		return i64(offset)
	}
	return 1 if is_mapped && is_complete else 0
}

@(private = "file")
fill :: #force_inline proc "contextless" (io: ^Io, data: [^]u8, length: c.size_t) {
	if io.ff != 0 {
		util.memset(data, io.overflow_byte, length)
	}
}

// Reads from the current descriptor.
@(export)
rz_io_pread_at :: proc "c" (io: ^Io, paddr: u64, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && data != nil) {
		return -1
	}
	fill(io, data, length)
	return rz_io_desc_read_at(io.descriptor, paddr, data, length)
}

// Writes to the current descriptor.
@(export)
rz_io_pwrite_at :: proc "c" (io: ^Io, paddr: u64, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && data != nil && length > 0) {
		return -1
	}
	return rz_io_desc_write_at(io.descriptor, paddr, data, length)
}

// Returns true if there is a map in the range and all reads of maps are
// complete.
@(export)
rz_io_vread_at_mapped :: proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.bool {
	if !util.precondition(io != nil && data != nil && length > 0) {
		return false
	}
	fill(io, data, length)
	return access_maps(io, addr, data, u64(length), .Read) != 0
}

// Reads from virtual or physical addresses, depending on io.va. Unmapped parts
// are filled if io.ff is set. Returns true if there is something in the range,
// and all reads of maps are complete.
@(export)
rz_io_read_at_mapped :: proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.bool {
	if !util.precondition(io != nil && data != nil) || length < 1 {
		return false
	}
	fill(io, data, length)
	ok: bool
	if io.va != 0 {
		ok = access_maps(io, addr, data, u64(length), .Read) != 0
	} else {
		ok = rz_io_desc_read_at(io.descriptor, addr, data, length) > 0
	}
	if io.cached & PERM_R != 0 && rz_io_cache_read(io, addr, data, length, nil) {
		ok = true
	}
	return c.bool(ok)
}

// Like rz_io_read_at_mapped(), but stops at the first virtual address that is
// not mapped. Returns the number of bytes or a negative number on failure. The
// cache is only used for these bytes, also where it has more.
@(export)
rz_io_nread_at :: proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && data != nil) {
		return -1
	}
	if length == 0 {
		return 0
	}
	fill(io, data, length)
	count: c.int
	if io.va != 0 {
		count = c.int(access_maps(io, addr, data, u64(length), .Read_Prefix))
	} else {
		count = rz_io_desc_read_at(io.descriptor, addr, data, length)
	}
	if count > 0 && io.cached & PERM_R != 0 {
		rz_io_cache_read(io, addr, data, c.size_t(count), nil)
	}
	return count
}

// Returns a buffer with the result of rz_io_nread_at(), or nil if that did not
// read anything. The buffer always has length bytes. Those which could not be
// read are filled if io.ff is set, and 0 otherwise.
@(export)
rz_io_nread_at_new_buf :: proc "c" (io: ^Io, addr: u64, length: c.size_t) -> ^util.Buffer {
	if !util.precondition(io != nil && length > 0) {
		return nil
	}
	data := ([^]u8)(util.calloc(length, 1))
	if data == nil {
		return nil
	}
	if rz_io_nread_at(io, addr, data, length) <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read from IO.\n")
		util.free(data)
		return nil
	}
	buffer := util.rz_buf_new_from_bytes(data, u64(length))
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to initialize RzBuffer.\n")
		util.free(data)
	}
	return buffer
}

// Writes to the cache, or to virtual or physical addresses, depending on
// io.cached and io.va. Returns true if the range is mapped somewhere and all
// writes are complete.
@(export)
rz_io_write_at :: proc "c" (io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.bool {
	if !util.precondition(io != nil && data != nil && length > 0) {
		return false
	}
	source := data
	if io.write_mask != nil {
		source = ([^]u8)(util.malloc(length))
		if source == nil {
			return false
		}
		mask := io.write_mask[:io.write_mask_length]
		mask_index := 0
		for i in 0 ..< int(length) {
			source[i] = data[i] & mask[mask_index]
			mask_index += 1
			if mask_index == len(mask) {
				mask_index = 0
			}
		}
	}
	defer if source != data {
		util.free(source)
	}
	switch {
	case io.cached & PERM_W != 0:
		return rz_io_cache_write(io, addr, source, length)
	case io.va != 0:
		return access_maps(io, addr, source, u64(length), .Write) != 0
	}
	return rz_io_pwrite_at(io, addr, source, length) > 0
}

// Reads at the current offset and moves it if that succeeds.
@(export)
rz_io_read :: proc "c" (io: ^Io, data: [^]u8, length: c.size_t) -> c.bool {
	if io == nil || !rz_io_read_at_mapped(io, io.offset, data, length) {
		return false
	}
	io.offset += u64(length)
	return true
}

// Writes at the current offset and moves it if that succeeds.
@(export)
rz_io_write :: proc "c" (io: ^Io, data: [^]u8, length: c.size_t) -> c.bool {
	if io == nil || data == nil || length == 0 || !rz_io_write_at(io, io.offset, data, length) {
		return false
	}
	io.offset += u64(length)
	return true
}

// All data which is written is combined with mask, which repeats after its last
// byte. An empty one removes the current mask.
@(export)
rz_io_set_write_mask :: proc "c" (io: ^Io, mask: [^]u8, length: c.size_t) -> c.bool {
	if !util.precondition(io != nil) ||
	   !util.precondition(mask != nil || length == 0) ||
	   !util.precondition(length <= c.size_t(max(c.int))) {
		return false
	}
	copy: [^]u8
	if length > 0 {
		copy = ([^]u8)(util.rz_mem_dup(mask, c.int(length)))
		if copy == nil {
			return false
		}
	}
	util.free(io.write_mask)
	io.write_mask = copy
	io.write_mask_length = c.int(length)
	return true
}

// Ignores the permissions of the map.
@(export)
rz_io_addr_is_mapped :: proc "c" (io: ^Io, addr: u64) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	return io.va != 0 && rz_io_map_get(io, addr) != nil
}

// Returns whether the topmost map at the address has all permissions, or is
// readable if perm is 0. If io.va is not set, the current descriptor is checked
// instead.
@(export)
rz_io_is_valid_offset :: proc "c" (io: ^Io, addr: u64, perm: c.int) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	if io.va != 0 {
		required := perm if perm != 0 else PERM_R
		mapped := rz_io_map_get(io, addr)
		return mapped != nil && mapped.perm & required == required
	}
	if io.descriptor == nil || addr > rz_io_desc_size(io.descriptor) {
		return false
	}
	return io.descriptor.perm & perm == perm
}

// Reads a number whose size in bytes is limited to the range from 1 to 8. The
// value is max(u64) if there is no integer of this size.
@(export)
rz_io_read_i :: proc "c" (io: ^Io, addr: u64, value: ^u64, requested_size: c.int, big_endian: c.bool) -> c.bool {
	if !util.precondition(io != nil && value != nil) {
		return false
	}
	size := clamp(requested_size, 1, 8)
	bytes: [8]u8
	if !rz_io_read_at_mapped(io, addr, raw_data(&bytes), c.size_t(size)) {
		return false
	}
	data := raw_data(&bytes)
	switch size {
	case 1:
		value^ = u64(bytes[0])
	case 2:
		number := intrinsics.unaligned_load((^u16)(data))
		value^ = u64(u16(transmute(u16be)number) if big_endian else u16(transmute(u16le)number))
	case 4:
		number := intrinsics.unaligned_load((^u32)(data))
		value^ = u64(u32(transmute(u32be)number) if big_endian else u32(transmute(u32le)number))
	case 8:
		number := intrinsics.unaligned_load((^u64)(data))
		value^ = u64(transmute(u64be)number) if big_endian else u64(transmute(u64le)number)
	case:
		value^ = max(u64)
	}
	return true
}

// Writes the low bytes of a number. Their number is limited to the range from 1
// to 8.
@(export)
rz_io_write_i :: proc "c" (io: ^Io, addr: u64, value: ^u64, requested_size: c.int, big_endian: c.bool) -> c.bool {
	if !util.precondition(io != nil && value != nil) {
		return false
	}
	size := clamp(requested_size, 1, 8)
	bytes: [8]u8
	for i in 0 ..< size {
		bytes[size - 1 - i if big_endian else i] = u8(value^ >> (8 * u64(i)))
	}
	return rz_io_write_at(io, addr, raw_data(&bytes), c.size_t(size))
}
