// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import util "rz:util/odin"

// The types of kernelcache.h. test_kernelcache_layout checks the C side.

// Mirrors RzXNUKernelCacheFileRange.
Kernelcache_Range :: struct {
	offset: u64,
	size:   u64,
}

// Mirrors RzXNUKernelCacheRebaseInfo.
Kernelcache_Rebase_Info :: struct {
	// The starts of chains of pointers. Their size is unknown, max(u64).
	ranges:      [^]Kernelcache_Range,
	n_ranges:    u64,
	// Unit of the distance between two pointers in bytes.
	multiplier:  u64,
	kernel_base: u64,
}

// Mirrors RzXNUKernelCacheParsedPointer.
Kernelcache_Pointer :: struct {
	address: u64,
}

// Mirrors RzXNUKernelCacheObj.
Kernelcache :: struct {
	cache_buf:             ^util.Buffer,
	// Has the decoded pointers, nil if there are none to decode.
	patched_buf:           ^util.Buffer,
	prelink_info:          ^Cf_Dict,
	pa2va_exec:            u64,
	pa2va_data:            u64,
	// Private to the plugin, nil if there are none.
	kexts:                 ^Kext_Index,
	mach0:                 ^Mach0_Object(u64),
	rebase_info:           ^Kernelcache_Rebase_Info,
	original_io_read:      proc "c" (^io.Io, ^io.Descriptor, [^]u8, c.int) -> c.int,
	rebase_info_populated: c.bool,
	kexts_initialized:     c.bool,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Kernelcache_Range) == 16)
	#assert(size_of(Kernelcache_Rebase_Info) == 32)
	#assert(size_of(Kernelcache_Pointer) == 8)
	#assert(offset_of(Kernelcache, prelink_info) == 16)
	#assert(offset_of(Kernelcache, pa2va_exec) == 24)
	#assert(offset_of(Kernelcache, kexts) == 40)
	#assert(offset_of(Kernelcache, rebase_info) == 56)
	#assert(offset_of(Kernelcache, original_io_read) == 64)
	#assert(offset_of(Kernelcache, rebase_info_populated) == 72)
	#assert(offset_of(Kernelcache, kexts_initialized) == 73)
	#assert(size_of(Kernelcache) == 80)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	has_chained_fixups_64 :: proc(object: ^Mach0_Object(u64)) -> c.bool ---
	// Write the decoded pointers of all chains into the buffer.
	patch_chained_fixups_64 :: proc(object: ^Mach0_Object(u64), buffer: ^util.Buffer) -> c.bool ---
}

// The fields of a pointer which is encoded in a chain.
@(private = "file")
POINTER_IS_BIND :: 1 << 62
@(private = "file")
POINTER_IS_AUTHENTICATED :: 1 << 63
@(private = "file")
POINTER_DELTA_SHIFT :: 51
@(private = "file")
POINTER_DELTA_MASK :: 0x7ff

// Whether the load commands are those of a kernel. ok is false if there is a
// command which a kernel never has, or a truncated one.
@(private = "file")
has_kernel_commands :: proc "contextless" (buffer: ^util.Buffer, size: u64, count: u32) -> (is_kernel, ok: bool) {
	has_thread, has_kext, has_kernel_address: bool
	cursor := u64(size_of(Mach0_Header(u64)))
	for _ in 0 ..< count {
		if cursor >= size {
			break
		}
		command: Mach0_Command_Header
		cache_read(buffer, cursor, &command) or_return
		#partial switch command.cmd {
		case .Fileset_Entry:
			has_kext = true
		case .Unix_Thread:
			has_thread = true
		case .Load_Dylib, .Load_Weak_Dylib, .Lazy_Load_Dylib:
			return false, false
		case .Segment_64:
			if !has_kernel_address {
				address: i64
				cache_read(buffer, cursor + u64(offset_of(Mach0_Segment_Command(u64), vmaddr)), &address) or_return
				has_kernel_address = address < 0
			}
		}
		if command.cmdsize < size_of(command) {
			// The next command would be this one again.
			break
		}
		cursor += u64(command.cmdsize)
	}
	return has_kext || (has_thread && has_kernel_address), true
}

@(export)
rz_xnu_kernelcache_buf_is_kernelcache :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	size := util.rz_buf_size(buffer)
	header: Mach0_Header(u64)
	if size < size_of(header) || !cache_read(buffer, 0, &header) || header.cputype != .Arm64 {
		return false
	}
	if header.filetype == .Fileset {
		return true
	}
	if .Pie not_in header.flags {
		return false
	}
	is_kernel, ok := has_kernel_commands(buffer, size, header.ncmds)
	return ok && is_kernel
}

// Decode a pointer to a virtual address.
kernelcache_decode :: #force_inline proc "contextless" (cache: ^Kernelcache, encoded: u64) -> u64 {
	// The logic of ios12_kernel_cache_helper.py in Synacktiv/kernelcache-laundering.
	ADDRESS_MASK :: 0x7ffffffffff
	SIGN_BIT :: 0x40000000000
	SIGN_EXTENSION :: 0xfffc0000000000
	TAG_SHIFT :: 13
	TAG_MASK :: 0xff00000000000000
	OFFSET_MASK :: 0xffffffff
	if encoded & POINTER_IS_BIND != 0 || cache.rebase_info == nil {
		return encoded
	}
	if encoded & POINTER_IS_AUTHENTICATED != 0 {
		return cache.rebase_info.kernel_base + (encoded & OFFSET_MASK)
	}
	address := ((encoded << TAG_SHIFT) & TAG_MASK) | (encoded & ADDRESS_MASK)
	return address | SIGN_EXTENSION if encoded & SIGN_BIT != 0 else address
}

@(export)
rz_xnu_kernelcache_parse_pointer :: proc "c" (pointer: ^Kernelcache_Pointer, encoded: u64, cache: ^Kernelcache) -> c.bool {
	pointer.address = kernelcache_decode(cache, encoded)
	return true
}

@(private = "file")
rebase_offset_to_paddr :: proc "contextless" (info: ^Kernelcache_Rebase_Info, sections: []Mach0_Section, offset: u64) -> u64 {
	address := info.kernel_base + offset
	for &section in sections {
		if section.addr <= address && address < section.addr + section.vsize {
			return section.offset + (address - section.addr)
		}
	}
	return offset
}

// Turn the starts of the chains, which are offsets from the base of the kernel,
// into physical addresses.
@(private = "file")
populate_rebase_info :: proc "contextless" (cache: ^Kernelcache) {
	if cache.rebase_info_populated {
		return
	}
	cache.rebase_info_populated = true
	sections := cache_sections(cache.mach0)
	defer cache_free_sections(sections)
	info := cache.rebase_info
	for &range in info.ranges[:info.n_ranges] {
		range.offset = rebase_offset_to_paddr(info, sections, range.offset)
	}
}

// Write the decoded pointers of a chain. visited has a bit for each offset whose
// pointer was already decoded. A chain which joins another one ends there, else
// overlapping chains in a malformed file would take quadratic time.
@(private = "file")
rebase_chain :: proc "contextless" (cache: ^Kernelcache, output: ^util.Buffer, visited: [^]u8, start, size: u64) {
	for offset := start; offset < size; {
		bit := u8(1) << (offset % 8)
		if visited[offset / 8] & bit != 0 {
			return
		}
		visited[offset / 8] |= bit
		encoded: u64
		if !cache_read(cache.cache_buf, offset, &encoded) {
			return
		}
		address := kernelcache_decode(cache, encoded)
		util.rz_buf_write_at(output, offset, ([^]u8)(&address), size_of(address))
		delta := ((encoded >> POINTER_DELTA_SHIFT) & POINTER_DELTA_MASK) * cache.rebase_info.multiplier
		if delta == 0 {
			return
		}
		offset += delta
	}
}

@(private = "file")
rebase :: proc "contextless" (cache: ^Kernelcache, output: ^util.Buffer) {
	populate_rebase_info(cache)
	size := util.rz_buf_size(cache.cache_buf)
	visited := cache_new_array(u8, size / 8 + 1)
	if visited == nil {
		return
	}
	defer util.free(visited)
	for range in cache.rebase_info.ranges[:cache.rebase_info.n_ranges] {
		rebase_chain(cache, output, visited, range.offset, size)
	}
}

// Returns a buffer with the decoded pointers, or nil. Writes to it change the file.
@(export)
rz_xnu_kernelcache_new_patched_buf :: proc "c" (cache: ^Kernelcache) -> ^util.Buffer {
	output := util.rz_buf_new_sparse_overlay(cache.cache_buf, .Sparse)
	if output == nil {
		return nil
	}
	if has_chained_fixups_64(cache.mach0) {
		patch_chained_fixups_64(cache.mach0, output)
	} else if cache.rebase_info != nil {
		rebase(cache, output)
	}
	util.rz_buf_sparse_set_write_mode(output, .Through)
	return output
}

@(export)
rz_xnu_kernelcache_needs_rebasing :: proc "c" (cache: ^Kernelcache) -> c.bool {
	return cache.rebase_info != nil || cache.mach0.chained_fixups.starts != nil
}

// The segments of a file, of which at most 128 are used.
kernelcache_segments :: proc "contextless" (object: ^Mach0_Object(u64)) -> []Mach0_Segment_Command(u64) {
	MAX_SEGMENTS :: 128
	return object.segs[:clamp(object.nsegs, 0, MAX_SEGMENTS)]
}

@(private = "file")
find_kernel_base :: proc "contextless" (object: ^Mach0_Object(u64)) -> u64 {
	for &segment in kernelcache_segments(object) {
		if libc.strncmp(cstring(&segment.segname[0]), "__TEXT", size_of(segment.segname)) == 0 {
			return segment.vmaddr
		}
	}
	return 0
}

// Read the starts of the chains of pointers, for which the first number has the
// flags. Returns nil if there are none, for the caller to free with
// kernelcache_free_rebase_info() otherwise.
kernelcache_read_rebase_info :: proc "contextless" (buffer: ^util.Buffer, object: ^Mach0_Object(u64)) -> ^Kernelcache_Rebase_Info {
	sections := cache_sections(object)
	defer cache_free_sections(sections)
	starts: ^Mach0_Section
	for &section in sections {
		if cache_section_name_has(&section, "__TEXT.__thread_starts") {
			starts = &section
			break
		}
	}
	kernel_base := find_kernel_base(object)
	if starts == nil || starts.offset == 0 || kernel_base == 0 {
		return nil
	}
	count := starts.size / size_of(u32)
	if count <= 1 || !cache_in_buffer(util.rz_buf_size(buffer), starts.offset, count * size_of(u32)) {
		return nil
	}
	values := ([^]u32)(util.malloc(c.size_t(count * size_of(u32))))
	defer util.free(values)
	ranges := cache_new_array(Kernelcache_Range, count - 1)
	info := cache_new(Kernelcache_Rebase_Info)
	if values == nil || ranges == nil || info == nil || !cache_read_slice(buffer, starts.offset, values[:count]) {
		util.free(ranges)
		util.free(info)
		return nil
	}
	for &range, i in ranges[:count - 1] {
		range = {u64(values[i + 1]), max(u64)}
	}
	info^ = {
		ranges      = ranges,
		n_ranges    = count - 1,
		multiplier  = 4 + 4 * u64(values[0] & 1),
		kernel_base = kernel_base,
	}
	return info
}

kernelcache_free_rebase_info :: proc "contextless" (info: ^Kernelcache_Rebase_Info) {
	if info != nil {
		util.free(info.ranges)
		util.free(info)
	}
}
