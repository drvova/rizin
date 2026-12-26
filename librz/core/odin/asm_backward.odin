// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the instructions in front of an address. All lists are of ^Asm_Hit, sorted by
// the address.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Give up after this number of consecutive invalid instructions
@(private = "file")
MAX_INVALID :: 4

@(private = "file")
hit_of :: #force_inline proc "contextless" (value: rawptr) -> ^Asm_Hit {
	return (^Asm_Hit)(value)
}

@(private = "file")
compare_hits :: proc "c" (value, other, _: rawptr) -> c.int {
	a, b := hit_of(value).addr, hit_of(other).addr
	return c.int(a > b) - c.int(a < b)
}

@(private = "file")
insert_hit :: proc "contextless" (hits: ^util.List, addr: u64, length: c.int, is_valid: bool) {
	hit := rz_core_asm_hit_new()
	if hit == nil {
		return
	}
	hit.addr = addr
	hit.len = length
	hit.valid = u8(is_valid)
	util.rz_list_add_sorted(hits, hit, compare_hits, nil)
}

@(private = "file")
find_hit :: proc "contextless" (hits: ^util.List, addr: u64) -> ^Asm_Hit {
	key := Asm_Hit {
		addr = addr,
	}
	node := util.rz_list_find(hits, &key, compare_hits, nil)
	return hit_of(node.val) if node != nil else nil
}

// The ranges can be reversed if they are around the end of the address space.
@(private = "file")
ranges_overlap :: proc "contextless" (start, end, range_start, range_end: u64) -> bool {
	switch {
	case start == range_start:
		return true
	case range_start == range_end:
		return false
	case range_start > range_end:
		return start < range_end || range_start < end if start < end else end <= range_end || range_start <= start
	case start >= end:
		return start < range_end || range_start < end
	}
	return(
		range_start <= start && start < range_end ||
		range_start < end && end < range_end ||
		start <= range_start && range_end < end \
	)
}

// Removes the hits which overlap the range. Returns whether there were any.
@(private = "file")
remove_overlapping_hits :: proc "contextless" (hits: ^util.List, addr: u64, length: c.int) -> bool {
	end := addr + u64(length)
	is_removed := false
	next := hits.head
	for node := next; node != nil; node = next {
		next = node.next
		hit := hit_of(node.val)
		if ranges_overlap(hit.addr, hit.addr + u64(hit.len), addr, end) {
			util.rz_list_delete(hits, node)
			is_removed = true
		}
	}
	return is_removed
}

@(private = "file")
instruction_size :: proc "contextless" (core: ^Core, data: []u8) -> c.int {
	op: arch.Asm_Op
	defer arch.rz_asm_op_fini(&op)
	return arch.rz_asm_disassemble(core.rasm, &op, raw_data(data), c.int(len(data)))
}

// Returns the data in front of the address, or nil. It is released with free().
@(private = "file")
read_mapped :: proc "contextless" (core: ^Core, addr: u64, length: int) -> []u8 {
	data := ([^]u8)(util.malloc(c.size_t(length)))
	if data == nil {
		return nil
	}
	if !io.rz_io_read_at_mapped(core.io, addr, data, c.size_t(length)) {
		util.free(data)
		return nil
	}
	return data[:length]
}

// Whether one of the lines is not an instruction
@(private = "file")
is_invalid_assembly :: proc "contextless" (text: cstring) -> bool {
	marks := [?]cstring{"invalid", ".byte", "unaligned"}
	for mark in marks {
		if util.strstr(text, mark) != nil {
			return true
		}
	}
	return false
}

// Returns the number of bytes at the end of the data which are at least `count`
// instructions, or all if there are fewer.
@(private = "file")
find_start :: proc "contextless" (core: ^Core, data: []u8, addr: u64, count: c.int) -> int {
	length := len(data)
	for size in 1 ..< length {
		if util.rz_interrupt_is_breaked(core.intr) {
			return size
		}
		arch.rz_asm_set_pc(core.rasm, addr - u64(size))
		code := arch.rz_asm_mdisassemble(core.rasm, raw_data(data[length - size:]), c.int(size))
		defer arch.rz_asm_code_free(code)
		if is_invalid_assembly(code.assembly) {
			continue
		}
		lines := c.int(0)
		for char in string(code.assembly) {
			lines += c.int(char == '\n')
		}
		// The average instruction has at most 16 bytes
		if lines >= count || u32(size) > u32(16 * count) {
			return size
		}
	}
	return length
}

// Returns up to `count` consecutive instructions, the last of which should end at the
// address. Only `length` bytes in front of it are read.
@(export)
rz_core_asm_bwdisassemble :: proc "c" (core: ^Core, addr: u64, count, length: c.int) -> ^util.List {
	size := int(c.int(min(u64(length), addr)))
	if size < 1 {
		return nil
	}
	data := read_mapped(core, addr - u64(size), size)
	if data == nil {
		return nil
	}
	defer util.free(raw_data(data))
	hits := rz_core_asm_hit_list_new()
	if hits == nil {
		return nil
	}
	at := size - find_start(core, data, addr, count)
	arch.rz_asm_set_pc(core.rasm, addr - u64(len(data) - at))
	for hits.length < u32(count) && at < len(data) {
		instruction := instruction_size(core, data[at:])
		if instruction < 1 {
			break
		}
		insert_hit(hits, addr - u64(len(data) - at), instruction, true)
		at += int(instruction)
	}
	return hits
}

// Returns an instruction for each address, from the given one downwards. The length of
// invalid instructions is not positive.
@(export)
rz_core_asm_back_disassemble_byte :: proc "c" (
	core: ^Core,
	addr: u64,
	length: c.int,
	hit_count, extra_padding: u32,
) -> ^util.List {
	hits := rz_core_asm_hit_list_new()
	if hits == nil || length == 0 {
		return hits
	}
	// The instructions start at one of these bytes, the last is that at the address
	starts := u64(length)
	if addr != max(u64) {
		starts = min(starts, addr + 1)
	}
	data := read_mapped(core, addr + 1 - starts, int(starts + u64(extra_padding) + 1))
	if data == nil {
		util.rz_list_free(hits)
		return nil
	}
	defer util.free(raw_data(data))
	for i in 0 ..< min(starts, u64(hit_count) + 1) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		arch.rz_asm_set_pc(core.rasm, addr - i)
		insert_hit(hits, addr - i, instruction_size(core, data[starts - 1 - i:]), false)
	}
	return hits
}

// Adds the instructions from offset, which has the address addr, up to end_addr.
@(private = "file")
sweep_forward :: proc "contextless" (
	core: ^Core,
	hits: ^util.List,
	data: []u8,
	offset: int,
	addr, end_addr: u64,
) {
	if end_addr < addr {
		return
	}
	offset, at := offset, addr
	arch.rz_asm_set_pc(core.rasm, addr)
	for offset < len(data) && at < end_addr {
		size := instruction_size(core, data[offset:])
		is_valid := size > 0
		size = max(size, 1)
		hit := find_hit(hits, at)
		if hit == nil {
			insert_hit(hits, at, size, is_valid)
		} else if is_valid && hit.valid == 0 && ranges_overlap(at, at + u64(size), addr, end_addr) {
			remove_overlapping_hits(hits, at, size)
			insert_hit(hits, at, size, true)
		}
		at += u64(size)
		offset += int(size)
	}
}

// The state of the search for the best instructions in front of an address.
@(private = "file")
Backward_Search :: struct {
	core:          ^Core,
	// extra_padding bytes in front of the address do not belong to the first `length`
	data:          []u8,
	length:        int,
	padding:       int,
	addr:          u64,
	hits:          ^util.List,
	hit_count:     u32,
	// Start of the instruction behind the current one
	next_offset:   int,
	invalid_count: u8,
}

// Disassembles the instruction at the offset, and replaces the hits which do not fit it.
@(private = "file")
disassemble_before :: proc "contextless" (search: ^Backward_Search, offset: int, addr: u64) {
	core, hits := search.core, search.hits
	op: arch.Asm_Op
	defer arch.rz_asm_op_fini(&op)
	arch.rz_asm_set_pc(core.rasm, addr)
	data := search.data[offset:search.next_offset]
	size := arch.rz_asm_disassemble(core.rasm, &op, raw_data(data), c.int(len(data)))
	if size < 1 || util.strstr(cstring(util.rz_strbuf_get(&op.buf_asm)), "invalid") != nil {
		insert_hit(hits, addr, max(size, 1), false)
		search.hit_count += 1
		search.invalid_count += 1
		return
	}
	end := offset + int(size)
	end_addr := addr + u64(size)
	switch {
	case end == search.next_offset:
		if remove_overlapping_hits(hits, addr, size) {
			sweep_forward(core, hits, search.data[:search.length], end, end_addr, search.addr)
			search.hit_count = hits.length
		}
		insert_hit(hits, addr, size, true)
		search.hit_count += 1
	case end < search.next_offset:
		remove_overlapping_hits(hits, addr, size)
		insert_hit(hits, addr, size, true)
		sweep_forward(core, hits, search.data[:search.length - search.padding], end, end_addr, search.addr)
		search.hit_count = hits.length
	case:
		search.hit_count = hits.length
	}
	search.next_offset = offset
	search.invalid_count = 0
}

// Returns the instructions between the address and the `length - extra_padding` bytes in
// front of it, about hit_count. Hits can have valid = 0.
@(export)
rz_core_asm_back_disassemble_instr :: proc "c" (
	core: ^Core,
	addr: u64,
	length: c.int,
	hit_count, extra_padding: u32,
) -> ^util.List {
	if length < 1 {
		return nil
	}
	hits := rz_core_asm_hit_list_new()
	if hits == nil || u32(length) <= extra_padding || addr == 0 {
		// There are no bytes in front of the address
		return hits
	}
	padding := int(extra_padding)
	before := int(min(u64(length) - u64(extra_padding), addr))
	data := read_mapped(core, addr - u64(before), before + 2 * padding)
	if data == nil {
		util.rz_list_free(hits)
		return nil
	}
	defer util.free(raw_data(data))
	search := Backward_Search {
		core        = core,
		data        = data,
		length      = before + padding,
		padding     = padding,
		addr        = addr,
		hits        = hits,
		next_offset = before + 2 * padding - 1,
	}
	for offset := before - 1; offset >= 0; offset -= 1 {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		disassemble_before(&search, offset, addr - u64(before - offset))
		if search.hit_count >= hit_count && (search.invalid_count >= MAX_INVALID || search.invalid_count == 0) {
			break
		}
	}
	arch.rz_asm_set_pc(core.rasm, addr)
	return hits
}

// Returns the number of bytes of the `count` instructions in front of the current
// address, and optionally their start.
@(export)
rz_core_asm_bwdis_len :: proc "c" (core: ^Core, length: ^c.int, start: ^u64, count: u32) -> u32 {
	hits := rz_core_asm_bwdisassemble(core, core.offset, c.int(count), c.int(core.blocksize))
	defer util.rz_list_free(hits)
	size := u32(0)
	if hits != nil && hits.length > 0 {
		if start != nil {
			start^ = hit_of(hits.head.val).addr
		}
		node := hits.head
		for hit in next_list_value(&node, ^Asm_Hit) {
			size += u32(hit.len)
		}
	}
	if length != nil {
		length^ = c.int(size)
	}
	return size
}
