// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_reg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

arena_bytes :: #force_inline proc "contextless" (arena: ^Arena) -> []u8 {
	return arena.bytes[:arena.size] if arena.bytes != nil else nil
}

@(private = "file")
fill_zero :: #force_inline proc "contextless" (data: []u8) {
	for &value in data {
		value = 0
	}
}

// Bytes which are allocated in addition to the size of a new arena, as in C.
@(private = "file")
SPARE :: 8

@(export)
rz_reg_arena_new :: proc "c" (size: c.size_t) -> ^Arena {
	arena := (^Arena)(util.calloc(1, size_of(Arena)))
	if arena == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to allocate RzRegArena.\n")
		return nil
	}
	arena.size = c.int(size)
	if size == 0 {
		return arena
	}
	arena.bytes = ([^]u8)(util.calloc(1, size + SPARE))
	if arena.bytes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to allocate arena bytes.\n")
		util.free(arena)
		return nil
	}
	return arena
}

@(export)
rz_reg_arena_free :: proc "c" (arena: ^Arena) {
	if arena != nil {
		util.free(arena.bytes)
		util.free(arena)
	}
}

// Returns a copy of the bytes of one or, for the type -1, of all arenas. The
// result is nil and the size 0 if there are none.
@(export)
rz_reg_get_bytes :: proc "c" (reg: ^Reg, type: c.int, size: ^c.int) -> [^]u8 {
	if !util.precondition(reg != nil) {
		return nil
	}
	if size != nil {
		size^ = 0
	}
	sets := reg.sets[:]
	if type != c.int(Register_Type.Any) {
		if !is_type_index(type) {
			return nil
		}
		sets = reg.sets[type:][:1]
	}
	total: c.int
	for &set in sets {
		total += set.arena.size
	}
	if size != nil {
		size^ = total
	}
	if total == 0 {
		return nil
	}
	data := ([^]u8)(util.malloc(c.size_t(total)))
	if data == nil {
		return nil
	}
	rest := data[:total]
	for &set in sets {
		rest = rest[copy(rest, arena_bytes(set.arena)):]
	}
	return data
}

// The counterpart of rz_reg_get_bytes() for all arenas. Bytes which data has
// too few are set to 0 in the arena it ends in, and unchanged in the others.
@(export)
rz_reg_read_regs :: proc "c" (reg: ^Reg, data: [^]u8, length: c.int) -> c.bool {
	if length < 0 {
		return false
	}
	offset: c.int
	for &set in reg.sets {
		if set.arena == nil {
			set.arena = rz_reg_arena_new(c.size_t(length))
			if set.arena == nil {
				return false
			}
		}
		arena := set.arena
		if arena.bytes == nil {
			arena.size = 0
			continue
		}
		bytes := arena_bytes(arena)
		copied := copy(bytes, data[offset:length])
		fill_zero(bytes[copied:])
		offset += arena.size
		if offset > length {
			return false
		}
	}
	return true
}

// Sets the bytes of an arena, which grows if there are too many. If there are
// too few, the rest is set to 0.
@(export)
rz_reg_set_bytes :: proc "c" (reg: ^Reg, type: c.int, data: [^]u8, length: c.int) -> c.bool {
	if length < 1 || data == nil || !is_type_index(type) {
		return false
	}
	arena := reg.sets[type].arena
	if arena == nil {
		return false
	}
	if arena.size < length || arena.bytes == nil {
		resize(arena, max(arena.size, length))
		if arena.bytes == nil {
			return false
		}
	}
	bytes := arena_bytes(arena)
	fill_zero(bytes[copy(bytes, data[:length]):])
	return true
}

// Sets the bytes of all arenas, one after the other, without changing their
// sizes. Returns -1 if the text is not valid.
@(export)
rz_reg_arena_set_bytes :: proc "c" (reg: ^Reg, text: cstring) -> c.int {
	text := ([^]u8)(util.rz_str_trim_head_ro(text))
	digit_count := util.rz_hex_str_is_valid(text, true)
	if digit_count == -1 {
		libc.fprintf(libc.stderr, "Invalid input\n")
		return -1
	}
	size := (digit_count + 1) / 2
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		libc.fprintf(libc.stderr, "Failed to decode hex str.\n")
		return -1
	}
	defer util.free(data)
	util.rz_hex_str2bin(text, data)
	offset: c.int
	for &set, i in reg.sets {
		if offset >= size {
			break
		}
		length := min(set.arena.size, size - offset)
		rz_reg_set_bytes(reg, c.int(i), data[offset:], length)
		offset += length
	}
	return 0
}

@(private = "file")
resize :: proc "contextless" (arena: ^Arena, size: c.int) {
	util.free(arena.bytes)
	arena.bytes = ([^]u8)(util.calloc(1, c.size_t(size))) if size > 0 else nil
	arena.size = size if arena.bytes != nil else 0
}

// Resizes the arenas to the size of the registers and fills them with zeros.
// This includes the ones on the stack, because any of them can become active.
@(export)
rz_reg_fit_arena :: proc "c" (reg: ^Reg) -> c.int {
	for &set in reg.sets {
		if set.arena == nil {
			continue
		}
		size: c.int
		node := first_node(set.regs)
		for item in next_value(&node, ^Item) {
			size = max(size, bits_to_bytes(item.offset + item.size))
		}
		resize(set.arena, size)
		node = first_node(set.pool)
		for arena in next_value(&node, ^Arena) {
			if arena != set.arena {
				resize(arena, size)
			}
		}
	}
	return 1
}

// The size of all arenas until rz_reg_fit_arena() is called.
@(private = "file")
SHRUNK_SIZE :: 1024

@(export)
rz_reg_arena_shrink :: proc "c" (reg: ^Reg) {
	for &set in reg.sets {
		node := first_node(set.pool)
		for arena in next_value(&node, ^Arena) {
			resize(arena, SHRUNK_SIZE)
		}
	}
}

// Exchanges the active arena with the first one of the stack.
@(export)
rz_reg_arena_swap :: proc "c" (reg: ^Reg, is_copy: c.int) {
	for &set in reg.sets {
		if set.pool == nil {
			continue
		}
		if set.pool.length < 2 || !util.precondition(set.current != nil && set.pool.head != nil) {
			break
		}
		util.rz_list_iter_swap_data(set.current, set.pool.head)
		set.arena = (^Arena)(set.current.val)
	}
}

// The last arena is never removed.
@(export)
rz_reg_arena_pop :: proc "c" (reg: ^Reg) {
	for &set in reg.sets {
		if list_length(set.pool) < 2 {
			continue
		}
		rz_reg_arena_free((^Arena)(util.rz_list_pop(set.pool)))
		if arena := (^Arena)(set.pool.tail.val); arena != nil {
			set.arena = arena
			set.current = set.pool.tail
		}
	}
}

// Pushes copies of the active arenas and returns the new depth of the stack.
@(export)
rz_reg_arena_push :: proc "c" (reg: ^Reg) -> c.int {
	for &set in reg.sets {
		if set.arena == nil {
			continue
		}
		arena := rz_reg_arena_new(c.size_t(set.arena.size))
		if arena == nil {
			continue
		}
		if set.arena.bytes != nil {
			copy(arena_bytes(arena), arena_bytes(set.arena))
		}
		util.rz_list_push(set.pool, arena)
		set.arena = arena
		set.current = set.pool.tail
	}
	return c.int(list_length(reg.sets[0].pool))
}

@(export)
rz_reg_arena_zero :: proc "c" (reg: ^Reg, type: c.int) {
	if !util.precondition(type < TYPE_COUNT || type == c.int(Register_Type.Any)) {
		return
	}
	sets := reg.sets[type:][:1] if is_type_index(type) else reg.sets[:]
	for &set in sets {
		if set.arena != nil {
			fill_zero(arena_bytes(set.arena))
		}
	}
}

@(private = "file")
general_arena :: #force_inline proc "contextless" (reg: ^Reg) -> ^Arena {
	set := rz_reg_regset_get(reg, c.int(Register_Type.Gpr))
	return set.arena if set != nil else nil
}

// Returns a copy of the arena of the general purpose registers.
@(export)
rz_reg_arena_peek :: proc "c" (reg: ^Reg) -> [^]u8 {
	arena := general_arena(reg)
	return rz_reg_arena_dup(reg, arena.bytes) if arena != nil else nil
}

// Sets the arena of the general purpose registers. Data has at least its size.
@(export)
rz_reg_arena_poke :: proc "c" (reg: ^Reg, data: [^]u8) {
	arena := general_arena(reg)
	if data != nil && arena != nil && arena.bytes != nil {
		copy(arena_bytes(arena), data[:arena.size])
	}
}

// Returns a copy of data, which has at least the size of the arena of the
// general purpose registers.
@(export)
rz_reg_arena_dup :: proc "c" (reg: ^Reg, data: [^]u8) -> [^]u8 {
	arena := general_arena(reg)
	if arena == nil || arena.size < 1 {
		return nil
	}
	result := ([^]u8)(util.malloc(c.size_t(arena.size)))
	if result != nil {
		copy(result[:arena.size], data[:arena.size])
	}
	return result
}
