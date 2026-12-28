// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_reg, exported through the C ABI declared in
// librz/include/rz_reg.h. See doc/odin.md for the porting rules.
package rz_reg

import "core:c"
import util "rz:util/odin"

// Mirrors RzRegisterType. The registers of a type usually live in the arena of
// the same number.
Register_Type :: enum c.int {
	Any = -1,
	Gpr,
	Drx,
	Fpu,
	Mmx,
	Xmm,
	Ymm,
	Flg,
	Seg,
	Sys,
	Sec,
	Vc,
	Vcc,
	Ctr,
}

TYPE_COUNT :: 13

#assert(int(max(Register_Type)) == TYPE_COUNT - 1)

// Mirrors RzRegisterId, whose values are only used as numbers here.
ROLE_COUNT :: 24

// Mirrors RzRegProfileAlias. test_rz_reg_layout checks the C side of the
// layouts in this file.
Profile_Alias :: struct {
	role:     u32,
	alias:    cstring,
	reg_name: cstring,
}

#assert(offset_of(Profile_Alias, reg_name) == 2 * size_of(rawptr))
#assert(size_of(Profile_Alias) == 3 * size_of(rawptr))

// Mirrors RzRegProfileDef. The numbers are bits.
Profile_Definition :: struct {
	type:       Register_Type,
	arena_type: Register_Type,
	name:       cstring,
	size:       u32,
	packed:     u32,
	offset:     u32,
	comment:    cstring,
	flags:      cstring,
}

#assert(offset_of(Profile_Definition, name) == 8)
#assert(offset_of(Profile_Definition, size) == 8 + size_of(rawptr))
#assert(offset_of(Profile_Definition, offset) == 16 + size_of(rawptr))
#assert(offset_of(Profile_Definition, flags) == 16 + 3 * size_of(rawptr))

// Mirrors RzRegProfile.
Profile :: struct {
	// Elements are ^Profile_Alias.
	aliases:     ^util.List,
	// Elements are ^Profile_Definition.
	definitions: ^util.List,
}

// Mirrors RzRegItem.
Item :: struct {
	name:        cstring,
	type:        Register_Type,
	// In bits.
	size:        c.int,
	// In bits. Negative if the register is not in the arena.
	offset:      c.int,
	packed_size: c.int,
	is_float:    c.bool,
	flags:       cstring,
	comment:     cstring,
	index:       c.int,
	// Index of the register set.
	arena:       c.int,
}

#assert(offset_of(Item, type) == size_of(rawptr))
#assert(offset_of(Item, size) == size_of(rawptr) + 4)
#assert(offset_of(Item, offset) == size_of(rawptr) + 8)
#assert(offset_of(Item, packed_size) == size_of(rawptr) + 12)
#assert(offset_of(Item, is_float) == size_of(rawptr) + 16)
#assert(offset_of(Item, flags) == 16 + 2 * size_of(rawptr))
#assert(offset_of(Item, comment) == 16 + 3 * size_of(rawptr))
#assert(offset_of(Item, index) == 16 + 4 * size_of(rawptr))
#assert(offset_of(Item, arena) == 20 + 4 * size_of(rawptr))
#assert(size_of(Item) == 24 + 4 * size_of(rawptr))

// Mirrors RzRegArena. bytes is nil if size is 0.
Arena :: struct {
	bytes: [^]u8,
	size:  c.int,
}

#assert(offset_of(Arena, size) == size_of(rawptr))
#assert(size_of(Arena) == 2 * size_of(rawptr))

// Mirrors RzRegSet.
Register_Set :: struct {
	// The active arena.
	arena:    ^Arena,
	// Stack of ^Arena with the active one on the top.
	pool:     ^util.List,
	// Elements are ^Item. nil if there are no registers.
	regs:     ^util.List,
	// Name to ^Item, the first one for names which are not unique.
	by_name:  ^util.HtSP,
	// The element of pool with the active arena.
	current:  ^util.List_Node,
	// One bit for each Register_Type which is in this set.
	types:    u32,
}

#assert(offset_of(Register_Set, pool) == size_of(rawptr))
#assert(offset_of(Register_Set, regs) == 2 * size_of(rawptr))
#assert(offset_of(Register_Set, by_name) == 3 * size_of(rawptr))
#assert(offset_of(Register_Set, current) == 4 * size_of(rawptr))
#assert(offset_of(Register_Set, types) == 5 * size_of(rawptr))
#assert(size_of(Register_Set) == 6 * size_of(rawptr))

// Mirrors RzReg.
Reg :: struct {
	profile:             cstring,
	reg_profile_comment: cstring,
	reg_profile_text:    cstring,
	reg_profile:         Profile,
	by_role:             [ROLE_COUNT]^Item,
	sets:                [TYPE_COUNT]Register_Set,
	// All registers in the order of their index.
	all:                 ^util.List,
	// Names of the registers which cannot be written.
	readonly:            ^util.List,
	iters:               c.int,
	arch:                c.int,
	// The sizes of all registers, combined with OR.
	bits:                c.int,
	size:                c.int,
	is_thumb:            c.bool,
	big_endian:          c.bool,
	// The replaced profiles by their text. Their registers stay valid until rz_reg_free(),
	// because analysis values keep pointers to them while the bits or the architecture change.
	replaced:            ^util.HtSP,
}

#assert(offset_of(Reg, reg_profile_text) == 2 * size_of(rawptr))
#assert(offset_of(Reg, reg_profile) == 3 * size_of(rawptr))
#assert(offset_of(Reg, by_role) == 5 * size_of(rawptr))
#assert(offset_of(Reg, sets) == 29 * size_of(rawptr))
#assert(offset_of(Reg, all) == 107 * size_of(rawptr))
#assert(offset_of(Reg, readonly) == 108 * size_of(rawptr))
#assert(offset_of(Reg, iters) == 109 * size_of(rawptr))
#assert(offset_of(Reg, bits) == 109 * size_of(rawptr) + 8)
#assert(offset_of(Reg, size) == 109 * size_of(rawptr) + 12)
#assert(offset_of(Reg, is_thumb) == 109 * size_of(rawptr) + 16)
#assert(offset_of(Reg, big_endian) == 109 * size_of(rawptr) + 17)
#assert(offset_of(Reg, replaced) == 112 * size_of(rawptr))

// Mirrors RzRegFlags.
Flags :: struct {
	sign, zero, adjust, carry, overflow, parity: c.bool,
}

#assert(offset_of(Flags, carry) == 3)
#assert(offset_of(Flags, overflow) == 4)
#assert(size_of(Flags) == 6)

// The list may be nil, like for rz_list_foreach().
first_node :: #force_inline proc "contextless" (list: ^util.List) -> ^util.List_Node {
	return list.head if list != nil else nil
}

// Returns the value of the node and moves on to the next one, to be used as
// `for item in next_value(&node, ^Item)`.
next_value :: #force_inline proc "contextless" (node: ^^util.List_Node, $T: typeid) -> (T, bool) {
	current := node^
	if current == nil {
		return nil, false
	}
	node^ = current.next
	return (T)(current.val), true
}

list_length :: #force_inline proc "contextless" (list: ^util.List) -> u32 {
	return list.length if list != nil else 0
}

is_type_index :: #force_inline proc "contextless" (type: c.int) -> bool {
	return type >= 0 && type < TYPE_COUNT
}

// The number of bytes which contain this many bits, as BITS2BYTES. A negative
// number of bits, which is no multiple of 8, results in one byte too much.
bits_to_bytes :: #force_inline proc "contextless" (bits: c.int) -> c.int {
	return bits / 8 + (1 if bits % 8 != 0 else 0)
}
