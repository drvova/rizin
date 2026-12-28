// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_reg

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file", rodata)
type_names := [TYPE_COUNT]cstring {
	"gpr",
	"drx",
	"fpu",
	"mmx",
	"xmm",
	"ymm",
	"flg",
	"seg",
	"sys",
	"sec",
	"vc",
	"vcc",
	"ctr",
}

// All names have two characters, see rz_reg_get_name_idx().
@(private = "file", rodata)
role_names := [ROLE_COUNT]cstring {
	"PC",
	"SP",
	"SR",
	"BP",
	"LR",
	"A0",
	"A1",
	"A2",
	"A3",
	"A4",
	"A5",
	"A6",
	"A7",
	"A8",
	"A9",
	"R0",
	"R1",
	"R2",
	"R3",
	"ZF",
	"SF",
	"CF",
	"OF",
	"SN",
}

@(export)
rz_reg_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(private = "file")
release_item :: proc "c" (item: rawptr) {
	rz_reg_item_free((^Item)(item))
}

@(private = "file")
release_arena :: proc "c" (arena: rawptr) {
	rz_reg_arena_free((^Arena)(arena))
}

new_item_list :: proc "contextless" () -> ^util.List {
	return util.rz_list_newf(release_item)
}

@(export)
rz_reg_new :: proc "c" () -> ^Reg {
	reg := (^Reg)(util.calloc(1, size_of(Reg)))
	if reg == nil {
		return nil
	}
	for &set in reg.sets {
		set.pool = util.rz_list_newf(release_arena)
		set.regs = new_item_list()
		set.arena = rz_reg_arena_new(0)
		if set.pool == nil || set.regs == nil || set.arena == nil {
			rz_reg_free(reg)
			return nil
		}
		util.rz_list_push(set.pool, set.arena)
	}
	rz_reg_arena_push(reg)
	return reg
}

@(export)
rz_reg_free :: proc "c" (reg: ^Reg) {
	if reg == nil {
		return
	}
	clear_registers(reg)
	util.ht_sp_free(reg.replaced)
	for &set in reg.sets {
		if set.pool == nil {
			rz_reg_arena_free(set.arena)
			continue
		}
		// The active arena can also be one which is not in the pool.
		if !util.rz_list_delete_val(set.pool, set.arena) {
			rz_reg_arena_free(set.arena)
		}
		util.rz_list_free(set.pool)
	}
	util.free(reg)
}

@(private = "file")
release_list :: proc "contextless" (list: ^^util.List) {
	util.rz_list_free(list^)
	list^ = nil
}

@(private = "file")
release_text :: proc "contextless" (text: ^cstring) {
	util.free(rawptr(text^))
	text^ = nil
}

// The part of Reg which only depends on the text of its profile.
@(private = "file")
Replaced_Profile :: struct {
	comment: cstring,
	profile: Profile,
	by_role: [ROLE_COUNT]^Item,
	sets:    [TYPE_COUNT]struct {
		regs:    ^util.List,
		by_name: ^util.HtSP,
		types:   u32,
	},
	bits:    c.int,
}

@(private = "file")
release_replaced_profile :: proc "c" (data: rawptr) {
	replaced := (^Replaced_Profile)(data)
	util.free(rawptr(replaced.comment))
	util.rz_list_free(replaced.profile.aliases)
	util.rz_list_free(replaced.profile.definitions)
	for set in replaced.sets {
		util.ht_sp_free(set.by_name)
		util.rz_list_free(set.regs)
	}
	util.free(replaced)
}

// Moves the registers of the current profile to reg.replaced, if it is valid.
keep_profile :: proc "contextless" (reg: ^Reg) {
	// Only a completely loaded profile has the index.
	if reg.reg_profile_text == nil || reg.all == nil {
		return
	}
	if reg.replaced == nil {
		reg.replaced = util.ht_sp_new(.Duplicate, nil, release_replaced_profile)
	}
	replaced := (^Replaced_Profile)(util.calloc(1, size_of(Replaced_Profile)))
	if replaced == nil || reg.replaced == nil || !util.ht_sp_insert(reg.replaced, reg.reg_profile_text, replaced) {
		util.free(replaced)
		return
	}
	replaced.comment = reg.reg_profile_comment
	replaced.profile = reg.reg_profile
	replaced.by_role = reg.by_role
	replaced.bits = reg.bits
	reg.reg_profile_comment = nil
	reg.reg_profile = {}
	for &set, i in reg.sets {
		replaced.sets[i] = {set.regs, set.by_name, set.types}
		set.regs = nil
		set.by_name = nil
	}
}

// Moves the registers of a profile which was replaced back to reg, which has none.
// Returns whether reg had this profile before.
restore_profile :: proc "contextless" (reg: ^Reg, text: cstring) -> bool {
	if reg.replaced == nil {
		return false
	}
	replaced := (^Replaced_Profile)(util.ht_sp_find(reg.replaced, text, nil))
	if replaced == nil {
		return false
	}
	reg.reg_profile_comment = replaced.comment
	reg.reg_profile = replaced.profile
	reg.by_role = replaced.by_role
	reg.bits = replaced.bits
	for &set, i in reg.sets {
		set.regs = replaced.sets[i].regs
		set.by_name = replaced.sets[i].by_name
		set.types = replaced.sets[i].types
	}
	replaced^ = {}
	util.ht_sp_delete(reg.replaced, text)
	return true
}

// Releases the registers and the profile, but keeps the arenas.
clear_registers :: proc "contextless" (reg: ^Reg) {
	release_list(&reg.readonly)
	release_text(&reg.reg_profile_text)
	release_text(&reg.reg_profile_comment)
	release_list(&reg.reg_profile.aliases)
	release_list(&reg.reg_profile.definitions)
	reg.by_role = {}
	for &set in reg.sets {
		util.ht_sp_free(set.by_name)
		set.by_name = nil
		release_list(&set.regs)
		set.types = 0
	}
	release_list(&reg.all)
	reg.size = 0
	reg.bits = 0
}

@(export)
rz_reg_item_free :: proc "c" (item: ^Item) {
	util.free(rawptr(item.name))
	util.free(rawptr(item.flags))
	util.free(rawptr(item.comment))
	util.free(item)
}

@(export)
rz_reg_is_readonly :: proc "c" (reg: ^Reg, item: ^Item) -> c.bool {
	node := first_node(reg.readonly)
	for name in next_value(&node, cstring) {
		if util.strcmp(item.name, name) == 0 {
			return true
		}
	}
	return false
}

@(export)
rz_reg_get_type :: proc "c" (index: c.int) -> cstring {
	return type_names[index] if is_type_index(index) else nil
}

// Returns Any for unknown names, too.
type_by_name :: proc "contextless" (name: string) -> Register_Type {
	for type_name, i in type_names {
		if string(type_name) == name {
			return Register_Type(i)
		}
	}
	return .Any
}

// Returns -1 for "all" and for unknown names.
@(export)
rz_reg_type_by_name :: proc "c" (name: cstring) -> c.int {
	if !util.precondition(name != nil) {
		return -1
	}
	return c.int(type_by_name(string(name)))
}

@(export)
rz_reg_get_role :: proc "c" (role: c.int) -> cstring {
	return role_names[role] if role >= 0 && role < ROLE_COUNT else nil
}

@(private = "file")
load_pair :: #force_inline proc "contextless" (text: [^]u8) -> u16 {
	return intrinsics.unaligned_load((^u16)(text))
}

// Returns the number of the role with this name, or -1.
role_index :: #force_inline proc "contextless" (name: cstring) -> c.int {
	text := ([^]u8)(name)
	// Most names of registers are in lower case.
	if text[0] < 'A' || text[0] > 'Z' || text[1] == 0 || text[2] != 0 {
		return -1
	}
	pair := load_pair(text)
	for role_name, i in role_names {
		if load_pair(([^]u8)(role_name)) == pair {
			return c.int(i)
		}
	}
	return -1
}

@(export)
rz_reg_role_by_name :: proc "c" (name: cstring) -> c.int {
	return role_index(name) if util.precondition(name != nil) else -1
}

@(export)
rz_reg_get_name_idx :: proc "c" (name: cstring) -> c.int {
	return role_index(name) if util.precondition(name != nil) else -1
}

@(private = "file")
item_by_role :: #force_inline proc "contextless" (reg: ^Reg, role: c.int) -> ^Item {
	return reg.by_role[role] if role >= 0 && role < ROLE_COUNT else nil
}

@(export)
rz_reg_get_by_role :: proc "c" (reg: ^Reg, role: c.int) -> ^Item {
	return item_by_role(reg, role) if util.precondition(reg != nil) else nil
}

@(export)
rz_reg_get_name :: proc "c" (reg: ^Reg, role: c.int) -> cstring {
	if reg == nil {
		return nil
	}
	item := item_by_role(reg, role)
	return item.name if item != nil else nil
}

// The name is the one of a role.
@(export)
rz_reg_get_name_by_type :: proc "c" (reg: ^Reg, name: cstring) -> cstring {
	return rz_reg_get_name(reg, rz_reg_get_name_idx(name))
}

@(export)
rz_reg_is_role :: proc "c" (reg: ^Reg, name: cstring, role: c.int) -> c.bool {
	if !util.precondition(reg != nil && name != nil) {
		return false
	}
	role_name := rz_reg_get_name(reg, role)
	return role_name != nil && util.strcmp(role_name, name) == 0
}

@(private = "file")
find_in_set :: #force_inline proc "contextless" (set: ^Register_Set, name: cstring) -> ^Item {
	return (^Item)(util.ht_sp_find(set.by_name, name, nil)) if set.by_name != nil else nil
}

// The type Any, -1, searches all sets, and accepts the name of a role.
@(export)
rz_reg_get :: proc "c" (reg: ^Reg, name: cstring, type: c.int) -> ^Item {
	if !util.precondition(reg != nil && name != nil) {
		return nil
	}
	if type != c.int(Register_Type.Any) {
		// Flags are in the arena of the general purpose registers.
		type := type if type != c.int(Register_Type.Flg) else c.int(Register_Type.Gpr)
		return find_in_set(&reg.sets[type], name) if is_type_index(type) else nil
	}
	name := name
	if by_role := item_by_role(reg, role_index(name)); by_role != nil {
		name = by_role.name
	}
	for &set in reg.sets {
		if item := find_in_set(&set, name); item != nil {
			return item
		}
	}
	return nil
}

@(export)
rz_reg_get_by_role_or_name :: proc "c" (reg: ^Reg, name: cstring) -> ^Item {
	role := rz_reg_get_name_idx(name)
	if role != -1 {
		if item := rz_reg_get_by_role(reg, role); item != nil {
			return item
		}
	}
	return rz_reg_get(reg, name, c.int(Register_Type.Any))
}

// Returns the list of a set without a copy. If the type has no set of its own,
// it is the one of the last set which contains registers of the type.
@(export)
rz_reg_get_list :: proc "c" (reg: ^Reg, type: c.int) -> ^util.List {
	if type == c.int(Register_Type.Any) {
		return reg.all
	}
	if !is_type_index(type) {
		return nil
	}
	regs := reg.sets[type].regs
	if list_length(regs) == 0 {
		for &set in reg.sets {
			if set.types & (1 << u32(type)) != 0 {
				regs = set.regs
			}
		}
	}
	return regs
}

// The size is in bits, but the offset in bytes.
@(export)
rz_reg_get_at :: proc "c" (reg: ^Reg, type, size, offset: c.int) -> ^Item {
	if !util.precondition(reg != nil) {
		return nil
	}
	node := first_node(rz_reg_get_list(reg, type))
	for item in next_value(&node, ^Item) {
		if item.size == size && bits_to_bytes(item.offset) == offset {
			return item
		}
	}
	return nil
}

// Returns the name of the register of one size at the offset of the named one
// of another size.
@(private = "file")
resized_name :: proc "contextless" (reg: ^Reg, name: cstring, from, to: c.int) -> cstring {
	NOT_FOUND :: -1
	offset: c.int = NOT_FOUND
	// If several sets contain the name, the last one is used.
	for &set in reg.sets {
		for node := first_node(set.regs); node != nil; node = node.next {
			item := (^Item)(node.val)
			if item.size == from && util.rz_str_casecmp(name, item.name) == 0 {
				offset = item.offset
				break
			}
		}
	}
	if offset == NOT_FOUND {
		return nil
	}
	for &set in reg.sets {
		for node := first_node(set.regs); node != nil; node = node.next {
			item := (^Item)(node.val)
			if item.offset == offset && item.size == to {
				return item.name
			}
		}
	}
	return nil
}

@(export)
rz_reg_32_to_64 :: proc "c" (reg: ^Reg, name: cstring) -> cstring {
	return resized_name(reg, name, 32, 64)
}

@(export)
rz_reg_64_to_32 :: proc "c" (reg: ^Reg, name: cstring) -> cstring {
	return resized_name(reg, name, 64, 32)
}

@(private = "file")
compare_position :: proc "c" (a, b, user: rawptr) -> c.int {
	position :: #force_inline proc "contextless" (item: ^Item) -> i64 {
		return i64(item.offset) * 16 + i64(item.size)
	}
	x, y := position((^Item)(a)), position((^Item)(b))
	return c.int(x > y) - c.int(x < y)
}

@(export)
rz_reg_reindex :: proc "c" (reg: ^Reg) {
	all := util.rz_list_newf(nil)
	for &set in reg.sets {
		node := first_node(set.regs)
		for item in next_value(&node, ^Item) {
			util.rz_list_append(all, item)
		}
	}
	util.rz_list_sort(all, compare_position, nil)
	index: c.int
	node := first_node(all)
	for item in next_value(&node, ^Item) {
		item.index = index
		index += 1
	}
	util.rz_list_free(reg.all)
	reg.all = all
}

@(export)
rz_reg_index_get :: proc "c" (reg: ^Reg, index: c.int) -> ^Item {
	if index < 0 {
		return nil
	}
	if reg.all == nil {
		rz_reg_reindex(reg)
	}
	node := first_node(reg.all)
	for item in next_value(&node, ^Item) {
		if item.index == index {
			return item
		}
	}
	return nil
}

// Returns the next register after the end of previous whose bytes in the arena
// differ from data. Registers which are not completely in data are skipped.
@(export)
rz_reg_next_diff :: proc "c" (
	reg: ^Reg,
	type: c.int,
	data: [^]u8,
	length: c.int,
	previous: ^Item,
	register_size: c.int,
) -> ^Item {
	if !util.precondition(reg != nil && data != nil) {
		return nil
	}
	if !is_type_index(type) {
		return nil
	}
	set := &reg.sets[type]
	start: c.int = previous.offset / 8 + previous.size / 8 if previous != nil else 0
	available := min(length, set.arena.size)
	node := first_node(set.regs)
	for item in next_value(&node, ^Item) {
		offset, size := item.offset / 8, item.size / 8
		if item.offset < 0 || offset < start || offset > available - size {
			continue
		}
		if size != 0 && util.memcmp(set.arena.bytes[offset:], data[offset:], c.size_t(size)) != 0 {
			return item
		}
	}
	return nil
}

@(export)
rz_reg_regset_get :: proc "c" (reg: ^Reg, type: c.int) -> ^Register_Set {
	if !util.precondition(reg != nil) {
		return nil
	}
	if !is_type_index(type) || reg.sets[type].arena == nil {
		return nil
	}
	return &reg.sets[type]
}

@(private = "file")
has_position :: #force_inline proc "contextless" (item: ^Item) -> bool {
	return item.offset >= 0 && item.size > 0
}

// Called for registers which contain the start of the item in user. Stops at
// one which contains all of it and is larger.
@(private = "file")
is_not_covered :: proc "c" (node: ^util.Interval_Node, user: rawptr) -> c.bool {
	item, other := (^Item)(user), (^Item)(node.data)
	if item == other {
		return true
	}
	end, other_end := item.offset + item.size, other.offset + other.size
	return end > other_end || (end == other_end && item.offset == other.offset)
}

// Returns a list which borrows the registers that are not a part of a larger one.
@(export)
rz_reg_filter_items_covered :: proc "c" (regs: ^util.List) -> ^util.List {
	if !util.precondition(regs != nil) {
		return nil
	}
	result := util.rz_list_new()
	if result == nil {
		return nil
	}
	tree: util.Interval_Tree
	// The functions of the tree do not keep its address.
	tree_pointer := (^util.Interval_Tree)(rawptr(&tree))
	util.rz_interval_tree_init(tree_pointer, nil)
	defer util.rz_interval_tree_fini(tree_pointer)

	node := first_node(regs)
	for item in next_value(&node, ^Item) {
		if has_position(item) {
			start := u64(item.offset)
			util.rz_interval_tree_insert(tree_pointer, start, start + u64(item.size) - 1, item)
		}
	}
	node = first_node(regs)
	for item in next_value(&node, ^Item) {
		if !has_position(item) ||
		   util.rz_interval_tree_all_in(tree_pointer, u64(item.offset), true, is_not_covered, item) {
			util.rz_list_push(result, item)
		}
	}
	return result
}
