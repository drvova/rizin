// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Hints of the user which change how instructions are analyzed.
//
// Most of them belong to one address. They are in a hash table of vectors, which
// have at most one record of each type. A hint for the architecture or the number
// of bits applies up to the next one instead, so there is a tree for each of these.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Mirrors RzAnalysisRangedHintRecordBase and the records which contain it. The
// tree node is the first member, so the pointers to both are the same.
@(private = "file")
Ranged_Hint :: struct {
	rb:   util.RB_Node,
	addr: u64,
}

@(private = "file")
Arch_Hint :: struct {
	using base: Ranged_Hint,
	// nil resets to the global value
	arch:       cstring,
}

@(private = "file")
Bits_Hint :: struct {
	using base: Ranged_Hint,
	// 0 resets to the global value
	bits:       c.int,
}

#assert(offset_of(Ranged_Hint, rb) == 0)
#assert(offset_of(Arch_Hint, base) == 0)
#assert(offset_of(Bits_Hint, base) == 0)

@(private = "file")
Range :: struct {
	table:       ^util.HtUP,
	first, last: u64,
}

// The value may be the borrowed string of the field.
@(private = "file")
replace_string :: proc "contextless" (field: ^cstring, value: cstring) {
	copy := util.rz_str_dup(value)
	util.free(rawptr(field^))
	field^ = copy
}

@(private = "file")
compare_ranged :: proc "c" (incoming: rawptr, in_tree: ^util.RB_Node, _: rawptr) -> c.int {
	addr := (^u64)(incoming)^
	other := (^Ranged_Hint)(in_tree).addr
	return -1 if addr < other else c.int(addr > other)
}

@(private = "file")
free_text :: proc "contextless" (record: ^Analysis_Addr_Hint_Record) {
	#partial switch record.type {
	case .Type_Offset, .Syntax, .Opcode, .Esil, .Enum:
		// All strings are at the same place of the union
		util.free(rawptr(record.esil))
	}
}

@(private = "file")
finalize_record :: proc "c" (element, _: rawptr) {
	free_text((^Analysis_Addr_Hint_Record)(element))
}

@(private = "file")
free_records :: proc "c" (records: rawptr) {
	util.rz_vector_free((^util.Vector)(records))
}

@(private = "file")
free_arch_hint :: proc "c" (node: ^util.RB_Node, _: rawptr) {
	util.free(rawptr((^Arch_Hint)(node).arch))
	util.free(node)
}

@(private = "file")
free_bits_hint :: proc "c" (node: ^util.RB_Node, _: rawptr) {
	util.free(node)
}

// Also used by analysis.c
@(export)
rz_analysis_hint_storage_init :: proc "c" (analysis: ^Analysis) {
	analysis.addr_hints = util.ht_up_new(nil, free_records)
	analysis.arch_hints = nil
	analysis.bits_hints = nil
}

@(export)
rz_analysis_hint_storage_fini :: proc "c" (analysis: ^Analysis) {
	util.ht_up_free(analysis.addr_hints)
	util.rz_rbtree_free(analysis.arch_hints, free_arch_hint, nil)
	util.rz_rbtree_free(analysis.bits_hints, free_bits_hint, nil)
}

@(export)
rz_analysis_hint_clear :: proc "c" (analysis: ^Analysis) {
	rz_analysis_hint_storage_fini(analysis)
	rz_analysis_hint_storage_init(analysis)
}

@(private = "file")
delete_in_range :: proc "c" (user: rawptr, addr: u64, _: rawptr) -> c.bool {
	range := (^Range)(user)
	if range.first <= addr && addr <= range.last {
		util.ht_up_delete(range.table, addr)
	}
	return true
}

@(private = "file")
delete_ranged :: proc "contextless" (tree: ^^util.RB_Node, first, last: u64, release: util.RB_Free) {
	first := first
	for {
		node := (^Ranged_Hint)(util.rz_rbtree_lower_bound(tree^, &first, compare_ranged, nil))
		if node == nil || node.addr > last {
			return
		}
		addr := node.addr
		util.rz_rbtree_delete(tree, &addr, compare_ranged, nil, release, nil)
	}
}

// Delete all hints at size addresses. A size of 0 is the same as 1. The range
// ends at the end of the address space.
@(export)
rz_analysis_hint_del :: proc "c" (analysis: ^Analysis, addr, size: u64) {
	if size <= 1 {
		util.ht_up_delete(analysis.addr_hints, addr)
		rz_analysis_hint_unset_arch(analysis, addr)
		rz_analysis_hint_unset_bits(analysis, addr)
		return
	}
	last := addr + min(size - 1, max(u64) - addr)
	range := Range{analysis.addr_hints, addr, last}
	util.ht_up_foreach(analysis.addr_hints, delete_in_range, &range)
	delete_ranged(&analysis.arch_hints, addr, last, free_arch_hint)
	delete_ranged(&analysis.bits_hints, addr, last, free_bits_hint)
}

@(private = "file")
records_of :: #force_inline proc "contextless" (vector: ^util.Vector) -> []Analysis_Addr_Hint_Record {
	return ([^]Analysis_Addr_Hint_Record)(vector.a)[:vector.len] if vector != nil else nil
}

@(private = "file")
unset_record :: proc "contextless" (analysis: ^Analysis, addr: u64, type: Analysis_Addr_Hint_Type) {
	vector := (^util.Vector)(util.ht_up_find(analysis.addr_hints, addr, nil))
	for &record, i in records_of(vector) {
		if record.type == type {
			free_text(&record)
			util.rz_vector_remove_at(vector, c.size_t(i), nil)
			return
		}
	}
}

// Returns the record of the type, which is empty if there was none, or nil.
@(private = "file")
ensure_record :: proc "contextless" (
	analysis: ^Analysis,
	addr: u64,
	type: Analysis_Addr_Hint_Type,
) -> ^Analysis_Addr_Hint_Record {
	vector := (^util.Vector)(util.ht_up_find(analysis.addr_hints, addr, nil))
	if vector == nil {
		vector = util.rz_vector_new(size_of(Analysis_Addr_Hint_Record), finalize_record, nil)
		if vector == nil {
			return nil
		}
		util.ht_up_insert(analysis.addr_hints, addr, vector)
	}
	for &record in records_of(vector) {
		if record.type == type {
			return &record
		}
	}
	empty := Analysis_Addr_Hint_Record {
		type = type,
	}
	return (^Analysis_Addr_Hint_Record)(util.rz_vector_push(vector, &empty))
}

@(private = "file")
set_text :: proc "contextless" (analysis: ^Analysis, addr: u64, type: Analysis_Addr_Hint_Type, text: cstring) {
	if record := ensure_record(analysis, addr, type); record != nil {
		replace_string(&record.esil, text)
	}
}

@(private = "file")
set_number :: proc "contextless" (analysis: ^Analysis, addr: u64, type: Analysis_Addr_Hint_Type, number: u64) {
	if record := ensure_record(analysis, addr, type); record != nil {
		record.val = number
	}
}

@(private = "file")
set_int :: proc "contextless" (analysis: ^Analysis, addr: u64, type: Analysis_Addr_Hint_Type, number: c.int) {
	if record := ensure_record(analysis, addr, type); record != nil {
		record.nword = number
	}
}

// Returns the record at addr, which is empty if there was none, or nil.
@(private = "file")
ensure_ranged :: proc "contextless" (tree: ^^util.RB_Node, addr: u64, $T: typeid) -> ^T {
	addr := addr
	if node := util.rz_rbtree_find(tree^, &addr, compare_ranged, nil); node != nil {
		return (^T)(node)
	}
	record := (^T)(util.calloc(1, size_of(T)))
	if record != nil {
		record.addr = addr
		util.rz_rbtree_insert(tree, &addr, &record.rb, compare_ranged, nil)
	}
	return record
}

@(export)
rz_analysis_hint_set_offset :: proc "c" (analysis: ^Analysis, addr: u64, type_offset: cstring) {
	set_text(analysis, addr, .Type_Offset, type_offset)
}

@(export)
rz_analysis_hint_set_nword :: proc "c" (analysis: ^Analysis, addr: u64, nword: c.int) {
	set_int(analysis, addr, .Nword, nword)
}

@(export)
rz_analysis_hint_set_jump :: proc "c" (analysis: ^Analysis, addr, jump: u64) {
	set_number(analysis, addr, .Jump, jump)
}

@(export)
rz_analysis_hint_set_fail :: proc "c" (analysis: ^Analysis, addr, fail: u64) {
	set_number(analysis, addr, .Fail, fail)
}

@(export)
rz_analysis_hint_set_newbits :: proc "c" (analysis: ^Analysis, addr: u64, bits: c.int) {
	set_int(analysis, addr, .New_Bits, bits)
}

@(export)
rz_analysis_hint_set_high :: proc "c" (analysis: ^Analysis, addr: u64) {
	ensure_record(analysis, addr, .High)
}

@(export)
rz_analysis_hint_set_immbase :: proc "c" (analysis: ^Analysis, addr: u64, base: c.int) {
	if base == 0 {
		unset_record(analysis, addr, .Immbase)
		return
	}
	set_int(analysis, addr, .Immbase, base)
}

@(export)
rz_analysis_hint_set_enum :: proc "c" (analysis: ^Analysis, addr: u64, enum_name: cstring) {
	if util.str_is_empty(enum_name) {
		unset_record(analysis, addr, .Enum)
		return
	}
	set_text(analysis, addr, .Enum, enum_name)
}

@(export)
rz_analysis_hint_set_pointer :: proc "c" (analysis: ^Analysis, addr, pointer: u64) {
	set_number(analysis, addr, .Ptr, pointer)
}

@(export)
rz_analysis_hint_set_ret :: proc "c" (analysis: ^Analysis, addr, value: u64) {
	set_number(analysis, addr, .Ret, value)
}

@(export)
rz_analysis_hint_set_syntax :: proc "c" (analysis: ^Analysis, addr: u64, syntax: cstring) {
	set_text(analysis, addr, .Syntax, syntax)
}

@(export)
rz_analysis_hint_set_opcode :: proc "c" (analysis: ^Analysis, addr: u64, opcode: cstring) {
	set_text(analysis, addr, .Opcode, opcode)
}

@(export)
rz_analysis_hint_set_esil :: proc "c" (analysis: ^Analysis, addr: u64, esil: cstring) {
	set_text(analysis, addr, .Esil, esil)
}

@(export)
rz_analysis_hint_set_type :: proc "c" (analysis: ^Analysis, addr: u64, type: c.int) {
	set_int(analysis, addr, .Optype, type)
}

@(export)
rz_analysis_hint_set_size :: proc "c" (analysis: ^Analysis, addr, size: u64) {
	set_number(analysis, addr, .Size, size)
}

@(export)
rz_analysis_hint_set_stackframe :: proc "c" (analysis: ^Analysis, addr, size: u64) {
	set_number(analysis, addr, .Stackframe, size)
}

@(export)
rz_analysis_hint_set_val :: proc "c" (analysis: ^Analysis, addr, value: u64) {
	set_number(analysis, addr, .Val, value)
}

@(export)
rz_analysis_hint_set_arch :: proc "c" (analysis: ^Analysis, addr: u64, arch: cstring) {
	if record := ensure_ranged(&analysis.arch_hints, addr, Arch_Hint); record != nil {
		replace_string(&record.arch, arch)
	}
}

@(export)
rz_analysis_hint_set_bits :: proc "c" (analysis: ^Analysis, addr: u64, bits: c.int) {
	record := ensure_ranged(&analysis.bits_hints, addr, Bits_Hint)
	if record == nil {
		return
	}
	record.bits = bits
	if analysis.hint_cbs.on_bits != nil {
		analysis.hint_cbs.on_bits(analysis, addr, bits, true)
	}
}

@(export)
rz_analysis_hint_unset_size :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Size)
}

@(export)
rz_analysis_hint_unset_esil :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Esil)
}

@(export)
rz_analysis_hint_unset_opcode :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Opcode)
}

@(export)
rz_analysis_hint_unset_high :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .High)
}

@(export)
rz_analysis_hint_unset_immbase :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Immbase)
}

@(export)
rz_analysis_hint_unset_enum :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Enum)
}

@(export)
rz_analysis_hint_unset_nword :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Nword)
}

@(export)
rz_analysis_hint_unset_syntax :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Syntax)
}

@(export)
rz_analysis_hint_unset_pointer :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Ptr)
}

@(export)
rz_analysis_hint_unset_ret :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Ret)
}

@(export)
rz_analysis_hint_unset_offset :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Type_Offset)
}

@(export)
rz_analysis_hint_unset_jump :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Jump)
}

@(export)
rz_analysis_hint_unset_fail :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Fail)
}

@(export)
rz_analysis_hint_unset_newbits :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .New_Bits)
}

@(export)
rz_analysis_hint_unset_val :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Val)
}

@(export)
rz_analysis_hint_unset_type :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Optype)
}

@(export)
rz_analysis_hint_unset_stackframe :: proc "c" (analysis: ^Analysis, addr: u64) {
	unset_record(analysis, addr, .Stackframe)
}

@(export)
rz_analysis_hint_unset_arch :: proc "c" (analysis: ^Analysis, addr: u64) {
	addr := addr
	util.rz_rbtree_delete(&analysis.arch_hints, &addr, compare_ranged, nil, free_arch_hint, nil)
}

@(export)
rz_analysis_hint_unset_bits :: proc "c" (analysis: ^Analysis, addr: u64) {
	addr := addr
	util.rz_rbtree_delete(&analysis.bits_hints, &addr, compare_ranged, nil, free_bits_hint, nil)
}

@(export)
rz_analysis_hint_free :: proc "c" (hint: ^Analysis_Hint) {
	if hint == nil {
		return
	}
	util.free(rawptr(hint.arch))
	util.free(rawptr(hint.esil))
	util.free(rawptr(hint.opcode))
	util.free(rawptr(hint.syntax))
	util.free(rawptr(hint.offset))
	util.free(rawptr(hint.enum_name))
	util.free(hint)
}

// Returns the last record up to addr. hint_addr becomes its address, or max(u64).
// Hot path: both are called for each instruction.
@(private = "file")
ranged_at :: #force_inline proc "contextless" (tree: ^util.RB_Node, addr: u64, hint_addr: ^u64, $T: typeid) -> ^T {
	addr := addr
	record := (^T)(util.rz_rbtree_upper_bound(tree, &addr, compare_ranged, nil)) if tree != nil else nil
	if hint_addr != nil {
		hint_addr^ = record.addr if record != nil else max(u64)
	}
	return record
}

// Returns the borrowed name of the architecture at addr, or nil for the global one.
@(export)
rz_analysis_hint_arch_at :: proc "c" (analysis: ^Analysis, addr: u64, hint_addr: ^u64) -> cstring {
	record := ranged_at(analysis.arch_hints, addr, hint_addr, Arch_Hint)
	return record.arch if record != nil else nil
}

// Returns the number of bits at addr, or 0 for the global one.
@(export)
rz_analysis_hint_bits_at :: proc "c" (analysis: ^Analysis, addr: u64, hint_addr: ^u64) -> c.int {
	record := ranged_at(analysis.bits_hints, addr, hint_addr, Bits_Hint)
	return record.bits if record != nil else 0
}

// Returns the borrowed records of the hints which only belong to addr, or nil.
@(export)
rz_analysis_addr_hints_at :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.Vector {
	return (^util.Vector)(util.ht_up_find(analysis.addr_hints, addr, nil))
}

@(private = "file")
Records_Visitor :: struct {
	callback: Analysis_Addr_Hint_Records_Callback,
	user:     rawptr,
}

@(private = "file")
visit_records :: proc "c" (user: rawptr, addr: u64, records: rawptr) -> c.bool {
	visitor := (^Records_Visitor)(user)
	return visitor.callback(addr, (^util.Vector)(records), visitor.user)
}

// The three iterations stop when the callback returns false.
@(export)
rz_analysis_addr_hints_foreach :: proc "c" (
	analysis: ^Analysis,
	callback: Analysis_Addr_Hint_Records_Callback,
	user: rawptr,
) {
	visitor := Records_Visitor{callback, user}
	util.ht_up_foreach(analysis.addr_hints, visit_records, &visitor)
}

@(private = "file")
current :: #force_inline proc "contextless" (iterator: ^util.RB_Iterator, $T: typeid) -> ^T {
	return (^T)(iterator.path[iterator.length - 1])
}

@(export)
rz_analysis_arch_hints_foreach :: proc "c" (
	analysis: ^Analysis,
	callback: Analysis_Arch_Hint_Callback,
	user: rawptr,
) {
	iterator := util.rz_rbtree_first(analysis.arch_hints)
	for iterator.length > 0 {
		record := current(&iterator, Arch_Hint)
		if !callback(record.addr, record.arch, user) {
			break
		}
		util.rz_rbtree_iter_next(&iterator)
	}
}

@(export)
rz_analysis_bits_hints_foreach :: proc "c" (
	analysis: ^Analysis,
	callback: Analysis_Bits_Hint_Callback,
	user: rawptr,
) {
	iterator := util.rz_rbtree_first(analysis.bits_hints)
	for iterator.length > 0 {
		record := current(&iterator, Bits_Hint)
		if !callback(record.addr, record.bits, user) {
			break
		}
		util.rz_rbtree_iter_next(&iterator)
	}
}

@(private = "file")
merge :: proc "contextless" (hint: ^Analysis_Hint, record: ^Analysis_Addr_Hint_Record) {
	switch record.type {
	case .Immbase:
		hint.immbase = record.immbase
	case .Jump:
		hint.jump = record.jump
	case .Fail:
		hint.fail = record.fail
	case .Stackframe:
		hint.stackframe = record.stackframe
	case .Ptr:
		hint.ptr = record.ptr
	case .Nword:
		hint.nword = record.nword
	case .Ret:
		hint.ret = record.retval
	case .New_Bits:
		hint.new_bits = record.newbits
	case .Size:
		hint.size = record.size
	case .Syntax:
		hint.syntax = util.rz_str_dup(record.syntax)
	case .Optype:
		hint.type = u32(record.optype)
	case .Opcode:
		hint.opcode = util.rz_str_dup(record.opcode)
	case .Type_Offset:
		hint.offset = util.rz_str_dup(record.type_offset)
	case .Esil:
		hint.esil = util.rz_str_dup(record.esil)
	case .High:
		hint.high = true
	case .Val:
		hint.val = record.val
	case .Enum:
		hint.enum_name = util.rz_str_dup(record.enum_name)
	}
}

// Returns all hints for addr together, or nil if there are none.
@(export)
rz_analysis_hint_get :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Hint {
	records := records_of(rz_analysis_addr_hints_at(analysis, addr))
	arch := rz_analysis_hint_arch_at(analysis, addr, nil)
	bits := rz_analysis_hint_bits_at(analysis, addr, nil)
	if len(records) == 0 && arch == nil && bits == 0 {
		return nil
	}
	hint := (^Analysis_Hint)(util.calloc(1, size_of(Analysis_Hint)))
	if hint == nil {
		return nil
	}
	hint.addr = addr
	hint.jump = max(u64)
	hint.fail = max(u64)
	hint.ret = max(u64)
	hint.val = max(u64)
	hint.stackframe = max(u64)
	for &record in records {
		merge(hint, &record)
	}
	hint.arch = util.rz_str_dup(arch)
	hint.bits = bits
	return hint
}
