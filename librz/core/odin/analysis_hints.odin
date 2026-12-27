// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints and sets the hints of the analysis.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The hints at one address are printed in this order.
@(private = "file")
Hint_Kind :: enum {
	Arch,
	Bits,
	Address,
}

@(private = "file")
Hint :: struct {
	addr:    u64,
	kind:    Hint_Kind,
	using _: struct #raw_union {
		// nil for a reset
		arch:    cstring,
		// 0 for a reset
		bits:    c.int,
		// Of arch.Analysis_Addr_Hint_Record
		records: ^util.Vector,
	},
}

@(private = "file")
compare_hints :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	left, right := (^Hint)(a), (^Hint)(b)
	order := compare_addresses(left.addr, right.addr)
	return order if order != 0 else c.int(left.kind) - c.int(right.kind)
}

@(private = "file")
add_arch_hint :: proc "c" (addr: u64, arch: cstring, user: rawptr) -> c.bool {
	hint := Hint {
		addr = addr,
		kind = .Arch,
	}
	hint.arch = arch
	return util.rz_vector_push((^util.Vector)(user), &hint) != nil
}

@(private = "file")
add_bits_hint :: proc "c" (addr: u64, bits: c.int, user: rawptr) -> c.bool {
	hint := Hint {
		addr = addr,
		kind = .Bits,
	}
	hint.bits = bits
	return util.rz_vector_push((^util.Vector)(user), &hint) != nil
}

@(private = "file")
add_address_hints :: proc "c" (addr: u64, records: ^util.Vector, user: rawptr) -> c.bool {
	hint := Hint {
		addr = addr,
		kind = .Address,
	}
	hint.records = records
	return util.rz_vector_push((^util.Vector)(user), &hint) != nil
}

@(private = "file")
records_of :: proc "contextless" (hint: ^Hint) -> []arch.Analysis_Addr_Hint_Record {
	return ([^]arch.Analysis_Addr_Hint_Record)(hint.records.a)[:hint.records.len]
}

@(private = "file")
print_record :: proc "contextless" (
	console: ^cons.Cons,
	record: ^arch.Analysis_Addr_Hint_Record,
) {
	switch record.type {
	case .Immbase:
		cons.rz_cons_printf(console, " immbase=%d", record.immbase)
	case .Jump:
		cons.rz_cons_printf(console, " jump=0x%08llx", record.jump)
	case .Fail:
		cons.rz_cons_printf(console, " fail=0x%08llx", record.fail)
	case .Stackframe:
		cons.rz_cons_printf(console, " stackframe=0x%llx", record.stackframe)
	case .Ptr:
		cons.rz_cons_printf(console, " ptr=0x%llx", record.ptr)
	case .Nword:
		cons.rz_cons_printf(console, " nword=%d", record.nword)
	case .Ret:
		cons.rz_cons_printf(console, " ret=0x%08llx", record.retval)
	case .New_Bits:
		cons.rz_cons_printf(console, " newbits=%d", record.newbits)
	case .Size:
		cons.rz_cons_printf(console, " size=%llu", record.size)
	case .Syntax:
		cons.rz_cons_printf(console, " syntax='%s'", record.syntax)
	case .Optype:
		if type := arch.rz_analysis_optype_to_string(record.optype); type != nil {
			cons.rz_cons_printf(console, " type='%s'", type)
		}
	case .Opcode:
		cons.rz_cons_printf(console, " opcode='%s'", record.opcode)
	case .Type_Offset:
		cons.rz_cons_printf(console, " offset='%s'", record.type_offset)
	case .Esil:
		cons.rz_cons_printf(console, " esil='%s'", record.esil)
	case .High:
		cons.rz_cons_printf(console, " high=true")
	case .Val:
		cons.rz_cons_printf(console, " val=0x%08llx", record.val)
	case .Enum:
		cons.rz_cons_printf(console, " enum='%s'", text_or_empty(record.enum_name))
	}
}

@(private = "file")
print_hint :: proc "contextless" (console: ^cons.Cons, hint: ^Hint) {
	switch hint.kind {
	case .Arch:
		if hint.arch != nil {
			cons.rz_cons_printf(console, " arch='%s'", hint.arch)
		} else {
			cons.rz_cons_strcat(console, " arch=RESET")
		}
	case .Bits:
		if hint.bits != 0 {
			cons.rz_cons_printf(console, " bits=%d", hint.bits)
		} else {
			cons.rz_cons_strcat(console, " bits=RESET")
		}
	case .Address:
		for &record in records_of(hint) {
			print_record(console, &record)
		}
	}
}

@(private = "file")
add_record_json :: proc "contextless" (pj: ^util.Pj, record: ^arch.Analysis_Addr_Hint_Record) {
	switch record.type {
	case .Immbase:
		util.pj_ki(pj, "immbase", record.immbase)
	case .Jump:
		util.pj_kn(pj, "jump", record.jump)
	case .Fail:
		util.pj_kn(pj, "fail", record.fail)
	case .Stackframe:
		util.pj_kn(pj, "stackframe", record.stackframe)
	case .Ptr:
		util.pj_kn(pj, "ptr", record.ptr)
	case .Nword:
		util.pj_ki(pj, "nword", record.nword)
	case .Ret:
		util.pj_kn(pj, "ret", record.retval)
	case .New_Bits:
		util.pj_ki(pj, "newbits", record.newbits)
	case .Size:
		util.pj_kn(pj, "size", record.size)
	case .Syntax:
		util.pj_ks(pj, "syntax", record.syntax)
	case .Optype:
		if type := arch.rz_analysis_optype_to_string(record.optype); type != nil {
			util.pj_ks(pj, "type", type)
		}
	case .Opcode:
		util.pj_ks(pj, "opcode", record.opcode)
	case .Type_Offset:
		util.pj_ks(pj, "offset", record.type_offset)
	case .Esil:
		util.pj_ks(pj, "esil", record.esil)
	case .High:
		util.pj_kb(pj, "high", true)
	case .Val:
		util.pj_kn(pj, "val", record.val)
	case .Enum:
		util.pj_ks(pj, "enum", text_or_empty(record.enum_name))
	}
}

@(private = "file")
add_hint_json :: proc "contextless" (pj: ^util.Pj, hint: ^Hint) {
	switch hint.kind {
	case .Arch:
		if hint.arch != nil {
			util.pj_ks(pj, "arch", hint.arch)
		} else {
			util.pj_knull(pj, "arch")
		}
	case .Bits:
		util.pj_ki(pj, "bits", hint.bits)
	case .Address:
		for &record in records_of(hint) {
			add_record_json(pj, &record)
		}
	}
}

// Prints all hints at the same address together, in the order of the addresses.
@(private = "file")
print_hints :: proc "contextless" (console: ^cons.Cons, hints: ^util.Vector, state: ^Command_Output) {
	util.rz_vector_sort(hints, compare_hints, false, nil)
	pj := state.d.pj if state.mode == .Json else nil
	if pj != nil {
		util.pj_a(pj)
	}
	sorted := ([^]Hint)(hints.a)[:hints.len]
	for &hint, i in sorted {
		is_first := i == 0 || sorted[i - 1].addr != hint.addr
		is_last := i == len(sorted) - 1 || sorted[i + 1].addr != hint.addr
		if pj != nil {
			if is_first {
				util.pj_o(pj)
				util.pj_kn(pj, "addr", hint.addr)
			}
			add_hint_json(pj, &hint)
			if is_last {
				util.pj_end(pj)
			}
			continue
		}
		if is_first && state.mode == .Standard {
			cons.rz_cons_printf(console, " 0x%08llx =>", hint.addr)
		}
		print_hint(console, &hint)
		if is_last && state.mode == .Standard {
			cons.rz_cons_newline(console)
		}
	}
	if pj != nil {
		util.pj_end(pj)
	}
}

@(export)
rz_core_analysis_hint_list_print :: proc "c" (
	analysis: ^arch.Analysis,
	state: ^Command_Output,
	console: ^cons.Cons,
) {
	if !util.precondition(analysis != nil && state != nil && console != nil) {
		return
	}
	hints: util.Vector
	util.rz_vector_init(&hints, size_of(Hint), nil, nil)
	defer util.rz_vector_fini(&hints)
	arch.rz_analysis_arch_hints_foreach(analysis, add_arch_hint, &hints)
	arch.rz_analysis_bits_hints_foreach(analysis, add_bits_hint, &hints)
	arch.rz_analysis_addr_hints_foreach(analysis, add_address_hints, &hints)
	print_hints(console, &hints, state)
}

// Prints the hints which are in effect at the address.
@(export)
rz_core_analysis_hint_print :: proc "c" (
	analysis: ^arch.Analysis,
	addr: u64,
	state: ^Command_Output,
	console: ^cons.Cons,
) {
	if !util.precondition(analysis != nil && state != nil && console != nil) {
		return
	}
	hints: util.Vector
	util.rz_vector_init(&hints, size_of(Hint), nil, nil)
	defer util.rz_vector_fini(&hints)
	hint_addr := max(u64)
	name := arch.rz_analysis_hint_arch_at(analysis, addr, &hint_addr)
	if hint_addr != max(u64) {
		add_arch_hint(hint_addr, name, &hints)
	}
	bits := arch.rz_analysis_hint_bits_at(analysis, addr, &hint_addr)
	if hint_addr != max(u64) {
		add_bits_hint(hint_addr, bits, &hints)
	}
	if records := arch.rz_analysis_addr_hints_at(analysis, addr); records != nil {
		add_address_hints(addr, records, &hints)
	}
	print_hints(console, &hints, state)
}

// The immediate or displacement of the value, or 0.
@(private = "file")
number_of_value :: proc "contextless" (value: ^arch.Analysis_Value) -> u64 {
	if value == nil {
		return 0
	}
	return u64(value.imm if value.imm != 0 else value.delta)
}

// Shows the number in the instruction at the seek as the member of a structure at this offset.
@(export)
rz_core_analysis_hint_set_offset :: proc "c" (core: ^Core, struct_member: cstring) -> c.bool {
	if !util.precondition(core != nil && struct_member != nil) {
		return false
	}
	code: [128]u8
	if !io.rz_io_read_at_mapped(core.io, core.offset, &code[0], len(code)) {
		return false
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	if arch.rz_analysis_op(
		   core.analysis,
		   &op,
		   core.offset,
		   &code[0],
		   len(code),
		   arch.OP_MASK_VAL,
	   ) <
	   1 {
		return false
	}
	offset := u64(0)
	for source in op.src[:3] {
		if number := number_of_value(source); number != 0 {
			offset = number
		}
	}
	if offset == 0 {
		offset = number_of_value(op.dst)
	}
	if offset == 0 {
		return false
	}
	paths := types.rz_type_db_get_by_offset(arch.rz_analysis_get_type_db(core.analysis), offset)
	for node := paths.head if paths != nil else nil; node != nil; node = node.next {
		member := (^types.Type_Path)(node.val)
		if member.typ.kind == .Identifier && member.path != nil && member.path == struct_member {
			arch.rz_analysis_hint_set_offset(core.analysis, core.offset, member.path)
			break
		}
	}
	util.rz_list_free(paths)
	return true
}
