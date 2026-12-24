// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The search for the vtables of C++ classes in the sections of a binary.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_xrefs_get_to :: proc(analysis: ^Analysis, addr: u64) -> ^util.List ---
	rz_analysis_get_fcn_in :: proc(analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function ---
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, length: u64, mask: c.int) -> c.int ---
}

// Mirrors RZ_OUTPUT_MODE_JSON in rz_cmd.h.
VTABLE_MODE_JSON :: 1 << 1

// Bytes which are enough for the instruction that loads the address of a vtable.
@(private = "file")
INSTRUCTION_SIZE :: 10

@(private = "file")
pointer_reader :: proc "contextless" ($T: typeid) -> proc "c" (^Analysis, u64, ^u64) -> c.bool {
	return proc "c" (analysis: ^Analysis, addr: u64, value: ^u64) -> c.bool {
		word: T
		if !analysis.iob.read_at(analysis.iob.io, addr, ([^]u8)(&word), size_of(T)) {
			return false
		}
		value^ = u64(word)
		return true
	}
}

vtable_read :: #force_inline proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (value: u64, ok: bool) {
	ok = bool(vt.read_addr(vt.analysis, addr, &value))
	return
}

vtable_section_at :: #force_inline proc "contextless" (analysis: ^Analysis, addr: u64) -> ^binary.Bin_Section {
	return analysis.binb.get_vsect_at(analysis.binb.bin, addr)
}

vtable_methods :: #force_inline proc "contextless" (vtable: ^Vtable_Info) -> []Vtable_Method_Info {
	return binary.vector_elements(&vtable.methods, Vtable_Method_Info)
}

@(private = "file")
is_named :: #force_inline proc "contextless" (section: ^binary.Bin_Section, name: cstring) -> bool {
	return util.strcmp(section.name, name) == 0
}

vtable_can_be_in_section :: proc "contextless" (section: ^binary.Bin_Section) -> bool {
	return(
		!section.is_segment &&
		section.name != nil &&
		(is_named(section, ".rodata") ||
				is_named(section, ".rdata") ||
				is_named(section, ".data.rel.ro") ||
				is_named(section, ".data.rel.ro.local") ||
				bool(util.rz_str_endswith(section.name, "__const"))) \
	)
}

// Whether the RTTI of a class can be in the section, which can be nil.
vtable_can_section_have_rtti :: proc "contextless" (section: ^binary.Bin_Section) -> bool {
	if section == nil {
		return false
	}
	if section.is_data {
		return true
	}
	return(
		section.name != nil &&
		(is_named(section, ".data.rel.ro") ||
				is_named(section, ".data.rel.ro.local") ||
				bool(util.rz_str_endswith(section.name, "__const"))) \
	)
}

@(private = "file")
is_in_text :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> bool {
	section := vtable_section_at(vt.analysis, addr)
	return(
		section != nil &&
		section.name != nil &&
		util.strstr(section.name, "text") != nil &&
		section.perm & io.PERM_X != 0 \
	)
}

// Reads the address of a method in a vtable.
@(private = "file")
read_method :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (method: u64, ok: bool) {
	method = vtable_read(vt, addr) or_return
	return method, is_in_text(vt, method)
}

@(private = "file")
is_itanium_start :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> bool {
	word := u64(vt.word_size)
	read_method(vt, addr) or_return
	rtti := vtable_read(vt, addr - word) or_return
	if rtti != 0 && !vtable_can_section_have_rtti(vtable_section_at(vt.analysis, rtti)) {
		return false
	}
	offset_to_top := vtable_read(vt, addr - 2 * word) or_return
	return i32(offset_to_top) <= 0
}

// Whether the instruction at the address moves or computes an address.
@(private = "file")
is_load_instruction :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	data: [INSTRUCTION_SIZE]u8
	analysis.iob.read_at(analysis.iob.io, addr, raw_data(&data), len(data))
	op: Analysis_Op
	rz_analysis_op_init(&op)
	rz_analysis_op(analysis, &op, addr, raw_data(&data), len(data), OP_MASK_BASIC)
	type := op.type
	rz_analysis_op_fini(&op)
	return type == OP_TYPE_MOV || type == OP_TYPE_LEA
}

// The first method of a vtable is referenced by the code of the constructors.
@(private = "file")
is_msvc_start :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> bool {
	read_method(vt, addr) or_return
	xrefs := rz_analysis_xrefs_get_to(vt.analysis, addr)
	if xrefs == nil {
		return false
	}
	defer util.rz_list_free(xrefs)
	for node := xrefs.head; node != nil; node = node.next {
		from := (^Xref)(node.val).from
		if is_in_text(vt, from) && is_load_instruction(vt.analysis, from) {
			return true
		}
	}
	return false
}

@(private = "file")
is_start :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> bool {
	if addr == 0 || addr == max(u64) {
		return false
	}
	switch vt.abi {
	case .Msvc:
		return is_msvc_start(vt, addr)
	case .Itanium:
		return is_itanium_start(vt, addr)
	}
	util.warn_if_reached()
	return false
}

@(private = "file")
is_referenced :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	xrefs := rz_analysis_xrefs_get_to(analysis, addr)
	if xrefs == nil {
		return false
	}
	is_empty := xrefs.length == 0
	util.rz_list_free(xrefs)
	return !is_empty
}

// Appends the vtables of a section.
@(private = "file")
search_section :: proc "contextless" (vt: ^Vtable_Context, section: ^binary.Bin_Section, vtables: ^util.List) {
	analysis := vt.analysis
	word := u64(vt.word_size)
	last := section.vsize - word
	for offset: u64 = 0; offset <= last; {
		addr := section.vaddr + offset
		if util.rz_interrupt_is_breaked(analysis.intr) || !analysis.iob.is_valid_offset(analysis.iob.io, addr, 0) {
			return
		}
		size := word
		if is_start(vt, addr) {
			if vtable := rz_analysis_vtable_parse_at(vt, addr); vtable != nil {
				util.rz_list_append(vtables, vtable)
				size = max(size, rz_analysis_vtable_info_get_size(vt, vtable))
			}
		}
		offset += size
	}
}

@(private = "file")
method_name :: proc "contextless" (analysis: ^Analysis, method: Vtable_Method_Info) -> cstring {
	function := rz_analysis_get_fcn_in(analysis, method.addr, 0)
	return function.name if function != nil && function.name != nil else "No Name found"
}

@(private = "file")
list_as_json :: proc "contextless" (analysis: ^Analysis, vtables: ^util.List, console: ^cons.Cons) {
	j := util.pj_new()
	if j == nil {
		return
	}
	util.pj_a(j)
	for node := vtables.head if vtables != nil else nil; node != nil; node = node.next {
		vtable := (^Vtable_Info)(node.val)
		util.pj_o(j)
		util.pj_kN(j, "offset", i64(vtable.saddr))
		util.pj_ka(j, "methods")
		for method in vtable_methods(vtable) {
			util.pj_o(j)
			util.pj_kN(j, "offset", i64(method.addr))
			util.pj_ks(j, "name", method_name(analysis, method))
			util.pj_end(j)
		}
		util.pj_end(j)
		util.pj_end(j)
	}
	util.pj_end(j)
	cons.rz_cons_strcat(console, cstring(util.pj_string(j)))
	cons.rz_cons_strcat(console, "\n")
	util.pj_free(j)
}

@(private = "file")
list_as_text :: proc "contextless" (vt: ^Vtable_Context, vtables: ^util.List, console: ^cons.Cons) {
	for node := vtables.head if vtables != nil else nil; node != nil; node = node.next {
		vtable := (^Vtable_Info)(node.val)
		cons.rz_cons_printf(console, "\nVtable Found at 0x%08llx\n", vtable.saddr)
		for method in vtable_methods(vtable) {
			cons.rz_cons_printf(console, "0x%08llx : %s\n", vtable.saddr + method.vtable_offset, method_name(vt.analysis, method))
		}
		cons.rz_cons_strcat(console, "\n")
	}
}

@(export)
rz_analysis_vtable_info_free :: proc "c" (vtable: ^Vtable_Info) {
	if vtable == nil {
		return
	}
	util.rz_vector_clear(&vtable.methods)
	util.free(vtable)
}

@(export)
rz_analysis_vtable_info_get_size :: proc "c" (vt: ^Vtable_Context, vtable: ^Vtable_Info) -> u64 {
	return u64(vtable.methods.len) * u64(vt.word_size)
}

// Returns false if the size of a pointer is not supported. All members except
// read_addr are set nevertheless.
@(export)
rz_analysis_vtable_begin :: proc "c" (analysis: ^Analysis, vt: ^Vtable_Context) -> c.bool {
	vt.analysis = analysis
	vt.abi = analysis.cpp_abi
	vt.word_size = u8(analysis.bits / 8)
	is_arm := analysis.cur != nil && analysis.cur.arch != nil && bool(util.rz_str_startswith(analysis.cur.arch, "arm"))
	if is_arm && vt.word_size < 4 {
		vt.word_size = 4 // the code can be in Thumb mode
	}
	is_big_endian := analysis.big_endian != 0
	switch vt.word_size {
	case 1:
		vt.read_addr = pointer_reader(u8)
	case 2:
		vt.read_addr = pointer_reader(u16be) if is_big_endian else pointer_reader(u16le)
	case 4:
		vt.read_addr = pointer_reader(u32be) if is_big_endian else pointer_reader(u32le)
	case 8:
		vt.read_addr = pointer_reader(u64be) if is_big_endian else pointer_reader(u64le)
	case:
		return false
	}
	return true
}

// Reads the methods up to the first pointer which is not in the code or the
// next address which has a reference.
@(export)
rz_analysis_vtable_parse_at :: proc "c" (vt: ^Vtable_Context, addr: u64) -> ^Vtable_Info {
	word := u64(vt.word_size)
	if _, ok := vtable_read(vt, addr - 2 * word); !ok {
		return nil
	}
	vtable := (^Vtable_Info)(util.calloc(1, size_of(Vtable_Info)))
	if vtable == nil {
		return nil
	}
	vtable.saddr = addr
	util.rz_vector_init(&vtable.methods, size_of(Vtable_Method_Info), nil, nil)
	offset: u64
	for {
		method, ok := read_method(vt, addr + offset)
		if !ok {
			break
		}
		info := Vtable_Method_Info{method, offset}
		if util.rz_vector_push(&vtable.methods, &info) == nil {
			break
		}
		offset += word
		if is_referenced(vt.analysis, addr + offset) {
			break
		}
	}
	return vtable
}

// Returns nil if there are no vtables.
@(export)
rz_analysis_vtable_search :: proc "c" (vt: ^Vtable_Context) -> ^util.List {
	analysis := vt.analysis
	if analysis == nil {
		return nil
	}
	object := binary.rz_bin_cur_object(analysis.binb.bin)
	sections := analysis.binb.get_sections(object) if object != nil else nil
	if sections == nil {
		return nil
	}
	vtables := util.rz_list_newf(proc "c" (vtable: rawptr) {rz_analysis_vtable_info_free((^Vtable_Info)(vtable))})
	if vtables == nil {
		return nil
	}

	util.rz_interrupt_break_push(analysis.intr, nil, nil)
	for section in binary.elements(sections, binary.Bin_Section) {
		if util.rz_interrupt_is_breaked(analysis.intr) {
			break
		}
		if !vtable_can_be_in_section(section) || section.vsize < u64(vt.word_size) {
			continue
		}
		if section.vsize - u64(vt.word_size) > u64(max(i32)) {
			break
		}
		search_section(vt, section, vtables)
	}
	util.rz_interrupt_break_pop(analysis.intr)

	if vtables.length == 0 {
		util.rz_list_free(vtables)
		return nil
	}
	return vtables
}

@(export)
rz_analysis_list_vtables :: proc "c" (analysis: ^Analysis, mode: c.int, console: ^cons.Cons) {
	vt: Vtable_Context
	vtables: ^util.List
	if rz_analysis_vtable_begin(analysis, &vt) {
		vtables = rz_analysis_vtable_search(&vt)
	}
	if mode == VTABLE_MODE_JSON {
		list_as_json(analysis, vtables, console)
	} else {
		list_as_text(&vt, vtables, console)
	}
	util.rz_list_free(vtables)
}
