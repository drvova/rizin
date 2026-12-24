// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The entry points of the analysis of runtime type information (RTTI), and
// what the implementations for the ABIs and languages have in common.
package rz_arch

import "base:intrinsics"
import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_class_method_exists_by_addr :: proc(analysis: ^Analysis, class_name: cstring, addr: u64) -> c.bool ---
	rz_analysis_class_method_get_by_addr :: proc(analysis: ^Analysis, class_name: cstring, addr: u64, method: ^Analysis_Method) -> Analysis_Class_Err ---
	rz_analysis_class_method_set :: proc(analysis: ^Analysis, class_name: cstring, method: ^Analysis_Method) -> Analysis_Class_Err ---
	rz_analysis_class_method_fini :: proc(method: ^Analysis_Method) ---
	rz_analysis_class_base_set :: proc(analysis: ^Analysis, class_name: cstring, base: ^Analysis_Base_Class) -> Analysis_Class_Err ---
	rz_analysis_class_base_fini :: proc(base: ^Analysis_Base_Class) ---
	rz_analysis_class_vtable_set :: proc(analysis: ^Analysis, class_name: cstring, vtable: ^Class_Vtable) -> Analysis_Class_Err ---
	rz_analysis_class_vtable_fini :: proc(vtable: ^Class_Vtable) ---
}

// Appends the JSON to the output and frees it.
rtti_print_json :: proc "contextless" (console: ^cons.Cons, j: ^util.Pj) {
	cons.rz_cons_strcat(console, cstring(util.pj_string(j)))
	util.pj_free(j)
}

// Unlike vtable_read(), this does not depend on the pointer size.
rtti_read_u64 :: proc "contextless" (analysis: ^Analysis, addr: u64) -> (value: u64, ok: bool) {
	word: u64
	analysis.iob.read_at(analysis.iob.io, addr, ([^]u8)(&word), size_of(word)) or_return
	return intrinsics.byte_swap(word) if (analysis.big_endian != 0) == (ODIN_ENDIAN == .Little) else word, true
}

rtti_read_u32 :: proc "contextless" (analysis: ^Analysis, addr: u64) -> (value: u32, ok: bool) {
	word: u32
	analysis.iob.read_at(analysis.iob.io, addr, ([^]u8)(&word), size_of(word)) or_return
	return intrinsics.byte_swap(word) if (analysis.big_endian != 0) == (ODIN_ENDIAN == .Little) else word, true
}

// Takes the ownership of the name of the base.
rtti_add_base :: proc "contextless" (analysis: ^Analysis, class_name, base_name: cstring, offset: u64) {
	base := Analysis_Base_Class {
		offset     = offset,
		class_name = base_name,
	}
	rz_analysis_class_base_set(analysis, class_name, &base)
	rz_analysis_class_base_fini(&base)
}

rtti_add_vtable :: proc "contextless" (analysis: ^Analysis, class_name: cstring, addr, offset, size: u64) {
	vtable := Class_Vtable {
		offset = offset,
		addr   = addr,
		size   = size,
	}
	rz_analysis_class_vtable_set(analysis, class_name, &vtable)
	rz_analysis_class_vtable_fini(&vtable)
}

// Marks the methods of a vtable as virtual methods of the class. New ones get
// the name of their function.
rtti_add_vtable_methods :: proc "contextless" (analysis: ^Analysis, class_name: cstring, vtable: ^Vtable_Info) {
	for slot in vtable_methods(vtable) {
		method: Analysis_Method
		if !rz_analysis_class_method_exists_by_addr(analysis, class_name, slot.addr) {
			function := rz_analysis_get_function_at(analysis, slot.addr)
			if function != nil && function.name != nil {
				method.name = util.rz_str_dup(function.name)
			} else {
				method.name = util.rz_str_newf("virtual_%lld", slot.vtable_offset)
			}
			method.real_name = util.rz_str_dup(method.name)
		} else if rz_analysis_class_method_get_by_addr(analysis, class_name, slot.addr, &method) != .Success {
			util.warn_if_reached()
			continue
		}
		method.addr = slot.addr
		method.vtable_offset = i64(slot.vtable_offset)
		method.method_type = .Virtual
		rz_analysis_class_method_set(analysis, class_name, &method)
		rz_analysis_class_method_fini(&method)
	}
}

@(export)
rz_analysis_rtti_demangle_class_name :: proc "c" (analysis: ^Analysis, name: cstring) -> cstring {
	vt: Vtable_Context
	rz_analysis_vtable_begin(analysis, &vt) // no memory is read, any pointer size will do
	if vt.abi == .Msvc {
		return rz_analysis_rtti_msvc_demangle_class_name(&vt, name)
	}
	return rz_analysis_rtti_itanium_demangle_class_name(&vt, name)
}

@(export)
rz_analysis_rtti_print_at_vtable :: proc "c" (analysis: ^Analysis, addr: u64, mode: c.int, console: ^cons.Cons) {
	if mode == VTABLE_MODE_JSON {
		cons.rz_cons_strcat(console, "[")
	}
	vt: Vtable_Context
	if !rz_analysis_vtable_begin(analysis, &vt) {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "Unsupported vtable pointer size.\n")
		}
	} else if vt.abi == .Msvc {
		rz_analysis_rtti_msvc_print_at_vtable(&vt, addr, mode, false, console)
	} else {
		rz_analysis_rtti_itanium_print_at_vtable(&vt, addr, mode, console)
	}
	if mode == VTABLE_MODE_JSON {
		cons.rz_cons_strcat(console, "]\n")
	}
}

@(private = "file")
print_vtables :: proc "contextless" (vt: ^Vtable_Context, vtables: ^util.List, mode: c.int, console: ^cons.Cons) {
	is_json := mode == VTABLE_MODE_JSON
	has_comma, is_printed: bool
	for node := vtables.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(vt.analysis.intr) {
			break
		}
		if is_json && is_printed {
			cons.rz_cons_strcat(console, ",")
			has_comma = true
		}
		addr := (^Vtable_Info)(node.val).saddr
		if vt.abi == .Msvc {
			is_printed = bool(rz_analysis_rtti_msvc_print_at_vtable(vt, addr, mode, true, console))
		} else {
			is_printed = bool(rz_analysis_rtti_itanium_print_at_vtable(vt, addr, mode, console))
		}
		if is_printed {
			has_comma = false
			if !is_json {
				cons.rz_cons_strcat(console, "\n")
			}
		}
	}
	if is_json && !is_printed && has_comma {
		cons.rz_cons_drop(console, 1)
	}
}

@(export)
rz_analysis_rtti_print_all :: proc "c" (analysis: ^Analysis, mode: c.int, console: ^cons.Cons) {
	if mode == VTABLE_MODE_JSON {
		cons.rz_cons_strcat(console, "[")
	}
	vt: Vtable_Context
	if rz_analysis_vtable_begin(analysis, &vt) {
		util.rz_interrupt_break_push(analysis.intr, nil, nil)
		if vtables := rz_analysis_vtable_search(&vt); vtables != nil {
			print_vtables(&vt, vtables, mode, console)
			util.rz_list_free(vtables)
		}
		util.rz_interrupt_break_pop(analysis.intr)
	}
	if mode == VTABLE_MODE_JSON {
		cons.rz_cons_strcat(console, "]\n")
	}
}

@(private = "file")
recover_from_vtables :: proc "contextless" (analysis: ^Analysis) {
	vt: Vtable_Context
	if !rz_analysis_vtable_begin(analysis, &vt) {
		return
	}
	util.rz_interrupt_break_push(analysis.intr, nil, nil)
	if vtables := rz_analysis_vtable_search(&vt); vtables != nil {
		if vt.abi == .Msvc {
			rz_analysis_rtti_msvc_recover_all(&vt, vtables)
		} else {
			rz_analysis_rtti_itanium_recover_all(&vt, vtables)
		}
		rz_analysis_no_rtti_analysis(&vt, vtables)
		util.rz_list_free(vtables)
	}
	util.rz_interrupt_break_pop(analysis.intr)
}

@(export)
rz_analysis_rtti_recover_all :: proc "c" (analysis: ^Analysis) {
	object := binary.rz_bin_cur_object(analysis.binb.bin)
	if object == nil {
		return
	}
	#partial switch binary.language_without_blocks(object.lang) {
	case .Dlang:
		rz_analysis_rtti_dlang(analysis)
	case .Rust:
		rz_analysis_rtti_rust(analysis)
	case .Swift:
		rz_analysis_rtti_swift(analysis)
	case .Objc:
		rz_analysis_rtti_objc(analysis)
		recover_from_vtables(analysis) // of Objective-C++
	case:
		recover_from_vtables(analysis)
	}
}
