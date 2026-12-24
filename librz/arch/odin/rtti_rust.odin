// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the vtables of Rust trait objects. rustc starts each vtable with the
// address of drop_in_place, which can be 0, the size and the alignment of the
// type. The other slots are methods, vacant (0), or pointers to the vtables of
// supertraits.
//
// A vtable is only accepted if the demangled symbols of its methods have the
// form "<Type as Trait>::method". It is stored as the class "impl Type as Trait",
// which devirtualize_rust.c looks for.
//
// https://doc.rust-lang.org/reference/types/trait-object.html
// https://github.com/rust-lang/rust/blob/main/compiler/rustc_middle/src/ty/vtable.rs
package rz_arch

import "core:c"
import "core:math/bits"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_class_create :: proc(analysis: ^Analysis, name: cstring) -> Analysis_Class_Err ---
	rz_analysis_class_exists :: proc(analysis: ^Analysis, name: cstring) -> c.bool ---
	rz_analysis_class_method_get :: proc(analysis: ^Analysis, class_name, name: cstring, method: ^Analysis_Method) -> Analysis_Class_Err ---
	rz_analysis_class_method_set :: proc(analysis: ^Analysis, class_name: cstring, method: ^Analysis_Method) -> Analysis_Class_Err ---
	rz_analysis_class_method_fini :: proc(method: ^Analysis_Method) ---
}

@(private = "file")
HEADER_SLOTS :: 3

@(private = "file")
Method :: struct {
	addr:      u64,
	offset:    u64,
	// Owned. The other names are parts of it.
	real_name: cstring,
	name:      string,
	impl_type: string,
	trait:     string,
}

@(private = "file")
is_code :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	section := vtable_section_at(analysis, addr)
	return section != nil && section.perm & io.PERM_X != 0
}

@(private = "file")
is_header :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> bool {
	word := u64(vt.word_size)
	drop := vtable_read(vt, addr) or_return
	size := vtable_read(vt, addr + word) or_return
	align := vtable_read(vt, addr + 2 * word) or_return
	return(
		(drop == 0 || is_code(vt.analysis, drop)) &&
		bits.count_ones(align) == 1 &&
		(size == 0 || size & (align - 1) == 0 && align <= size) \
	)
}

@(private = "file")
is_supertrait :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> bool {
	section := vtable_section_at(vt.analysis, addr)
	return(
		section != nil &&
		vtable_can_be_in_section(section) &&
		addr % u64(vt.word_size) == 0 &&
		section.vsize - (addr - section.vaddr) >= HEADER_SLOTS * u64(vt.word_size) &&
		is_header(vt, addr) \
	)
}

// The caller owns the result.
@(private = "file")
demangled_name :: proc "contextless" (analysis: ^Analysis, addr: u64) -> cstring {
	object := binary.rz_bin_cur_object(analysis.binb.bin)
	if object == nil {
		return nil
	}
	symbol := binary.rz_bin_object_get_symbol_at(object, addr, true)
	if symbol == nil {
		return nil
	}
	if !util.str_is_empty(symbol.dname) {
		return util.rz_str_dup(symbol.dname)
	}
	if symbol.name != nil && analysis.binb.demangle != nil {
		return analysis.binb.demangle(analysis.binb.bin, "rust", symbol.name)
	}
	return nil
}

// Removes the hash at the end of a legacy symbol: "::h" and 16 digits.
@(private = "file")
without_hash :: proc "contextless" (name: string) -> string {
	SIZE :: len("::h") + 16
	if len(name) <= SIZE {
		return name
	}
	hash := name[len(name) - SIZE:]
	if hash[:3] != "::h" {
		return name
	}
	for digit in transmute([]u8)hash[3:] {
		switch digit {
		case '0' ..= '9', 'a' ..= 'f':
		case:
			return name
		}
	}
	return name[:len(name) - SIZE]
}

// Parses "<Type as Trait>::method".
@(private = "file")
parse_name :: proc "contextless" (text: string, method: ^Method) -> bool {
	if len(text) == 0 || text[0] != '<' {
		return false
	}
	SEPARATOR :: " as "
	depth := 0
	type_end, trait_start: int
	for i := 1; i < len(text); i += 1 {
		switch text[i] {
		case '<':
			depth += 1
		case '>':
			if text[i - 1] == '-' {
				continue // the arrow before the result of a function type
			}
			if depth > 0 {
				depth -= 1
				continue
			}
			rest := text[i:]
			if trait_start == 0 || len(rest) < 3 || rest[:3] != ">::" {
				return false
			}
			method.impl_type = text[1:type_end]
			method.trait = text[trait_start:i]
			method.name = without_hash(rest[3:])
			return true
		case ' ':
			if depth == 0 && trait_start == 0 && len(text) - i >= len(SEPARATOR) && text[i:][:len(SEPARATOR)] == SEPARATOR {
				type_end = i
				trait_start = i + len(SEPARATOR)
				i = trait_start - 1
			}
		}
	}
	return false
}

@(private = "file")
read_method :: proc "contextless" (analysis: ^Analysis, addr, offset: u64) -> (method: Method, ok: bool) {
	method.addr = addr
	method.offset = offset
	method.real_name = demangled_name(analysis, addr)
	if method.real_name == nil {
		return
	}
	if !parse_name(string(method.real_name), &method) {
		util.free(rawptr(method.real_name))
		return
	}
	return method, true
}

@(private = "file")
method_fini :: proc "c" (element, user: rawptr) {
	util.free(rawptr((^Method)(element).real_name))
}

// Reads the methods of a vtable, which ends before the address at the latest.
// Returns the size of the vtable.
@(private = "file")
read_vtable :: proc "contextless" (vt: ^Vtable_Context, start, end: u64, methods: ^util.Vector) -> (size: u64) {
	analysis := vt.analysis
	word := u64(vt.word_size)
	header_size := HEADER_SLOTS * word
	size = header_size
	for addr := start + header_size; end - addr >= word; addr += word {
		if util.rz_interrupt_is_breaked(analysis.intr) {
			break
		}
		target, ok := vtable_read(vt, addr)
		if !ok {
			break
		}
		if target != 0 && !is_code(analysis, target) {
			if !is_supertrait(vt, target) {
				break
			}
			size = addr - start + word
			continue
		}
		method: Method
		is_method := false
		if target != 0 {
			method, is_method = read_method(analysis, target, addr - start)
		}
		if !is_method {
			// Either a vacant slot, a function without a usable symbol or the
			// next vtable
			if end - addr >= header_size && is_header(vt, addr) {
				break
			}
			if target != 0 {
				size = addr - start + word
			}
			continue
		}
		size = addr - start + word
		if util.rz_vector_push(methods, &method) == nil {
			method_fini(&method, nil)
			break
		}
	}
	return
}

// Uses the first method with the most frequent trait. The others belong to the
// supertraits.
@(private = "file")
class_name :: proc "contextless" (methods: []Method) -> cstring {
	best: ^Method
	best_count := 0
	for &candidate in methods {
		count := 0
		for method in methods {
			if method.trait == candidate.trait {
				count += 1
			}
		}
		if count > best_count {
			best = &candidate
			best_count = count
		}
	}
	return util.rz_str_newf(
		"impl %.*s as %.*s",
		c.int(len(best.impl_type)),
		raw_data(best.impl_type),
		c.int(len(best.trait)),
		raw_data(best.trait),
	)
}

@(private = "file")
add_method :: proc "contextless" (analysis: ^Analysis, class: cstring, info: Method) {
	name := util.rz_str_ndup(raw_data(info.name), len(info.name))
	if name == nil {
		return
	}
	existing: Analysis_Method
	if rz_analysis_class_method_get(analysis, class, name, &existing) == .Success {
		if existing.addr != info.addr || existing.vtable_offset != i64(info.offset) {
			unique := util.rz_str_newf("%s.0x%llx.slot_0x%llx", name, info.addr, info.offset)
			util.free(rawptr(name))
			name = unique
		}
		rz_analysis_class_method_fini(&existing)
		if name == nil {
			return
		}
	}
	method := Analysis_Method {
		name          = name,
		real_name     = util.rz_str_dup(info.real_name),
		addr          = info.addr,
		vtable_offset = i64(info.offset),
		method_type   = .Virtual,
	}
	rz_analysis_class_method_set(analysis, class, &method)
	rz_analysis_class_method_fini(&method)
}

@(private = "file")
add_vtable :: proc "contextless" (analysis: ^Analysis, addr, size: u64, methods: []Method) {
	name := class_name(methods)
	if name == nil {
		return
	}
	if !rz_analysis_class_exists(analysis, name) {
		rz_analysis_class_create(analysis, name)
	}
	rtti_add_vtable(analysis, name, addr, 0, size)
	for method in methods {
		add_method(analysis, name, method)
	}
	util.free(rawptr(name))
}

@(private = "file")
search_section :: proc "contextless" (vt: ^Vtable_Context, section: ^binary.Bin_Section) {
	analysis := vt.analysis
	word := u64(vt.word_size)
	if section.vsize < HEADER_SLOTS * word || section.vsize > max(u64) - section.vaddr {
		return
	}
	end := section.vaddr + section.vsize
	for addr := (section.vaddr + word - 1) / word * word; end - addr >= HEADER_SLOTS * word; addr += word {
		// The size in the file can be much larger than what is mapped.
		if util.rz_interrupt_is_breaked(analysis.intr) || !analysis.iob.is_valid_offset(analysis.iob.io, addr, 0) {
			return
		}
		if !is_header(vt, addr) {
			continue
		}
		methods: util.Vector
		util.rz_vector_init(&methods, size_of(Method), method_fini, nil)
		size := read_vtable(vt, addr, end, &methods)
		if methods.len != 0 {
			add_vtable(analysis, addr, size, binary.vector_elements(&methods, Method))
		}
		util.rz_vector_fini(&methods)
	}
}

@(export)
rz_analysis_rtti_rust :: proc "c" (analysis: ^Analysis) {
	vt: Vtable_Context
	if !rz_analysis_vtable_begin(analysis, &vt) {
		return
	}
	object := binary.rz_bin_cur_object(analysis.binb.bin)
	if object == nil {
		return
	}
	util.rz_interrupt_break_push(analysis.intr, nil, nil)
	for section in binary.elements(analysis.binb.get_sections(object), binary.Bin_Section) {
		if util.rz_interrupt_is_breaked(analysis.intr) {
			break
		}
		if vtable_can_be_in_section(section) {
			search_section(&vt, section)
		}
	}
	util.rz_interrupt_break_pop(analysis.intr)
}
