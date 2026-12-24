// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2018 r00tus3r <iamakshayajayan@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RTTI of the Itanium C++ ABI. The word before the first method of a vtable
// points to a type_info:
//
//	pointer  vtable of the type_info class
//	pointer  name
//	                            __class_type_info ends here
//	pointer  base               __si_class_type_info ends here
//
// A __vmi_class_type_info has these members in place of the base:
//
//	u32      flags
//	u32      count
//	{pointer base, word flags} for each base
//
// All sizes but those of the integers in the last one depend on the pointer size.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_class_create :: proc(analysis: ^Analysis, name: cstring) -> Analysis_Class_Err ---
	rz_analysis_class_method_get_all :: proc(analysis: ^Analysis, class_name: cstring) -> ^util.Vector ---
	rz_analysis_class_method_set :: proc(analysis: ^Analysis, class_name: cstring, method: ^Analysis_Method) -> Analysis_Class_Err ---
}

@(private = "file")
NAME_MAX :: 256

@(private = "file")
BASE_COUNT_MAX :: 0xfffff

@(private = "file")
Kind :: enum {
	Unknown,
	Class,
	Single_Base,
	Multiple_Bases,
}

@(private = "file")
Base :: struct {
	addr:  u64,
	flags: u64,
}

@(private = "file")
Type_Info :: struct {
	kind:              Kind,
	addr:              u64,
	class_vtable_addr: u64,
	// The vtable of the type_info
	vtable_addr:       u64,
	name_addr:         u64,
	// Owned
	name:              cstring,
	is_name_unique:    bool,
	// Only for Single_Base
	base_addr:         u64,
	// Only for Multiple_Bases
	flags:             u32,
	// Owned, only for Multiple_Bases
	bases:             []Base,
}

@(private = "file")
type_info_free :: proc "c" (pointer: rawptr) {
	info := (^Type_Info)(pointer)
	if info == nil {
		return
	}
	util.free(rawptr(info.name))
	util.free(raw_data(info.bases))
	util.free(info)
}

// Reads the name which the pointer at the address refers to. The caller owns it.
@(private = "file")
read_name :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (name: cstring, name_addr: u64, is_unique, ok: bool) {
	pointer := vtable_read(vt, addr) or_return
	// The highest bit tells that names must be compared by their text.
	mask := u64(1) << (vt.word_size * 8 - 1)
	is_unique = pointer & mask == 0
	name_addr = pointer &~ mask
	data: [NAME_MAX]u8
	vt.analysis.iob.read_at(vt.analysis.iob.io, name_addr, raw_data(&data), len(data)) or_return
	data[NAME_MAX - 1] = 0
	name = rz_analysis_rtti_itanium_demangle_class_name(vt, cstring(raw_data(&data)))
	return name, name_addr, is_unique, name != nil
}

@(private = "file")
read_bases :: proc "contextless" (vt: ^Vtable_Context, addr: u64, count: u32) -> (bases: []Base, ok: bool) {
	data := ([^]Base)(util.calloc(c.size_t(count), size_of(Base)))
	if data == nil {
		return
	}
	bases = data[:count]
	defer if !ok {
		util.free(data)
		bases = nil
	}
	word := u64(vt.word_size)
	for &base, i in bases {
		base.addr = vtable_read(vt, addr + u64(i) * 2 * word) or_return
		base.flags = vtable_read(vt, addr + u64(i) * 2 * word + word) or_return
	}
	return bases, true
}

// Reads the part of a __vmi_class_type_info after the name. Reports an invalid
// count unless the kind of the type_info is a guess.
@(private = "file")
read_multiple_bases :: proc "contextless" (vt: ^Vtable_Context, addr: u64, info: ^Type_Info, is_guess: bool) -> bool {
	flags := rtti_read_u32(vt.analysis, addr) or_return
	count := rtti_read_u32(vt.analysis, addr + size_of(u32)) or_return
	if count < 1 || count > BASE_COUNT_MAX {
		if !is_guess {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read vmi_base_count\n")
		}
		return false
	}
	info.bases = read_bases(vt, addr + 2 * size_of(u32), count) or_return
	info.flags = flags
	return true
}

// Finds out the kind by the members, since there is no symbol.
@(private = "file")
guess_kind :: proc "contextless" (vt: ^Vtable_Context, addr: u64, info: ^Type_Info) -> Kind {
	base, ok := vtable_read(vt, addr)
	if !ok {
		return .Class
	}
	if vtable_can_section_have_rtti(vtable_section_at(vt.analysis, base)) {
		info.base_addr = base
		return .Single_Base
	}
	return .Multiple_Bases if read_multiple_bases(vt, addr, info, true) else .Class
}

@(private = "file")
read_type_info :: proc "contextless" (vt: ^Vtable_Context, info: ^Type_Info) -> bool {
	if info.addr == max(u64) && info.kind != .Unknown {
		return false
	}
	word := u64(vt.word_size)
	info.vtable_addr = vtable_read(vt, info.addr) or_return
	info.name, info.name_addr, info.is_name_unique = read_name(vt, info.addr + word) or_return
	members := info.addr + 2 * word
	switch info.kind {
	case .Class:
	case .Single_Base:
		info.base_addr = vtable_read(vt, members) or_return
	case .Multiple_Bases:
		read_multiple_bases(vt, members, info, false) or_return
	case .Unknown:
		info.kind = guess_kind(vt, members, info)
	}
	return true
}

// Finds out the kind of a type_info by the flags of relocations or symbols.
@(private = "file")
kind_from_flags :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> Kind {
	analysis := vt.analysis
	if !util.precondition(analysis.coreb.core != nil) {
		return .Class
	}
	flags := analysis.flb.get_list(analysis.flb.flag, addr)
	if flags == nil {
		return .Unknown
	}
	for node := flags.head; node != nil; node = node.next {
		name := (^flag.Flag_Item)(node.val).name
		if util.strstr(name, "__vmi_class_type_info") != nil {
			return .Multiple_Bases
		} else if util.strstr(name, "__si_class_type_info") != nil {
			return .Single_Base
		} else if util.strstr(name, "__class_type_info") != nil {
			return .Class
		}
	}
	return .Unknown
}

@(private = "file")
type_info_of_vtable :: proc "contextless" (vt: ^Vtable_Context, vtable_addr: u64) -> ^Type_Info {
	word := u64(vt.word_size)
	addr, ok := vtable_read(vt, vtable_addr - word)
	if !ok {
		return nil
	}
	kind := kind_from_flags(vt, addr)
	if kind == .Unknown {
		// The symbol of the vtable of the type_info is before the offset to top.
		methods, has_vtable := vtable_read(vt, addr)
		if !has_vtable {
			return nil
		}
		kind = kind_from_flags(vt, methods - 2 * word)
	}
	info := (^Type_Info)(util.calloc(1, size_of(Type_Info)))
	if info == nil {
		return nil
	}
	info.kind = kind
	info.addr = addr
	info.class_vtable_addr = vtable_addr
	if !read_type_info(vt, info) {
		type_info_free(info)
		return nil
	}
	return info
}

@(private = "file")
kind_name :: proc "contextless" (kind: Kind) -> cstring {
	#partial switch kind {
	case .Single_Base:
		return "__si_class_type_info"
	case .Multiple_Bases:
		return "__vmi_class_type_info"
	}
	return "__class_type_info"
}

@(private = "file")
print_text :: proc "contextless" (info: ^Type_Info, console: ^cons.Cons) {
	cons.rz_cons_printf(
		console,
		"Type Info at 0x%08llx:\n" +
		"  Type Info type: %s\n" +
		"  Belongs to class vtable: 0x%08llx\n" +
		"  Reference to RTTI's type class: 0x%08llx\n" +
		"  Reference to type's name: 0x%08llx\n" +
		"  Type Name: %s\n" +
		"  Name unique: %s\n",
		info.addr,
		kind_name(info.kind),
		info.class_vtable_addr,
		info.vtable_addr,
		info.name_addr,
		info.name,
		cstring("true") if info.is_name_unique else cstring("false"),
	)
	#partial switch info.kind {
	case .Single_Base:
		cons.rz_cons_printf(console, "  Reference to parent's type info: 0x%08llx\n", info.base_addr)
	case .Multiple_Bases:
		cons.rz_cons_printf(console, "  Flags: 0x%x\n  Count of base classes: 0x%x\n", info.flags, u32(len(info.bases)))
		for base in info.bases {
			cons.rz_cons_printf(
				console,
				"    Base class type descriptor address: 0x%08llx\n    Base class flags: 0x%llx\n",
				base.addr,
				base.flags,
			)
		}
	}
}

@(private = "file")
print_json :: proc "contextless" (info: ^Type_Info, console: ^cons.Cons) {
	j := util.pj_new()
	if j == nil {
		return
	}
	util.pj_o(j)
	util.pj_ks(j, "type", kind_name(info.kind))
	util.pj_kn(j, "found_at", info.addr)
	util.pj_kn(j, "class_vtable", info.class_vtable_addr)
	util.pj_kn(j, "ref_to_type_class", info.vtable_addr)
	util.pj_kn(j, "ref_to_type_name", info.name_addr)
	util.pj_ks(j, "name", info.name)
	util.pj_kb(j, "name_unique", c.bool(info.is_name_unique))
	#partial switch info.kind {
	case .Single_Base:
		util.pj_kn(j, "ref_to_parent_type", info.base_addr)
	case .Multiple_Bases:
		util.pj_kn(j, "flags", u64(i64(i32(info.flags)))) // an int in the output
		util.pj_ka(j, "base_classes")
		for base in info.bases {
			util.pj_o(j)
			util.pj_kn(j, "type_desc_addr", base.addr)
			util.pj_kN(j, "flags", i64(base.flags))
			util.pj_end(j)
		}
		util.pj_end(j)
	}
	util.pj_end(j)
	rtti_print_json(console, j)
}

@(private = "file")
add_base :: proc "contextless" (vt: ^Vtable_Context, info: ^Type_Info, base_addr: u64) {
	if name, _, _, ok := read_name(vt, base_addr + u64(vt.word_size)); ok {
		rtti_add_base(vt.analysis, info.name, name, 0)
	}
}

// Constructors and destructors are recognised by their name.
@(private = "file")
detect_special_methods :: proc "contextless" (analysis: ^Analysis, class_name: cstring) {
	methods := rz_analysis_class_method_get_all(analysis, class_name)
	if methods == nil {
		return
	}
	for &method in binary.vector_elements(methods, Analysis_Method) {
		if util.rz_str_cmp(method.real_name, class_name, -1) == 0 {
			method.method_type = .Constructor
		} else if util.rz_str_startswith(method.real_name, "~") &&
		   util.rz_str_cmp(cstring(([^]u8)(method.real_name)[1:]), class_name, -1) == 0 {
			method.method_type = .Virtual_Destructor if method.method_type == .Virtual else .Destructor
		} else {
			continue
		}
		rz_analysis_class_method_set(analysis, class_name, &method)
	}
	util.rz_vector_free(methods)
}

@(export)
rz_analysis_rtti_itanium_print_at_vtable :: proc "c" (vt: ^Vtable_Context, addr: u64, mode: c.int, console: ^cons.Cons) -> c.bool {
	info := type_info_of_vtable(vt, addr)
	if info == nil {
		return false
	}
	if mode == VTABLE_MODE_JSON {
		print_json(info, console)
	} else {
		print_text(info, console)
	}
	type_info_free(info)
	return true
}

// Demangles the name of a type_info, which has no prefix.
@(export)
rz_analysis_rtti_itanium_demangle_class_name :: proc "c" (vt: ^Vtable_Context, name: cstring) -> cstring {
	if util.str_is_empty(name) {
		return nil
	}
	if ([^]u8)(name)[0] == '_' {
		return vt.analysis.binb.demangle(nil, "cxx", name)
	}
	mangled := util.rz_str_newf("_Z%s", name)
	result := vt.analysis.binb.demangle(nil, "cxx", mangled)
	util.free(rawptr(mangled))
	return result
}

@(export)
rz_analysis_rtti_itanium_recover_all :: proc "c" (vt: ^Vtable_Context, vtables: ^util.List) {
	analysis := vt.analysis
	infos := util.rz_list_newf(type_info_free)
	// Several vtables have the same type_info if a class has several bases.
	seen := util.rz_set_u_new()
	defer {
		util.rz_set_u_free(seen)
		util.rz_list_free(infos)
	}
	if infos == nil || seen == nil {
		return
	}
	for node := vtables.head if vtables != nil else nil; node != nil; node = node.next {
		vtable := (^Vtable_Info)(node.val)
		info := type_info_of_vtable(vt, vtable.saddr)
		if info == nil {
			continue
		}
		rz_analysis_class_create(analysis, info.name)
		rtti_add_vtable(analysis, info.name, vtable.saddr, 0, rz_analysis_vtable_info_get_size(vt, vtable))
		rtti_add_vtable_methods(analysis, info.name, vtable)
		detect_special_methods(analysis, info.name)
		if util.rz_set_u_contains(seen, info.addr) {
			type_info_free(info)
		} else {
			util.rz_set_u_add(seen, info.addr)
			util.rz_list_append(infos, info)
		}
	}

	for node := infos.head; node != nil; node = node.next {
		info := (^Type_Info)(node.val)
		#partial switch info.kind {
		case .Single_Base:
			add_base(vt, info, info.base_addr)
		case .Multiple_Bases:
			for base in info.bases {
				add_base(vt, info, base.addr)
			}
		}
	}
}
