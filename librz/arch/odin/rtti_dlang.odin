// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Recovers the classes and interfaces of D from their TypeInfo_Class objects,
// which symbols, the ModuleInfo of each module and other classes refer to.
//
// https://github.com/dlang/dmd/blob/master/druntime/src/object.d
// https://github.com/dlang/dmd/blob/master/compiler/src/dmd/glue/toobj.d
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_class_create :: proc(analysis: ^Analysis, name: cstring) -> Analysis_Class_Err ---
	rz_analysis_class_method_exists_by_addr :: proc(analysis: ^Analysis, class_name: cstring, addr: u64) -> c.bool ---
	rz_analysis_class_method_set :: proc(analysis: ^Analysis, class_name: cstring, method: ^Analysis_Method) -> Analysis_Class_Err ---
	rz_analysis_class_method_fini :: proc(method: ^Analysis_Method) ---
}

// The class uses the COM ABI.
@(private = "file")
CLASS_FLAG_COM :: 0x001

// The class uses the C++ ABI.
@(private = "file")
CLASS_FLAG_CPP :: 0x080

@(private = "file")
MODULE_FLAG_TLS_CTOR :: 0x008

@(private = "file")
MODULE_FLAG_UNITTEST :: 0x200

@(private = "file")
MODULE_FLAG_IMPORTED_MODULES :: 0x400

@(private = "file")
MODULE_FLAG_LOCAL_CLASSES :: 0x800

@(private = "file")
NAME_BLOCK_SIZE :: 0x1000

// Words of the description of an interface which a class implements.
@(private = "file")
INTERFACE_WORDS :: 4

// The members of a TypeInfo_Class after the pointer to its own vtable and the
// monitor, which some compilers leave out. All of them are words.
@(private = "file")
Field :: enum u64 {
	Init_Size,
	Init_Addr,
	Name_Length,
	Name_Addr,
	Vtable_Count,
	Vtable_Addr,
	Interfaces_Count,
	Interfaces_Addr,
	Base,
	Destructor,
	Invariant,
	Flags,
	Deallocator,
	Offti_Count,
	Offti_Addr,
	Constructor,
}

@(private = "file")
Class :: struct {
	addr:         u64,
	fields:       [Field]u64,
	// Owned
	name:         cstring,
	is_interface: bool,
}

@(private = "file")
Interface :: struct {
	class_addr:   u64,
	vtable_count: u64,
	vtable_addr:  u64,
	// Offset in the object
	offset:       u64,
}

@(private = "file")
Classes :: struct {
	vt:      ^Vtable_Context,
	// Of ^Class, which it owns, in the order in which they were found
	list:    ^util.List,
	// Address => ^Class
	by_addr: ^util.HtUP,
}

@(private = "file")
class_free :: proc "c" (pointer: rawptr) {
	class := (^Class)(pointer)
	if class == nil {
		return
	}
	util.free(rawptr(class.name))
	util.free(class)
}

@(private = "file")
class_at :: #force_inline proc "contextless" (classes: ^Classes, addr: u64) -> ^Class {
	return (^Class)(util.ht_up_find(classes.by_addr, addr, nil))
}

@(private = "file")
has_permission :: proc "contextless" (analysis: ^Analysis, addr: u64, permission: u32) -> bool {
	section := vtable_section_at(analysis, addr)
	return section != nil && section.perm & permission != 0
}

// Whether an array which is not empty is inside of one readable section.
@(private = "file")
is_readable :: proc "contextless" (analysis: ^Analysis, addr, count, element_size: u64) -> bool {
	if count == 0 || count > max(u64) / element_size {
		return false
	}
	section := vtable_section_at(analysis, addr)
	if section == nil || section.perm & io.PERM_R == 0 {
		return false
	}
	start := binary.rz_bin_object_addr_with_base(binary.rz_bin_cur_object(analysis.binb.bin), section.vaddr)
	if start > addr {
		return false
	}
	offset := addr - start
	return offset <= section.vsize && count * element_size <= section.vsize - offset
}

@(private = "file")
read_word :: #force_inline proc "contextless" (vt: ^Vtable_Context, base, index: u64) -> (value: u64, ok: bool) {
	return vtable_read(vt, base + index * u64(vt.word_size))
}

// Reads a name without control characters. The length comes from the file and
// can be much larger than what is mapped, so memory is only allocated for blocks
// up to the first one which is not valid.
@(private = "file")
read_name :: proc "contextless" (vt: ^Vtable_Context, addr, length: u64) -> (name: cstring, ok: bool) {
	analysis := vt.analysis
	if addr == 0 || !is_readable(analysis, addr, length, 1) {
		return
	}
	text: [^]u8
	defer if !ok {
		util.free(text)
	}
	for done: u64 = 0; done < length; {
		size := min(length - done, NAME_BLOCK_SIZE)
		grown := ([^]u8)(util.realloc(text, c.size_t(done + size + 1)))
		if grown == nil {
			return
		}
		text = grown
		block := text[done:][:size + 1]
		for &byte in block {
			byte = 0
		}
		analysis.iob.read_at(analysis.iob.io, addr + done, raw_data(block), c.size_t(size)) or_return
		for byte in block[:size] {
			if byte < 0x20 || byte == 0x7f {
				return
			}
		}
		done += size
	}
	return cstring(text), true
}

// Whether the first slot refers to the owner and the others to code or nothing.
@(private = "file")
is_vtable :: proc "contextless" (vt: ^Vtable_Context, owner_addr, addr, count: u64) -> bool {
	is_readable(vt.analysis, addr, count, u64(vt.word_size)) or_return
	if owner := vtable_read(vt, addr) or_return; owner != owner_addr {
		return false
	}
	for i in 1 ..< count {
		method := read_word(vt, addr, i) or_return
		if method != 0 && !has_permission(vt.analysis, method, io.PERM_X) {
			return false
		}
	}
	return true
}

@(private = "file")
read_interface :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (interface: Interface, ok: bool) {
	interface.class_addr = read_word(vt, addr, 0) or_return
	interface.vtable_count = read_word(vt, addr, 1) or_return
	interface.vtable_addr = read_word(vt, addr, 2) or_return
	interface.offset = read_word(vt, addr, 3) or_return
	return interface, true
}

@(private = "file")
interface_addr :: #force_inline proc "contextless" (vt: ^Vtable_Context, class: ^Class, index: u64) -> u64 {
	return class.fields[.Interfaces_Addr] + index * INTERFACE_WORDS * u64(vt.word_size)
}

@(private = "file")
is_interface_of :: proc "contextless" (vt: ^Vtable_Context, class: ^Class, index: u64) -> bool {
	word := u64(vt.word_size)
	addr := interface_addr(vt, class, index)
	interface := read_interface(vt, addr) or_return
	if interface.class_addr == 0 {
		return false
	}
	if class.is_interface {
		return interface.vtable_addr == 0 && interface.vtable_count == 0
	}
	if interface.vtable_addr == 0 ||
	   !is_readable(vt.analysis, interface.vtable_addr, interface.vtable_count, word) ||
	   interface.offset % word != 0 ||
	   interface.offset > class.fields[.Init_Size] - word {
		return false
	}
	vtable_addr := vtable_read(vt, class.fields[.Init_Addr] + interface.offset) or_return
	return is_vtable(vt, addr, vtable_addr, interface.vtable_count)
}

@(private = "file")
are_interfaces_valid :: proc "contextless" (vt: ^Vtable_Context, class: ^Class) -> bool {
	count := class.fields[.Interfaces_Count]
	if count == 0 {
		return true
	}
	if class.fields[.Interfaces_Addr] == 0 ||
	   !is_readable(vt.analysis, class.fields[.Interfaces_Addr], count, INTERFACE_WORDS * u64(vt.word_size)) {
		return false
	}
	for i in 0 ..< count {
		is_interface_of(vt, class, i) or_return
	}
	return true
}

@(private = "file")
is_class :: proc "contextless" (vt: ^Vtable_Context, class: ^Class) -> bool {
	fields := &class.fields
	if !class.is_interface {
		// An object starts with the pointer to the vtable and the monitor.
		if fields[.Init_Size] < 2 * u64(vt.word_size) || fields[.Init_Addr] == 0 {
			return false
		}
		is_vtable(vt, class.addr, fields[.Vtable_Addr], fields[.Vtable_Count]) or_return
		initial_vtable := vtable_read(vt, fields[.Init_Addr]) or_return
		if initial_vtable != fields[.Vtable_Addr] {
			return false
		}
	}
	return(
		(fields[.Destructor] == 0 || has_permission(vt.analysis, fields[.Destructor], io.PERM_X)) &&
		(fields[.Constructor] == 0 || has_permission(vt.analysis, fields[.Constructor], io.PERM_X)) &&
		are_interfaces_valid(vt, class) \
	)
}

// Fills the class except for its address. It can own a name afterwards even if
// it is not valid.
@(private = "file")
read_layout :: proc "contextless" (vt: ^Vtable_Context, class: ^Class, has_monitor: bool) -> bool {
	first: u64 = 2 if has_monitor else 1
	for &value, field in class.fields {
		#partial switch field {
		case .Invariant, .Deallocator, .Offti_Count, .Offti_Addr:
			continue // not used
		}
		value = read_word(vt, class.addr, first + u64(field)) or_return
	}
	fields := &class.fields
	class.name = read_name(vt, fields[.Name_Addr], fields[.Name_Length]) or_return
	class.is_interface = fields[.Init_Size] == 0 && fields[.Vtable_Count] == 0 && fields[.Base] == 0
	return is_class(vt, class)
}

@(private = "file")
read_class :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> ^Class {
	if addr == 0 || !has_permission(vt.analysis, addr, io.PERM_R) {
		return nil
	}
	own_vtable, ok := vtable_read(vt, addr)
	if !ok || own_vtable == 0 || !has_permission(vt.analysis, own_vtable, io.PERM_R) {
		return nil
	}
	class := (^Class)(util.calloc(1, size_of(Class)))
	if class == nil {
		return nil
	}
	class.addr = addr
	if read_layout(vt, class, true) {
		return class
	}
	util.free(rawptr(class.name))
	class.name = nil
	if read_layout(vt, class, false) {
		return class
	}
	class_free(class)
	return nil
}

@(private = "file")
add_class :: proc "contextless" (classes: ^Classes, addr: u64) {
	if class_at(classes, addr) != nil {
		return
	}
	class := read_class(classes.vt, addr)
	if class == nil {
		return
	}
	if class.fields[.Flags] & (CLASS_FLAG_COM | CLASS_FLAG_CPP) != 0 || util.rz_list_append(classes.list, class) == nil {
		class_free(class)
		return
	}
	if !util.ht_up_insert(classes.by_addr, addr, class) {
		util.rz_list_delete_val(classes.list, class)
	}
}

@(private = "file")
add_from_symbols :: proc "contextless" (classes: ^Classes, object: ^binary.Bin_Object) {
	for symbol in binary.elements(binary.rz_bin_object_get_symbols(object), binary.Bin_Symbol) {
		if symbol == nil || util.str_is_empty(symbol.name) {
			continue
		}
		if util.rz_str_endswith(symbol.name, "7__ClassZ") || util.rz_str_endswith(symbol.name, "11__InterfaceZ") {
			add_class(classes, binary.rz_bin_object_addr_with_base(object, symbol.vaddr))
		}
	}
}

// Reads the count before an array of pointers. Returns the address of the array.
@(private = "file")
read_array :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (count, start: u64, ok: bool) {
	count = vtable_read(vt, addr) or_return
	start = addr + u64(vt.word_size)
	return count, start, count == 0 || is_readable(vt.analysis, start, count, u64(vt.word_size))
}

@(private = "file")
add_from_module :: proc "contextless" (classes: ^Classes, addr: u64) {
	vt := classes.vt
	flags, is_read := rtti_read_u32(vt.analysis, addr)
	if !is_read || flags & MODULE_FLAG_LOCAL_CLASSES == 0 {
		return
	}
	// Optional members are after the flags and the index. The ones from the
	// constructor to the unit test are pointers.
	cursor := addr + 2 * size_of(u32)
	for bit: u32 = MODULE_FLAG_TLS_CTOR; bit <= MODULE_FLAG_UNITTEST; bit <<= 1 {
		if flags & bit != 0 {
			cursor += u64(vt.word_size)
		}
	}
	if flags & MODULE_FLAG_IMPORTED_MODULES != 0 {
		count, start, ok := read_array(vt, cursor)
		if !ok {
			return
		}
		cursor = start + count * u64(vt.word_size)
	}
	count, start, ok := read_array(vt, cursor)
	if !ok {
		return
	}
	for i in 0 ..< count {
		class_addr, has_class := read_word(vt, start, i)
		if !has_class {
			return
		}
		add_class(classes, class_addr)
	}
}

// Whether the section has the addresses of all modules. Its name depends on the
// object format.
@(private = "file")
is_module_section :: proc "contextless" (section: ^binary.Bin_Section) -> bool {
	return(
		section != nil &&
		!section.is_segment &&
		section.name != nil &&
		(util.strcmp(section.name, "minfo") == 0 ||
				util.strcmp(section.name, ".minfo") == 0 ||
				util.strcmp(section.name, "__minfodata") == 0) \
	)
}

@(private = "file")
add_from_modules :: proc "contextless" (classes: ^Classes, object: ^binary.Bin_Object) {
	vt := classes.vt
	word := u64(vt.word_size)
	for section in binary.elements(vt.analysis.binb.get_sections(object), binary.Bin_Section) {
		if !is_module_section(section) {
			continue
		}
		start := binary.rz_bin_object_addr_with_base(object, section.vaddr)
		for i in 0 ..< section.vsize / word {
			module, ok := read_word(vt, start, i)
			if !ok {
				break // the size in the file can be much larger than what is mapped
			}
			if module != 0 {
				add_from_module(classes, module)
			}
		}
	}
}

// Adds the bases and interfaces of all classes, including the ones which this
// appends to the list.
@(private = "file")
add_relatives :: proc "contextless" (classes: ^Classes) {
	for node := classes.list.head; node != nil; node = node.next {
		class := (^Class)(node.val)
		add_class(classes, class.fields[.Base])
		for i in 0 ..< class.fields[.Interfaces_Count] {
			if addr, ok := vtable_read(classes.vt, interface_addr(classes.vt, class, i)); ok {
				add_class(classes, addr)
			}
		}
	}
}

// The name of the function or symbol at the address, or one which is made of
// the kind and the offset in the vtable. The caller owns it.
@(private = "file")
method_name :: proc "contextless" (analysis: ^Analysis, addr: u64, kind: cstring, offset: i64) -> cstring {
	function := rz_analysis_get_function_at(analysis, addr)
	if function != nil && !util.str_is_empty(function.name) {
		return util.rz_str_dup(function.name)
	}
	symbol := binary.rz_bin_object_get_symbol_at(binary.rz_bin_cur_object(analysis.binb.bin), addr, true)
	if symbol != nil && !util.str_is_empty(symbol.dname) {
		return util.rz_str_dup(symbol.dname)
	}
	if symbol != nil && !util.str_is_empty(symbol.name) {
		if name := analysis.binb.demangle(analysis.binb.bin, "dlang", symbol.name); name != nil {
			return name
		}
		return util.rz_str_dup(symbol.name)
	}
	if offset < 0 {
		return util.rz_str_dup(kind)
	}
	return util.rz_str_newf("%s_0x%llx", kind, offset)
}

@(private = "file")
add_method :: proc "contextless" (
	analysis: ^Analysis,
	class: ^Class,
	addr: u64,
	offset: i64,
	type: Analysis_Method_Type,
	kind: cstring,
) {
	if addr == 0 || rz_analysis_class_method_exists_by_addr(analysis, class.name, addr) {
		return
	}
	name := method_name(analysis, addr, kind, offset)
	if name == nil {
		return
	}
	method := Analysis_Method {
		name          = name,
		// Commas separate the fields of a method in the database.
		real_name     = cstring(util.rz_str_replace(([^]u8)(util.rz_str_dup(name)), ",", "#_#", 1)),
		addr          = addr,
		vtable_offset = offset,
		method_type   = type,
	}
	if method.real_name != nil {
		rz_analysis_class_method_set(analysis, class.name, &method)
	}
	rz_analysis_class_method_fini(&method)
}

@(private = "file")
add_vtable :: proc "contextless" (vt: ^Vtable_Context, class: ^Class, addr, count, object_offset: u64, kind: cstring) {
	word := u64(vt.word_size)
	rtti_add_vtable(vt.analysis, class.name, addr, object_offset, count * word)
	owned_kind: cstring
	if object_offset != 0 {
		owned_kind = util.rz_str_newf("%s_0x%llx", kind, object_offset)
	}
	for slot in 1 ..< count {
		method, ok := read_word(vt, addr, slot)
		if !ok {
			break
		}
		add_method(vt.analysis, class, method, i64(slot * word), .Virtual, owned_kind if owned_kind != nil else kind)
	}
	util.free(rawptr(owned_kind))
}

@(private = "file")
add_base :: proc "contextless" (analysis: ^Analysis, class, base: ^Class, offset: u64) {
	if base != nil && util.strcmp(class.name, base.name) != 0 {
		rtti_add_base(analysis, class.name, util.rz_str_dup(base.name), offset)
	}
}

// Adds the interfaces of a class and its bases, whose vtables are in the object
// of the class. Only the first one at each offset is used.
@(private = "file")
apply_interfaces :: proc "contextless" (classes: ^Classes, class: ^Class) {
	vt := classes.vt
	offsets := util.rz_set_u_new()
	owners := util.rz_set_u_new()
	defer {
		util.rz_set_u_free(offsets)
		util.rz_set_u_free(owners)
	}
	if offsets == nil || owners == nil {
		return
	}
	for owner := class; owner != nil && !util.rz_set_u_contains(owners, owner.addr); owner = class_at(classes, owner.fields[.Base]) {
		util.rz_set_u_add(owners, owner.addr)
		for i in 0 ..< owner.fields[.Interfaces_Count] {
			addr := interface_addr(vt, owner, i)
			interface, ok := read_interface(vt, addr)
			if !ok || util.rz_set_u_contains(offsets, interface.offset) {
				continue
			}
			vtable_addr, has_vtable := vtable_read(vt, class.fields[.Init_Addr] + interface.offset)
			if !has_vtable || !is_vtable(vt, addr, vtable_addr, interface.vtable_count) {
				continue
			}
			util.rz_set_u_add(offsets, interface.offset)
			add_base(vt.analysis, class, class_at(classes, interface.class_addr), interface.offset)
			add_vtable(vt, class, vtable_addr, interface.vtable_count, interface.offset, "interface")
		}
	}
}

@(private = "file")
apply_class :: proc "contextless" (classes: ^Classes, class: ^Class) {
	vt := classes.vt
	add_base(vt.analysis, class, class_at(classes, class.fields[.Base]), 0)
	if class.is_interface {
		for i in 0 ..< class.fields[.Interfaces_Count] {
			if interface, ok := read_interface(vt, interface_addr(vt, class, i)); ok {
				add_base(vt.analysis, class, class_at(classes, interface.class_addr), interface.offset)
			}
		}
		return
	}
	add_vtable(vt, class, class.fields[.Vtable_Addr], class.fields[.Vtable_Count], 0, "virtual")
	apply_interfaces(classes, class)
	add_method(vt.analysis, class, class.fields[.Destructor], -1, .Destructor, "destructor")
	add_method(vt.analysis, class, class.fields[.Constructor], -1, .Constructor, "constructor")
}

@(export)
rz_analysis_rtti_dlang :: proc "c" (analysis: ^Analysis) {
	vt: Vtable_Context
	if !rz_analysis_vtable_begin(analysis, &vt) {
		return
	}
	object := binary.rz_bin_cur_object(analysis.binb.bin)
	if object == nil {
		return
	}
	classes := Classes {
		vt      = &vt,
		list    = util.rz_list_newf(class_free),
		by_addr = util.ht_up_new(nil, nil),
	}
	if classes.list != nil && classes.by_addr != nil {
		add_from_symbols(&classes, object)
		add_from_modules(&classes, object)
		add_relatives(&classes)
		for node := classes.list.head; node != nil; node = node.next {
			rz_analysis_class_create(analysis, (^Class)(node.val).name)
		}
		for node := classes.list.head; node != nil; node = node.next {
			apply_class(&classes, (^Class)(node.val))
		}
	}
	util.ht_up_free(classes.by_addr)
	util.rz_list_free(classes.list)
}
