// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2015-2020 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The parser of the metadata of the Objective-C runtime in Mach-O files. W is
// the type of a pointer, u32 or u64. Structures are named like in objc4, and
// all of them consist of integers in the byte order of the file.

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bin_plugin_mach0: Bin_Plugin
	rz_bin_plugin_mach064: Bin_Plugin

	// Returns the borrowed relocations in the order of their addresses, or nil.
	get_relocs :: proc(object: ^Mach0_Object(u32)) -> ^util.Skip_List ---
	get_relocs_64 :: proc(object: ^Mach0_Object(u64)) -> ^util.Skip_List ---
}

// Longer names are cut.
@(private = "file")
MAX_NAME_LENGTH :: 256

@(private = "file")
ENCRYPTED_TEXT :: "some_encrypted_data"

@(private = "file")
CLASS_SYMBOL_PREFIX :: "_OBJC_CLASS_$_"

// Flag of a metaclass in class_ro_t.
@(private = "file")
RO_META :: 1 << 0

@(private = "file")
METHOD_LIST_IS_SMALL :: 0x80000000
// Both bits are set if the selectors are not references to pointers.
@(private = "file")
METHOD_LIST_IS_PREOPTIMIZED :: 0x3
@(private = "file")
METHOD_LIST_ENTRY_SIZE :: 0x0000fffc

// struct objc_class
@(private = "file")
Class_Data :: struct($W: typeid) {
	isa:        W,
	superclass: W,
	cache:      W,
	vtable:     W,
	// A ^Class_Constants with flags in the lowest bits.
	data:       W,
}

// The integers at the start of class_ro_t: the flags, the start and the size of
// instances, and padding for 64 bits.
@(private = "file")
Class_Constants_Header :: struct($W: typeid) {
	flags: u32,
	rest:  [size_of(W) / 4 + 1]u32,
}

// The pointers of class_ro_t.
@(private = "file")
Class_Constants :: struct($W: typeid) {
	ivar_layout:      W,
	name:             W,
	base_methods:     W,
	base_protocols:   W,
	ivars:            W,
	weak_ivar_layout: W,
	base_properties:  W,
}

// struct method_t, or the relative one for W = u32.
@(private = "file")
Method :: struct($W: typeid) {
	name:           W,
	types:          W,
	implementation: W,
}

// struct protocol_t
@(private = "file")
Protocol :: struct($W: typeid) {
	isa:                       W,
	name:                      W,
	protocols:                 W,
	instance_methods:          W,
	class_methods:             W,
	optional_instance_methods: W,
	optional_class_methods:    W,
	instance_properties:       W,
}

// The start of method_list_t, ivar_list_t and property_list_t.
@(private = "file")
List_Header :: struct {
	entry_size: u32,
	count:      u32,
}

// The pointers of ivar_t. The alignment and the size follow, both are u32.
@(private = "file")
Ivar :: struct($W: typeid) {
	// Points to the offset in the instance.
	offset: W,
	name:   W,
	type:   W,
}

@(private = "file")
IVAR_REST_SIZE :: 2 * size_of(u32)

// struct property_t
@(private = "file")
Property :: struct($W: typeid) {
	name:       W,
	attributes: W,
}

// struct category_t
@(private = "file")
Category :: struct($W: typeid) {
	name:             W,
	target:           W,
	instance_methods: W,
	class_methods:    W,
	protocols:        W,
	properties:       W,
}

@(private = "file")
Reader :: struct($W: typeid) {
	file:       ^Bin_File,
	object:     ^Mach0_Object(W),
	buffer:     ^util.Buffer,
	// Elements are ^Mach0_Reloc in the order of their addresses. Can be nil.
	relocs:     ^util.Skip_List,
	// Only for dyld caches, can be nil.
	cache_info: ^Objc_Cache_Info,
	// Is filled by the parser.
	class:      ^Bin_Class,
}

@(private = "file")
Text :: [MAX_NAME_LENGTH + 1]u8

// Returns the offset of an address in the file and the number of bytes to the
// end of its map, or 0 if it is not mapped. Hot: called for every pointer.
@(private = "file")
va2pa :: proc "contextless" (r: ^Reader($W), address: W) -> (paddr: W, left: u32) {
	if r.object.va2pa != nil {
		offset := r.object.va2pa(u64(address), nil, &left, r.object.user)
		return W(offset), left
	}
	if r.object.sections_cache == nil {
		// This fills the cache and returns a copy of it.
		when W == u64 {
			util.rz_pvector_free(rz_bin_plugin_mach064.sections(r.file))
		} else {
			util.rz_pvector_free(rz_bin_plugin_mach0.sections(r.file))
		}
	}
	vaddr := u64(address)
	for section in elements(r.object.sections_cache, Bin_Section) {
		if vaddr >= section.vaddr && vaddr < section.vaddr + section.vsize {
			offset := vaddr - section.vaddr
			return W(section.paddr - r.file.o.boffset + offset), u32(section.vsize - offset)
		}
	}
	return 0, 0
}

// Whether size bytes at an offset are in the file. The type T determines when
// the end wraps around, which is never in the file.
@(private = "file")
in_file :: #force_inline proc "contextless" (r: ^Reader($W), paddr, size: $T) -> bool {
	end := paddr + size
	limit := T(r.file.size)
	return end >= paddr && paddr <= limit && end <= limit
}

// Whether the rest of the map and a structure at an offset are in the file.
@(private = "file")
is_mapped_in_file :: #force_inline proc "contextless" (r: ^Reader($W), paddr: W, left: u32, size: int) -> bool {
	return in_file(r, paddr, W(left)) && in_file(r, u64(paddr), u64(size))
}

// Like is_mapped_in_file(), but the map can end behind the file.
@(private = "file")
starts_in_file :: #force_inline proc "contextless" (r: ^Reader($W), paddr: W, left: u32, size: int) -> bool {
	return paddr + W(left) >= paddr && in_file(r, paddr, 0) && in_file(r, u64(paddr), u64(size))
}

// Read an array of integers, of which only the first left bytes are mapped. The
// rest of data is not changed. data has the byte order of the file.
@(private = "file")
read_mapped :: #force_inline proc "contextless" (r: ^Reader($W), paddr: W, left: u32, data: ^$T) -> bool {
	size := min(u64(left), size_of(T))
	return util.rz_buf_read_at(r.buffer, u64(paddr), ([^]u8)(data), size) == i64(size)
}

// Convert a structure of integers E from the byte order of the file.
@(private = "file")
decode :: #force_inline proc "contextless" (r: ^Reader($W), data: $T, $E: typeid) -> T {
	if !r.file.o.info.big_endian {
		return data
	}
	words := transmute([size_of(T) / size_of(E)]E)data
	for &word in words {
		word = intrinsics.byte_swap(word)
	}
	return transmute(T)words
}

@(private = "file")
read_word_at :: proc "contextless" (r: ^Reader($W), paddr: u64) -> (value: W, ok: bool) {
	cache_read(r.buffer, paddr, &value) or_return
	return decode(r, value, W), true
}

@(private = "file")
read_word :: proc "contextless" (r: ^Reader($W), address: W) -> (value: W, ok: bool) {
	paddr, left := va2pa(r, address)
	if paddr == 0 || left < size_of(W) {
		return 0, false
	}
	return read_word_at(r, u64(paddr))
}

// Read a text at an offset, of which left bytes are mapped. Returns the number
// of bytes which were read, can be negative, and which were expected.
@(private = "file")
read_text :: proc "contextless" (r: ^Reader($W), paddr: u64, left: u32, text: ^Text) -> (size, expected: i64) {
	if r.object.is_encrypted {
		size = i64(copy(text[:], ENCRYPTED_TEXT))
		text[size] = 0
		return size, size
	}
	expected = i64(min(left, MAX_NAME_LENGTH))
	size = util.rz_buf_read_at(r.buffer, paddr, &text[0], u64(expected))
	text[max(size, 0)] = 0
	return
}

@(private = "file")
as_cstring :: #force_inline proc "contextless" (text: ^Text) -> cstring {
	return cstring(&text[0])
}

// Take the length and the text of an identifier from the start of a mangled
// Swift name. Returns nil if there is none.
@(private = "file")
take_swift_identifier :: proc "contextless" (name: ^[]u8) -> []u8 {
	length, digits := 0, 0
	for digits < len(name) && name[digits] >= '0' && name[digits] <= '9' {
		length = length * 10 + int(name[digits] - '0')
		digits += 1
		if length > len(name) {
			return nil
		}
	}
	if length == 0 || length > len(name) - digits {
		return nil
	}
	identifier := name[digits:][:length]
	name^ = name[digits + length:]
	return identifier
}

@(private = "file")
split_swift_class :: proc "contextless" (name: []u8) -> (module, class: []u8) {
	PREFIX :: "_TtC"
	if len(name) < len(PREFIX) || string(name[:len(PREFIX)]) != PREFIX {
		return nil, nil
	}
	rest := name[len(PREFIX):]
	for len(rest) > 0 && (rest[0] < '0' || rest[0] > '9') {
		rest = rest[1:]
	}
	module = take_swift_identifier(&rest)
	if module == nil {
		return nil, nil
	}
	if len(rest) > 0 && rest[0] == 'P' {
		// The discriminator of a private declaration.
		rest = rest[1:]
		if take_swift_identifier(&rest) == nil {
			return nil, nil
		}
	}
	return module, take_swift_identifier(&rest)
}

// Returns "module.class" for a mangled Swift class or a copy of the name, to be
// released with free().
@(private = "file")
demangle_class_name :: proc "contextless" (name: cstring) -> cstring {
	module, class := split_swift_class(util.str_slice(name))
	if class == nil {
		return util.rz_str_dup(name)
	}
	return util.rz_str_newf("%.*s.%.*s", c.int(len(module)), raw_data(module), c.int(len(class)), raw_data(class))
}

// Read the name of a class. It is empty if it is not completely in the file.
@(private = "file")
read_class_name :: proc "contextless" (r: ^Reader($W), paddr: u64, left: u32) -> cstring {
	text: Text = ---
	if size, expected := read_text(r, paddr, left, &text); size != expected {
		text[0] = 0
	}
	return demangle_class_name(as_cstring(&text)) if !r.object.is_encrypted else util.rz_str_dup(as_cstring(&text))
}

@(private = "file")
new_member :: proc "contextless" (r: ^Reader($W)) -> ^Bin_Class_Field {
	return rz_bin_class_field_new(max(u64), max(u64), nil, r.class.name, nil, nil)
}

// Returns false if the whole list is invalid.
@(private = "file")
fill_ivar :: proc "contextless" (r: ^Reader($W), field: ^Bin_Class_Field, address: W, paddr: W, left: u32) -> bool {
	if !is_mapped_in_file(r, paddr, left, size_of(Ivar(W)) + IVAR_REST_SIZE) {
		return false
	}
	data: struct {
		using ivar: Ivar(W),
		rest:       [IVAR_REST_SIZE / size_of(W)]W,
	}
	cache_read(r.buffer, u64(paddr), &data) or_return
	ivar := decode(r, data.ivar, W)
	field.vaddr = u64(ivar.offset)

	offset_at, offset_left := va2pa(r, ivar.offset)
	if !in_file(r, offset_at, 0) || !in_file(r, u64(offset_at), size_of(W)) {
		return false
	}
	if offset_at != 0 && offset_left >= size_of(W) {
		offset, ok := read_word_at(r, u64(offset_at))
		if !ok {
			log_error("Cannot read mach0_ut\n", "fill_ivar")
			return false
		}
		field.paddr = u64(offset)
	}

	text: Text = ---
	if name_at, name_left := va2pa(r, ivar.name); name_at != 0 {
		if !in_file(r, name_at, W(name_left)) {
			return false
		}
		if size, _ := read_text(r, u64(name_at), name_left, &text); size < 1 {
			log_error("Cannot read class name from buffer\n", "fill_ivar")
			return false
		}
		field.name = util.rz_str_newf("%s::(ivar)%s", r.class.name, as_cstring(&text))
	}
	type_at, type_left := va2pa(r, ivar.type)
	if type_at == 0 || !in_file(r, type_at, W(type_left)) {
		return false
	}
	read_text(r, u64(type_at), type_left, &text)
	field.type = util.rz_str_dup(as_cstring(&text))
	return true
}

// Members without an offset, which is max(u64), come first.
@(private = "file")
compare_offsets :: proc "c" (a, b, user: rawptr) -> c.int {
	first := i64((^Bin_Class_Field)(a).paddr)
	second := i64((^Bin_Class_Field)(b).paddr)
	return -1 if first < second else c.int(first > second)
}

@(private = "file")
add_ivars :: proc "contextless" (r: ^Reader($W), list: W) {
	paddr, left := va2pa(r, list)
	if paddr == 0 || !is_mapped_in_file(r, paddr, left, size_of(List_Header)) {
		return
	}
	header: List_Header
	if !cache_read(r.buffer, u64(paddr), &header) {
		return
	}
	header = decode(r, header, u32)
	address := list + size_of(List_Header)
	for _ in 0 ..< header.count {
		paddr, left = va2pa(r, address)
		if paddr == 0 {
			return
		}
		field := new_member(r)
		if field == nil || !fill_ivar(r, field, address, paddr, left) {
			rz_bin_class_field_free(field)
			return
		}
		util.rz_list_append(r.class.fields, field)
		address += size_of(Ivar(W)) + IVAR_REST_SIZE
	}
	util.rz_list_sort(r.class.fields, compare_offsets, nil)
	isa := rz_bin_class_field_new(max(u64), max(u64), "isa", r.class.name, nil, "struct objc_class *")
	util.rz_list_prepend(r.class.fields, isa)
}

@(private = "file")
fill_property :: proc "contextless" (r: ^Reader($W), field: ^Bin_Class_Field, name: W) -> bool {
	paddr, left := va2pa(r, name)
	if paddr == 0 {
		return true
	}
	if !in_file(r, paddr, W(left)) {
		return false
	}
	text: Text = ---
	if size, expected := read_text(r, u64(paddr), left, &text); size != expected {
		return false
	}
	field.name = util.rz_str_newf("%s::(property)%s", r.class.name, as_cstring(&text))
	return true
}

@(private = "file")
add_properties :: proc "contextless" (r: ^Reader($W), list: W) {
	paddr, left := va2pa(r, list)
	if paddr == 0 || !is_mapped_in_file(r, paddr, left, size_of(List_Header)) {
		return
	}
	header: List_Header
	if !read_mapped(r, paddr, left, &header) {
		return
	}
	header = decode(r, header, u32)
	address := list + size_of(List_Header)
	data: Property(W)
	for _ in 0 ..< header.count {
		paddr, left = va2pa(r, address)
		if paddr == 0 || !is_mapped_in_file(r, paddr, left, size_of(data)) || !read_mapped(r, paddr, left, &data) {
			return
		}
		field := new_member(r)
		if field == nil || !fill_property(r, field, decode(r, data, W).name) {
			rz_bin_class_field_free(field)
			return
		}
		util.rz_list_append(r.class.fields, field)
		address += size_of(data)
	}
}

// How to interpret the elements of a method list.
@(private = "file")
Method_List :: struct($W: typeid) {
	count:           u32,
	// The members are offsets from their own address.
	is_small:        bool,
	// The name is not an offset to a pointer to the selector, but to it.
	is_preoptimized: bool,
	is_static:       bool,
	class_name:      cstring,
	// The last element in the byte order of the file. A truncated one keeps the
	// end of the previous one.
	small:           Method(u32),
	large:           Method(W),
}

@(private = "file")
read_method_list :: proc "contextless" (r: ^Reader($W), address: W) -> (list: Method_List(W), ok: bool) {
	paddr, left := va2pa(r, address)
	header: List_Header
	if paddr == 0 || !starts_in_file(r, paddr, left, size_of(header)) || !read_mapped(r, paddr, left, &header) {
		return
	}
	header = decode(r, header, u32)
	if header.count < 1 || header.count > u32(max(i32)) {
		return
	}
	if paddr + W(header.count * (header.entry_size & METHOD_LIST_ENTRY_SIZE)) > W(r.file.size) {
		return
	}
	list.count = header.count
	list.is_small = header.entry_size & METHOD_LIST_IS_SMALL != 0
	list.is_preoptimized = header.entry_size & METHOD_LIST_IS_PREOPTIMIZED == METHOD_LIST_IS_PREOPTIMIZED
	return list, true
}

@(private = "file")
read_method :: proc "contextless" (
	r: ^Reader($W),
	list: ^Method_List(W),
	address, paddr: W,
	left: u32,
) -> (
	method: Method(W),
	ok: bool,
) {
	if !list.is_small {
		if !starts_in_file(r, paddr, left, size_of(list.large)) || !read_mapped(r, paddr, left, &list.large) {
			return
		}
		return decode(r, list.large, W), true
	}
	if !starts_in_file(r, paddr, left, size_of(list.small)) || !read_mapped(r, paddr, left, &list.small) {
		return
	}
	offsets := decode(r, list.small, u32)
	name := address
	if r.cache_info != nil && r.cache_info.sel_string_base != 0 {
		name = W(r.cache_info.sel_string_base)
	}
	name += W(i32(offsets.name))
	if !list.is_preoptimized {
		reference, _ := va2pa(r, name)
		if reference == 0 {
			return
		}
		name = read_word_at(r, u64(reference)) or_return
	}
	method.name = name
	method.types = address + W(i32(offsets.types)) + W(offset_of(Method(u32), types))
	method.implementation = address + W(i32(offsets.implementation)) + W(offset_of(Method(u32), implementation))
	return method, true
}

// Returns the first character of the types, which is the type of the result.
// The text belongs to the pool, it is nil if the types are invalid.
@(private = "file")
read_return_type :: proc "contextless" (r: ^Reader($W), paddr: W, left: u32) -> cstring {
	limit := W(r.file.size)
	left := left
	if paddr + W(left) > limit {
		left = u32(limit - paddr)
	}
	if !in_file(r, paddr, W(left)) {
		return nil
	}
	pool := &r.file.rbin.constpool
	if r.object.is_encrypted {
		return util.rz_str_constpool_get(pool, ENCRYPTED_TEXT)
	}
	text: [2]u8
	if util.rz_buf_read_at(r.buffer, u64(paddr), &text[0], 1) != 1 {
		return nil
	}
	return util.rz_str_constpool_get(pool, cstring(&text[0]))
}

@(private = "file")
is_thumb :: proc "contextless" (r: ^Reader($W)) -> bool {
	return r.object.hdr.cputype == .Arm && r.object.hdr.cpusubtype == MACH0_CPU_SUBTYPE_ARM_V7
}

// Returns false if the rest of the list has to be skipped.
@(private = "file")
fill_method :: proc "contextless" (r: ^Reader($W), symbol: ^Bin_Symbol, list: ^Method_List(W), method: Method(W)) -> bool {
	if paddr, left := va2pa(r, method.name); paddr != 0 {
		if !starts_in_file(r, paddr, left, 0) || !in_file(r, paddr, MAX_NAME_LENGTH) {
			return false
		}
		text: Text = ---
		if size, _ := read_text(r, u64(paddr), left, &text); size < 1 {
			return false
		}
		symbol.classname = util.rz_str_dup(list.class_name if list.class_name != nil else "")
		symbol.name = util.rz_str_dup(as_cstring(&text))
	}
	if paddr, left := va2pa(r, method.types); paddr != 0 {
		symbol.rtype = read_return_type(r, paddr, left)
		if symbol.rtype == nil {
			return false
		}
	}
	symbol.vaddr = u64(method.implementation)
	symbol.type = BIN_TYPE_FUNC_STR if list.is_static else BIN_TYPE_METH_STR
	if list.is_static {
		symbol.method_flags |= BIN_METH_CLASS
	}
	if is_thumb(r) {
		symbol.vaddr &~= 1
	}
	return true
}

@(private = "file")
add_methods :: proc "contextless" (r: ^Reader($W), address: W, class_name: cstring, is_static: bool) {
	list, ok := read_method_list(r, address)
	if !ok {
		return
	}
	list.is_static = is_static
	list.class_name = class_name
	size := W(size_of(Method(u32)) if list.is_small else size_of(Method(W)))
	entry := address + size_of(List_Header)
	for _ in 0 ..< list.count {
		paddr, left := va2pa(r, entry)
		if paddr == 0 || paddr == max(W) {
			return
		}
		method, is_valid := read_method(r, &list, entry, paddr, left)
		if !is_valid {
			return
		}
		symbol := cache_new(Bin_Symbol)
		if symbol == nil {
			return
		}
		if !fill_method(r, symbol, &list, method) {
			rz_bin_symbol_free(symbol)
			return
		}
		if method.implementation != 0 {
			util.rz_list_append(r.class.methods, symbol)
		} else {
			rz_bin_symbol_free(symbol)
		}
		entry += size
	}
}

@(private = "file")
add_protocol :: proc "contextless" (r: ^Reader($W), protocol: ^Protocol(W)) -> bool {
	class_name: cstring
	defer util.free(rawptr(class_name))
	if paddr, left := va2pa(r, protocol.name); paddr != 0 {
		if !in_file(r, paddr, W(left)) {
			return false
		}
		text: Text = ---
		if size, expected := read_text(r, u64(paddr), left, &text); size != expected {
			return false
		}
		class_name = util.rz_str_newf("%s::(protocol)%s", r.class.name, as_cstring(&text))
	}
	if protocol.instance_methods != 0 {
		add_methods(r, protocol.instance_methods, class_name, false)
	}
	if protocol.class_methods != 0 {
		add_methods(r, protocol.class_methods, class_name, true)
	}
	return true
}

@(private = "file")
add_protocols :: proc "contextless" (r: ^Reader($W), list: W) {
	paddr, left := va2pa(r, list)
	if paddr == 0 || !is_mapped_in_file(r, paddr, left, size_of(W)) {
		return
	}
	count: W
	if !read_mapped(r, paddr, left, &count) {
		return
	}
	count = decode(r, count, W)
	address := list + size_of(W)
	// Truncated values keep the end of the previous ones.
	pointer: W
	data: Protocol(W)
	for _ in 0 ..< count {
		paddr, left = va2pa(r, address)
		if paddr == 0 || !is_mapped_in_file(r, paddr, left, size_of(pointer)) || !read_mapped(r, paddr, left, &pointer) {
			return
		}
		paddr, left = va2pa(r, decode(r, pointer, W))
		if paddr == 0 || !is_mapped_in_file(r, paddr, left, size_of(data)) || !read_mapped(r, paddr, left, &data) {
			return
		}
		protocol := decode(r, data, W)
		if !add_protocol(r, &protocol) {
			return
		}
		address += size_of(W)
	}
}

// Read the constant data of a class and add its members. Returns whether it is
// a metaclass, whose methods are those of the class itself.
@(private = "file")
add_class_constants :: proc "contextless" (r: ^Reader($W), address: W) -> bool {
	Data :: struct {
		header:   Class_Constants_Header(W),
		pointers: Class_Constants(W),
	}
	paddr, left := va2pa(r, address)
	start := u64(paddr)
	if paddr == 0 || !in_file(r, start, size_of(Data) + 1) {
		return false
	}
	if left < size_of(Data) {
		log_error("Not enough data for SClassRoT\n", "add_class_constants")
		return false
	}
	data: Data
	if util.rz_buf_read_at(r.buffer, start, ([^]u8)(&data), size_of(data)) < 1 {
		return false
	}
	constants := decode(r, data.pointers, W)
	is_metaclass := decode(r, data.header, u32).flags & RO_META != 0

	if name_at, name_left := va2pa(r, constants.name); name_at != 0 {
		if name_left < 1 || !in_file(r, u64(name_at), u64(name_left)) {
			return false
		}
		util.free(rawptr(r.class.name))
		r.class.name = read_class_name(r, u64(name_at), name_left)
		key: [MAX_NAME_LENGTH + 32]u8
		util.snprintf(&key[0], size_of(key), "objc_class_%s.offset", r.class.name)
		util.sdb_num_set(r.object.kv, cstring(&key[0]), start)
	}
	util.sdb_set(
		r.object.kv,
		"objc_class.format",
		"x8x8x8x8x8 isa super cache vtable data" when W == u64 else "x4x4x4x4x4 isa super cache vtable data",
	)

	if constants.base_methods != 0 {
		add_methods(r, constants.base_methods, r.class.name, is_metaclass)
	}
	if constants.base_protocols != 0 {
		add_protocols(r, constants.base_protocols)
	}
	if constants.ivars != 0 {
		add_ivars(r, constants.ivars)
	}
	if constants.base_properties != 0 {
		add_properties(r, constants.base_properties)
	}
	return is_metaclass
}

// The address of the constants without the flags for classes in memory.
@(private = "file")
constants_address :: #force_inline proc "contextless" (data: $W) -> W {
	return data & (0x00007ffffffffff8 when W == u64 else 0xfffffffc)
}

// The offset of the name in the constants.
@(private = "file")
constants_name_offset :: #force_inline proc "contextless" ($W: typeid) -> W {
	return size_of(Class_Constants_Header(W)) + W(offset_of(Class_Constants(W), name))
}

// Returns the name of another class to be released with free(), or nil.
@(private = "file")
get_class_name :: proc "contextless" (r: ^Reader($W), address: W) -> cstring {
	if address == 0 {
		return nil
	}
	paddr, left := va2pa(r, address)
	if paddr == 0 || left < size_of(W) || !in_file(r, u64(paddr), size_of(W)) {
		return nil
	}
	constants, ok := read_word_at(r, u64(paddr) + u64(offset_of(Class_Data(W), data)))
	if !ok {
		return nil
	}
	paddr, left = va2pa(r, constants)
	if paddr == 0 || left < size_of(W) || !in_file(r, u64(paddr), size_of(W)) {
		return nil
	}
	name: W
	name, ok = read_word_at(r, u64(paddr) + u64(constants_name_offset(W)))
	if !ok {
		return nil
	}
	paddr, left = va2pa(r, name)
	if paddr == 0 || left < 1 || !in_file(r, u64(paddr), MAX_NAME_LENGTH) {
		return nil
	}
	return read_class_name(r, u64(paddr), left)
}

// Returns the name of the class to which the pointer at an address is relocated.
@(private = "file")
find_relocated_class :: proc "contextless" (r: ^Reader($W), address: W) -> cstring {
	// Only the address is compared.
	key: Mach0_Reloc = ---
	key.addr = u64(address)
	node := util.rz_skiplist_find(r.relocs, &key)
	if node == nil {
		return nil
	}
	name := cstring(&(^Mach0_Reloc)(node.data).name[0])
	if !util.rz_str_startswith(name, CLASS_SYMBOL_PREFIX) {
		return nil
	}
	return cstring(([^]u8)(name)[len(CLASS_SYMBOL_PREFIX):])
}

@(private = "file")
add_class :: proc "contextless" (r: ^Reader($W), address: W, is_duplicate: bool) {
	paddr, left := va2pa(r, address)
	data: Class_Data(W)
	if paddr == 0 || paddr + W(left) < paddr || !in_file(r, paddr, size_of(data)) {
		return
	}
	if left < size_of(data) {
		log_error("Cannot parse obj class info (out of bounds)\n", "add_class")
		return
	}
	if !cache_read(r.buffer, u64(paddr), &data) {
		return
	}
	data = decode(r, data, W)
	r.class.addr = u64(data.isa)
	if r.class.super == nil {
		// Otherwise this is the metaclass, and the superclass is already known.
		if r.relocs != nil {
			r.class.super = util.rz_str_dup(find_relocated_class(r, address + W(offset_of(Class_Data(W), superclass))))
		} else {
			r.class.super = get_class_name(r, data.superclass)
		}
	}
	is_metaclass := add_class_constants(r, constants_address(data.data))
	if !is_metaclass && !is_duplicate {
		add_class(r, data.isa, true)
		r.class.addr = u64(data.isa)
	}
}

// Read a name to be released with free(), which must have at least one character.
@(private = "file")
read_name :: proc "contextless" (r: ^Reader($W), address: W) -> cstring {
	paddr, left := va2pa(r, address)
	if paddr == 0 || left <= 1 {
		return nil
	}
	text: Text = ---
	size := util.rz_buf_read_at(r.buffer, u64(paddr), &text[0], u64(min(left, MAX_NAME_LENGTH)))
	if size < i64(min(left, MAX_NAME_LENGTH)) {
		log_error("Cannot read string\n", "read_name")
		return nil
	}
	text[size] = 0
	return util.rz_str_dup(as_cstring(&text))
}

// Returns "class(category)" to be released with free(), or nil.
@(private = "file")
new_category_name :: proc "contextless" (r: ^Reader($W), address, name, target: W) -> cstring {
	category := read_name(r, name)
	if category == nil {
		return nil
	}
	defer util.free(rawptr(category))
	if target == 0 {
		// The class is in another file.
		if r.relocs == nil {
			return nil
		}
		class := find_relocated_class(r, address + W(offset_of(Category(W), target)))
		return util.rz_str_newf("%s(%s)", class, category) if class != nil else nil
	}
	data, ok := read_word(r, target + W(offset_of(Class_Data(W), data)))
	if !ok {
		return nil
	}
	name_at: W
	name_at, ok = read_word(r, (constants_address(data) + constants_name_offset(W)) &~ 1)
	if !ok {
		return nil
	}
	class := read_name(r, name_at)
	defer util.free(rawptr(class))
	demangled := demangle_class_name(class) if class != nil else nil
	defer util.free(rawptr(demangled))
	return util.rz_str_newf("%s(%s)", demangled if demangled != nil else "(null)", category)
}

@(private = "file")
add_category :: proc "contextless" (r: ^Reader($W), address: W) {
	paddr, left := va2pa(r, address)
	data: Category(W)
	if paddr == 0 || !in_file(r, paddr, W(left)) || !in_file(r, paddr, size_of(data)) {
		return
	}
	if left < size_of(data) {
		log_error("Cannot parse obj category info out of bounds\n", "add_category")
		return
	}
	if !cache_read(r.buffer, u64(paddr), &data) {
		return
	}
	data = decode(r, data, W)
	name := new_category_name(r, address, data.name, data.target)
	if name == nil {
		return
	}
	r.class.name = name
	r.class.addr = u64(address)
	if data.instance_methods != 0 {
		add_methods(r, data.instance_methods, name, false)
	}
	if data.class_methods != 0 {
		add_methods(r, data.class_methods, name, true)
	}
	if data.protocols != 0 {
		add_protocols(r, data.protocols)
	}
	if data.properties != 0 {
		add_properties(r, data.properties)
	}
}

// Returns a class without members to be released with rz_bin_class_free(), or nil.
objc_new_class :: proc "contextless" () -> ^Bin_Class {
	class := cache_new(Bin_Class)
	if class == nil {
		return nil
	}
	class.methods = util.rz_list_newf(util.List_Free(rawptr(rz_bin_symbol_free)))
	class.fields = util.rz_list_newf(util.List_Free(rawptr(rz_bin_class_field_free)))
	if class.methods == nil || class.fields == nil {
		rz_bin_class_free(class)
		return nil
	}
	return class
}

// Find the first section with a part of the name.
@(private = "file")
find_section :: proc "contextless" (r: ^Reader($W), name: cstring) -> (section: Mach0_Section, ok: bool) {
	sections := cache_sections(r.object)
	defer cache_free_sections(sections)
	for &candidate in sections {
		if cache_section_name_has(&candidate, name) {
			return candidate, true
		}
	}
	return
}

@(private = "file")
Classes_Kind :: enum {
	Classes,
	Categories,
}

// Add what the pointers in a section refer to. Returns false on a fatal error.
@(private = "file")
add_classes_of_section :: proc "contextless" (
	r: ^Reader($W),
	result: ^util.Pointer_Vector,
	section: ^Mach0_Section,
	kind: Classes_Kind,
) -> bool {
	unnamed_count: u64
	for i := u64(0); i < section.size; i += size_of(W) {
		left := section.size - i
		if kind == .Classes {
			// Only the lower bits are checked for classes.
			left &= u64(max(u32))
		}
		if left < size_of(W) {
			log_error("Truncated classlist data\n" if kind == .Classes else "Truncated catlist data\n", "add_classes_of_section")
			break
		}
		// The buffer with the relocated pointers also has data behind the file.
		if !in_file(r, section.offset + i, size_of(W)) {
			return false
		}
		address := read_word_at(r, section.offset + i) or_return
		class := objc_new_class()
		if class == nil {
			return false
		}
		r.class = class
		if kind == .Categories {
			add_category(r, address)
			if class.name == nil {
				rz_bin_class_free(class)
				continue
			}
		} else {
			add_class(r, address, false)
			if class.name == nil {
				class.name = util.rz_str_newf("UnnamedClass%lld", c.longlong(unnamed_count))
				if class.name == nil {
					rz_bin_class_free(class)
					return false
				}
				unnamed_count += 1
			}
		}
		append_pointer(result, class)
	}
	return true
}

// Add the classes and categories of a file. Files without a section with classes
// have no result.
@(private = "file")
add_all_classes :: proc "contextless" (r: ^Reader($W), result: ^util.Pointer_Vector) -> bool {
	categories, has_categories := find_section(r, "__objc_catlist")
	if has_categories && r.relocs != nil {
		if !add_classes_of_section(r, result, &categories, .Categories) {
			// Keep the classes.
			util.rz_pvector_clear(result)
		}
	}
	classes := find_section(r, "__objc_classlist") or_return
	return add_classes_of_section(r, result, &classes, .Classes)
}

@(private = "file")
init_reader :: proc "contextless" (
	r: ^Reader($W),
	file: ^Bin_File,
	buffer: ^util.Buffer,
	class: ^Bin_Class,
	relocs: ^util.Skip_List,
	info: ^Objc_Cache_Info,
) {
	r^ = {
		file       = file,
		object     = (^Mach0_Object(W))(file.o.bin_obj),
		buffer     = buffer,
		relocs     = relocs,
		cache_info = info,
		class      = class,
	}
}

@(private = "file")
parse_all_classes :: proc "contextless" ($W: typeid, file: ^Bin_File, info: ^Objc_Cache_Info) -> ^util.Pointer_Vector {
	if file.o.bin_obj == nil || file.o.info == nil {
		return nil
	}
	// The pointers in this virtual file are relocated.
	patched := rz_bin_object_get_virtual_file(file.o, MACH0_VFILE_NAME_PATCHED)
	buffer := patched.buf if patched != nil && patched.buf != nil else file.buf
	r: Reader(W)
	init_reader(&r, file, buffer, nil, nil, info)
	when W == u64 {
		r.relocs = get_relocs_64(r.object)
	} else {
		r.relocs = get_relocs(r.object)
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_class_free)))
	if result == nil {
		return nil
	}
	if !add_all_classes(&r, result) {
		util.rz_pvector_free(result)
		return nil
	}
	return result
}

// Returns a vector of ^Bin_Class for the caller to free, or nil. info is only
// used for images of a dyld cache and can be nil.
@(export)
parse_classes :: proc "c" (file: ^Bin_File, info: ^Objc_Cache_Info) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	return parse_all_classes(u32, file, info)
}

@(export)
parse_classes_64 :: proc "c" (file: ^Bin_File, info: ^Objc_Cache_Info) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	return parse_all_classes(u64, file, info)
}

// Fill a class by the metadata at an address, which is read from buffer.
// is_duplicate is set for metaclasses, whose own metaclass is not followed.
// relocs and info can be nil.
@(export)
get_class_t :: proc "c" (
	address: u32,
	file: ^Bin_File,
	buffer: ^util.Buffer,
	class: ^Bin_Class,
	is_duplicate: c.bool,
	relocs: ^util.Skip_List,
	info: ^Objc_Cache_Info,
) {
	if file == nil || file.o == nil || file.o.info == nil || !util.precondition(file.o.bin_obj != nil) {
		return
	}
	r: Reader(u32)
	init_reader(&r, file, buffer, class, relocs, info)
	add_class(&r, address, is_duplicate)
}

@(export)
get_class_t_64 :: proc "c" (
	address: u64,
	file: ^Bin_File,
	buffer: ^util.Buffer,
	class: ^Bin_Class,
	is_duplicate: c.bool,
	relocs: ^util.Skip_List,
	info: ^Objc_Cache_Info,
) {
	if file == nil || file.o == nil || file.o.info == nil || !util.precondition(file.o.bin_obj != nil) {
		return
	}
	r: Reader(u64)
	init_reader(&r, file, buffer, class, relocs, info)
	add_class(&r, address, is_duplicate)
}

// Fill a class by the category at an address. Its name stays nil on failure.
@(export)
get_category_t :: proc "c" (
	address: u32,
	file: ^Bin_File,
	buffer: ^util.Buffer,
	class: ^Bin_Class,
	relocs: ^util.Skip_List,
	info: ^Objc_Cache_Info,
) {
	if !util.precondition(file != nil && file.o != nil && file.o.info != nil && file.o.bin_obj != nil) {
		return
	}
	r: Reader(u32)
	init_reader(&r, file, buffer, class, relocs, info)
	add_category(&r, address)
}

@(export)
get_category_t_64 :: proc "c" (
	address: u64,
	file: ^Bin_File,
	buffer: ^util.Buffer,
	class: ^Bin_Class,
	relocs: ^util.Skip_List,
	info: ^Objc_Cache_Info,
) {
	if !util.precondition(file != nil && file.o != nil && file.o.info != nil && file.o.bin_obj != nil) {
		return
	}
	r: Reader(u64)
	init_reader(&r, file, buffer, class, relocs, info)
	add_category(&r, address)
}
