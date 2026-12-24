// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads and prints the RTTI of the MSVC ABI. The word before the first method of
// a vtable points to a Complete Object Locator.
//
// In 64 bit binaries, all other addresses are offsets of 32 bits from a base,
// which is the address of the locator without its own offset, object_base.
package rz_arch

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

MSVC_BASE_CLASSES_MAX :: 32

@(private = "file")
NAME_BLOCK_SIZE :: 64

Msvc_Object_Locator :: struct {
	signature:             u32,
	// Offset of the vtable within the class
	vtable_offset:         u32,
	// Constructor displacement offset
	cd_offset:             u32,
	type_descriptor_addr:  u32,
	class_descriptor_addr: u32,
	// Only for 64 bits
	object_base:           u32,
}

Msvc_Class_Hierarchy :: struct {
	signature:        u32,
	// Bit 0: multiple inheritance, bit 1: virtual inheritance
	attributes:       u32,
	base_class_count: u32,
	base_array_addr:  u32,
}

Msvc_Base_Class :: struct {
	type_descriptor_addr: u32,
	contained_base_count: u32,
	// Displacement of the member
	mdisp:                i32,
	// Displacement of the vbtable
	pdisp:                i32,
	// Displacement inside of the vbtable
	vdisp:                i32,
	attributes:           u32,
}

Msvc_Type_Descriptor :: struct {
	vtable_addr: u64,
	spare:       u64,
	// Owned
	name:        cstring,
}

msvc_address :: #force_inline proc "contextless" (vt: ^Vtable_Context, locator_addr: u64, locator: ^Msvc_Object_Locator, addr: u32) -> u64 {
	if vt.word_size != 8 {
		return u64(addr)
	}
	return u64(addr) + (locator_addr - u64(locator.object_base))
}

// The size of a pointer in all structures but the Type Descriptor.
@(private = "file")
short_pointer_size :: #force_inline proc "contextless" (vt: ^Vtable_Context) -> int {
	return min(int(vt.word_size), size_of(u32))
}

// Reads the members of a structure one after the other.
@(private = "file")
Reader :: struct {
	data:          []u8,
	is_big_endian: bool,
}

@(private = "file")
reader_make :: proc "contextless" (vt: ^Vtable_Context, addr: u64, data: []u8) -> (reader: Reader, ok: bool) {
	if addr == max(u64) {
		return
	}
	analysis := vt.analysis
	analysis.iob.read_at(analysis.iob.io, addr, raw_data(data), c.size_t(len(data))) or_return
	return Reader{data, analysis.big_endian != 0}, true
}

@(private = "file")
read_integer :: #force_inline proc "contextless" (reader: ^Reader, size: int = size_of(u32)) -> (value: u32) {
	for byte, i in reader.data[:size] {
		value |= u32(byte) << uint(8 * (size - 1 - i if reader.is_big_endian else i))
	}
	reader.data = reader.data[size:]
	return
}

msvc_read_locator :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (locator: Msvc_Object_Locator, ok: bool) {
	data: [6 * size_of(u32)]u8
	reader := reader_make(vt, addr, data[:len(data) if vt.word_size == 8 else 5 * size_of(u32)]) or_return
	size := short_pointer_size(vt)
	locator.signature = read_integer(&reader)
	locator.vtable_offset = read_integer(&reader)
	locator.cd_offset = read_integer(&reader)
	locator.type_descriptor_addr = read_integer(&reader, size)
	locator.class_descriptor_addr = read_integer(&reader, size)
	if vt.word_size == 8 {
		locator.object_base = read_integer(&reader)
	}
	return locator, true
}

msvc_read_class_hierarchy :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (hierarchy: Msvc_Class_Hierarchy, ok: bool) {
	data: [4 * size_of(u32)]u8
	size := short_pointer_size(vt)
	reader := reader_make(vt, addr, data[:3 * size_of(u32) + size]) or_return
	hierarchy.signature = read_integer(&reader)
	hierarchy.attributes = read_integer(&reader)
	hierarchy.base_class_count = read_integer(&reader)
	hierarchy.base_array_addr = read_integer(&reader, size)
	return hierarchy, true
}

msvc_read_base_class :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (base: Msvc_Base_Class, ok: bool) {
	data: [size_of(u64) + 5 * size_of(u32)]u8
	reader := reader_make(vt, addr, data[:int(vt.word_size) + 5 * size_of(u32)]) or_return
	base.type_descriptor_addr = read_integer(&reader, short_pointer_size(vt))
	base.contained_base_count = read_integer(&reader)
	base.mdisp = i32(read_integer(&reader))
	base.pdisp = i32(read_integer(&reader))
	base.vdisp = i32(read_integer(&reader))
	base.attributes = read_integer(&reader)
	return base, true
}

@(private = "file")
read_array_element :: proc "contextless" (vt: ^Vtable_Context, addr, base: u64) -> (class: Msvc_Base_Class, ok: bool) {
	class_addr: u64
	if vt.word_size <= 4 {
		class_addr = vtable_read(vt, addr) or_return
		if class_addr == u64(max(u32)) {
			return
		}
	} else {
		data: [size_of(u32)]u8
		reader := reader_make(vt, addr, data[:]) or_return
		offset := read_integer(&reader)
		if offset == max(u32) {
			return
		}
		class_addr = base + u64(offset)
	}
	return msvc_read_base_class(vt, class_addr)
}

// The start of the array of base classes: a base address and an offset, which
// is only used for 64 bits.
msvc_base_array_addr :: proc "contextless" (
	vt: ^Vtable_Context,
	locator_addr: u64,
	locator: ^Msvc_Object_Locator,
	hierarchy: ^Msvc_Class_Hierarchy,
) -> (
	base: u64,
	offset: u32,
) {
	if vt.word_size == 8 {
		return locator_addr - u64(locator.object_base), hierarchy.base_array_addr
	}
	return u64(hierarchy.base_array_addr), 0
}

// Reads the base classes into the buffer and returns the used part. An invalid
// element makes the whole array invalid.
msvc_read_base_classes :: proc "contextless" (
	vt: ^Vtable_Context,
	count: u32,
	base: u64,
	offset: u32,
	buffer: ^[MSVC_BASE_CLASSES_MAX]Msvc_Base_Class,
) -> (
	classes: []Msvc_Base_Class,
	ok: bool,
) {
	if base == max(u64) || offset == max(u32) || count == max(u32) {
		return
	}
	analysis := vt.analysis
	addr := base + u64(offset)
	count := count
	if count > MSVC_BASE_CLASSES_MAX {
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Length of base class array at 0x%08llx exceeds %d.\n",
				addr,
				i32(MSVC_BASE_CLASSES_MAX),
			)
		}
		count = MSVC_BASE_CLASSES_MAX
	}
	stride := u64(short_pointer_size(vt))
	util.rz_interrupt_break_push(analysis.intr, nil, nil)
	defer util.rz_interrupt_break_pop(analysis.intr)
	for i in 0 ..< count {
		if util.rz_interrupt_is_breaked(analysis.intr) {
			return
		}
		buffer[i] = read_array_element(vt, addr + u64(i) * stride, base) or_return
	}
	return buffer[:count], true
}

msvc_type_descriptor_fini :: proc "contextless" (descriptor: ^Msvc_Type_Descriptor) {
	util.free(rawptr(descriptor.name))
	descriptor.name = nil
}

// Reads the text at the address, which the caller owns. It must end before the
// first byte which is 0xff or not mapped.
@(private = "file")
read_text :: proc "contextless" (analysis: ^Analysis, addr: u64) -> (text: cstring, ok: bool) {
	block: [NAME_BLOCK_SIZE]u8 = 0xff
	length: u64
	search: for {
		is_read := analysis.iob.read_at(analysis.iob.io, addr + length, raw_data(&block), len(block))
		for byte in block {
			switch byte {
			case 0:
				break search
			case 0xff:
				return nil, false
			}
			length += 1
		}
		if !is_read {
			return nil, false
		}
		block = 0xff
	}
	if length < NAME_BLOCK_SIZE {
		text = util.rz_str_dup(cstring(raw_data(&block)))
	} else {
		data := ([^]u8)(util.calloc(1, c.size_t(length) + 1))
		if data != nil {
			analysis.iob.read_at(analysis.iob.io, addr, data, c.size_t(length) + 1)
		}
		text = cstring(data)
	}
	return text, text != nil
}

msvc_read_type_descriptor :: proc "contextless" (vt: ^Vtable_Context, addr: u64) -> (descriptor: Msvc_Type_Descriptor, ok: bool) {
	if addr == max(u64) {
		return
	}
	word := u64(vt.word_size)
	descriptor.vtable_addr = vtable_read(vt, addr) or_return
	descriptor.spare = vtable_read(vt, addr + word) or_return
	descriptor.name = read_text(vt.analysis, addr + 2 * word) or_return
	return descriptor, true
}

@(private = "file")
print_locator :: proc "contextless" (locator: ^Msvc_Object_Locator, addr: u64, prefix: cstring, console: ^cons.Cons) {
	cons.rz_cons_printf(
		console,
		"%sComplete Object Locator at 0x%08llx:\n" +
		"%s\tsignature: %#x\n" +
		"%s\tvftableOffset: %#x\n" +
		"%s\tcdOffset: %#x\n" +
		"%s\ttypeDescriptorAddr: 0x%08x\n" +
		"%s\tclassDescriptorAddr: 0x%08x\n" +
		"%s\tobjectBase: 0x%08x\n\n",
		prefix,
		addr,
		prefix,
		locator.signature,
		prefix,
		locator.vtable_offset,
		prefix,
		locator.cd_offset,
		prefix,
		locator.type_descriptor_addr,
		prefix,
		locator.class_descriptor_addr,
		prefix,
		locator.object_base,
	)
}

@(private = "file")
print_locator_json :: proc "contextless" (j: ^util.Pj, locator: ^Msvc_Object_Locator) {
	util.pj_o(j)
	util.pj_kn(j, "signature", u64(locator.signature))
	util.pj_kn(j, "vftable_offset", u64(locator.vtable_offset))
	util.pj_kn(j, "cd_offset", u64(locator.cd_offset))
	util.pj_kn(j, "type_desc_addr", u64(locator.type_descriptor_addr))
	util.pj_kn(j, "class_desc_addr", u64(locator.class_descriptor_addr))
	util.pj_kn(j, "object_base", u64(locator.object_base))
	util.pj_end(j)
}

@(private = "file")
print_type_descriptor :: proc "contextless" (descriptor: ^Msvc_Type_Descriptor, addr: u64, prefix: cstring, console: ^cons.Cons) {
	cons.rz_cons_printf(
		console,
		"%sType Descriptor at 0x%08llx:\n" + "%s\tvtableAddr: 0x%08llx\n" + "%s\tspare: 0x%08llx\n" + "%s\tname: %s\n\n",
		prefix,
		addr,
		prefix,
		descriptor.vtable_addr,
		prefix,
		descriptor.spare,
		prefix,
		descriptor.name,
	)
}

@(private = "file")
print_type_descriptor_json :: proc "contextless" (j: ^util.Pj, descriptor: ^Msvc_Type_Descriptor) {
	util.pj_o(j)
	util.pj_kn(j, "vtable_addr", descriptor.vtable_addr)
	util.pj_kn(j, "spare", descriptor.spare)
	util.pj_ks(j, "name", descriptor.name)
	util.pj_end(j)
}

@(private = "file")
print_class_hierarchy :: proc "contextless" (hierarchy: ^Msvc_Class_Hierarchy, addr: u64, prefix: cstring, console: ^cons.Cons) {
	cons.rz_cons_printf(
		console,
		"%sClass Hierarchy Descriptor at 0x%08llx:\n" +
		"%s\tsignature: %#x\n" +
		"%s\tattributes: %#x\n" +
		"%s\tnumBaseClasses: %#x\n" +
		"%s\tbaseClassArrayAddr: 0x%08x\n\n",
		prefix,
		addr,
		prefix,
		hierarchy.signature,
		prefix,
		hierarchy.attributes,
		prefix,
		hierarchy.base_class_count,
		prefix,
		hierarchy.base_array_addr,
	)
}

@(private = "file")
print_class_hierarchy_json :: proc "contextless" (j: ^util.Pj, hierarchy: ^Msvc_Class_Hierarchy) {
	util.pj_o(j)
	util.pj_kn(j, "signature", u64(hierarchy.signature))
	util.pj_kn(j, "attributes", u64(hierarchy.attributes))
	util.pj_kn(j, "num_base_classes", u64(hierarchy.base_class_count))
	util.pj_kn(j, "base_class_array_addr", u64(hierarchy.base_array_addr))
	util.pj_end(j)
}

@(private = "file")
print_base_class :: proc "contextless" (base: ^Msvc_Base_Class, prefix: cstring, console: ^cons.Cons) {
	cons.rz_cons_printf(
		console,
		"%sBase Class Descriptor:\n" +
		"%s\ttypeDescriptorAddr: 0x%08x\n" +
		"%s\tnumContainedBases: %#x\n" +
		"%s\twhere:\n" +
		"%s\t\tmdisp: %d\n" +
		"%s\t\tpdisp: %d\n" +
		"%s\t\tvdisp: %d\n" +
		"%s\tattributes: %#x\n\n",
		prefix,
		prefix,
		base.type_descriptor_addr,
		prefix,
		base.contained_base_count,
		prefix,
		prefix,
		base.mdisp,
		prefix,
		base.pdisp,
		prefix,
		base.vdisp,
		prefix,
		base.attributes,
	)
}

@(private = "file")
print_base_class_json :: proc "contextless" (j: ^util.Pj, base: ^Msvc_Base_Class) {
	util.pj_o(j)
	util.pj_kn(j, "type_desc_addr", u64(base.type_descriptor_addr))
	util.pj_kn(j, "num_contained_bases", u64(base.contained_base_count))
	util.pj_ko(j, "where")
	util.pj_ki(j, "mdisp", base.mdisp)
	util.pj_ki(j, "pdisp", base.pdisp)
	util.pj_ki(j, "vdisp", base.vdisp)
	util.pj_end(j)
	util.pj_kn(j, "attributes", u64(base.attributes))
	util.pj_end(j)
}

// Demangles the name of a type descriptor, for example ".?AVInner@Outer@@" to
// "Outer::Inner". Returns nil if it does not belong to a class or struct.
@(export)
rz_analysis_rtti_msvc_demangle_class_name :: proc "c" (vt: ^Vtable_Context, name: cstring) -> cstring {
	if name == nil {
		return nil
	}
	text := string(name)
	if len(text) < len(".?AV@@") + 1 || (text[:4] != ".?AV" && text[:4] != ".?AU") || text[len(text) - 2:] != "@@" {
		return nil
	}
	demangled := vt.analysis.binb.demangle(nil, "msvc", name)
	if demangled == nil {
		return nil
	}
	defer util.free(rawptr(demangled))
	// Remove the keyword in front of the name.
	separator := util.strstr(demangled, " ")
	if separator == nil || ([^]u8)(separator)[1] == 0 {
		return nil
	}
	return util.rz_str_dup(cstring(([^]u8)(separator)[1:]))
}

@(export)
rz_analysis_rtti_msvc_print_complete_object_locator :: proc "c" (vt: ^Vtable_Context, addr: u64, mode: c.int, console: ^cons.Cons) {
	locator, ok := msvc_read_locator(vt, addr)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse complete object locator at 0x%08llx\n", addr)
		return
	}
	if mode != 'j' {
		print_locator(&locator, addr, "", console)
	} else if j := util.pj_new(); j != nil {
		print_locator_json(j, &locator)
		rtti_print_json(console, j)
	}
}

@(export)
rz_analysis_rtti_msvc_print_type_descriptor :: proc "c" (vt: ^Vtable_Context, addr: u64, mode: c.int, console: ^cons.Cons) {
	descriptor, ok := msvc_read_type_descriptor(vt, addr)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse type descriptor at 0x%08llx\n", addr)
		return
	}
	if mode != 'j' {
		print_type_descriptor(&descriptor, addr, "", console)
	} else if j := util.pj_new(); j != nil {
		print_type_descriptor_json(j, &descriptor)
		rtti_print_json(console, j)
	}
	msvc_type_descriptor_fini(&descriptor)
}

@(export)
rz_analysis_rtti_msvc_print_class_hierarchy_descriptor :: proc "c" (vt: ^Vtable_Context, addr: u64, mode: c.int, console: ^cons.Cons) {
	hierarchy, ok := msvc_read_class_hierarchy(vt, addr)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse class hierarchy descriptor at 0x%08llx\n", addr)
		return
	}
	if mode != 'j' {
		print_class_hierarchy(&hierarchy, addr, "", console)
	} else if j := util.pj_new(); j != nil {
		print_class_hierarchy_json(j, &hierarchy)
		rtti_print_json(console, j)
	}
}

@(export)
rz_analysis_rtti_msvc_print_base_class_descriptor :: proc "c" (vt: ^Vtable_Context, addr: u64, mode: c.int, console: ^cons.Cons) {
	base, ok := msvc_read_base_class(vt, addr)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse base class descriptor at 0x%08llx\n", addr)
		return
	}
	if mode != 'j' {
		print_base_class(&base, "", console)
	} else if j := util.pj_new(); j != nil {
		print_base_class_json(j, &base)
		rtti_print_json(console, j)
	}
}

// All RTTI of a class except the descriptors of the types of its bases.
@(private = "file")
Class_Info :: struct {
	locator:         Msvc_Object_Locator,
	locator_addr:    u64,
	descriptor:      Msvc_Type_Descriptor,
	descriptor_addr: u64,
	hierarchy:       Msvc_Class_Hierarchy,
	hierarchy_addr:  u64,
}

@(private = "file")
print_class :: proc "contextless" (
	vt: ^Vtable_Context,
	info: ^Class_Info,
	bases: []Msvc_Base_Class,
	is_strict: bool,
	j: ^util.Pj,
	console: ^cons.Cons,
) {
	if j != nil {
		util.pj_o(j)
		util.pj_k(j, "complete_object_locator")
		print_locator_json(j, &info.locator)
		util.pj_k(j, "type_desc")
		print_type_descriptor_json(j, &info.descriptor)
		util.pj_k(j, "class_hierarchy_desc")
		print_class_hierarchy_json(j, &info.hierarchy)
		util.pj_ka(j, "base_classes")
	} else {
		print_locator(&info.locator, info.locator_addr, "", console)
		print_type_descriptor(&info.descriptor, info.descriptor_addr, "\t", console)
		print_class_hierarchy(&info.hierarchy, info.hierarchy_addr, "\t", console)
	}
	for &base in bases {
		if j != nil {
			util.pj_o(j)
			util.pj_k(j, "desc")
			print_base_class_json(j, &base)
		} else {
			print_base_class(&base, "\t\t", console)
		}
		addr := msvc_address(vt, info.locator_addr, &info.locator, base.type_descriptor_addr)
		descriptor, ok := msvc_read_type_descriptor(vt, addr)
		if !ok {
			if !is_strict {
				util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse type descriptor at 0x%08llx\n", addr)
			}
		} else if j != nil {
			util.pj_k(j, "type_desc")
			print_type_descriptor_json(j, &descriptor)
		} else {
			print_type_descriptor(&descriptor, addr, "\t\t\t", console)
		}
		msvc_type_descriptor_fini(&descriptor)
		if j != nil {
			util.pj_end(j)
		}
	}
	if j != nil {
		util.pj_end(j)
		util.pj_end(j)
	}
}

// Prints the RTTI of the class with a vtable at the address. Nothing is
// reported if it is strict and there is no valid RTTI.
@(export)
rz_analysis_rtti_msvc_print_at_vtable :: proc "c" (
	vt: ^Vtable_Context,
	addr: u64,
	mode: c.int,
	strict: c.bool,
	console: ^cons.Cons,
) -> c.bool {
	report :: proc "contextless" (is_strict: c.bool, what: cstring, addr: u64) {
		if !is_strict {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse %s at 0x%08llx\n", what, addr)
		}
	}

	info: Class_Info
	ok: bool
	reference := addr - u64(vt.word_size)
	info.locator_addr = vtable_read(vt, reference) or_return
	info.locator, ok = msvc_read_locator(vt, info.locator_addr)
	if !ok {
		if !strict {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to parse complete object locator at 0x%08llx (referenced from 0x%08llx)\n",
				info.locator_addr,
				reference,
			)
		}
		return false
	}

	info.descriptor_addr = msvc_address(vt, info.locator_addr, &info.locator, info.locator.type_descriptor_addr)
	info.descriptor, ok = msvc_read_type_descriptor(vt, info.descriptor_addr)
	if !ok {
		report(strict, "type descriptor", info.descriptor_addr)
		return false
	}
	defer msvc_type_descriptor_fini(&info.descriptor)

	info.hierarchy_addr = msvc_address(vt, info.locator_addr, &info.locator, info.locator.class_descriptor_addr)
	info.hierarchy, ok = msvc_read_class_hierarchy(vt, info.hierarchy_addr)
	if !ok {
		report(strict, "class hierarchy descriptor", info.hierarchy_addr)
		return false
	}

	base, offset := msvc_base_array_addr(vt, info.locator_addr, &info.locator, &info.hierarchy)
	buffer: [MSVC_BASE_CLASSES_MAX]Msvc_Base_Class
	bases, is_valid := msvc_read_base_classes(vt, info.hierarchy.base_class_count, base, offset, &buffer)
	if !is_valid {
		report(strict, "base class array starting", base + u64(offset))
		return false
	}

	if mode != VTABLE_MODE_JSON {
		print_class(vt, &info, bases, bool(strict), nil, console)
		return true
	}
	j := util.pj_new()
	if j == nil {
		return false
	}
	print_class(vt, &info, bases, bool(strict), j, console)
	rtti_print_json(console, j)
	return true
}
