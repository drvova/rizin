// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 pancake
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of references is based on Alvaro's rzpipe-python script, which was
// based on the FireEye script for IDA Pro:
// https://www.fireeye.com/blog/threat-research/2017/03/introduction_to_reve.html
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The structures of the Objective-C 2 runtime. class_t: isa, superclass, cache, vtable, data
@(private = "file")
CLASS_WORDS :: 5
@(private = "file")
CLASS_DATA_WORD :: 4
// Swift and the runtime have flags in the lowest bits of class_t.data
@(private = "file")
CLASS_DATA_MASK_32 :: 0xfffffffc
@(private = "file")
CLASS_DATA_MASK_64 :: 0x00007ffffffffff8
// category_t: name, cls, instanceMethods, classMethods
@(private = "file", rodata)
category_method_words := [2]u64{2, 3}
// class_ro_t: three numbers, one more for the alignment of 64 bit pointers, ivarLayout, name, baseMethods
@(private = "file")
CLASS_BASE_METHODS_OFFSET_32 :: 0x14
@(private = "file")
CLASS_BASE_METHODS_OFFSET_64 :: 0x20
// method_list_t: size of an element with flags, count
@(private = "file")
METHOD_LIST_HEADER_SIZE :: 8
@(private = "file")
METHOD_SIZE_MASK :: 0xfffc
@(private = "file")
METHOD_LIST_RELATIVE :: 0x80000000
@(private = "file")
METHOD_LIST_DIRECT_SELECTORS :: 0x40000000
// Longer lists of methods are taken for malformed.
@(private = "file")
METHOD_LIST_MAX_SIZE :: 0xfffff
// method_t: name, types, implementation. They are pointers, or 32 bit offsets from their own
// address in a relative list
@(private = "file")
METHOD_FIELDS :: 3
@(private = "file")
RELATIVE_FIELD_SIZE :: 4

@(private = "file")
Method_List :: struct {
	first, end:  u64,
	entry_size:  u64,
	is_relative: bool,
}

@(private = "file")
Method :: struct {
	name, types:    u64,
	// The address of the code, without the bit for Thumb. 0 for a method of a protocol
	implementation: u64,
}

@(private = "file")
Objc_Sections :: struct {
	selrefs, msgrefs, constants, data, method_types, method_lists: ^binary.Bin_Section,
	classes, non_lazy_classes, categories, non_lazy_categories:    ^binary.Bin_Section,
}

@(private = "file")
Objc_References :: struct {
	core:           ^Core,
	using sections: Objc_Sections,
	// The size of a pointer
	word_size:      u64,
	// Address => ^util.Vector of u64, the addresses of pointers to it
	pointers_to:    ^util.HtUP,
	// Of Method: the methods of all classes and categories
	methods:        util.Vector,
}

@(private = "file")
is_valid_pointer :: proc "contextless" (addr: u64) -> bool {
	return addr != 0 && addr != max(u64)
}

@(private = "file")
section_has :: proc "contextless" (section: ^binary.Bin_Section, addr: u64) -> bool {
	return(
		section != nil &&
		is_valid_pointer(addr) &&
		addr >= section.vaddr &&
		addr - section.vaddr < section.vsize \
	)
}

@(private = "file")
add_reference :: proc "contextless" (references: ^Objc_References, addr, pointer: u64) {
	values := (^util.Vector)(util.ht_up_find(references.pointers_to, addr, nil))
	if values == nil {
		values = util.rz_vector_new(size_of(u64), nil, nil)
		util.ht_up_insert(references.pointers_to, addr, values)
	}
	for known in vector_elements(values, u64) {
		if known == pointer {
			return
		}
	}
	pointer := pointer
	util.rz_vector_push(values, &pointer)
}

@(private = "file")
read_pointer :: proc "contextless" (references: ^Objc_References, addr: u64) -> (value: u64, ok: bool) {
	data: [8]u8
	ok = bool(
		io.rz_io_read_at_mapped(references.core.io, addr, raw_data(&data), c.size_t(references.word_size)),
	)
	return read_u64_le(raw_data(&data)), ok
}

@(private = "file")
read_number :: proc "contextless" (core: ^Core, addr: u64) -> (value: u32, ok: bool) {
	data: [4]u8
	ok = bool(io.rz_io_read_at_mapped(core.io, addr, raw_data(&data), len(data)))
	return read_u32_le(raw_data(&data)), ok
}

// The header of the list of methods at the address, if there is one which can be read.
@(private = "file")
read_method_list :: proc "contextless" (
	references: ^Objc_References,
	addr: u64,
) -> (
	list: Method_List,
	ok: bool,
) {
	header := read_number(references.core, addr) or_return
	count := read_number(references.core, addr + 4) or_return
	if count == max(u32) {
		return
	}
	list.is_relative = header & METHOD_LIST_RELATIVE != 0
	if list.is_relative && header & METHOD_LIST_DIRECT_SELECTORS != 0 {
		// The names are offsets from a base which only the shared cache has
		return
	}
	list.entry_size = u64(header & METHOD_SIZE_MASK)
	if list.entry_size != METHOD_FIELDS * (RELATIVE_FIELD_SIZE if list.is_relative else references.word_size) {
		return
	}
	list.first = addr + METHOD_LIST_HEADER_SIZE
	list.end = list.first + list.entry_size * u64(count)
	if list.end < list.first || list.end - list.first > METHOD_LIST_MAX_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"objc: the input binary might be malformed or this could be a bug.\n",
		)
		return
	}
	return list, true
}

@(private = "file")
read_method :: proc "contextless" (
	references: ^Objc_References,
	addr: u64,
	is_relative: bool,
) -> (
	method: Method,
	ok: bool,
) {
	fields: [METHOD_FIELDS]u64
	for &field, i in fields {
		if is_relative {
			at := addr + u64(i) * RELATIVE_FIELD_SIZE
			offset := i32(read_number(references.core, at) or_return)
			field = at + u64(i64(offset)) if offset != 0 else 0
		} else {
			field = read_pointer(references, addr + u64(i) * references.word_size) or_return
		}
	}
	method = {
		name           = fields[0],
		types          = fields[1],
		implementation = fields[2],
	}
	if is_relative {
		// The offset leads to the reference to the selector
		method.name = read_pointer(references, method.name) or_return
	}
	if references.word_size == 4 && arch.rz_asm_is_arch(references.core.rasm, "arm") {
		method.implementation &~= 1
	}
	return method, true
}

@(private = "file")
find_code_references :: proc "contextless" (core: ^Core) {
	TEXT :: cstring("Analyzing code to find selfref references")
	rz_core_notify_begin(core, "%s", TEXT)
	rz_core_analysis_refs(core, 0)
	if config.rz_config_get(core.config, "asm.arch") == "arm" {
		lazy := config.rz_config_get_i(core.config, "emu.lazy") != 0
		config.rz_config_set_i(core.config, "emu.lazy", 1)
		rz_core_analysis_esil_default(core)
		config.rz_config_set_i(core.config, "emu.lazy", u64(lazy))
	}
	rz_core_notify_done(core, "%s", TEXT)
}

// Whether the pointer to a name in __objc_const is the start of a method with an implementation.
// The names of properties, instance variables and the methods of protocols can be the same strings.
@(private = "file")
is_method :: proc "contextless" (references: ^Objc_References, addr: u64, is_relative: bool) -> bool {
	method := read_method(references, addr, is_relative) or_return
	return(
		section_has(references.method_types, method.types) &&
		is_valid_pointer(method.implementation) &&
		bool(io.rz_io_is_valid_offset(references.core.io, method.implementation, 1)) \
	)
}

// The address of the reference to the selector with the name, if only one method has the name.
@(private = "file")
selector_reference :: proc "contextless" (references: ^Objc_References, name: u64) -> (ref: u64, found: bool) {
	pointers := (^util.Vector)(util.ht_up_find(references.pointers_to, name, nil))
	is_message: bool
	methods: int
	for at in vector_elements(pointers, u64) {
		if section_has(references.selrefs, at) {
			is_message = false
			ref = at
		} else if section_has(references.msgrefs, at) {
			is_message = true
			ref = at
		} else if section_has(references.constants, at) {
			methods += int(is_method(references, at, false))
		} else if section_has(references.method_lists, at) {
			methods += int(is_method(references, at, true))
		}
	}
	// The class is unknown at a call if more than one has a method with the name
	if methods > 1 || ref == 0 {
		return 0, false
	}
	// message_ref_t: implementation, selector
	return ref - references.word_size if is_message else ref, true
}

// Collects the names of the methods in __objc_methlist, which has only lists with relative offsets.
@(private = "file")
collect_relative_methods :: proc "contextless" (references: ^Objc_References) {
	section := references.method_lists
	if section == nil {
		return
	}
	end := section.vaddr + section.vsize
	for at := section.vaddr;
	    at < end &&
	    end - at >= METHOD_LIST_HEADER_SIZE &&
	    !util.rz_interrupt_is_breaked(references.core.intr); {
		list, ok := read_method_list(references, at)
		if !ok || !list.is_relative || list.end > end {
			// Padding between the lists
			at += RELATIVE_FIELD_SIZE
			continue
		}
		for at = list.first; at < list.end; at += list.entry_size {
			if method, method_ok := read_method(references, at, true); method_ok && is_valid_pointer(method.name) {
				add_reference(references, method.name, at)
			}
		}
	}
}

// Collects the pointers in __objc_const and __objc_selrefs, and the names in __objc_methlist.
@(private = "file")
collect_pointers :: proc "contextless" (references: ^Objc_References) -> bool {
	constants, selrefs := references.constants, references.selrefs
	capacity := max(constants.vsize, selrefs.vsize)
	buffer := ([^]u8)(util.calloc(1, c.size_t(capacity)))
	if buffer == nil {
		return false
	}
	defer util.free(buffer)
	reader := references.core.io
	word_size := references.word_size
	if !io.rz_io_read_at_mapped(reader, constants.vaddr, buffer, c.size_t(constants.vsize)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"aao: Cannot read the whole const section %zu\n",
			c.size_t(constants.vsize),
		)
		return false
	}
	for offset: u64; offset + word_size <= constants.vsize; offset += word_size {
		value := u64(read_u32_le(buffer[offset:])) if word_size == 4 else read_u64_le(buffer[offset:])
		if is_valid_pointer(value) {
			add_reference(references, value, constants.vaddr + offset)
		}
	}
	if !io.rz_io_read_at_mapped(reader, selrefs.vaddr, buffer, c.size_t(selrefs.vsize)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "aao: Cannot read the whole selrefs section\n")
		return false
	}
	for offset: u64; offset + word_size <= selrefs.vsize; offset += word_size {
		value := u64(read_u32_le(buffer[offset:])) if word_size == 4 else read_u64_le(buffer[offset:])
		if is_valid_pointer(value) {
			add_reference(references, value, selrefs.vaddr + offset)
		}
	}
	collect_relative_methods(references)
	return true
}

@(private = "file")
name_has :: #force_inline proc "contextless" (section: ^binary.Bin_Section, part: cstring) -> bool {
	return libc.strstr(section.name, part) != nil
}

@(private = "file")
loaded_sections :: proc "contextless" (core: ^Core) -> ^util.Pointer_Vector {
	object := binary.rz_bin_cur_object(core.bin)
	return binary.rz_bin_object_get_sections_all(object) if object != nil else nil
}

@(private = "file")
find_sections :: proc "contextless" (sections: ^util.Pointer_Vector) -> (found: Objc_Sections, ok: bool) {
	for element in util.pointers(sections) {
		section := (^binary.Bin_Section)(element)
		switch {
		case name_has(section, "__objc_data"):
			found.data = section
		case name_has(section, "__objc_selrefs"):
			found.selrefs = section
		case name_has(section, "__objc_msgrefs"):
			found.msgrefs = section
		case name_has(section, "__objc_const"):
			found.constants = section
		case name_has(section, "__objc_methtype"):
			found.method_types = section
		case name_has(section, "__objc_methlist"):
			found.method_lists = section
		case name_has(section, "__objc_classlist"):
			found.classes = section
		case name_has(section, "__objc_nlclslist"):
			found.non_lazy_classes = section
		case name_has(section, "__objc_catlist"):
			found.categories = section
		case name_has(section, "__objc_nlcatlist"):
			found.non_lazy_categories = section
		}
	}
	has_methods := found.data != nil || found.classes != nil || found.categories != nil
	return found, found.constants != nil && found.selrefs != nil && has_methods
}

// Collects the methods of a list. The set has the addresses of the classes, categories and methods
// which were read. Each method counts once, damaged classes can share their lists.
@(private = "file")
collect_method_list :: proc "contextless" (references: ^Objc_References, addr: u64, visited: ^util.Integer_Set) {
	if !is_valid_pointer(addr) {
		return
	}
	list, list_ok := read_method_list(references, addr)
	if !list_ok {
		return
	}
	for at := list.first;
	    at < list.end && !util.rz_interrupt_is_breaked(references.core.intr);
	    at += list.entry_size {
		if util.rz_set_u_contains(visited, at) {
			continue
		}
		method, method_ok := read_method(references, at, list.is_relative)
		if !method_ok {
			break
		}
		util.rz_set_u_add(visited, at)
		util.rz_vector_push(&references.methods, &method)
	}
}

// Collects the methods of a class. Returns false if it cannot be read.
@(private = "file")
collect_class :: proc "contextless" (references: ^Objc_References, class: u64, visited: ^util.Integer_Set) -> bool {
	is_32_bit := references.word_size == 4
	info := read_pointer(references, class + CLASS_DATA_WORD * references.word_size) or_return
	if !is_valid_pointer(info) {
		return true
	}
	info &= CLASS_DATA_MASK_32 if is_32_bit else CLASS_DATA_MASK_64
	methods := read_pointer(
		references,
		info + (CLASS_BASE_METHODS_OFFSET_32 if is_32_bit else CLASS_BASE_METHODS_OFFSET_64),
	) or_return
	collect_method_list(references, methods, visited)
	return true
}

// Collects the methods of the classes in a list of pointers and of their metaclasses, or of the
// categories.
@(private = "file")
collect_listed :: proc "contextless" (
	references: ^Objc_References,
	list: ^binary.Bin_Section,
	visited: ^util.Integer_Set,
	are_categories: bool,
) {
	if list == nil {
		return
	}
	word_size := references.word_size
	for offset: u64;
	    offset + word_size <= list.vsize && !util.rz_interrupt_is_breaked(references.core.intr);
	    offset += word_size {
		element, ok := read_pointer(references, list.vaddr + offset)
		if !ok {
			break
		}
		if !is_valid_pointer(element) || util.rz_set_u_contains(visited, element) {
			continue
		}
		util.rz_set_u_add(visited, element)
		if are_categories {
			for word in category_method_words {
				if methods, is_read := read_pointer(references, element + word * word_size); is_read {
					collect_method_list(references, methods, visited)
				}
			}
			continue
		}
		collect_class(references, element, visited)
		if metaclass, is_read := read_pointer(references, element); is_read && is_valid_pointer(metaclass) {
			collect_class(references, metaclass, visited)
		}
	}
}

// Collects the methods of all classes and categories. The lists have every class, wherever it is
// and whatever its size is: Swift classes are longer. Without the list of classes, __objc_data is
// taken for an array of classes and metaclasses.
@(private = "file")
collect_methods :: proc "contextless" (references: ^Objc_References) {
	visited := util.rz_set_u_new()
	if visited == nil {
		return
	}
	defer util.rz_set_u_free(visited)
	if references.classes != nil {
		collect_listed(references, references.classes, visited, false)
		collect_listed(references, references.non_lazy_classes, visited, false)
	} else if references.data != nil {
		for offset: u64; offset < references.data.vsize; offset += CLASS_WORDS * references.word_size {
			if util.rz_interrupt_is_breaked(references.core.intr) ||
			   !collect_class(references, references.data.vaddr + offset, visited) {
				break
			}
		}
	}
	collect_listed(references, references.categories, visited, true)
	collect_listed(references, references.non_lazy_categories, visited, true)
}

// Adds references from the users of the selectors of the methods to their code. Returns the number
// of references.
@(private = "file")
add_method_references :: proc "contextless" (references: ^Objc_References) -> (total: c.size_t) {
	counts := util.ht_uu_new()
	if counts == nil {
		return 0
	}
	defer util.ht_uu_free(counts)
	methods := vector_elements(&references.methods, Method)
	for method in methods {
		util.ht_uu_update(counts, method.name, util.ht_uu_find(counts, method.name, nil) + 1)
	}
	core := references.core
	for method in methods {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		selector, found := selector_reference(references, method.name)
		// The class is unknown at a call if more than one has a method with the name
		if !found || util.ht_uu_find(counts, method.name, nil) > 1 {
			continue
		}
		users := arch.rz_analysis_xrefs_get_to(core.analysis, selector)
		for node := first_node(users); node != nil; node = node.next {
			arch.rz_analysis_xrefs_set(core.analysis, (^arch.Xref)(node.val).from, method.implementation, .Code)
			total += 1
		}
		util.rz_list_free(users)
	}
	return total
}

// The size of a pointer, which is not the one of the registers for arm64_32.
@(private = "file")
pointer_size :: proc "contextless" (core: ^Core) -> u64 {
	object := binary.rz_bin_cur_object(core.bin)
	info := binary.rz_bin_object_get_info(object) if object != nil else nil
	if info != nil && info.cpu != nil && info.cpu == "arm64_32" {
		return 4
	}
	return 8 if arch.rz_asm_is_bits(core.rasm, 64) else 4
}

@(private = "file")
find_objc_references :: proc "contextless" (core: ^Core) -> bool {
	loaded := loaded_sections(core)
	sections: Objc_Sections
	found: bool
	if loaded != nil {
		sections, found = find_sections(loaded)
	}
	if !found {
		when arch.BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "Could not find necessary Objective-C sections...\n")
		}
		return false
	}
	references := Objc_References {
		core      = core,
		sections  = sections,
		word_size = pointer_size(core),
	}
	references.pointers_to = util.ht_up_new(nil, (proc "c" (_: rawptr))(util.rz_vector_free))
	defer util.ht_up_free(references.pointers_to)
	if !collect_pointers(&references) {
		return false
	}

	TEXT :: cstring("Parsing metadata in ObjC to find hidden xrefs")
	rz_core_notify_begin(core, "%s", TEXT)
	util.rz_vector_init(&references.methods, size_of(Method), nil, nil)
	defer util.rz_vector_fini(&references.methods)
	collect_methods(&references)
	total := add_method_references(&references)
	rz_core_notify_done(core, "%s", TEXT)

	rz_core_notify_begin(core, "Found %zu objc xrefs...", total)
	total_words: c.size_t
	end := sections.selrefs.vaddr + sections.selrefs.vsize
	for addr := sections.selrefs.vaddr; addr < end; addr += references.word_size {
		arch.rz_meta_set(core.analysis, .Data, addr, references.word_size, nil)
		total_words += 1
	}
	rz_core_notify_done(core, "Found %zu objc xrefs in %zu dwords.", total, total_words)
	return true
}

// If auto_analysis is false, the references in the code are searched first.
@(export)
rz_core_analysis_objc_refs :: proc "c" (core: ^Core, auto_analysis: c.bool) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	if !auto_analysis {
		find_code_references(core)
	}
	return c.bool(find_objc_references(core))
}

@(private = "file")
STUB_MAX_WORDS :: 8

// A stub for arm64, which starts with adrp and ldr of the address of the selector.
@(private = "file")
Arm64_Stub :: struct {
	words, masks: [STUB_MAX_WORDS]u32,
	count:        int,
	pointer_size: u64,
}

@(private = "file")
ADRP_X1 :: 0x90000001
@(private = "file")
ADRP_X16 :: 0x90000010
@(private = "file")
ADRP_X17 :: 0x90000011
@(private = "file")
ADRP_MASK :: 0x9f00001f
@(private = "file")
OFFSET_MASK :: 0xffc003ff
@(private = "file")
BRK_1 :: 0xd4200020

@(private = "file", rodata)
arm64_stubs := [?]Arm64_Stub {
	// clang -arch arm64e: adrp x1; ldr x1; adrp x17; add x17; ldr x16, [x17]; braa x16, x17; brk 1; brk 1
	{
		words = {ADRP_X1, 0xf9400021, ADRP_X17, 0x91000231, 0xf9400230, 0xd71f0a11, BRK_1, BRK_1},
		masks = {ADRP_MASK, OFFSET_MASK, ADRP_MASK, OFFSET_MASK, max(u32), max(u32), max(u32), max(u32)},
		count = 8,
		pointer_size = 8,
	},
	// clang -arch arm64: adrp x1; ldr x1; adrp x16; ldr x16; br x16; brk 1; brk 1; brk 1
	{
		words = {ADRP_X1, 0xf9400021, ADRP_X16, 0xf9400210, 0xd61f0200, BRK_1, BRK_1, BRK_1},
		masks = {ADRP_MASK, OFFSET_MASK, ADRP_MASK, OFFSET_MASK, max(u32), max(u32), max(u32), max(u32)},
		count = 8,
		pointer_size = 8,
	},
	// clang -arch arm64 -Wl,-objc_stubs_small: adrp x1; ldr x1; b. The same for arm64e exists,
	// but its code is nonsense.
	{
		words = {ADRP_X1, 0xf9400021, 0x14000000, 0, 0, 0, 0, 0},
		masks = {ADRP_MASK, OFFSET_MASK, 0xfc000000, 0, 0, 0, 0, 0},
		count = 3,
		pointer_size = 8,
	},
	// clang -arch arm64_32, as arm64 with ldr w1 and ldr w16
	{
		words = {ADRP_X1, 0xb9400021, ADRP_X16, 0xb9400210, 0xd61f0200, BRK_1, BRK_1, BRK_1},
		masks = {ADRP_MASK, OFFSET_MASK, ADRP_MASK, OFFSET_MASK, max(u32), max(u32), max(u32), max(u32)},
		count = 8,
		pointer_size = 4,
	},
	// clang -arch arm64_32 -Wl,-objc_stubs_small
	{
		words = {ADRP_X1, 0xb9400021, 0x14000000, 0, 0, 0, 0, 0},
		masks = {ADRP_MASK, OFFSET_MASK, 0xfc000000, 0, 0, 0, 0, 0},
		count = 3,
		pointer_size = 4,
	},
}

// mov rsi, qword [rip + selector]; jmp qword [rip + objc_msgSend]
@(private = "file")
X86_64_STUB_SIZE :: 13
@(private = "file")
X86_64_MOV_SIZE :: 7
@(private = "file")
STUB_MIN_SIZE :: 3 * size_of(u32)
@(private = "file")
STUB_MAX_SIZE :: STUB_MAX_WORDS * size_of(u32)

@(private = "file")
Selector_Stub :: struct {
	size:         u64,
	// The address of the pointer to the name of the selector
	pointer:      u64,
	pointer_size: u64,
}

@(private = "file")
matches_arm64_stub :: proc "contextless" (stub: ^Arm64_Stub, code: []u8) -> bool {
	if len(code) < stub.count * size_of(u32) {
		return false
	}
	for i in 0 ..< stub.count {
		if (read_u32_le(raw_data(code[i * size_of(u32):])) ~ stub.words[i]) & stub.masks[i] != 0 {
			return false
		}
	}
	return true
}

@(private = "file")
decode_stub :: proc "contextless" (code: []u8, addr: u64) -> (stub: Selector_Stub, ok: bool) {
	for &candidate in arm64_stubs {
		if !matches_arm64_stub(&candidate, code) {
			continue
		}
		PAGE :: 0x1000
		adrp := read_u32_le(raw_data(code))
		ldr := read_u32_le(raw_data(code[4:]))
		immediate := i64((adrp >> 5 & 0x7ffff) << 2 | adrp >> 29 & 3)
		// The immediate has 21 bits and a sign
		page := addr &~ (PAGE - 1) + u64(immediate << 43 >> 43) * PAGE
		return {
				size = u64(candidate.count) * size_of(u32),
				pointer = page + u64(ldr >> 10 & 0xfff) * candidate.pointer_size,
				pointer_size = candidate.pointer_size,
			},
			true
	}
	if len(code) >= X86_64_STUB_SIZE &&
	   code[0] == 0x48 &&
	   code[1] == 0x8b &&
	   code[2] == 0x35 &&
	   code[X86_64_MOV_SIZE] == 0xff &&
	   code[X86_64_MOV_SIZE + 1] == 0x25 {
		displacement := i32(read_u32_le(raw_data(code[3:])))
		return {size = X86_64_STUB_SIZE, pointer = addr + X86_64_MOV_SIZE + u64(i64(displacement)), pointer_size = 8}, true
	}
	return
}

@(private = "file")
has_flag_in_space :: proc "contextless" (core: ^Core, addr: u64, space: ^util.Space) -> bool {
	for node := first_node(flag.rz_flag_get_list(core.flags, addr)); node != nil; node = node.next {
		item := (^flag.Flag_Item)(node.val)
		if item.space != nil && item.space == space {
			return true
		}
	}
	return false
}

// Gives the stub and its function, if there is one, the name of the selector.
@(private = "file")
name_stub :: proc "contextless" (core: ^Core, addr: u64, stub: Selector_Stub) {
	pointer: [8]u8
	if !io.rz_io_read_at_mapped(core.io, stub.pointer, raw_data(&pointer), c.size_t(stub.pointer_size)) {
		return
	}
	// A pointer with 4 bytes leaves the others 0
	text := read_u64_le(raw_data(&pointer))
	selector: [256]u8
	length := io.rz_io_nread_at(core.io, text, raw_data(&selector), len(selector) - 1)
	if length <= 0 {
		return
	}
	selector[length] = 0
	name: [512]u8
	libc.snprintf(raw_data(&name), len(name), "stub.objc_msgSend$%s", cstring(raw_data(&selector)))
	item := flag.rz_flag_set_next(core.flags, cstring(raw_data(&name)), addr, u32(stub.size))
	if item == nil {
		return
	}
	libc.snprintf(raw_data(&name), len(name), "objc_msgSend$%s", cstring(raw_data(&selector)))
	flag.rz_flag_item_set_realname(core.flags, item, cstring(raw_data(&name)))
	if arch.rz_analysis_get_function_at(core.analysis, addr) != nil {
		rz_core_analysis_function_rename(core, addr, item.name)
	}
}

// The section consists of stubs of the known kinds, one after the other.
@(private = "file")
name_stubs :: proc "contextless" (core: ^Core, start, size: u64) {
	symbols := util.rz_spaces_get(&core.flags.spaces, "symbols")
	util.rz_spaces_push(&core.flags.spaces, "objc-stubs")
	util.rz_interrupt_break_push(core.intr, nil, nil)
	for offset: u64; offset + STUB_MIN_SIZE <= size && !util.rz_interrupt_is_breaked(core.intr); {
		addr := start + offset
		buffer: [STUB_MAX_SIZE]u8
		code := buffer[:min(STUB_MAX_SIZE, size - offset)]
		if !io.rz_io_read_at_mapped(core.io, addr, raw_data(code), len(code)) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read in __objc_stubs at 0x%llx\n", addr)
			break
		}
		stub, known := decode_stub(code, addr)
		if !known {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to match any known pattern against __objc_stubs contents. " +
				"If this is not a manually modified binary, please consider opening an " +
				"issue to let the rizin team know about this new format.\n",
			)
			break
		}
		// A binary which is not stripped has a symbol already
		if !has_flag_in_space(core, addr, symbols) {
			name_stub(core, addr, stub)
		}
		offset += stub.size
	}
	util.rz_interrupt_break_pop(core.intr)
	util.rz_spaces_pop(&core.flags.spaces)
}

// Names all selector stubs in the section __objc_stubs.
@(export)
rz_core_analysis_objc_stubs :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil) {
		return
	}
	sections := loaded_sections(core)
	if sections == nil {
		return
	}
	for element in util.pointers(sections) {
		section := (^binary.Bin_Section)(element)
		if name_has(section, "__objc_stubs") {
			name_stubs(core, section.vaddr, section.vsize)
			return
		}
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "__objc_stubs section not found for analysis\n")
}
