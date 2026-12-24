// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Recovers classes from the RTTI of the MSVC ABI. All locators and type
// descriptors are read first, because the locator of a base class, which leads
// to its own bases and its vtable, can belong to any vtable.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_class_create :: proc(analysis: ^Analysis, name: cstring) -> Analysis_Class_Err ---
	rz_analysis_class_exists :: proc(analysis: ^Analysis, name: cstring) -> c.bool ---
}

@(private = "file")
Base :: struct {
	type:   ^Type,
	// Offset in the derived class
	offset: u64,
}

// A Complete Object Locator and what it refers to.
@(private = "file")
Locator :: struct {
	addr:     u64,
	is_valid: bool,
	vtable:   ^Vtable_Info,
	type:     ^Type,
	// Owned
	bases:    []Base,
}

// A Type Descriptor.
@(private = "file")
Type :: struct {
	addr:       u64,
	is_valid:   bool,
	descriptor: Msvc_Type_Descriptor,
	// nil if no locator refers to the type
	locator:    ^Locator,
}

@(private = "file")
Recovery :: struct {
	vt:       ^Vtable_Context,
	// Of ^Locator, in the order in which they were found
	locators: util.Pointer_Vector,
	// Address => ^Locator
	by_addr:  ^util.HtUP,
	// Address => ^Type, which it owns
	types:    ^util.HtUP,
	// Address of a locator, or of a type without one => name of its class
	classes:  ^util.HtUP,
	// Of Frame
	frames:   util.Vector,
}

// A class whose bases still have to be recovered.
@(private = "file")
Frame :: struct {
	class_name:   cstring,
	bases:        []Base,
	// The class which this one is a base of, or nil
	derived_name: cstring,
	// Offset in the derived class
	offset:       u64,
}

@(private = "file")
locator_free :: proc "c" (pointer: rawptr) {
	locator := (^Locator)(pointer)
	util.free(raw_data(locator.bases))
	util.free(locator)
}

@(private = "file")
type_free :: proc "c" (pointer: rawptr) {
	type := (^Type)(pointer)
	msvc_type_descriptor_fini(&type.descriptor)
	util.free(type)
}

// Returns nil only without memory.
@(private = "file")
type_at :: proc "contextless" (recovery: ^Recovery, addr: u64) -> ^Type {
	if type := (^Type)(util.ht_up_find(recovery.types, addr, nil)); type != nil {
		return type
	}
	type := (^Type)(util.calloc(1, size_of(Type)))
	if type == nil {
		return nil
	}
	type.addr = addr
	type.descriptor, type.is_valid = msvc_read_type_descriptor(recovery.vt, addr)
	util.ht_up_insert(recovery.types, addr, type)
	return type
}

@(private = "file")
read_locator :: proc "contextless" (recovery: ^Recovery, locator: ^Locator) -> bool {
	vt := recovery.vt
	info := msvc_read_locator(vt, locator.addr) or_return
	locator.type = type_at(recovery, msvc_address(vt, locator.addr, &info, info.type_descriptor_addr))
	if locator.type == nil || !locator.type.is_valid {
		return false
	}
	locator.type.locator = locator

	hierarchy := msvc_read_class_hierarchy(vt, msvc_address(vt, locator.addr, &info, info.class_descriptor_addr)) or_return
	array, offset := msvc_base_array_addr(vt, locator.addr, &info, &hierarchy)
	buffer: [MSVC_BASE_CLASSES_MAX]Msvc_Base_Class
	classes := msvc_read_base_classes(vt, hierarchy.base_class_count, array, offset, &buffer) or_return
	if len(classes) == 0 {
		return true
	}
	bases := ([^]Base)(util.calloc(c.size_t(len(classes)), size_of(Base)))
	if bases == nil {
		return false
	}
	count := 0
	for class in classes {
		type := type_at(recovery, msvc_address(vt, locator.addr, &info, class.type_descriptor_addr))
		if type == locator.type {
			continue // the array includes the class itself
		}
		if type == nil || !type.is_valid {
			when BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "Type descriptor of base is invalid.\n")
			}
			continue
		}
		bases[count] = Base{type, u64(i64(class.mdisp))}
		count += 1
	}
	locator.bases = bases[:count]
	return true
}

@(private = "file")
add_locator :: proc "contextless" (recovery: ^Recovery, vtable: ^Vtable_Info) {
	addr, ok := vtable_read(recovery.vt, vtable.saddr - u64(recovery.vt.word_size))
	if !ok || util.ht_up_find(recovery.by_addr, addr, nil) != nil {
		return
	}
	locator := (^Locator)(util.calloc(1, size_of(Locator)))
	if locator == nil {
		return
	}
	locator.addr = addr
	locator.vtable = vtable
	util.rz_vector_push(&recovery.locators.v, &locator)
	util.ht_up_insert(recovery.by_addr, addr, locator)
	locator.is_valid = read_locator(recovery, locator)
}

// Takes the ownership of the name.
@(private = "file")
unique_name :: proc "contextless" (analysis: ^Analysis, original: cstring) -> cstring {
	if !rz_analysis_class_exists(analysis, original) {
		return original
	}
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "Class name '%s' was already taken!\n", original)
	}
	defer util.free(rawptr(original))
	for i: c.int = 1;; i += 1 {
		name := util.rz_str_newf("%s.%d", original, i)
		if name == nil || !rz_analysis_class_exists(analysis, name) {
			return name
		}
		util.free(rawptr(name))
	}
}

// Creates the class of the locator unless it exists, and returns its name or
// nil. Adds a frame if the class is new. Without a locator, nothing but the name
// in the type is known, and it is not changed if another class has it.
@(private = "file")
create_class :: proc "contextless" (
	recovery: ^Recovery,
	locator: ^Locator,
	type: ^Type,
	derived_name: cstring,
	offset: u64,
) -> (
	name: cstring,
	is_new: bool,
) {
	if !type.is_valid || locator != nil && !locator.is_valid {
		return
	}
	addr := locator.addr if locator != nil else type.addr
	if existing := cstring(util.ht_up_find(recovery.classes, addr, nil)); existing != nil {
		return existing, false
	}
	analysis := recovery.vt.analysis
	name = rz_analysis_rtti_msvc_demangle_class_name(recovery.vt, type.descriptor.name)
	if name == nil {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "Failed to demangle a class name: \"%s\"\n", type.descriptor.name)
		}
		name = util.rz_str_dup(type.descriptor.name)
	}
	if name != nil && locator != nil {
		name = unique_name(analysis, name)
	}
	if name == nil {
		return
	}
	rz_analysis_class_create(analysis, name)
	util.ht_up_insert(recovery.classes, addr, rawptr(name))
	frame := Frame {
		class_name   = name,
		derived_name = derived_name,
		offset       = offset,
	}
	if locator != nil {
		vtable := locator.vtable
		rtti_add_vtable(analysis, name, vtable.saddr, 0, rz_analysis_vtable_info_get_size(recovery.vt, vtable))
		rtti_add_vtable_methods(analysis, name, vtable)
		frame.bases = locator.bases
	}
	util.rz_vector_push(&recovery.frames, &frame)
	return name, true
}

// Recovers the class of the locator and all of its bases. A class is added to its
// derived class after it got its own bases. The depth of the inheritance comes
// from the file, so this does not use recursion.
@(private = "file")
recover_class :: proc "contextless" (recovery: ^Recovery, locator: ^Locator) {
	analysis := recovery.vt.analysis
	frames := &recovery.frames
	create_class(recovery, locator, locator.type, nil, 0)
	for frames.len != 0 {
		frame := &([^]Frame)(frames.a)[frames.len - 1]
		if len(frame.bases) == 0 {
			if frame.derived_name != nil {
				rtti_add_base(analysis, frame.derived_name, util.rz_str_dup(frame.class_name), frame.offset)
			}
			util.rz_vector_pop(frames, nil)
			continue
		}
		base := frame.bases[0]
		frame.bases = frame.bases[1:]
		// The frame is not valid anymore when another one is added.
		class_name := frame.class_name
		when BUILD_DEBUG {
			if base.type.locator == nil {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"Base td %s has no col. Falling back to recovery from td only.\n",
					base.type.descriptor.name,
				)
			}
		}
		name, is_new := create_class(recovery, base.type.locator, base.type, class_name, base.offset)
		if name == nil {
			when BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "Failed to convert !base td->col or td to a class\n")
			}
		} else if !is_new {
			rtti_add_base(analysis, class_name, util.rz_str_dup(name), base.offset)
		}
	}
}

@(export)
rz_analysis_rtti_msvc_recover_all :: proc "c" (vt: ^Vtable_Context, vtables: ^util.List) {
	recovery := Recovery {
		vt      = vt,
		by_addr = util.ht_up_new(nil, nil),
		types   = util.ht_up_new(nil, type_free),
		classes = util.ht_up_new(nil, util.rz_mem_free),
	}
	util.rz_pvector_init(&recovery.locators, locator_free)
	util.rz_vector_init(&recovery.frames, size_of(Frame), nil, nil)

	if recovery.by_addr != nil && recovery.types != nil && recovery.classes != nil {
		for node := vtables.head if vtables != nil else nil; node != nil; node = node.next {
			add_locator(&recovery, (^Vtable_Info)(node.val))
		}
		for pointer in util.pointers(&recovery.locators) {
			locator := (^Locator)(pointer)
			if locator.is_valid {
				recover_class(&recovery, locator)
			}
		}
	}

	util.rz_vector_fini(&recovery.frames)
	util.rz_pvector_fini(&recovery.locators)
	util.ht_up_free(recovery.by_addr)
	util.ht_up_free(recovery.types)
	util.ht_up_free(recovery.classes)
}
