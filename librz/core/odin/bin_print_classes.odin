// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists the classes of a binary with their methods and fields, and moves the
// flags of a class to another address.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

@(private = "file")
flags_to_json :: proc "contextless" (pj: ^util.Pj, flags: u64) {
	if flags != 0 {
		util.pj_ka(pj, "flags")
		bin_method_flags_to_json(pj, flags)
		util.pj_end(pj)
	}
}

@(private = "file")
has_name :: #force_inline proc "contextless" (class: ^binary.Bin_Class, name: cstring) -> bool {
	return class.name != nil && class.name == name
}

@(private = "file")
print_class_field :: proc "contextless" (
	core: ^Core,
	class: ^binary.Bin_Class,
	field: ^binary.Bin_Class_Field,
	index: c.int,
	state: ^Command_Output,
) {
	#partial switch state.mode {
	case .Quietest:
		cons.rz_cons_printf(core.cons, "%s\n", field.name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		if field.type != nil {
			util.pj_ks(pj, "type", field.type)
		}
		util.pj_ks(pj, "name", field.name)
		util.pj_ks(pj, "class", class.name)
		flags_to_json(pj, field.flags)
		util.pj_kn(pj, "addr", field.vaddr)
		util.pj_end(pj)
	case .Quiet, .Table:
		flags := rz_core_bin_method_flags_str(field.flags, .Standard)
		defer util.free(rawptr(flags))
		if state.mode == .Table {
			util.rz_table_add_rowf(
				state.d.t,
				"Xissss",
				field.vaddr,
				index,
				class.name,
				flags,
				field.name,
				field.type,
			)
		} else {
			cons.rz_cons_printf(
				core.cons,
				"0x%08llx field  %d %s %s %s\n",
				field.vaddr,
				index,
				class.name,
				flags,
				field.name,
			)
		}
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_bin_class_fields_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	name: cstring,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	classes := binary.rz_bin_object_get_classes(file.o)
	if classes == nil {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"Xissss",
		cstring("address"),
		cstring("index"),
		cstring("class"),
		cstring("flags"),
		cstring("name"),
		cstring("type"),
	)
	index: c.int
	for class in binary.elements(classes, binary.Bin_Class) {
		if name != nil && !has_name(class, name) {
			continue
		}
		for node := bin_first_node(class.fields); node != nil; node = node.next {
			print_class_field(core, class, (^binary.Bin_Class_Field)(node.val), index, state)
			index += 1
		}
	}
	return true
}

@(private = "file")
print_method :: proc "contextless" (
	core: ^Core,
	class: ^binary.Bin_Class,
	method: ^binary.Bin_Symbol,
	index: c.int,
	state: ^Command_Output,
) {
	name := method.dname if method.dname != nil else method.name
	#partial switch state.mode {
	case .Quietest:
		cons.rz_cons_printf(core.cons, "%s\n", name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", name)
		util.pj_ks(pj, "class", class.name)
		flags_to_json(pj, method.method_flags)
		util.pj_kn(pj, "addr", method.vaddr)
		util.pj_end(pj)
	case .Quiet, .Table:
		flags := rz_core_bin_method_flags_str(method.method_flags, .Standard)
		defer util.free(rawptr(flags))
		if state.mode == .Table {
			util.rz_table_add_rowf(state.d.t, "Xisss", method.vaddr, index, class.name, flags, name)
		} else {
			cons.rz_cons_printf(
				core.cons,
				"0x%08llx method %d %s %s %s\n",
				method.vaddr,
				index,
				class.name,
				flags,
				name,
			)
		}
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_bin_class_methods_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	name: cstring,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	classes := binary.rz_bin_object_get_classes(file.o)
	if classes == nil {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"Xisss",
		cstring("address"),
		cstring("index"),
		cstring("class"),
		cstring("flags"),
		cstring("name"),
	)
	index: c.int
	for class in binary.elements(classes, binary.Bin_Class) {
		if name != nil && !has_name(class, name) {
			continue
		}
		for node := bin_first_node(class.methods); node != nil; node = node.next {
			print_method(core, class, (^binary.Bin_Symbol)(node.val), index, state)
			index += 1
		}
	}
	return true
}

@(private = "file")
Address_Range :: struct {
	start, end: u64,
}

// The addresses of all methods, or the one of the class if they have none.
@(private = "file")
method_range :: proc "contextless" (class: ^binary.Bin_Class) -> Address_Range {
	range := Address_Range{max(u64), 0}
	for node := bin_first_node(class.methods); node != nil; node = node.next {
		method := (^binary.Bin_Symbol)(node.val)
		if method.vaddr != 0 {
			range.start = min(range.start, method.vaddr)
			range.end = max(range.end, method.vaddr + u64(method.size))
		}
	}
	return range if range.start != max(u64) else {class.addr, class.addr}
}

// Sets the flags of the methods as if the first one was at the address.
@(export)
rz_core_bin_class_apply_print :: proc "c" (core: ^Core, name: cstring, address: u64) -> Command_Status {
	if !util.precondition(core != nil && name != nil) {
		return .Error
	}
	object := binary.rz_bin_cur_object(core.bin)
	classes := binary.rz_bin_object_get_classes(object) if object != nil else nil
	if classes == nil {
		return .Error
	}
	found: ^binary.Bin_Class
	for class in binary.elements(classes, binary.Bin_Class) {
		if class != nil && has_name(class, name) {
			found = class
			break
		}
	}
	if found == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Class \"%s\" not found\n", name)
		return .Error
	}
	start := method_range(found).start
	util.rz_spaces_push(&core.flags.spaces, "classes")
	defer util.rz_spaces_pop(&core.flags.spaces)
	for node := bin_first_node(found.methods); node != nil; node = node.next {
		method := (^binary.Bin_Symbol)(node.val)
		flag_name := rz_core_bin_method_build_flag_name(found, method)
		if flag_name == nil {
			continue
		}
		defer util.free(rawptr(flag_name))
		flag.rz_flag_set(core.flags, flag_name, address + (method.vaddr - start), method.size)
	}
	return .Ok
}

@(private = "file")
class_to_json :: proc "contextless" (pj: ^util.Pj, class: ^binary.Bin_Class) {
	util.pj_o(pj)
	util.pj_ks(pj, "classname", class.name)
	util.pj_kn(pj, "addr", class.addr)
	if class.super != nil {
		util.pj_ks(pj, "visibility", text_or_empty(class.visibility_str))
		util.pj_ks(pj, "super", class.super)
	}
	util.pj_ka(pj, "methods")
	for node := bin_first_node(class.methods); node != nil; node = node.next {
		method := (^binary.Bin_Symbol)(node.val)
		util.pj_o(pj)
		util.pj_ks(pj, "name", method.name)
		flags_to_json(pj, method.method_flags)
		util.pj_kn(pj, "addr", method.vaddr)
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.pj_ka(pj, "fields")
	for node := bin_first_node(class.fields); node != nil; node = node.next {
		field := (^binary.Bin_Class_Field)(node.val)
		util.pj_o(pj)
		util.pj_ks(pj, "name", field.name)
		if field.type != nil {
			util.pj_ks(pj, "type", field.type)
		}
		flags_to_json(pj, field.flags)
		util.pj_kn(pj, "addr", field.vaddr)
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

@(export)
rz_core_bin_classes_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	classes := binary.rz_bin_object_get_classes(file.o)
	if classes == nil {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"XXXss",
		cstring("address"),
		cstring("min"),
		cstring("max"),
		cstring("name"),
		cstring("super"),
	)
	for class in binary.elements(classes, binary.Bin_Class) {
		#partial switch state.mode {
		case .Quiet:
			range := method_range(class)
			cons.rz_cons_printf(
				core.cons,
				"0x%08llx [0x%08llx - 0x%08llx] %s%s%s\n",
				class.addr,
				range.start,
				range.end,
				class.name,
				cstring(" " if class.super != nil else ""),
				text_or_empty(class.super),
			)
		case .Quietest:
			cons.rz_cons_printf(core.cons, "%s\n", class.name)
		case .Json:
			class_to_json(state.d.pj, class)
		case .Table:
			range := method_range(class)
			util.rz_table_add_rowf(
				state.d.t,
				"XXXss",
				class.addr,
				range.start,
				range.end,
				class.name,
				class.super,
			)
		case:
			util.warn_if_reached()
		}
	}
	return true
}
