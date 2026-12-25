// SPDX-FileCopyrightText: 2012-2020 houndthe <cgkajm@gmail.com>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The walk through the entries of DWARF, which collects types, functions and
// variables in Analysis_Debug_Info. dwarf_types.odin and dwarf_functions.odin parse
// the entries.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_get_cpu :: proc(analysis: ^Analysis) -> cstring ---
}

// Deepest nesting of types and entries which is followed, damaged files can have
// any depth.
DWARF_MAX_DEPTH :: 256

// An entry which is being parsed, as an element of a list in the stack frames.
Dwarf_Frame :: struct {
	offset: u64,
	outer:  ^Dwarf_Frame,
}

Dwarf_Import :: struct {
	analysis:  ^Analysis,
	dw:        ^binary.Dwarf,
	unit:      ^binary.Dwarf_Unit,
	// The functions which are being parsed, their types can refer to them.
	functions: ^Dwarf_Frame,
	depth:     int,
}

dwarf_is_active :: proc "contextless" (innermost: ^Dwarf_Frame, offset: u64) -> bool {
	for frame := innermost; frame != nil; frame = frame.outer {
		if frame.offset == offset {
			return true
		}
	}
	return false
}

// The elements of a vector which does not change while they are used.
debug_elements :: #force_inline proc "contextless" (vector: ^util.Vector, $T: typeid) -> []T {
	return ([^]T)(vector.a)[:vector.len]
}

// Replaces an owned string: the last of several attributes of the same kind counts.
debug_replace_string :: #force_inline proc "contextless" (text: ^cstring, replacement: cstring) {
	util.free(rawptr(text^))
	text^ = replacement
}

// Replaces an owned type.
debug_replace_type :: #force_inline proc "contextless" (type: ^^types.Type, replacement: ^types.Type) {
	types.rz_type_free(type^)
	type^ = replacement
}

// Returns an owned string or nil.
dwarf_text :: #force_inline proc "contextless" (im: ^Dwarf_Import, attribute: ^binary.Dwarf_Attribute) -> cstring {
	return cstring(binary.rz_bin_dwarf_attr_string_escaped(attribute, im.dw, im.unit.str_offsets_base))
}

// Returns an owned name which is unique for the offset.
dwarf_anonymous_name :: proc "contextless" (kind: cstring, offset: u64) -> cstring {
	return util.rz_str_newf("anonymous_%s_0x%llx", kind, c.ulonglong(offset))
}

dwarf_die_at :: #force_inline proc "contextless" (im: ^Dwarf_Import, offset: u64) -> ^binary.Dwarf_Die {
	return (^binary.Dwarf_Die)(util.ht_up_find(im.dw.info.die_by_offset, offset, nil))
}

@(private = "file")
dwarf_unit_of :: #force_inline proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> ^binary.Dwarf_Unit {
	return (^binary.Dwarf_Unit)(util.ht_up_find(im.dw.info.unit_by_offset, u64(die.unit_offset), nil))
}

// Makes the unit of an entry the current one, because a reference can lead to another unit,
// which has its own tables of strings and addresses. Returns the previous unit, which the
// caller sets again when it is done with the entry.
dwarf_enter_unit :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
) -> (
	outer: ^binary.Dwarf_Unit,
) {
	outer = im.unit
	if u64(die.unit_offset) != outer.offset {
		if unit := dwarf_unit_of(im, die); unit != nil {
			im.unit = unit
		}
	}
	return outer
}

// Returns the owned name of the entry or of its declaration, or nil.
dwarf_die_name :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> cstring {
	source := die
	name := binary.rz_bin_dwarf_die_get_attr(die, .Name)
	if name == nil {
		specification := binary.rz_bin_dwarf_die_get_attr(die, .Specification)
		if specification == nil {
			return nil
		}
		source = dwarf_die_at(im, dwarf_reference(specification^))
		if source == nil {
			return nil
		}
		name = binary.rz_bin_dwarf_die_get_attr(source, .Name)
		if name == nil {
			return nil
		}
	}
	outer := dwarf_enter_unit(im, source)
	defer im.unit = outer
	return dwarf_text(im, name)
}

// Returns the entries of the unit of an entry, or false if the unit is unknown.
dwarf_siblings :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> (dies: []binary.Dwarf_Die, ok: bool) {
	unit := dwarf_unit_of(im, die)
	if unit == nil {
		return nil, false
	}
	return debug_elements(&unit.dies, binary.Dwarf_Die), true
}

// Returns the next child of an entry, children of children included. The index is the
// one of the entry at first, then the one of the last child.
dwarf_next_child :: #force_inline proc "contextless" (
	dies: []binary.Dwarf_Die,
	die: ^binary.Dwarf_Die,
	index: ^c.size_t,
) -> (
	child: ^binary.Dwarf_Die,
	ok: bool,
) {
	for index^ += 1; index^ < len(dies); index^ += 1 {
		child = &dies[index^]
		if child.depth > die.depth {
			return child, true
		}
		if child.depth == die.depth {
			break
		}
	}
	return nil, false
}

// Entries which are nested too deeply stay unvisited, so that one of the outer entries
// parses them.
dwarf_parse_die :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) {
	visited := im.analysis.debug_info.visited
	if im.depth >= DWARF_MAX_DEPTH || util.rz_set_u_contains(visited, die.offset) {
		return
	}
	util.rz_set_u_add(visited, die.offset)
	im.depth += 1
	#partial switch die.tag {
	case .Structure_Type, .Union_Type, .Class_Type, .Enumeration_Type, .Typedef, .Unspecified_Type, .Base_Type:
		dwarf_parse_base_type(im, die)
	case .Entry_Point, .Subprogram:
		dwarf_parse_function(im, die)
	case .Variable:
		dwarf_parse_global_variable(im, die)
	}
	im.depth -= 1
}

// Returns the index of the entry behind an entry and its children, or the number of
// entries if the unit has no such entry.
@(private = "file")
dwarf_index_behind :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> c.size_t {
	if die.sibling <= die.offset {
		return die.index + 1
	}
	sibling := dwarf_die_at(im, die.sibling)
	if sibling == nil || u64(sibling.unit_offset) != im.unit.offset {
		return im.unit.dies.len
	}
	return sibling.index
}

@(export)
rz_analysis_dwarf_preprocess_info :: proc "c" (analysis: ^Analysis, dw: ^binary.Dwarf) {
	if !util.precondition(analysis != nil && dw != nil) {
		return
	}
	if dw.info == nil || analysis.cur == nil {
		return
	}
	analysis.debug_info.dwarf_register_mapping = dwarf_register_mapping(
		analysis.cur.name,
		analysis.bits,
		rz_analysis_get_cpu(analysis),
	)
	im := Dwarf_Import {
		analysis = analysis,
		dw       = dw,
	}
	for &unit in debug_elements(&dw.info.units, binary.Dwarf_Unit) {
		im.unit = &unit
		dies := debug_elements(&unit.dies, binary.Dwarf_Die)
		for index: c.size_t = 0; index < len(dies); {
			dwarf_parse_die(&im, &dies[index])
			index = dwarf_index_behind(&im, &dies[index])
		}
	}
}

@(private = "file")
dwarf_store_type :: proc "contextless" (typedb: ^types.Type_DB, type: ^types.Base_Type) {
	if types.rz_type_db_get_base_type(typedb, type.name) != type {
		types.rz_type_db_update_base_type(typedb, types.rz_base_type_clone(type))
	}
}

// Takes ownership of the name.
@(private = "file")
dwarf_store_renamed :: proc "contextless" (typedb: ^types.Type_DB, type: ^types.Base_Type, name: cstring) {
	copy := types.rz_base_type_clone(type)
	if copy == nil || name == nil {
		types.rz_type_base_type_free(copy)
		util.free(rawptr(name))
		return
	}
	debug_replace_string(&copy.name, name)
	types.rz_type_db_update_base_type(typedb, copy)
}

@(private = "file")
dwarf_store_types_of_name :: proc "c" (user: rawptr, name: cstring, value: rawptr) -> c.bool {
	typedb := (^types.Type_DB)(user)
	same_name := util.pointers((^util.Pointer_Vector)(value))
	switch len(same_name) {
	case 0:
		util.rz_log(#procedure, #file, #line, .Warn, nil, "BaseType %s has nothing\n", name)
	case 1:
		dwarf_store_type(typedb, (^types.Base_Type)(same_name[0]))
	case 2:
		a, b := (^types.Base_Type)(same_name[0]), (^types.Base_Type)(same_name[1])
		if a.kind != .Typedef {
			a, b = b, a
		}
		if a.kind == .Typedef {
			target := a.type
			if target == nil || target.kind != .Identifier {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Warn,
					nil,
					"BaseType: type of typedef [%s] is not RZ_TYPE_KIND_IDENTIFIER\n",
					name,
				)
				return true
			}
			// The typedef keeps the name. If the other type is its target, the
			// reference has to follow.
			if util.rz_str_cmp(target.identifier.name, name, -1) == 0 {
				debug_replace_string(&target.identifier.name, util.rz_str_newf("%s_0", name))
			}
		}
		dwarf_store_type(typedb, a)
		dwarf_store_renamed(typedb, b, util.rz_str_newf("%s_0", name))
	case:
		util.rz_log(#procedure, #file, #line, .Warn, nil, "BaseType: same name [%s] type count is more than 3\n", name)
	}
	return true
}

@(private = "file")
dwarf_store_callable :: proc "c" (user: rawptr, offset: u64, value: rawptr) -> c.bool {
	callable := (^types.Callable)(value)
	if !types.rz_type_func_update((^types.Type_DB)(user), types.rz_type_callable_clone(callable)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"DWARF callable [%s] saving failed with offset: [0x%llx]\n",
			callable.name,
			c.ulonglong(offset),
		)
	}
	return true
}

@(export)
rz_analysis_dwarf_process_info :: proc "c" (analysis: ^Analysis, dw: ^binary.Dwarf) {
	if !util.precondition(analysis != nil && dw != nil) {
		return
	}
	rz_analysis_dwarf_preprocess_info(analysis, dw)
	util.ht_sp_foreach(analysis.debug_info.base_types_by_name, dwarf_store_types_of_name, analysis.typedb)
	util.ht_up_foreach(analysis.debug_info.callable_by_offset, dwarf_store_callable, analysis.typedb)
}

@(export)
rz_analysis_debug_info_new :: proc "c" () -> ^Analysis_Debug_Info {
	Free :: proc "c" (_: rawptr)
	debug_info := (^Analysis_Debug_Info)(util.calloc(1, size_of(Analysis_Debug_Info)))
	if debug_info == nil {
		return nil
	}
	debug_info.function_by_offset = util.ht_up_new(nil, dwarf_free_function)
	debug_info.function_by_addr = util.ht_up_new(nil, nil)
	debug_info.variable_by_offset = util.ht_up_new(nil, nil)
	debug_info.type_by_offset = util.ht_up_new(nil, Free(types.rz_type_free))
	debug_info.callable_by_offset = util.ht_up_new(nil, Free(types.rz_type_callable_free))
	debug_info.base_type_by_offset = util.ht_up_new(nil, Free(types.rz_type_base_type_free))
	// The types belong to base_type_by_offset.
	debug_info.base_types_by_name = util.ht_sp_new(.Duplicate, nil, Free(util.rz_pvector_free))
	debug_info.visited = util.rz_set_u_new()
	return debug_info
}

@(export)
rz_analysis_debug_info_free :: proc "c" (debug_info: ^Analysis_Debug_Info) {
	if debug_info == nil {
		return
	}
	util.ht_up_free(debug_info.function_by_offset)
	util.ht_up_free(debug_info.function_by_addr)
	util.ht_up_free(debug_info.variable_by_offset)
	util.ht_up_free(debug_info.type_by_offset)
	util.ht_up_free(debug_info.callable_by_offset)
	util.ht_up_free(debug_info.base_type_by_offset)
	util.ht_sp_free(debug_info.base_types_by_name)
	binary.rz_bin_dwarf_free(debug_info.dw)
	util.rz_set_u_free(debug_info.visited)
	util.free(debug_info)
}
