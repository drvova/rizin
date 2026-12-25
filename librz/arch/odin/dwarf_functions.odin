// SPDX-FileCopyrightText: 2012-2020 houndthe <cgkajm@gmail.com>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The functions and variables which the entries of DWARF describe.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_var_global_get_byaddr_in :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Var_Global ---
	rz_analysis_var_global_get_byname :: proc(analysis: ^Analysis, name: cstring) -> ^Analysis_Var_Global ---
	// Takes ownership of the type.
	rz_analysis_var_global_create_with_sourceline :: proc(analysis: ^Analysis, name: cstring, type: ^types.Type, addr: u64, file: cstring, line, column: u32) -> c.bool ---
}

// The preferred name of a function or variable, borrowed from the others. The linkage
// name is more informative in languages like C++, but not in Rust and Ada.
@(private = "file")
dwarf_preferred_name :: proc "contextless" (im: ^Dwarf_Import, demangled, linkage, name: cstring) -> cstring {
	#partial switch im.unit.language {
	case .Rust, .Ada83, .Ada95, .Ada2005, .Ada2012:
		return name
	}
	return demangled if demangled != nil else linkage if linkage != nil else name
}

@(private = "file")
dwarf_log_location :: proc "contextless" (
	im: ^Dwarf_Import,
	expression: ^binary.Dwarf_Block,
	offset: u64,
	range: ^binary.Dwarf_Range,
) {
	options := binary.Dwarf_Dump_Options {
		loclist_indent = "",
		loclist_sep    = ",\t",
		expr_sep       = " ",
	}
	text := cstring(binary.rz_bin_dwarf_expression_to_string(&im.unit.hdr.encoding, expression, &options))
	if !util.str_is_empty(text) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"Location parse failed: 0x%llx (0x%llx, 0x%llx) [%s]\n",
			c.ulonglong(offset),
			c.ulonglong(range.begin),
			c.ulonglong(range.end),
			text,
		)
	}
	util.free(rawptr(text))
}

@(private = "file")
dwarf_new_location :: proc "contextless" (kind: binary.Dwarf_Location_Kind) -> ^binary.Dwarf_Location {
	location := (^binary.Dwarf_Location)(util.calloc(1, size_of(binary.Dwarf_Location)))
	if location != nil {
		location.kind = kind
	}
	return location
}

// Evaluates the expressions of a list, which it borrows.
@(private = "file")
dwarf_list_location :: proc "contextless" (
	im: ^Dwarf_Import,
	list: ^binary.Dwarf_Location_List,
	function: ^binary.Dwarf_Die,
) -> ^binary.Dwarf_Location {
	location := dwarf_new_location(.Loclist)
	if location == nil {
		return nil
	}
	location.loclist = list
	if list.has_location {
		return location
	}
	for pointer in util.pointers(&list.entries) {
		entry := (^binary.Dwarf_Location_List_Entry)(pointer)
		if entry.location != nil {
			continue
		}
		if binary.rz_bin_dwarf_block_empty(entry.expression) {
			entry.location = dwarf_new_location(.Empty)
			continue
		}
		entry.location = binary.rz_bin_dwarf_location_from_block(entry.expression, im.dw, im.unit, function)
		if entry.location == nil {
			dwarf_log_location(im, entry.expression, list.offset, &entry.range)
			entry.location = dwarf_new_location(.Decode_Error)
		}
	}
	list.has_location = true
	return location
}

// Returns an owned location or nil. The function is the one with the variable, or nil.
@(private = "file")
dwarf_parse_location :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	attribute: ^binary.Dwarf_Attribute,
	function: ^binary.Dwarf_Die,
) -> ^binary.Dwarf_Location {
	#partial switch attribute.value.kind {
	case .Block:
		return binary.rz_bin_dwarf_location_from_block(&attribute.value.block, im.dw, im.unit, function)
	case .Loclist_Ptr, .Reference, .UConstant, .Sec_Offset:
		// Old versions of DWARF have no own form for the offset of a list.
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Location parse failed 0x%llx <Unsupported form: %s>\n",
			c.ulonglong(die.offset),
			binary.rz_bin_dwarf_form(attribute.form),
		)
		return nil
	}

	if im.dw.loclists == nil {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, "loclists is NULL\n")
		return nil
	}
	offset := attribute.value.unsigned
	list := binary.rz_bin_dwarf_loclists_get(im.dw.loclists, binary.dwarf_addr(im.dw), im.unit, offset)
	if list == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Location parse failed 0x%llx <Cannot find loclist>\n",
			c.ulonglong(offset),
		)
		return nil
	}
	entries := util.pointers(&list.entries)
	switch len(entries) {
	case 0:
		location := dwarf_new_location(.Empty)
		if location != nil {
			location.encoding = im.unit.hdr.encoding
		}
		return location
	case 1:
		entry := (^binary.Dwarf_Location_List_Entry)(entries[0])
		return binary.rz_bin_dwarf_location_from_block(entry.expression, im.dw, im.unit, function)
	}
	return dwarf_list_location(im, list, function)
}

// Returns the owned type of an abstract origin, which has what its instances omit, or
// nil. It replaces the name if there is a type.
@(private = "file")
dwarf_abstract_origin :: proc "contextless" (im: ^Dwarf_Import, offset: u64, name: ^cstring) -> ^types.Type {
	die := dwarf_die_at(im, offset)
	if die == nil {
		return nil
	}
	size: u64
	own_name, linkage_name: cstring
	type: ^types.Type
	outer := dwarf_enter_unit(im, die)
	defer im.unit = outer
	for &attribute in debug_elements(&die.attrs, binary.Dwarf_Attribute) {
		#partial switch attribute.at {
		case .Name:
			debug_replace_string(&own_name, dwarf_text(im, &attribute))
		case .Linkage_Name, .MIPS_Linkage_Name:
			debug_replace_string(&linkage_name, dwarf_text(im, &attribute))
		case .Type:
			debug_replace_type(&type, dwarf_type_at(im, dwarf_reference(attribute), &size))
		}
	}
	if type != nil {
		if preferred := dwarf_preferred_name(im, nil, linkage_name, own_name); preferred != nil {
			debug_replace_string(name, util.rz_str_dup(preferred))
		}
	}
	util.free(rawptr(own_name))
	util.free(rawptr(linkage_name))
	return type
}

@(private = "file")
dwarf_free_variable :: proc "c" (element, _: rawptr) {
	variable := (^Analysis_Dwarf_Variable)(element)
	binary.rz_bin_dwarf_location_free(variable.location)
	util.free(rawptr(variable.name))
	util.free(rawptr(variable.link_name))
	types.rz_type_free(variable.type)
	variable^ = {}
}

// Parses a variable or parameter, which dwarf_free_variable() releases. The function is
// the one with the variable, or nil.
@(private = "file")
dwarf_parse_variable :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	kind: Analysis_Var_Kind,
	function: ^binary.Dwarf_Die,
) -> Analysis_Dwarf_Variable {
	variable := Analysis_Dwarf_Variable {
		offset   = die.offset,
		cu_index = u32(im.unit.index),
		kind     = kind,
	}
	has_location := false
	for &attribute in debug_elements(&die.attrs, binary.Dwarf_Attribute) {
		#partial switch attribute.at {
		case .Name:
			debug_replace_string(&variable.name, dwarf_text(im, &attribute))
		case .Linkage_Name, .MIPS_Linkage_Name:
			debug_replace_string(&variable.link_name, dwarf_text(im, &attribute))
		case .Type:
			if type := dwarf_type_at(im, dwarf_reference(attribute), nil); type != nil {
				debug_replace_type(&variable.type, type)
			}
		case .Abstract_Origin:
			if type := dwarf_abstract_origin(im, dwarf_reference(attribute), &variable.name); type != nil {
				debug_replace_type(&variable.type, type)
			}
		case .Location:
			binary.rz_bin_dwarf_location_free(variable.location)
			variable.location = dwarf_parse_location(im, die, &attribute, function)
			has_location = true
		}
	}
	if variable.location == nil {
		variable.location = dwarf_new_location(.Decode_Error if has_location else .Empty)
	}
	variable.prefer_name = dwarf_preferred_name(im, nil, variable.link_name, variable.name)
	if variable.prefer_name == nil {
		variable.name = dwarf_anonymous_name("var", die.offset)
		variable.prefer_name = variable.name
	}
	return variable
}

// Adds the parameters and variables of a function.
@(private = "file")
dwarf_parse_function_children :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	callable: ^types.Callable,
	function: ^Analysis_Dwarf_Function,
) {
	if die.has_children == .No {
		return
	}
	dies := dwarf_siblings(im, die) or_else nil
	index := die.index
	for child in dwarf_next_child(dies, die, &index) {
		if child.depth != die.depth + 1 {
			dwarf_parse_die(im, child)
			continue
		}
		kind: Analysis_Var_Kind
		#partial switch child.tag {
		case .Formal_Parameter:
			kind = .Formal_Parameter
		case .Variable:
			kind = .Variable
		case .Unspecified_Parameters:
			function.has_unspecified_parameters = true
			callable.flags += {.Has_Unspecified_Parameters}
			continue
		case:
			continue
		}
		variable := dwarf_parse_variable(im, child, kind, die)
		if variable.type == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"DWARF function %s variable %s failed\n",
				function.prefer_name,
				variable.prefer_name,
			)
			dwarf_free_variable(&variable, nil)
			continue
		}
		if kind == .Formal_Parameter {
			argument := types.rz_type_callable_arg_new(
				im.analysis.typedb,
				variable.prefer_name,
				types.rz_type_clone_shallow(variable.type),
			)
			types.rz_type_callable_arg_add(callable, argument)
		}
		util.rz_vector_push(&function.variables, &variable)
	}

	// The variables stay at their place from now on.
	for &variable in debug_elements(&function.variables, Analysis_Dwarf_Variable) {
		util.ht_up_insert(im.analysis.debug_info.variable_by_offset, variable.offset, &variable)
	}
}

dwarf_free_function :: proc "c" (pointer: rawptr) {
	function := (^Analysis_Dwarf_Function)(pointer)
	if function == nil {
		return
	}
	util.free(rawptr(function.name))
	util.free(rawptr(function.demangle_name))
	util.free(rawptr(function.link_name))
	util.rz_vector_fini(&function.variables)
	types.rz_type_free(function.ret_type)
	util.free(function)
}

// Adds what a function omits because its declaration has it.
@(private = "file")
dwarf_apply_declaration :: proc "contextless" (
	im: ^Dwarf_Import,
	declaration: ^binary.Dwarf_Die,
	function: ^Analysis_Dwarf_Function,
) {
	outer := dwarf_enter_unit(im, declaration)
	defer im.unit = outer
	for &attribute in debug_elements(&declaration.attrs, binary.Dwarf_Attribute) {
		#partial switch attribute.at {
		case .Name:
			if function.name == nil {
				function.name = dwarf_text(im, &attribute)
			}
		case .Linkage_Name, .MIPS_Linkage_Name:
			if function.link_name == nil {
				function.link_name = dwarf_text(im, &attribute)
			}
		case .Type:
			if function.ret_type == nil {
				function.ret_type = dwarf_type_at(im, dwarf_reference(attribute), nil)
			}
		}
	}
}

@(private = "file")
dwarf_parse_function_attributes :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	function: ^Analysis_Dwarf_Function,
) {
	address :: #force_inline proc "contextless" (im: ^Dwarf_Import, attribute: ^binary.Dwarf_Attribute) -> u64 {
		if !dwarf_is_scalar(attribute^) {
			return 0
		}
		return binary.dwarf_attribute_address(
			attribute,
			im.dw,
			im.unit.hdr.encoding.address_size,
			im.unit.addr_base,
		)
	}
	for &attribute in debug_elements(&die.attrs, binary.Dwarf_Attribute) {
		#partial switch attribute.at {
		case .Name:
			debug_replace_string(&function.name, dwarf_text(im, &attribute))
		case .Linkage_Name, .MIPS_Linkage_Name:
			debug_replace_string(&function.link_name, dwarf_text(im, &attribute))
		case .Low_Pc:
			function.low_pc = address(im, &attribute)
		case .High_Pc:
			function.high_pc = address(im, &attribute)
		case .Entry_Pc:
			function.entry_pc = address(im, &attribute)
		case .Specification:
			if declaration := dwarf_die_at(im, dwarf_reference(attribute)); declaration != nil {
				dwarf_apply_declaration(im, declaration, function)
			} else {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"DWARF cannot find specification DIE at 0x%llx f.offset=0x%llx\n",
					c.ulonglong(dwarf_reference(attribute)),
					c.ulonglong(die.offset),
				)
			}
		case .Type:
			debug_replace_type(&function.ret_type, dwarf_type_at(im, dwarf_reference(attribute), nil))
		case .Virtuality:
			function.is_method = true
			function.is_virtual = true
		case .Object_Pointer, .Vtable_Elem_Location:
			function.is_method = true
		case .Accessibility:
			function.is_method = true
			function.access = u8(dwarf_number(attribute))
		case .External:
			function.is_external = true
		case .Trampoline:
			function.is_trampoline = true
		}
	}
}

// Saves a function and its callable type. Returns false on failure, or if the function
// is already being parsed.
dwarf_parse_function :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> bool {
	debug_info := im.analysis.debug_info
	if util.ht_up_find(debug_info.function_by_offset, die.offset, nil) != nil {
		return true
	}
	if binary.rz_bin_dwarf_die_get_attr(die, .Declaration) != nil {
		return true
	}
	if dwarf_is_active(im.functions, die.offset) {
		return false
	}
	function := (^Analysis_Dwarf_Function)(util.calloc(1, size_of(Analysis_Dwarf_Function)))
	if function == nil {
		return false
	}
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "DWARF function parsing [0x%llx]\n", c.ulonglong(die.offset))
	}
	frame := Dwarf_Frame{die.offset, im.functions}
	im.functions = &frame
	function.offset = die.offset
	util.rz_vector_init(&function.variables, size_of(Analysis_Dwarf_Variable), dwarf_free_variable, nil)
	dwarf_parse_function_attributes(im, die, function)

	if function.link_name != nil {
		binb := &im.analysis.binb
		language := binary.rz_bin_dwarf_lang_for_demangle(im.unit.language)
		function.demangle_name = binb.demangle(binb.bin, language, function.link_name)
	}
	function.prefer_name = dwarf_preferred_name(im, function.demangle_name, function.link_name, function.name)
	if function.prefer_name == nil {
		function.name = dwarf_anonymous_name("fcn", die.offset)
		function.prefer_name = function.name
	}

	callable := types.rz_type_callable_new(function.prefer_name)
	if callable != nil {
		callable.ret = types.rz_type_clone_shallow(function.ret_type) if function.ret_type != nil else nil
		dwarf_parse_function_children(im, die, callable, function)
	}
	im.functions = frame.outer

	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"DWARF function saving %s 0x%llx [0x%llx]\n",
			function.prefer_name,
			c.ulonglong(function.low_pc),
			c.ulonglong(die.offset),
		)
	}
	if callable == nil || !util.ht_up_update(debug_info.callable_by_offset, die.offset, callable) {
		types.rz_type_callable_free(callable)
		dwarf_reject_function(die, function)
		return false
	}
	if !util.ht_up_update(debug_info.function_by_offset, die.offset, function) {
		dwarf_reject_function(die, function)
		return false
	}
	if function.low_pc > 0 {
		util.ht_up_update(debug_info.function_by_addr, function.low_pc, function)
	}
	return true
}

@(private = "file")
dwarf_reject_function :: #force_no_inline proc "contextless" (
	die: ^binary.Dwarf_Die,
	function: ^Analysis_Dwarf_Function,
) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Failed to parse function %s at 0x%llx\n",
		function.prefer_name,
		c.ulonglong(die.offset),
	)
	dwarf_free_function(function)
}

// Creates the global variable of a variable with a fixed address, unless there is one at
// the address or with the name. It takes the type of the variable.
dwarf_create_global :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	variable: ^Analysis_Dwarf_Variable,
) {
	number :: proc "contextless" (die: ^binary.Dwarf_Die, name: binary.Dwarf_Attribute_Name) -> u64 {
		attribute := binary.rz_bin_dwarf_die_get_attr(die, name)
		return dwarf_number(attribute^) if attribute != nil else max(u64)
	}
	analysis, location := im.analysis, variable.location
	if variable.type == nil || location == nil || location.kind != .Address {
		return
	}
	if rz_analysis_var_global_get_byaddr_in(analysis, location.address) != nil ||
	   rz_analysis_var_global_get_byname(analysis, variable.prefer_name) != nil {
		return
	}
	file: cstring
	file_index := number(die, .Decl_File)
	if line := binary.dwarf_line(im.dw); line != nil && file_index != 0 {
		units := util.pointers(line.units)
		if im.unit.index < u64(len(units)) && units[im.unit.index] != nil {
			file = binary.rz_bin_dwarf_file_path(im.dw, (^binary.Dwarf_Line_Unit)(units[im.unit.index]), file_index)
		}
	}
	rz_analysis_var_global_create_with_sourceline(
		analysis,
		variable.prefer_name,
		variable.type,
		location.address,
		file,
		u32(number(die, .Decl_Line)),
		u32(number(die, .Decl_Column)),
	)
	util.free(rawptr(file))
	variable.type = nil
}

dwarf_parse_global_variable :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) {
	variable := dwarf_parse_variable(im, die, .Variable, nil)
	dwarf_create_global(im, die, &variable)
	dwarf_free_variable(&variable, nil)
}
