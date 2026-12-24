// SPDX-FileCopyrightText: 2012-2020 houndthe <cgkajm@gmail.com>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Adds the names and variables of the functions in DWARF to the functions which the
// analysis found.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_is_cpu :: proc(analysis: ^Analysis, cpu: cstring) -> c.bool ---
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_function_rename :: proc(function: ^Analysis_Function, name: cstring) -> c.bool ---
	rz_analysis_function_add_var :: proc(function: ^Analysis_Function, variable: ^Analysis_Var) -> ^Analysis_Var ---
	rz_analysis_var_init :: proc(variable: ^Analysis_Var) ---
	rz_analysis_var_storage_init_composite :: proc(storage: ^Analysis_Var_Storage) ---
}

// Values of RzRegisterId in rz_reg.h.
@(private = "file")
REG_NAME_SP :: 1
@(private = "file")
REG_NAME_BP :: 3

@(private = "file")
Dwarf_Frame_Register :: enum {
	None,
	Stack_Pointer,
	Base_Pointer,
}

@(private = "file")
dwarf_frame_register :: proc "contextless" (analysis: ^Analysis, number: u16, name: cstring) -> Dwarf_Frame_Register {
	if rz_analysis_is_cpu(analysis, "x86") {
		if analysis.bits == 64 {
			switch number {
			case 6:
				return .Base_Pointer
			case 7:
				return .Stack_Pointer
			}
		} else {
			switch number {
			case 4:
				return .Stack_Pointer
			case 5:
				return .Base_Pointer
			}
		}
	} else if rz_analysis_is_cpu(analysis, "ppc") {
		if number == 1 {
			return .Stack_Pointer
		}
	} else if rz_analysis_is_cpu(analysis, "tricore") {
		if number == 30 {
			return .Stack_Pointer
		}
	}
	if sp := regs.rz_reg_get_name(analysis.reg, REG_NAME_SP); sp != nil && util.rz_str_cmp(sp, name, -1) == 0 {
		return .Stack_Pointer
	}
	if bp := regs.rz_reg_get_name(analysis.reg, REG_NAME_BP); bp != nil && util.rz_str_cmp(bp, name, -1) == 0 {
		return .Base_Pointer
	}
	return .None
}

@(private = "file")
dwarf_stack_storage :: #force_inline proc "contextless" (offset: Stack_Addr) -> (storage: Analysis_Var_Storage) {
	storage.type = .Stack
	storage.stack_off = offset
	return storage
}

// Returns the location with the biggest range of those which can become a storage, or
// nil.
@(private = "file")
dwarf_main_location :: proc "contextless" (list: ^binary.Dwarf_Location_List) -> (location: ^binary.Dwarf_Location) {
	if list == nil {
		return nil
	}
	biggest: u64
	for pointer in util.pointers(&list.entries) {
		entry := (^binary.Dwarf_Location_List_Entry)(pointer)
		size := entry.range.end - entry.range.begin
		if size <= biggest || entry.location == nil {
			continue
		}
		#partial switch entry.location.kind {
		case .Register_Offset, .Register, .Cfa_Offset, .Composite:
			biggest = size
			location = entry.location
		}
	}
	return location
}

// Returns false if there is no memory. What has no counterpart stays pending: values,
// and the addresses of pieces.
@(private = "file")
dwarf_convert_location :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	source: ^Analysis_Dwarf_Variable,
	location: ^binary.Dwarf_Location,
	variable: ^Analysis_Var,
	storage: ^Analysis_Var_Storage,
) -> bool {
	storage.type = .Eval_Pending
	variable.origin.dw_var = source
	#partial switch location.kind {
	case .Register:
		// Not every number has a name.
		if name := analysis.debug_info.dwarf_register_mapping(u32(location.register_number)); name != nil {
			storage.type = .Reg
			storage.reg = name
		}
	case .Register_Offset:
		name := analysis.debug_info.dwarf_register_mapping(u32(location.register_number))
		// Only if it is the location of the whole variable.
		if whole := source.location; whole.kind == .Register_Offset {
			switch dwarf_frame_register(analysis, u16(whole.register_number), name) {
			case .Stack_Pointer:
				variable.storage = dwarf_stack_storage(whole.offset)
			case .Base_Pointer:
				variable.storage = dwarf_stack_storage(whole.offset - function.bp_off)
			case .None:
			}
		}
	case .Composite:
		rz_analysis_var_storage_init_composite(storage)
		if storage.composite == nil {
			return false
		}
		for &part in debug_elements(location.composite, binary.Dwarf_Piece) {
			piece := Analysis_Var_Storage_Piece {
				offset_in_bits = u32(part.bit_offset),
				size_in_bits   = u32(part.size_in_bits),
				storage        = (^Analysis_Var_Storage)(util.calloc(1, size_of(Analysis_Var_Storage))),
			}
			if piece.storage == nil {
				util.rz_vector_free(storage.composite)
				storage.composite = nil
				return false
			}
			dwarf_convert_location(analysis, function, source, part.location, variable, piece.storage)
			util.rz_vector_push(storage.composite, &piece)
		}
	case .Cfa_Offset:
		// An educated guess, the CFA depends on the instruction.
		storage^ = dwarf_stack_storage(location.offset + Stack_Addr(analysis.bits / 8))
	case .Fb_Offset:
		storage^ = dwarf_stack_storage(location.offset)
	case .Loclist:
		if main := dwarf_main_location(location.loclist); main != nil {
			dwarf_convert_location(analysis, function, source, main, variable, storage)
		}
	}
	return true
}

// Adds a variable to a function. One at a fixed address becomes a global variable.
@(private = "file")
dwarf_add_variable :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	source: ^Analysis_Dwarf_Variable,
) {
	location := source.location
	if location == nil {
		return
	}
	if location.kind == .Address {
		dw := analysis.debug_info.dw
		im := Dwarf_Import {
			analysis = analysis,
			dw       = dw,
			unit     = &debug_elements(&dw.info.units, binary.Dwarf_Unit)[source.cu_index],
		}
		if die := dwarf_die_at(&im, source.offset); die != nil {
			dwarf_create_global(&im, die, source)
		}
		return
	}
	variable := (^Analysis_Var)(util.calloc(1, size_of(Analysis_Var)))
	if variable == nil {
		return
	}
	rz_analysis_var_init(variable)
	variable.origin.kind = .Dwarf
	if !dwarf_convert_location(analysis, function, source, location, variable, &variable.storage) {
		util.free(variable)
		return
	}
	variable.type =
		types.rz_type_clone_shallow(source.type) if source.type != nil else types.rz_type_new_default(analysis.typedb)
	variable.name = util.rz_str_dup(source.prefer_name if source.prefer_name != nil else "")
	variable.kind = source.kind
	variable.fcn = function
	rz_analysis_function_add_var(function, variable)
}

@(private = "file")
dwarf_integrate_function :: proc "c" (user: rawptr, _: u64, value: rawptr) -> c.bool {
	analysis, source := (^Analysis)(user), (^Analysis_Dwarf_Function)(value)
	function := rz_analysis_get_function_at(analysis, source.low_pc)
	if function == nil {
		return true
	}
	if source.prefer_name != nil && !util.rz_str_startswith(source.prefer_name, "anonymous") {
		name := util.rz_str_newf("dbg.%s", source.prefer_name)
		rz_analysis_function_rename(function, name)
		util.free(rawptr(name))
	}
	for &variable in debug_elements(&source.variables, Analysis_Dwarf_Variable) {
		dwarf_add_variable(analysis, function, &variable)
	}
	function.has_debuginfo = true
	function.is_variadic = source.has_unspecified_parameters
	if source.high_pc != 0 && function.meta._max < source.high_pc {
		function.meta._max = source.high_pc
	}
	return true
}

@(export)
rz_analysis_dwarf_integrate_functions :: proc "c" (analysis: ^Analysis, _: ^flag.Flag) {
	if !util.precondition(analysis != nil && analysis.debug_info != nil) {
		return
	}
	util.ht_up_foreach(analysis.debug_info.function_by_addr, dwarf_integrate_function, analysis)
}
