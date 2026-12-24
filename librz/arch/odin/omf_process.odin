// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the types, functions, lines and sections of OMF files to the analysis.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_create_function :: proc(analysis: ^Analysis, name: cstring, addr: u64, type: c.int) -> ^Analysis_Function ---
	// Returns an owned reference, or nil if there is a block at the address.
	rz_analysis_create_block :: proc(analysis: ^Analysis, addr, size: u64) -> ^Analysis_Block ---
	rz_analysis_get_block_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Block ---
	rz_analysis_block_unref :: proc(block: ^Analysis_Block) ---
	rz_analysis_function_add_block :: proc(function: ^Analysis_Function, block: ^Analysis_Block) ---
	rz_meta_set :: proc(analysis: ^Analysis, type: Analysis_Meta_Type, addr, size: u64, text: cstring) -> c.bool ---
}

@(private = "file")
OMF166_STACK_POINTER :: 0xfc00
@(private = "file")
OMF166_MODEL_TINY :: 1

// The type of a section with instructions in OMF166, and with constants in OMF51.
@(private = "file")
OMF166_SECTION_CODE :: 2
@(private = "file")
OMF51_SECTION_CONST :: 5

// The indices of the predefined classes with constants, see c166_class_t.
@(private = "file")
OMF166_CLASS_FCONST :: 2
@(private = "file")
OMF166_CLASS_HCONST :: 3
@(private = "file")
OMF166_CLASS_XCONST :: 4
@(private = "file")
OMF166_CLASS_NCONST :: 17

@(private = "file")
omf_text :: #force_inline proc "contextless" (name: ^binary.Omf_Name) -> cstring {
	return cstring(raw_data(name))
}

@(private = "file")
omf_find_type :: #force_inline proc "contextless" (object: ^binary.Omf166_Object, index: u16) -> ^binary.Omf_Type {
	return (^binary.Omf_Type)(util.ht_up_find(object.types, u64(index), nil))
}

// Returns the members of a struct or the parameters of a function.
@(private = "file")
omf_components :: proc "contextless" (
	object: ^binary.Omf166_Object,
	index: u16,
) -> (
	components: []binary.Omf_Component,
	ok: bool,
) {
	type := omf_find_type(object, index)
	if type == nil || type.descr_type != .Component_List {
		return nil, false
	}
	list := &type.descriptor.components
	return list.comp[:list.count], true
}

// A type with a name which does not have to be in the database (yet).
@(private = "file")
omf_identifier :: proc "contextless" (kind: types.Identifier_Kind, name: cstring) -> ^types.Type {
	type := (^types.Type)(util.calloc(1, size_of(types.Type)))
	if type == nil {
		return nil
	}
	type.kind = .Identifier
	type.identifier.kind = kind
	type.identifier.name = util.rz_str_dup(name)
	return type
}

// Returns the owned type of an index. The order in which the types are imported does not
// depend on their references, so a type can refer to one which is not in the database
// yet. The parser of the file has cut cycles.
@(private = "file")
omf_type_of_index :: proc "contextless" (object: ^binary.Omf166_Object, index: u16) -> ^types.Type {
	typedb := object.typedb
	type := omf_find_type(object, index)
	if type == nil {
		return omf_identifier(.Unspecified, "unknown_t")
	}
	#partial switch type.descr_type {
	case .Array:
		array := &type.descriptor.array
		element := omf_type_of_index(object, array.type_index)
		if element == nil {
			return nil
		}
		length := array.length if array.length != max(u32) else 0
		result := types.rz_type_array_of_type(typedb, element, c.size_t(length))
		if result == nil {
			types.rz_type_free(element)
		}
		return result
	case .Pointer:
		target := omf_type_of_index(object, type.descriptor.pointer.type_index)
		if target == nil {
			return nil
		}
		result := types.rz_type_pointer_of_type(typedb, target, true)
		if result == nil {
			types.rz_type_free(target)
		}
		return result
	}
	if type.label != nil {
		if known := types.rz_type_identifier_of_base_type_str(typedb, type.label); known != nil {
			return known
		}
	}
	#partial switch type.descr_type {
	case .Final:
		return omf_identifier(.Unspecified, type.label)
	case .Struct:
		aggregate := &type.descriptor.aggregate
		return omf_identifier(.Struct if aggregate.is_struct else .Union, omf_text(&aggregate.tag))
	}
	return omf_identifier(.Unspecified, "unknown_t")
}

@(private = "file")
omf_import_final_type :: proc "contextless" (object: ^binary.Omf166_Object, type: ^binary.Omf_Type) {
	if known := types.rz_type_identifier_of_base_type_str(object.typedb, type.label); known != nil {
		types.rz_type_free(known)
		return
	}
	base := types.rz_type_base_type_new(.Atomic)
	if base == nil {
		return
	}
	base.name = util.rz_str_dup(type.label)
	base.size = u64(type.descriptor.final.size)
	if !types.rz_type_db_save_base_type(object.typedb, base) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Not found: `%s`\n", type.label)
	}
}

@(private = "file")
omf_import_aggregate :: proc "contextless" (object: ^binary.Omf166_Object, type: ^binary.Omf_Type) {
	aggregate := &type.descriptor.aggregate
	components, has_components := omf_components(object, aggregate.member_types)
	if !has_components {
		return
	}
	base := types.rz_type_base_type_new(.Struct if aggregate.is_struct else .Union)
	if base == nil {
		return
	}
	base.name = util.rz_str_dup(omf_text(&aggregate.tag))
	base.size = u64(aggregate.size)
	for &component in components {
		member := types.Member {
			type   = omf_type_of_index(object, component.type_index),
			offset = c.size_t(component.offset),
		}
		if member.type != nil {
			member.name = util.rz_str_dup(omf_text(&component.name))
			util.rz_vector_push(&base.members, &member)
		}
	}
	types.rz_type_db_save_base_type(object.typedb, base)
}

// Imports a function type as the type "some". The descriptors have no names, so only the
// first one is imported. The database owns the callable, because the types can be used
// longer than the file.
@(private = "file")
omf_import_function :: proc "contextless" (object: ^binary.Omf166_Object, type: ^binary.Omf_Type) {
	typedb := object.typedb
	if types.rz_type_db_get_base_type(typedb, "some") != nil {
		return
	}
	callable := types.rz_type_callable_new("function")
	if callable == nil {
		return
	}
	callable.ret = omf_type_of_index(object, type.descriptor.function.return_type)
	// Functions without parameters have the type void instead of a list.
	components := omf_components(object, type.descriptor.function.parameter_types) or_else nil
	for &component in components {
		if parameter := omf_type_of_index(object, component.type_index); parameter != nil {
			argument := types.rz_type_callable_arg_new(typedb, omf_text(&component.name), parameter)
			types.rz_type_callable_arg_add(callable, argument)
		}
	}
	if !types.rz_type_func_save(typedb, callable) {
		types.rz_type_callable_free(callable)
		return
	}
	base := types.rz_type_base_type_new(.Typedef)
	if base != nil {
		base.name = util.rz_str_dup("some")
		base.type = types.rz_type_callable(callable)
		types.rz_type_db_save_base_type(typedb, base)
	}
}

@(private = "file")
omf_import_type :: proc "c" (user: rawptr, _: u64, value: rawptr) -> c.bool {
	object, type := (^binary.Omf166_Object)(user), (^binary.Omf_Type)(value)
	#partial switch type.descr_type {
	case .Final:
		omf_import_final_type(object, type)
	case .Struct:
		omf_import_aggregate(object, type)
	case .Function:
		omf_import_function(object, type)
	}
	return true
}

// Gives a function its first block, which it shares with another one if there is a block
// at the address. The jumps of a new block can be set, it is nil otherwise.
debug_add_block :: proc "contextless" (function: ^Analysis_Function, addr, size: u64) -> (created: ^Analysis_Block) {
	analysis := function.analysis
	created = rz_analysis_create_block(analysis, addr, size)
	if created != nil {
		// The function holds another reference.
		rz_analysis_function_add_block(function, created)
		rz_analysis_block_unref(created)
	} else if shared := rz_analysis_get_block_at(analysis, addr); shared != nil {
		rz_analysis_function_add_block(function, shared)
	}
	return created
}

// Creates the functions of the blocks which describe a procedure. The other blocks can
// be nested in them and only describe the lifetime of symbols.
@(private = "file")
omf_create_functions :: proc "contextless" (analysis: ^Analysis, blocks: ^util.Pointer_Vector) {
	for pointer in util.pointers(blocks) {
		block := (^binary.Omf_Block)(pointer)
		if !block.is_procedure {
			continue
		}
		addr := u64(block.frame_number) << 16 | u64(block.offset)
		if rz_analysis_get_function_at(analysis, addr) != nil {
			continue
		}
		name := omf_text(&block.name)
		function := rz_analysis_create_function(analysis, name, addr, FCN_TYPE_FCN)
		if function == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Can`t create function %s on 0x%08llx\n",
				name,
				c.ulonglong(addr),
			)
			continue
		}
		if created := debug_add_block(function, addr, u64(block.length)); created != nil {
			created.fail = max(u64)
		}
	}
}

@(private = "file")
omf_mark_constants :: #force_inline proc "contextless" (analysis: ^Analysis, addr: u64, length: u32) {
	rz_meta_set(analysis, .Data, addr, u64(length), "CONST")
}

@(private = "file")
omf_set_register :: proc "contextless" (analysis: ^Analysis, name: cstring, value: u16) {
	item := regs.rz_reg_get(analysis.reg, name, c.int(regs.Register_Type.Gpr))
	regs.rz_reg_set_value(analysis.reg, item, u64(value))
}

@(private = "file")
omf166_process :: proc "contextless" (analysis: ^Analysis, object: ^binary.Omf166_Object) -> bool {
	omf_set_register(analysis, "SP", OMF166_STACK_POINTER)
	is_segmented := object.modinfo & 1 != 0
	when BUILD_DEBUG {
		model := binary.c166_get_memory_model(object.modinfo)
		util.rz_log(#procedure, #file, #line, .Debug, nil, "OMF166 Memory Model: %s\n", model)
		util.free(rawptr(model))
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"Segmentation Disable/Enable Control: %s\n",
			cstring("Segmentation enabled") if is_segmented else cstring("Segmentation disabled"),
		)
	}
	if binary.c166_memory_model_type(object.modinfo) == OMF166_MODEL_TINY && !is_segmented {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Wrong memory model type, segmentation cannot be enabled, if mm is TINY\n",
		)
		return false
	}
	// The bit SGTDIS, all others are 0 after a reset.
	omf_set_register(analysis, "CPUCON1", 0 if is_segmented else 1 << 3)

	for pointer in util.pointers(object.sections) {
		section := (^binary.Omf_Section)(pointer)
		is_constant := section.type != OMF166_SECTION_CODE
		switch section.class_index {
		case OMF166_CLASS_FCONST, OMF166_CLASS_HCONST, OMF166_CLASS_XCONST, OMF166_CLASS_NCONST:
			is_constant = true
		}
		if is_constant {
			omf_mark_constants(
				analysis,
				binary.omf_segment_address(section.segment_number, section.offset),
				section.length,
			)
		}
	}
	object.typedb = analysis.typedb
	util.ht_up_foreach(object.types, omf_import_type, object)
	omf_create_functions(analysis, object.blocks)
	return true
}

@(private = "file")
omf51_process :: proc "contextless" (analysis: ^Analysis, object: ^binary.Omf51_Object) {
	for pointer in util.pointers(object.sections) {
		section := (^binary.Omf_Section)(pointer)
		if section.type == OMF51_SECTION_CONST {
			omf_mark_constants(analysis, u64(section.offset), section.length)
		}
	}
	object.typedb = analysis.typedb
	omf_create_functions(analysis, object.blocks)
}

@(private = "file")
omf96_process :: proc "contextless" (analysis: ^Analysis, object: ^binary.Omf96_Object) {
	names := util.pointers(object.names)
	for pointer in util.pointers(object.segments) {
		segment := (^binary.Omf96_Segment)(pointer)
		class: ^binary.Omf_Logical_Name
		if int(segment.class_name_idx) < len(names) {
			class = (^binary.Omf_Logical_Name)(names[segment.class_name_idx])
		}
		if class == nil {
			util.warn_if_reached()
		} else if string(omf_text(&class.name)) == "DWARF" {
			rz_meta_set(analysis, .Data, segment.vaddr, u64(segment.length), "DATA")
		}
	}
}

// Gives the lines an array of samples, which the caller fills. Returns nil without one.
debug_new_lines :: proc "contextless" (count: c.size_t) -> ^binary.Bin_Source_Line_Info {
	lines := (^binary.Bin_Source_Line_Info)(util.calloc(1, size_of(binary.Bin_Source_Line_Info)))
	if lines == nil {
		return nil
	}
	lines.samples = ([^]binary.Bin_Source_Line_Sample)(util.calloc(count, size_of(binary.Bin_Source_Line_Sample)))
	if lines.samples == nil || !util.rz_str_constpool_init(&lines.filename_pool) {
		util.free(lines.samples)
		util.free(lines)
		return nil
	}
	lines.samples_count = count
	return lines
}

@(private = "file")
omf_apply_lines :: proc "contextless" (object: ^binary.Bin_Object, source: ^util.Pointer_Vector) {
	if object.lines != nil {
		return
	}
	records := util.pointers(source)
	lines := debug_new_lines(len(records))
	if lines == nil {
		return
	}
	for pointer, index in records {
		record := (^binary.Omf_Line)(pointer)
		lines.samples[index] = {
			address = record.address,
			line    = u32(record.line_number),
			// The plugin of rz_bin frees it.
			file    = util.rz_str_dup(omf_text(&record.filename)),
		}
	}
	object.lines = lines
}

@(private = "file")
Omf_Dialect :: enum {
	Omf166,
	Omf51,
	Omf96,
}

@(export)
rz_core_bin_apply_omf_debug :: proc "c" (core: ^Debug_Core, file: ^binary.Bin_File) -> c.bool {
	if core == nil || file == nil {
		return false
	}
	arch := config.rz_config_get(core.config, "asm.arch")
	if util.strstr(arch, "c166") == nil && util.strstr(arch, "8051") == nil && util.strstr(arch, "x86") == nil {
		return false
	}
	if file.o == nil || file.o.info == nil {
		return false
	}
	dialect: Omf_Dialect
	switch string(file.o.info.rclass) {
	case "OMF166":
		dialect = .Omf166
	case "OMF51":
		dialect = .Omf51
	case "OMF96":
		dialect = .Omf96
	case:
		return false
	}

	analysis := core.analysis
	types.rz_type_db_purge(analysis.typedb)
	types_dir := cstring(util.rz_path_system(core.sys_path, RZ_SDB + "/types"))
	if types_dir == nil {
		return false
	}
	types.rz_type_db_reload(analysis.typedb, types_dir)
	util.free(rawptr(types_dir))

	base := (^binary.Omf_Object)(file.o.bin_obj)
	switch dialect {
	case .Omf166:
		object := (^binary.Omf166_Object)(base.target_obj)
		base.bits = base.get_bits(object)
		object.bits = base.get_bits(object)
		omf_apply_lines(file.o, object.lines)
		return c.bool(omf166_process(analysis, object))
	case .Omf51:
		object := (^binary.Omf51_Object)(base.target_obj)
		omf_apply_lines(file.o, object.lines)
		omf51_process(analysis, object)
	case .Omf96:
		object := (^binary.Omf96_Object)(base.target_obj)
		object.bits = base.bits
		omf_apply_lines(file.o, object.lines)
		is_real_mode := object.bits == 16 && util.rz_str_cmp(arch, "x86", -1) == 0
		config.rz_config_set_b(core.config, "asm.segoff", c.bool(is_real_mode))
		config.rz_config_set_i(core.config, "asm.seggrn", 4)
		omf96_process(analysis, object)
	}
	return true
}
