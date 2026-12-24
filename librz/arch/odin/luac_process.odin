// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the functions, variables and lines of compiled Lua files to the analysis.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_create_function :: proc(analysis: ^Analysis, name: cstring, addr: u64, type: c.int) -> ^Analysis_Function ---
	rz_analysis_function_set_var :: proc(function: ^Analysis_Function, storage: ^Analysis_Var_Storage, type: ^types.Type, size: c.int, name: cstring) -> ^Analysis_Var ---
	rz_analysis_var_set_access :: proc(variable: ^Analysis_Var, register: cstring, access_addr: u64, access_type: c.int, addend: i64) ---
	rz_analysis_guessed_mem_access_width :: proc(analysis: ^Analysis) -> u32 ---
	rz_asm_get_bits :: proc(a: ^Asm) -> c.int ---
	rz_meta_set :: proc(analysis: ^Analysis, type: Analysis_Meta_Type, addr, size: u64, text: cstring) -> c.bool ---
	// In isa/luac/lua_arch.c.
	get_metamethod_name :: proc(minor: u8, index: u32) -> cstring ---
}

// The virtual addresses of the metamethods, which have 4 bytes each.
@(private = "file")
LUAC_METAMETHODS :: 0x15000
@(private = "file")
LUAC_METAMETHOD_COUNT :: 25

@(private = "file")
luac_integrate_function :: proc "c" (_: rawptr, _: u64, _: rawptr) -> c.bool {
	util.rz_log(#procedure, #file, #line, .Debug, nil, "---->luac_integrate_function\n")
	return true
}

@(export)
rz_analysis_luac_integrate_functions :: proc "c" (analysis: ^Analysis) {
	if !util.precondition(analysis != nil) {
		return
	}
	when BUILD_DEBUG {
		if analysis.debug_info != nil {
			util.ht_up_foreach(analysis.debug_info.function_by_addr, luac_integrate_function, analysis)
		}
	}
}

@(private = "file")
luac_compare_samples :: proc "c" (a, b, _: rawptr) -> c.int {
	first, second := (^binary.Bin_Source_Line_Sample)(a), (^binary.Bin_Source_Line_Sample)(b)
	if first.address != second.address {
		return -1 if first.address < second.address else 1
	}
	if first.line != second.line {
		return -1 if first.line < second.line else 1
	}
	return util.rz_str_cmp(first.file, second.file, -1)
}

@(private = "file")
luac_find_function :: proc "contextless" (analysis: ^Analysis, proto: ^binary.Lua_Proto) -> ^Analysis_Function {
	addr := binary.luac_proto_address(proto.index)
	if known := rz_analysis_get_function_at(analysis, addr); known != nil {
		return known
	}
	name := util.rz_str_newf("proto%d", proto.index)
	defer util.free(rawptr(name))
	function := rz_analysis_create_function(analysis, name, addr, FCN_TYPE_FCN)
	if function == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Cannot create function %s at 0x%08llx\n",
			name,
			c.ulonglong(addr),
		)
		return nil
	}
	if created := debug_add_block(function, addr, proto.code_size - proto.code_skipped); created != nil {
		created.jump = max(u64)
		created.fail = max(u64)
	}
	return function
}

// Adds a local variable. The number is its position among the variables of the function.
@(private = "file")
luac_add_variable :: proc "contextless" (
	core: ^Debug_Core,
	function: ^Analysis_Function,
	proto: ^binary.Lua_Proto,
	variable: ^binary.Lua_Local_Var_Entry,
	number: int,
) {
	analysis := core.analysis
	size := u64(variable.var_size)
	first := c.int(proto.num_params) + (1 if proto.is_vararg != 0 else 0)
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"[LuaLocalVarEntry] [%d] params: %d, pname: `proto%d` proto->is_vararg: %d, reg_offset: %d ---- %d === varname: `%s`, offset: 0x%llx, voffset: 0x%llx, start_pc: %d, end_pc: %d, varname_len: %d\n",
			c.int(number),
			c.int(proto.num_params),
			proto.index,
			c.int(proto.is_vararg),
			first - c.int(proto.num_params),
			proto.index,
			variable.varname,
			c.ulonglong(variable.offset),
			c.ulonglong(variable.voffset),
			variable.start_pc,
			variable.end_pc,
			variable.varname_len,
		)
	}
	rz_meta_set(analysis, .Data, variable.voffset, size, "LuaLocalVar")
	comment := util.rz_str_newf("Var start: %s", variable.varname)
	rz_meta_set(analysis, .Comment, variable.voffset, size, comment)
	util.free(rawptr(comment))

	name: [16]u8
	util.snprintf(raw_data(&name), len(name), "r%d", first + c.int(number))
	item := regs.rz_reg_get(analysis.reg, cstring(raw_data(&name)), c.int(regs.Register_Type.Any))
	if item == nil {
		// A function can have more variables than there are registers, because not all of
		// them live at the same time.
		return
	}
	type := types.rz_type_identifier_of_base_type_str(analysis.typedb, "int")
	storage := Analysis_Var_Storage {
		type = .Reg,
	}
	storage.reg = item.name
	added := rz_analysis_function_set_var(
		function,
		&storage,
		type,
		c.int(rz_analysis_guessed_mem_access_width(analysis)),
		variable.varname if variable.varname != nil else "unknown",
	)
	if added != nil {
		added.kind = .Formal_Parameter if number < int(proto.num_params) else .Variable
		start := i64(variable.start_pc) * i64(rz_asm_get_bits(core.rasm) / 8)
		addr := binary.luac_proto_address(proto.index) + u64(start)
		rz_analysis_var_set_access(added, item.name, addr, VAR_ACCESS_TYPE_WRITE, 0)
	}
	types.rz_type_free(type)
}

// The samples borrow the names of the files from the object.
@(private = "file")
luac_apply_lines :: proc "contextless" (object: ^binary.Bin_Object, source: ^util.Pointer_Vector) -> bool {
	samples := util.pointers(source)
	lines := debug_new_lines(len(samples))
	if lines == nil {
		return false
	}
	for pointer, index in samples {
		sample := (^binary.Bin_Source_Line_Sample)(pointer)
		lines.samples[index] = {
			address = sample.address,
			line    = sample.line,
			file    = sample.file,
		}
	}
	object.lines = lines
	return true
}

@(export)
rz_core_bin_apply_luac_debug :: proc "c" (core: ^Debug_Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	if util.rz_str_cmp(config.rz_config_get(core.config, "asm.arch"), "luac", -1) != 0 {
		return false
	}
	object := file.o
	if !util.precondition(object != nil && object.info != nil && object.info.rclass != nil) {
		return false
	}
	if util.rz_str_cmp(object.info.rclass, "luac", -1) != 0 {
		return false
	}
	if !util.precondition(object.bin_obj != nil) {
		return false
	}
	info := (^binary.Luac_Bin_Info)(object.bin_obj)
	analysis := core.analysis

	types.rz_type_db_format_set(analysis.typedb, "LuaConstant", "bX type value")
	types.rz_type_db_format_set(analysis.typedb, "LuaUpvalue", "bbbz instack idx kind nam")
	types.rz_type_db_format_set(analysis.typedb, "LuaLocalVar", "ziIIq name len start end off")

	for index in u32(0) ..< LUAC_METAMETHOD_COUNT {
		name := get_metamethod_name(info.header.minor, index)
		if !util.precondition(name != nil) {
			return false
		}
		addr := u64(LUAC_METAMETHODS + 4 * index)
		rz_meta_set(analysis, .Comment, addr, 1, "Lua Metamethod Entry")
		rz_analysis_create_function(analysis, name, addr, FCN_TYPE_IMP)
	}

	protos := util.pointers(info.protos_vec)
	for pointer in protos {
		proto := (^binary.Lua_Proto)(pointer)
		for element in util.pointers(proto.const_entries) {
			entry := (^binary.Lua_Const_Entry)(element)
			when BUILD_DEBUG {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"[LuaConstEntry] proto: %d, offset: 0x%llx === tag: %d, offset: 0x%llx, prev_offset: 0x%llx, string_start: 0x%llx, current_entry->voffset: 0x%llx, `%s` (%d)\n",
					proto.index,
					c.ulonglong(proto.offset),
					c.int(entry.tag),
					c.ulonglong(entry.offset),
					c.ulonglong(entry.prev_offset),
					c.ulonglong(entry.string_start),
					c.ulonglong(entry.voffset),
					cstring(entry.data),
					entry.data_len,
				)
			}
			rz_meta_set(analysis, .Data, entry.voffset, u64(i64(entry.data_len + 2)), "LuaConstant")
		}
	}
	for pointer in protos {
		proto := (^binary.Lua_Proto)(pointer)
		function := luac_find_function(analysis, proto)
		if function == nil {
			continue
		}
		for element, number in util.pointers(proto.local_var_info_entries) {
			luac_add_variable(core, function, proto, (^binary.Lua_Local_Var_Entry)(element), number)
		}
	}
	for pointer in protos {
		proto := (^binary.Lua_Proto)(pointer)
		for element in util.pointers(proto.upvalue_entries) {
			upvalue := (^binary.Lua_Upvalue_Entry)(element)
			when BUILD_DEBUG {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"[LuaUpvalueEntry] proto: %d, offset: 0x%llx === idx: `%d`, upvalue->poffset: 0x%llx, voffset: 0x%llx, instack: %d, kind: %d, upvalue_name: `%s`, offset: 0x%llx, upvalue_len: %d\n",
					proto.index,
					c.ulonglong(proto.offset),
					c.int(upvalue.idx),
					c.ulonglong(upvalue.offset),
					c.ulonglong(upvalue.voffset),
					c.int(upvalue.instack),
					c.int(upvalue.kind),
					upvalue.upvalue_name,
					c.ulonglong(upvalue.name_offset),
					upvalue.name_len,
				)
			}
			// The size of a pointer.
			rz_meta_set(analysis, .Data, upvalue.voffset, size_of(rawptr), "LuaUpvalue")
			name := upvalue.upvalue_name if upvalue.upvalue_name != nil else "unk"
			flag.rz_flag_set(core.flags, name, upvalue.name_offset, 2)
		}
	}
	when BUILD_DEBUG {
		for pointer in protos {
			proto := (^binary.Lua_Proto)(pointer)
			for element in util.pointers(proto.dbg_upvalue_entries) {
				upvalue := (^binary.Lua_Dbg_Upvalue_Entry)(element)
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"[LuaUpvalueEntry] proto: %d, offset: 0x%llx === dbg_upvalue_name: `%s`, offset: 0x%llx, upvalue_len: %d\n",
					proto.index,
					c.ulonglong(proto.offset),
					upvalue.upvalue_name,
					c.ulonglong(upvalue.offset),
					upvalue.name_len,
				)
			}
		}
	}

	util.rz_pvector_sort(info.line_nums_vec, luac_compare_samples, nil)
	return object.lines != nil || c.bool(luac_apply_lines(object, info.line_nums_vec))
}
