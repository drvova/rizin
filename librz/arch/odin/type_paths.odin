// SPDX-FileCopyrightText: 2021-2023 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_var_global_get_byaddr_in :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Var_Global ---
}

@(private = "file")
MAX_DEPTH :: 8

@(private = "file")
path_tuple_free :: proc "c" (data: rawptr) {
	tuple := (^types.Type_Path_Tuple)(data)
	if tuple != nil {
		types.rz_type_path_free(tuple.path)
		types.rz_type_free(tuple.root)
		util.free(tuple)
	}
}

// Returns a list of ^types.Type_Path_Tuple which the caller frees, with the members
// of the global variable at addr which are there, or nil.
@(export)
rz_analysis_type_paths_by_address :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.List {
	if !util.precondition(analysis != nil) || addr == max(u64) {
		return nil
	}
	variable := rz_analysis_var_global_get_byaddr_in(analysis, addr)
	if variable == nil {
		return nil
	}
	offset := addr - variable.addr
	if i64(offset) < 0 {
		return nil
	}
	name := types.rz_type_identifier(variable.type)
	if name == nil {
		return nil
	}
	paths := types.rz_type_path_by_offset(analysis.typedb, variable.type, offset, MAX_DEPTH)
	if paths == nil {
		return nil
	}
	// Each path moves to a tuple or is freed, so that paths is empty at the end.
	tuples := util.rz_list_newf(path_tuple_free)
	for {
		path := (^types.Type_Path)(util.rz_list_pop_head(paths))
		if path == nil {
			break
		}
		full_path: cstring
		if path.path != nil {
			full_path = util.rz_str_newf("%s%s", name, path.path)
		}
		if full_path == nil {
			types.rz_type_path_free(path)
			continue
		}
		util.free(rawptr(path.path))
		path.path = full_path
		tuple := (^types.Type_Path_Tuple)(util.malloc(size_of(types.Type_Path_Tuple)))
		if tuple == nil {
			types.rz_type_path_free(path)
			continue
		}
		tuple^ = {path, types.rz_type_clone(variable.type)}
		util.rz_list_append(tuples, tuple)
	}
	util.rz_list_free(paths)
	return tuples
}
