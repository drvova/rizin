// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The options for the arguments of commands, by the types in their descriptors.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(rodata, private = "file")
REGISTER_SIZES := [?]cstring{"8", "16", "32", "64", "128", "256"}

@(private)
complete_argument :: proc "contextless" (
	completion: Completion,
	descriptor: ^Command_Descriptor,
	index: c.size_t,
) {
	argument := rz_cmd_desc_get_arg(descriptor, index)
	if argument == nil {
		return
	}
	core := completion.core
	#partial switch argument.type {
	case .File:
		complete_file(completion)
	case .Folder:
		complete_folder(completion)
	case .Env:
		complete_environment(completion)
	case .Choices:
		complete_choices(completion, argument)
	case .Fcn:
		complete_function(completion)
	case .Fcn_Var:
		complete_function_variable(completion)
	case .Macro:
		complete_macro(completion)
	case .Rz_Num:
		complete_number(completion)
	case .Eval_Key:
		complete_evaluation_name(completion)
	case .Eval_Full:
		complete_evaluation(completion)
	case .Flag:
		complete_flag(completion)
	case .Enum_Type:
		propose_list(completion, types.rz_type_db_enum_names(type_database(core)))
	case .Struct_Type:
		propose_list(completion, types.rz_type_db_struct_names(type_database(core)))
	case .Union_Type:
		propose_list(completion, types.rz_type_db_union_names(type_database(core)))
	case .Alias_Type:
		propose_list(completion, types.rz_type_db_typedef_names(type_database(core)))
	case .Any_Type:
		propose_list(completion, types.rz_type_db_all(type_database(core)))
	case .Global_Var:
		complete_global_variable(completion)
	case .Reg_Filter:
		complete_register_filter(completion, descriptor)
	case .Reg_Type:
		propose_register_types(completion)
	case .Pf_Format_Name:
		complete_format_name(completion)
	case .Pf_Format_Path:
		complete_format_path(completion)
	case .Pf_Fdf_File:
		complete_format_file(completion)
	}
}

@(private)
type_database :: proc "contextless" (core: ^Core) -> ^types.Type_DB {
	return arch.rz_analysis_get_type_db(core.analysis)
}

// Proposes the strings of the list and releases it.
@(private = "file")
propose_list :: proc "contextless" (completion: Completion, names: ^util.List) {
	for item := first_item(names); item != nil; item = item.next {
		propose(completion, cstring(item.val))
	}
	util.rz_list_free(names)
}

@(private)
complete_file :: proc "contextless" (completion: Completion) {
	complete_path(completion, false)
}

@(private = "file")
complete_folder :: proc "contextless" (completion: Completion) {
	complete_path(completion, true)
}

// Names of directories are compared without case if only directories are proposed.
@(private = "file")
complete_path :: proc "contextless" (completion: Completion, only_directories: bool) {
	text := util.rz_str_ndup(([^]u8)(completion.text), int(completion.length))
	path := cstring(util.rz_path_normalize_expand(([^]u8)(text), completion.length))
	util.free(rawptr(text))
	defer util.free(rawptr(path))
	directory := cstring(util.rz_file_dirname(path))
	defer util.free(rawptr(directory))
	// The names "." and ".." are directories, not the start of the name of a hidden file.
	prefix := util.rz_file_basename(cstring(([^]u8)(path)[1 if is_dots(path) else 0:]))

	names := util.rz_sys_dir(directory)
	defer util.rz_list_free(names)
	for item := first_item(names); item != nil; item = item.next {
		name := cstring(item.val)
		if is_dots(name) {
			continue
		}
		matches := libc.strncmp(name, prefix, c.size_t(len(prefix))) == 0
		if only_directories {
			matches = bool(util.rz_str_startswith_icase(name, prefix))
		}
		if !matches {
			continue
		}
		option := cstring(util.rz_file_path_join(directory, name))
		is_directory := bool(util.rz_file_is_directory(option))
		if is_directory && !only_directories {
			completion.result.end_string = "/"
		}
		if is_directory || !only_directories {
			cons.rz_line_ns_completion_result_add(completion.result, option)
		}
		util.free(rawptr(option))
	}
}

@(private = "file")
is_dots :: proc "contextless" (path: cstring) -> bool {
	return path != nil && (path == "." || path == "..")
}

@(private = "file")
complete_environment :: proc "contextless" (completion: Completion) {
	completion.result.end_string = ""
	for variable := util.rz_sys_get_environ(); variable[0] != nil; variable = variable[1:] {
		equal_sign := find_byte(string(variable[0]), '=')
		length := equal_sign if equal_sign >= 0 else len(variable[0])
		name := util.rz_str_ndup(([^]u8)(variable[0]), length)
		propose(completion, name)
		util.free(rawptr(name))
	}
}

@(private = "file")
complete_choices :: proc "contextless" (completion: Completion, argument: ^Descriptor_Argument) {
	is_owned := argument.choices_cb != nil
	choices := argument.choices_cb(completion.core) if is_owned else argument.choices
	if choices == nil {
		return
	}
	for choice := choices; choice[0] != nil; choice = choice[1:] {
		propose(completion, choice[0])
		if is_owned {
			util.free(rawptr(choice[0]))
		}
	}
	if is_owned {
		util.free(choices)
	}
}

@(private = "file")
complete_macro :: proc "contextless" (completion: Completion) {
	propose_macro :: proc "c" (registry: ^Command_Registry, macro: ^Command_Macro, user: rawptr) -> c.bool {
		propose((^Completion)(user)^, macro.name)
		return true
	}
	completion := completion
	rz_cmd_macro_foreach(completion.core.rcmd, propose_macro, &completion)
}

@(private = "file")
complete_function_variable :: proc "contextless" (completion: Completion) {
	function := arch.rz_analysis_get_fcn_in(completion.core.analysis, completion.core.offset, 0)
	if function == nil {
		return
	}
	for i in 0 ..< int(function.vars.v.len) {
		variable := ([^]^arch.Analysis_Var)(function.vars.v.a)[i]
		propose(completion, variable.name)
	}
}

@(private = "file")
complete_global_variable :: proc "contextless" (completion: Completion) {
	variables := arch.rz_analysis_var_global_get_all(completion.core.analysis)
	for item := first_item(variables); item != nil; item = item.next {
		propose(completion, (^arch.Analysis_Var_Global)(item.val).name)
	}
	util.rz_list_free(variables)
}

// Proposes everything which selects registers for the commands ar and dr.
@(private = "file")
complete_register_filter :: proc "contextless" (completion: Completion, descriptor: ^Command_Descriptor) {
	core := completion.core
	is_analysis := descriptor.name != nil && ([^]u8)(descriptor.name)[0] == 'a'
	registers := arch.rz_analysis_get_reg(core.analysis) if is_analysis else core.dbg.reg
	if registers == nil {
		return
	}
	for size in REGISTER_SIZES {
		propose(completion, size)
	}
	propose_register_types(completion)
	propose(completion, "all")
	for role in 0 ..< c.int(regs.ROLE_COUNT) {
		if regs.rz_reg_get_by_role(registers, role) != nil {
			propose(completion, regs.rz_reg_get_role(role))
		}
	}
	propose_registers(completion, registers.all)
}

@(private = "file")
propose_register_types :: proc "contextless" (completion: Completion) {
	for type in 0 ..< c.int(regs.TYPE_COUNT) {
		propose(completion, regs.rz_reg_get_type(type))
	}
}

// Completes "name=value".
@(private)
complete_evaluation :: proc "contextless" (completion: Completion) {
	name_length := find_byte(completion_text(completion), '=')
	if name_length < 0 {
		completion.result.end_string = ""
		complete_evaluation_name(completion)
		return
	}
	configuration := completion.core.config
	name := util.rz_str_ndup(([^]u8)(completion.text), name_length)
	defer util.free(rawptr(name))
	options := config.rz_config_get_options(configuration, name)
	if options == nil {
		return
	}
	flags := config.rz_config_get_flags(configuration, name)
	value := skip_text(completion, c.size_t(name_length + 1))

	if util.rz_set_s_size(options) > 0 {
		iterator: util.Iterator
		if util.rz_set_s_as_iter(options, &iterator) {
			for option := next_string(&iterator); option != nil; option = next_string(&iterator) {
				propose(value, option)
			}
			util.rz_iterator_fini(&iterator)
		}
	} else if config.Type(flags & config.TYPE_MASK) == .Boolean {
		propose(value, "true")
		propose(value, "false")
	}
}

// Completes a variable of the core or of one of its plugins.
@(private = "file")
complete_evaluation_name :: proc "contextless" (completion: Completion) {
	propose_entry :: proc "c" (entry: ^config.Entry, user: rawptr) -> c.bool {
		propose((^Completion)(user)^, config.rz_config_entry_get_name(entry))
		return true
	}
	completion := completion
	config.rz_config_iterate_over(completion.core.config, propose_entry, &completion)

	iterator: util.Iterator
	if !util.ht_sp_as_iter(completion.core.plugin_configs, &iterator) {
		return
	}
	for {
		configuration := (^^config.Config)(util.rz_iterator_next(&iterator))
		if configuration == nil {
			break
		}
		config.rz_config_iterate_over(configuration^, propose_entry, &completion)
	}
	util.rz_iterator_fini(&iterator)
}
