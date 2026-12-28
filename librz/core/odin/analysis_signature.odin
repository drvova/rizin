// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints, sets and edits the signatures of functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
add_argument_json :: proc "contextless" (
	pj: ^util.Pj,
	typedb: ^types.Type_DB,
	name: cstring,
	type: ^types.Type,
) {
	text := types.rz_type_as_string(typedb, type)
	util.pj_o(pj)
	util.pj_ks(pj, "name", name)
	util.pj_ks(pj, "type", text)
	util.pj_end(pj)
	util.free(rawptr(text))
}

// Of a function whose type is known by its name.
@(private = "file")
add_known_signature_json :: proc "contextless" (core: ^Core, pj: ^util.Pj, name, key: cstring) {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	util.pj_ks(pj, "name", key)
	if type := types.rz_type_func_ret(typedb, key); type != nil {
		if text := types.rz_type_as_string(typedb, type); text != nil {
			util.pj_ks(pj, "return", text)
			util.free(rawptr(text))
		}
	}
	count := types.rz_type_func_args_count(typedb, key)
	util.pj_k(pj, "args")
	util.pj_a(pj)
	if count != 0 {
		arguments := rz_core_get_func_args(core, name)
		for node := arguments.head if arguments != nil else nil; node != nil; node = node.next {
			argument := (^arch.Analysis_Func_Arg)(node.val)
			add_argument_json(pj, typedb, argument.name, argument.orig_c_type)
		}
		util.rz_list_free(arguments)
	}
	util.pj_end(pj)
	util.pj_ki(pj, "count", count)
}

// Of the variables which the analysis found.
@(private = "file")
add_found_signature_json :: proc "contextless" (
	core: ^Core,
	pj: ^util.Pj,
	name: cstring,
	fcn: ^arch.Analysis_Function,
) {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	cache: arch.Analysis_Fcn_Vars_Cache
	arch.rz_analysis_fcn_vars_cache_init(core.analysis, &cache, fcn)
	util.pj_ks(pj, "name", name if name != nil else "(null)")
	util.pj_k(pj, "args")
	util.pj_a(pj)
	for node := cache.sorted_vars.head if cache.sorted_vars != nil else nil;
	    node != nil;
	    node = node.next {
		variable := (^arch.Analysis_Var)(node.val)
		add_argument_json(pj, typedb, variable.name, variable.type)
	}
	util.pj_end(pj)
	util.pj_ki(pj, "count", c.int(list_length(cache.arg_vars)))
	arch.rz_analysis_fcn_vars_cache_fini(&cache)
}

@(private = "file")
signature_json :: proc "contextless" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	name: cstring,
) -> cstring {
	pj := util.pj_new()
	if pj == nil {
		return nil
	}
	defer util.pj_free(pj)
	util.pj_a(pj)
	util.pj_o(pj)
	key := arch.rz_analysis_function_name_resolve(core.analysis, name) if name != nil else nil
	if key != nil {
		add_known_signature_json(core, pj, name, key)
		util.free(rawptr(key))
	} else {
		add_found_signature_json(core, pj, name, fcn)
	}
	util.pj_end(pj)
	util.pj_end(pj)
	return util.rz_str_dup(cstring(util.pj_string(pj)))
}

// The signature of the function with the name, or of the one at the seek for nil. The caller owns
// the text.
rz_core_analysis_function_signature :: proc "contextless" (
	core: ^Core,
	mode: Output_Mode,
	fcn_name: cstring,
) -> cstring {
	analysis := core.analysis
	name := fcn_name
	fcn: ^arch.Analysis_Function
	if name != nil {
		fcn = arch.rz_analysis_get_function_byname(analysis, name)
	} else {
		fcn = arch.rz_analysis_get_fcn_in(analysis, core.offset, arch.FCN_TYPE_NULL)
		name = fcn.name if fcn != nil else nil
	}
	if fcn == nil {
		return nil
	}
	if mode == .Json {
		return signature_json(core, fcn, name)
	}
	return arch.rz_analysis_fcn_format_sig(analysis, fcn, name, nil, nil, nil, nil)
}

// The name between the return type and the parentheses. The caller owns it.
@(private = "file")
name_in_signature :: proc "contextless" (signature: cstring) -> cstring {
	text := util.str_slice(signature)
	for len(text) > 0 && text[0] == '(' {
		text = text[1:]
	}
	if len(text) == 0 {
		return nil
	}
	end := 0
	for end < len(text) && text[end] != '(' {
		end += 1
	}
	head := util.rz_str_ndup(raw_data(text), end)
	if head == nil {
		return nil
	}
	defer util.free(rawptr(head))
	util.rz_str_trim_tail(([^]u8)(head))
	last := util.rz_str_lchr(head, ' ')
	name := util.rz_str_trim_head_ro(last if last != nil else head)
	// The asterisks of a returned pointer belong to the type
	for ([^]u8)(name)[0] == '*' {
		name = util.rz_str_trim_head_ro(text_after(name, 1))
	}
	return util.rz_str_dup(name)
}

// Renames the function after the signature and sets its type.
@(export)
rz_core_analysis_function_set_signature :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	newsig: cstring,
) -> c.bool {
	signature := util.rz_str_newf("%s;", newsig)
	defer util.free(rawptr(signature))
	name := name_in_signature(signature)
	if name == nil {
		return false
	}
	defer util.free(rawptr(name))
	target := fcn
	if fcn.name != name {
		if !rz_core_analysis_function_rename(core, fcn.addr, name) {
			// The type with this name belongs to another function
			return false
		}
		target = arch.rz_analysis_get_fcn_in(core.analysis, fcn.addr, arch.FCN_TYPE_ANY)
	}
	return target != nil && arch.rz_analysis_function_set_type_str(core.analysis, target, signature)
}

// Lets the user change the signature in an editor.
rz_core_analysis_function_signature_editor :: proc "contextless" (core: ^Core, addr: u64) {
	fcn := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_ANY)
	if fcn == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot find function in 0x%08llx\n",
			addr,
		)
		return
	}
	old := arch.rz_analysis_function_get_signature(fcn)
	new := rz_core_editor(core, nil, old)
	if old != nil && new != nil {
		rz_core_analysis_function_set_signature(core, fcn, new)
	}
	util.free(rawptr(old))
	util.free(rawptr(new))
}
