// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Runs the analysis by abstract interpretation.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import inquiry "rz:inquiry/odin"
import util "rz:util/odin"

// Names a function like its method, its flag or by its address.
@(private = "file")
choose_function_name :: proc "c" (addr: u64, user: rawptr) -> cstring {
	core := (^Core)(user)
	if object := binary.rz_bin_cur_object(core.bin); object != nil {
		method := binary.rz_bin_object_find_method_by_vaddr(object, addr)
		if method != nil && method.classname != nil && method.name != nil {
			return util.rz_str_newf("method.%s.%s", method.classname, method.name)
		}
	}
	if item := rz_core_flag_get_by_spaces(core.flags, addr); item != nil && item.name != nil {
		return util.rz_str_dup(item.name)
	}
	return util.rz_str_newf("inq.0x%llx", addr)
}

// Adds the addresses which rz_core_analysis_all() analyzes.
@(private = "file")
collect_entry_points :: proc "contextless" (core: ^Core, addresses: ^util.Integer_Set) {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return
	}
	if object.symbols != nil {
		for item in util.pointers(object.symbols) {
			symbol := (^binary.Bin_Symbol)(item)
			if !is_skipped_symbol(symbol) && is_function_symbol(symbol) {
				add_entry_point(object, symbol.paddr, symbol.vaddr, addresses)
			}
		}
	}
	if main := binary.rz_bin_object_get_special_symbol(object, .Main); main != nil {
		add_entry_point(object, main.paddr, main.vaddr, addresses)
	}
	for item in util.pointers(binary.rz_bin_object_get_entries(object)) {
		entry := (^binary.Bin_Addr)(item)
		add_entry_point(object, entry.paddr, entry.vaddr, addresses)
	}
}

@(private = "file")
add_entry_point :: proc "contextless" (
	object: ^binary.Bin_Object,
	paddr, vaddr: u64,
	addresses: ^util.Integer_Set,
) {
	if paddr != max(u64) {
		util.rz_set_u_add(addresses, binary.rz_bin_object_get_vaddr(object, paddr, vaddr))
	}
}

@(private = "file")
trace_options :: proc "contextless" (core: ^Core) -> (options: inquiry.Trace_Options) {
	names := config.rz_config_get_set(core.config, "inquiry.trace")
	if names == nil {
		return
	}
	if util.rz_set_s_contains(names, "ilblock") {
		options += {.IL_Block}
	}
	if util.rz_set_s_contains(names, "evalblock") {
		options += {.Eval_Block}
	}
	if util.rz_set_s_contains(names, "bounds") {
		options += {.Bounds}
	}
	util.rz_set_s_free(names)
	return
}

@(private = "file")
run_inquiry :: proc "contextless" (core: ^Core, addresses: ^util.Integer_Set) -> c.bool {
	settings := inquiry.Driver_Config {
		interrupt             = core.intr,
		analysis              = (^inquiry.Analysis)(core.analysis),
		io                    = core.io,
		function_entry_points = addresses,
		dimensions            = {.Xrefs},
		trace_options         = trace_options(core),
		n_threads             = c.size_t(
			config.rz_config_get_integer(core.config, "inquiry.threads"),
		),
		choose_function_name  = choose_function_name,
		choose_function_user  = core,
	}
	if config.rz_config_get_bool(core.config, "inquiry.comment") {
		settings.dimensions += {.Comments}
	}
	is_done := inquiry.rz_absint_driver_run(&settings)
	if !is_done {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Analysis failed.\n")
	}
	return is_done
}

@(export)
rz_core_inquiry_analyze_at :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	addresses := util.rz_set_u_new()
	if addresses == nil {
		return false
	}
	defer util.rz_set_u_free(addresses)
	util.rz_set_u_add(addresses, addr)
	return run_inquiry(core, addresses)
}

// Analyzes the functions at all symbols and entry points.
@(export)
rz_core_inquiry_analyze_all :: proc "c" (core: ^Core) -> c.bool {
	addresses := util.rz_set_u_new()
	if addresses == nil {
		return false
	}
	defer util.rz_set_u_free(addresses)
	collect_entry_points(core, addresses)
	return run_inquiry(core, addresses)
}
