// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Adds, merges and removes functions, and analyzes the ones which a file names.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Whether the code can be ARM code, whose addresses have the lowest bit set for Thumb.
@(private)
has_thumb_code :: proc "contextless" (core: ^Core) -> bool {
	return(
		core.rasm != nil &&
		arch.rz_asm_get_bits(core.rasm) <= 32 &&
		bool(arch.rz_asm_is_arch(core.rasm, "arm")) \
	)
}

@(private)
is_function_symbol :: proc "contextless" (symbol: ^binary.Bin_Symbol) -> bool {
	if symbol == nil || symbol.type == nil || symbol.paddr == max(u64) {
		return false
	}
	switch symbol.type {
	case "FUNC", "HIOS", "LOOS", "METH", "STATIC":
		return true
	}
	return false
}

// Symbols which only look like functions, such as the imports of PE files.
@(private)
is_skipped_symbol :: proc "contextless" (symbol: ^binary.Bin_Symbol) -> bool {
	if symbol == nil || symbol.name == nil || symbol.bind == nil {
		return false
	}
	if has_prefix(symbol.name, "radr://") || symbol.name == "__mh_execute_header" {
		return true
	}
	return(
		symbol.bind == "NONE" &&
		bool(symbol.is_imported) &&
		symbol.libname != nil &&
		libc.strstr(symbol.libname, ".dll") != nil \
	)
}

// Tells the analysis where the helper of GCC for switches in Thumb-1 is.
@(private = "file")
find_thumb_switch_helper :: proc "contextless" (core: ^Core, object: ^binary.Bin_Object) {
	for item in util.pointers(object.symbols) {
		symbol := (^binary.Bin_Symbol)(item)
		if symbol.name == nil || symbol.name != "__gnu_thumb1_case_uqi" {
			continue
		}
		addr := u64(0)
		if is_function_symbol(symbol) {
			addr = binary.rz_bin_object_get_vaddr(object, symbol.paddr, symbol.vaddr)
		}
		arch.rz_analysis_set_gnu_thumb1_case_uqi_addr(core.analysis, addr)
		return
	}
}

@(private = "file")
analyze_named_address :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	paddr, vaddr: u64,
) {
	addr := binary.rz_bin_object_get_vaddr(object, paddr, vaddr)
	depth := arch.rz_analysis_get_options(core.analysis).depth
	rz_core_analysis_fcn(core, addr, max(u64), c.int(arch.Xref_Type.Null), depth - 1)
}

@(private = "file")
analyze_entry :: proc "contextless" (core: ^Core) {
	item := flag.rz_flag_get(core.flags, "entry0")
	if item == nil {
		rz_core_analysis_function_add(core, nil, core.offset, false)
		return
	}
	options := arch.rz_analysis_get_options(core.analysis)
	if core.io.va != 0 &&
	   !io.rz_io_is_valid_offset(core.io, item.offset, c.int(options.noncode == 0)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"entry0 (0x%08llx) is not mapped or not executable.\n",
			item.offset,
		)
		return
	}
	rz_core_analysis_fcn(
		core,
		item.offset,
		max(u64),
		c.int(arch.Xref_Type.Null),
		options.depth - 1,
	)
	rz_core_analysis_function_rename(core, item.offset, "entry0")
}

@(private = "file")
analyze_symbols :: proc "contextless" (core: ^Core, object: ^binary.Bin_Object) {
	if object == nil || object.symbols == nil {
		return
	}
	if has_thumb_code(core) {
		find_thumb_switch_helper(core, object)
	}
	for item in util.pointers(object.symbols) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		symbol := (^binary.Bin_Symbol)(item)
		if !is_skipped_symbol(symbol) && is_function_symbol(symbol) {
			analyze_named_address(core, object, symbol.paddr, symbol.vaddr)
		}
	}
}

@(private = "file")
analyze_entry_points :: proc "contextless" (core: ^Core, object: ^binary.Bin_Object) {
	if object == nil {
		return
	}
	for item in util.pointers(binary.rz_bin_object_get_entries(object)) {
		if entry := (^binary.Bin_Addr)(item); entry.paddr != max(u64) {
			analyze_named_address(core, object, entry.paddr, entry.vaddr)
		}
	}
}

@(private = "file")
recover_all_variables :: proc "contextless" (core: ^Core) {
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.tail; node != nil; node = node.prev {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		fcn := (^arch.Analysis_Function)(node.val)
		rz_core_recover_vars(core, fcn, true)
		if has_prefix(fcn.name, "sym.") || has_prefix(fcn.name, "main") {
			fcn.type = arch.FCN_TYPE_SYM
		}
	}
}

// Analyzes the functions at the entry points and symbols.
@(export)
rz_core_analysis_all :: proc "c" (core: ^Core) -> c.int {
	has_variables := config.rz_config_get_i(core.config, "analysis.vars") != 0
	analyze_entry(core)
	rz_core_task_yield(&core.tasks)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	object := binary.rz_bin_cur_object(core.bin)
	analyze_symbols(core, object)
	rz_core_task_yield(&core.tasks)
	if object != nil {
		main := binary.rz_bin_object_get_special_symbol(object, .Main)
		if main != nil && main.paddr != max(u64) {
			analyze_named_address(core, object, main.paddr, main.vaddr)
		}
	}
	rz_core_task_yield(&core.tasks)
	analyze_entry_points(core, object)
	rz_core_task_yield(&core.tasks)
	if has_variables {
		recover_all_variables(core)
	}
	rz_core_task_yield(&core.tasks)
	target := arch.rz_analysis_get_arch_target(core.analysis)
	rz_platform_profile_add_flag_every_io(target.profile, core.flags)
	rz_platform_index_add_flags_comments(core)
	return 1
}

// Removes the function at the address with its flag and metadata.
@(export)
rz_core_analysis_undefine :: proc "c" (core: ^Core, off: u64) {
	analysis := core.analysis
	if fcn := arch.rz_analysis_get_fcn_in(analysis, off, arch.FCN_TYPE_ANY); fcn != nil {
		if has_prefix(fcn.name, "fcn.") {
			flag.rz_flag_unset_name(core.flags, fcn.name)
		}
		arch.rz_meta_del(
			analysis,
			.Any,
			arch.rz_analysis_function_min_addr(fcn),
			arch.rz_analysis_function_linear_size(fcn),
		)
	}
	arch.rz_analysis_fcn_del_locs(analysis, off)
	arch.rz_analysis_fcn_del(analysis, off)
}

// Moves the blocks of the function at addr2 into the one at addr, which then starts at the lower
// of the addresses.
@(export)
rz_core_analysis_fcn_merge :: proc "c" (core: ^Core, addr, addr2: u64) {
	target := arch.rz_analysis_get_function_at(core.analysis, addr)
	source := arch.rz_analysis_get_function_at(core.analysis, addr2)
	if target == nil || source == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find function\n")
		return
	}
	if target == source {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot merge the same function\n",
		)
		return
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"core: merging 0x%08llx into 0x%08llx\n",
		addr,
		addr2,
	)
	for block in util.pointers(source.bbs) {
		arch.rz_analysis_function_add_block(target, (^arch.Analysis_Block)(block))
	}
	arch.rz_analysis_function_delete(source)
	arch.rz_analysis_function_relocate(target, min(addr, addr2))
}

@(export)
rz_core_analysis_flag_every_function :: proc "c" (core: ^Core) {
	util.rz_spaces_push(&core.flags.spaces, FLAG_SPACE_FUNCTIONS)
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		fcn := (^arch.Analysis_Function)(node.val)
		size := arch.rz_analysis_function_size_from_entry(fcn)
		flag.rz_flag_set(core.flags, fcn.name, fcn.addr, u32(size))
	}
	util.rz_spaces_pop(&core.flags.spaces)
}

@(private = "file")
is_followed_reference :: proc "contextless" (core: ^Core, xref: ^arch.Xref) -> bool {
	if xref.type != .Code && xref.type != .Call {
		return false
	}
	options := arch.rz_analysis_get_options(core.analysis)
	return bool(io.rz_io_is_valid_offset(core.io, xref.to, c.int(options.noncode == 0)))
}

@(private = "file")
analyze_called_function :: proc "contextless" (core: ^Core, addr, caller: u64) {
	depth := c.int(config.rz_config_get_i(core.config, "analysis.depth"))
	rz_core_analysis_fcn(core, addr, caller, c.int(arch.Xref_Type.Call), depth)
}

@(private = "file")
log_missing_function :: proc "contextless" (addr: u64) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"core: cannot find function at 0x%08llx\n",
		addr,
	)
}

// Analyzes a function which the one at addr calls, and what it calls. Returns false if there is
// no function at the address of the caller any more.
@(private = "file")
analyze_callee :: proc "contextless" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	addr, target: u64,
) -> bool {
	analysis := core.analysis
	analyze_called_function(core, target, fcn.addr)
	if callee := arch.rz_analysis_get_function_at(analysis, target); callee != nil {
		xrefs := arch.rz_analysis_function_get_xrefs_from(callee)
		for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
			if xref := xref_of(node); is_followed_reference(core, xref) {
				analyze_called_function(core, xref.to, callee.addr)
			}
		}
		util.rz_list_free(xrefs)
		return true
	}
	// The target is a part of the caller, which must be cut
	caller := arch.rz_analysis_get_fcn_in(analysis, fcn.addr, arch.FCN_TYPE_NULL)
	if caller != nil {
		arch.rz_analysis_function_resize(caller, c.int(addr - fcn.addr))
		analyze_called_function(core, target, fcn.addr)
		caller = arch.rz_analysis_get_function_at(analysis, fcn.addr)
	}
	if caller == nil {
		log_missing_function(fcn.addr)
		return false
	}
	return true
}

@(private = "file")
analyze_callees :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	fcn := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL)
	if fcn == nil {
		return true
	}
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	defer util.rz_list_free(xrefs)
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.to != max(u64) &&
		   is_followed_reference(core, xref) &&
		   !analyze_callee(core, fcn, addr, xref.to) {
			return false
		}
	}
	if arch.rz_analysis_get_options(core.analysis).vars {
		rz_core_recover_vars(core, fcn, true)
	}
	return true
}

// Analyzes the function at the address with its variables, and names it unless name is empty.
@(export)
rz_core_analysis_function_add :: proc "c" (
	core: ^Core,
	name: cstring,
	addr: u64,
	analyze_recursively: c.bool,
) -> c.bool {
	depth := c.int(config.rz_config_get_i(core.config, "analysis.depth"))
	rz_core_analysis_fcn(core, addr, max(u64), c.int(arch.Xref_Type.Null), depth)
	fcn := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL)
	if fcn != nil {
		rz_core_analysis_function_rename(core, addr, fcn.name)
		if arch.rz_analysis_get_options(core.analysis).vars {
			rz_core_recover_vars(core, fcn, true)
		}
		arch.rz_analysis_fcn_vars_add_types(core.analysis, fcn)
		if rz_core_analysis_is_golang_fcn(core, fcn) {
			rz_core_analysis_resolve_golang_fcn_strings(core, fcn)
		}
	} else {
		when LOG_DEBUG_MESSAGES {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Unable to analyze function at 0x%08llx\n",
				addr,
			)
		}
	}
	if analyze_recursively && !analyze_callees(core, addr) {
		return false
	}
	is_named: c.bool = true
	if !util.str_is_empty(name) {
		if arch.rz_analysis_get_function_at(core.analysis, addr) == nil {
			log_missing_function(addr)
			return false
		}
		is_named = rz_core_analysis_function_rename(core, addr, name)
	}
	rz_core_analysis_propagate_noreturn(core, addr)
	rz_core_analysis_flag_every_function(core)
	return is_named
}

// Makes the function at the seek end at the address, and analyzes it if there is none.
@(export)
rz_core_analysis_function_until :: proc "c" (core: ^Core, addr_end: u64) {
	if !util.precondition(core.offset <= addr_end) {
		return
	}
	settings := core.config
	from := config.rz_config_get_i(settings, "analysis.from")
	to := config.rz_config_get_i(settings, "analysis.to")
	limits := util.rz_str_dup(config.rz_config_get(settings, "analysis.limits"))
	config.rz_config_set_i(settings, "analysis.from", core.offset)
	config.rz_config_set_i(settings, "analysis.to", addr_end)
	config.rz_config_set(settings, "analysis.limits", "true")
	addr := core.offset
	size := c.int(addr_end - addr)
	if fcn := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL); fcn != nil {
		arch.rz_analysis_function_resize(fcn, size)
	}
	rz_core_analysis_fcn(core, addr, max(u64), c.int(arch.Xref_Type.Null), 1)
	if fcn := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL); fcn != nil {
		arch.rz_analysis_function_resize(fcn, size)
	}
	config.rz_config_set_i(settings, "analysis.from", from)
	config.rz_config_set_i(settings, "analysis.to", to)
	config.rz_config_set(settings, "analysis.limits", text_or_empty(limits))
	util.free(rawptr(limits))
}
