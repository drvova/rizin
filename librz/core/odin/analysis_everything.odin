// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The steps of the commands aa, aaa and aaaa.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cmd_search.c
	rz_core_search_preludes :: proc(core: ^Core, logs: c.bool) -> c.int ---
}

@(private = "file")
Analysis_Run :: struct {
	core:            ^Core,
	is_experimental: bool,
	// The backend to restore, or nil
	debugger:        cstring,
	is_apple:        bool,
	supports_esil:   bool,
	// Functions were searched by their preludes
	has_preludes:    bool,
}

@(private = "file")
is_interrupted :: proc "contextless" (core: ^Core) -> bool {
	return bool(util.rz_interrupt_is_breaked(core.intr))
}

@(private = "file")
run_step :: proc "contextless" (core: ^Core, name: cstring, step: proc "contextless" (_: ^Core)) {
	rz_core_notify_begin(core, "%s", name)
	step(core)
	rz_core_notify_done(core, "%s", name)
	rz_core_task_yield(&core.tasks)
}

@(private = "file")
is_apple_file :: proc "contextless" (core: ^Core) -> bool {
	architecture := config.rz_config_get(core.config, "asm.arch")
	if libc.strstr(architecture, "ppc") == nil &&
	   libc.strstr(architecture, "arm") == nil &&
	   libc.strstr(architecture, "x86") == nil {
		return false
	}
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil ||
	   !util.precondition(object.plugin != nil && object.plugin.name != nil) {
		return false
	}
	return libc.strstr(object.plugin.name, "mach") != nil
}

// Changes the setting to the sections with code if it has its default. Data in executable
// segments looks like calls and preludes. Only for instructions of one size, which decode the
// same from any section start.
@(private = "file")
limit_to_code :: proc "contextless" (core: ^Core, key, default: cstring) -> bool {
	size := arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)
	setting := config.rz_config_get(core.config, key)
	if size < 1 ||
	   size != arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size) ||
	   setting == nil ||
	   setting != default {
		return false
	}
	code := rz_core_get_boundaries_code_only(core, {0, max(u64)})
	has_code := list_length(code) > 0
	util.rz_list_free(code)
	if has_code {
		config.rz_config_set(core.config, key, "code")
	}
	return has_code
}

@(private = "file")
find_calls :: proc "contextless" (core: ^Core) {
	is_limited := limit_to_code(core, "analysis.in", "io.maps.x")
	rz_core_analysis_calls(core, false)
	if is_limited {
		config.rz_config_set(core.config, "analysis.in", "io.maps.x")
	}
}

@(private = "file")
find_references :: proc "contextless" (core: ^Core) {
	is_limited := limit_to_code(core, "analysis.in", "io.maps.x")
	rz_core_analysis_refs(core, 0)
	if is_limited {
		config.rz_config_set(core.config, "analysis.in", "io.maps.x")
	}
}

@(private = "file")
find_preludes :: proc "contextless" (core: ^Core) {
	is_limited := limit_to_code(core, "search.in", "io.maps")
	rz_core_search_preludes(core, false)
	if is_limited {
		config.rz_config_set(core.config, "search.in", "io.maps")
	}
}

@(private = "file")
recover_register_arguments :: proc "contextless" (core: ^Core) {
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		if is_interrupted(core) {
			break
		}
		fcn := (^arch.Analysis_Function)(node.val)
		known := arch.rz_analysis_var_list(fcn, .Reg)
		if list_is_empty(known) {
			rz_core_recover_vars(core, fcn, true)
		}
		util.rz_list_free(known)
	}
}

@(private = "file")
recover_go_names :: proc "contextless" (core: ^Core) {
	rz_core_notify_done(core, "Find function and symbol names from golang binaries")
	if rz_core_analysis_recover_golang_functions(core) {
		rz_core_analysis_resolve_golang_strings(core)
	}
	rz_core_task_yield(&core.tasks)
}

// Names which other steps use.
@(private = "file")
recover_names :: proc "contextless" (run: ^Analysis_Run) -> bool {
	core := run.core
	if has_prefix(config.rz_config_get(core.config, "bin.lang"), "go") {
		recover_go_names(core)
		if is_interrupted(core) {
			return false
		}
	}
	if run.is_apple {
		run_step(
			core,
			"Recover all Objective-C selector stub names",
			proc "contextless" (core: ^Core) {rz_core_analysis_objc_stubs(core)},
		)
		if is_interrupted(core) {
			return false
		}
	}
	return true
}

@(private = "file")
use_esil_backend :: proc "contextless" (run: ^Analysis_Run) {
	core := run.core
	rz_core_task_yield(&core.tasks)
	if !config.rz_config_get_b(core.config, "cfg.debug") &&
	   run.debugger != nil &&
	   run.debugger != "esil" {
		config.rz_config_set(core.config, "dbg.backend", "esil")
		rz_core_task_yield(&core.tasks)
	}
}

// Finds functions by calls and preludes, and the references of all instructions.
@(private = "file")
find_functions :: proc "contextless" (run: ^Analysis_Run) -> bool {
	core := run.core
	seek := core.offset
	calls := config.rz_config_get_i(core.config, "analysis.calls")
	config.rz_config_set_i(core.config, "analysis.calls", 1)
	rz_core_seek(core, util.rz_num_math_ut64(core.num, "$S"), true)
	if is_interrupted(core) {
		return false
	}
	rz_core_notify_begin(core, "%s", cstring("Analyze function calls"))
	find_calls(core)
	rz_core_seek(core, seek, true)
	rz_core_notify_done(core, "%s", cstring("Analyze function calls"))
	rz_core_task_yield(&core.tasks)
	if is_interrupted(core) {
		return false
	}
	if !has_prefix(config.rz_config_get(core.config, "asm.arch"), "x86") {
		run.has_preludes = true
		run_step(core, "find and analyze function preludes", find_preludes)
		if is_interrupted(core) {
			return false
		}
	}
	run_step(core, "Analyze len bytes of instructions for references", find_references)
	if is_interrupted(core) {
		return false
	}
	if run.is_apple {
		run_step(core, "Check for objc references", proc "contextless" (core: ^Core) {
			rz_core_analysis_objc_refs(core, true)
		})
	}
	rz_core_task_yield(&core.tasks)
	config.rz_config_set_i(core.config, "analysis.calls", calls)
	rz_core_task_yield(&core.tasks)
	return !is_interrupted(core)
}

// Finds references which the code computes.
@(private = "file")
emulate_functions :: proc "contextless" (run: ^Analysis_Run) -> bool {
	core := run.core
	if arch.rz_asm_is_arch(core.rasm, "x86") || arch.rz_asm_is_arch(core.rasm, "hexagon") {
		return true
	}
	rz_core_analysis_value_pointers(core, .Standard)
	rz_core_task_yield(&core.tasks)
	has_cache := config.rz_config_get_b(core.config, "io.pcache")
	config.rz_config_set_b(core.config, "io.pcache", false)
	step: proc "contextless" (_: ^Core) = proc "contextless" (_: ^Core) {}
	if run.supports_esil {
		step = proc "contextless" (core: ^Core) {
			rz_core_analysis_esil_references_all_functions(core)
		}
	}
	run_step(core, "Emulate functions to find computed references", step)
	config.rz_config_set_b(core.config, "io.pcache", has_cache)
	return !is_interrupted(core)
}

@(private = "file")
apply_signatures_quietly :: proc "contextless" (core: ^Core) {
	count: c.int
	rz_core_notify_begin(core, "Applying signatures from sigdb")
	// It is no error of the analysis if there are none for the file
	apply_signature_db(core, &count, nil, .Info)
	rz_core_notify_done(core, "Applied %d FLIRT signatures via sigdb", count)
	rz_core_task_yield(&core.tasks)
}

// Finds names, variables, their types and which functions return.
@(private = "file")
describe_functions :: proc "contextless" (run: ^Analysis_Run) {
	core := run.core
	if config.rz_config_get_i(core.config, "analysis.autoname") != 0 {
		run_step(
			core,
			"Speculatively constructing a function name for fcn.* and sym.func.* functions (aan)",
			proc "contextless" (core: ^Core) {rz_core_analysis_autoname_all_fcns(core)},
		)
	}
	if arch.rz_analysis_get_options(core.analysis).vars {
		run_step(core, "Analyze local variables and arguments", recover_register_arguments)
	}
	if run.supports_esil {
		run_step(
			core,
			"Type matching analysis for all functions",
			proc "contextless" (core: ^Core) {rz_core_analysis_types_propagation(core)},
		)
	}
	if config.rz_config_get_b(core.config, "analysis.apply.signature") {
		apply_signatures_quietly(core)
	}
	run_step(core, "Propagate noreturn information", proc "contextless" (core: ^Core) {
		rz_core_analysis_propagate_noreturn(core, max(u64))
	})
	if run.has_preludes {
		// They were part of functions which ran past calls that do not return
		run_step(core, "Find function preludes after noreturn calls", find_preludes)
	}
}

// Finds classes and data.
@(private = "file")
describe_data :: proc "contextless" (run: ^Analysis_Run) -> bool {
	core := run.core
	run_step(core, "Check for classes", proc "contextless" (core: ^Core) {
		arch.rz_analysis_class_recover_all(core.analysis)
	})
	if arch.rz_analysis_get_debug_info(core.analysis) != nil {
		name := cstring("Integrate dwarf function information.")
		rz_core_notify_begin(core, "%s", name)
		arch.rz_analysis_dwarf_integrate_functions(core.analysis, core.flags)
		rz_core_notify_done(core, "%s", name)
	}
	run_step(core, "Recover global variables from symbols", add_globals_of_symbols)
	if is_interrupted(core) {
		return false
	}
	if config.rz_config_get_b(core.config, "analysis.resolve.pointers") {
		run_step(core, "Resolve pointers to data sections", resolve_pointers_to_data)
	}
	run_step(core, "Mark data-referenced bytes outside functions", mark_referenced_data)
	return !is_interrupted(core)
}

@(private = "file")
run_experiments :: proc "contextless" (run: ^Analysis_Run) {
	core := run.core
	if !run.is_experimental {
		rz_core_notify_done(
			core,
			"Use -AA or aaaa to perform additional experimental analysis.",
		)
		return
	}
	if !run.has_preludes {
		run_step(core, "Finding function preludes", proc "contextless" (core: ^Core) {
			rz_core_search_preludes(core, false)
		})
	}
	name := cstring("Enable constraint types analysis for variables")
	rz_core_notify_begin(core, "%s", name)
	config.rz_config_set(core.config, "analysis.types.constraint", "true")
	rz_core_notify_done(core, "%s", name)
}

@(private = "file")
run_plugins :: proc "contextless" (core: ^Core) {
	iterator: util.Iterator
	if !util.ht_sp_as_iter(core.plugins, &iterator) {
		return
	}
	for item := iterator.next(&iterator); item != nil; item = iterator.next(&iterator) {
		plugin := (^^Core_Plugin)(item)^
		if plugin.analysis != nil {
			plugin.analysis(core, rz_core_plugin_context_get(core, plugin))
		}
	}
	util.rz_iterator_fini(&iterator)
}

@(private = "file")
run_all_steps :: proc "contextless" (run: ^Analysis_Run) -> bool {
	core := run.core
	recover_names(run) or_return
	use_esil_backend(run)
	find_functions(run) or_return
	emulate_functions(run) or_return
	describe_functions(run)
	describe_data(run) or_return
	run_experiments(run)
	rz_core_seek_undo(core)
	if run.debugger != nil {
		config.rz_config_set(core.config, "dbg.backend", run.debugger)
		rz_core_task_yield(&core.tasks)
	}
	if file := core.bin.cur;
	   file != nil && file.o != nil && len(util.pointers(file.o.sections)) != 0 {
		rz_analysis_add_device_peripheral_map(file.o, core.analysis)
	}
	run_plugins(core)
	return true
}

// Runs all steps of the deep analysis. Returns false if it was interrupted. dh_orig is the
// backend of the debugger to restore, or nil.
@(export)
rz_core_analysis_everything :: proc "c" (
	core: ^Core,
	experimental: c.bool,
	dh_orig: cstring,
) -> c.bool {
	seek := core.offset
	calls := config.rz_config_get_i(core.config, "analysis.calls")
	run := Analysis_Run {
		core            = core,
		is_experimental = bool(experimental),
		debugger        = dh_orig,
		is_apple        = is_apple_file(core),
		supports_esil   = bool(arch.rz_analysis_plugin_support_esil(core.analysis)),
	}
	if run_all_steps(&run) {
		return true
	}
	config.rz_config_set_i(core.config, "analysis.calls", calls)
	if dh_orig != nil {
		config.rz_config_set(core.config, "dbg.backend", dh_orig)
	}
	rz_core_seek(core, seek, true)
	return false
}

@(export)
rz_core_is_debugging :: proc "c" (core: ^Core) -> c.bool {
	if core == nil || core.io == nil || core.io.descriptor == nil {
		return false
	}
	plugin := core.io.descriptor.plugin
	return plugin != nil && plugin.isdbg
}

// Runs the analysis of aa, aaa or aaaa.
@(export)
rz_core_perform_auto_analysis :: proc "c" (core: ^Core, type: Analysis_Type) {
	if !util.precondition(core != nil) {
		return
	}
	name := cstring("Analyze all flags starting with sym. and entry0 (aa)")
	seek := core.offset
	rz_core_notify_begin(core, "%s", name)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	timeout := config.rz_config_get_i(core.config, "analysis.timeout")
	util.rz_interrupt_break_timeout(core.intr, c.int(timeout))
	rz_core_analysis_all(core)
	rz_core_notify_done(core, "%s", name)
	rz_core_task_yield(&core.tasks)

	debugger: cstring
	if rz_core_is_debugging(core) {
		backend := core.dbg.cur
		debugger = util.rz_str_dup(backend.name if backend != nil else cstring("esil"))
	}
	if cons.rz_cons_is_interactive(core.cons) {
		cons.rz_cons_clear_line(core.cons, libc.stderr)
	}
	if type != .Simple && !is_interrupted(core) {
		rz_core_analysis_everything(core, type == .Experimental, debugger)
	}
	rz_core_seek(core, seek, true)
	// The analysis itself should create them
	rz_core_analysis_flag_every_function(core)
	util.rz_interrupt_break_pop(core.intr)
	util.free(rawptr(debugger))
}
