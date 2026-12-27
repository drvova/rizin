// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Loads the types and calling conventions of the architecture and gives types to variables.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors RZ_SDB_TYPES.
@(private = "file")
TYPES_DIRECTORY :: #config(RZ_SDB, "share/rizin") + "/types"

// Loads the types for the architecture and system.
@(export)
rz_core_analysis_type_init :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil && core.analysis != nil) {
		return
	}
	directory := util.rz_path_system(core.sys_path, TYPES_DIRECTORY)
	if directory == nil {
		return
	}
	types.rz_type_db_init(
		arch.rz_analysis_get_type_db(core.analysis),
		cstring(directory),
		config.rz_config_get(core.config, "analysis.arch"),
		arch.rz_asm_get_bits(core.rasm),
		config.rz_config_get(core.config, "asm.os"),
	)
	util.free(directory)
}

// Forgets all conventions.
@(private = "file")
reset_conventions :: proc "contextless" (conventions: ^util.Sdb) {
	util.sdb_reset(conventions)
	util.free(rawptr(conventions.path))
	conventions.path = nil
}

// Adds the conventions in a file, if there is one.
@(private = "file")
load_conventions :: proc "contextless" (conventions: ^util.Sdb, path: cstring) {
	if !util.rz_file_exists(path) {
		return
	}
	file := util.sdb_new(nil, path, 0)
	util.sdb_merge(conventions, file)
	util.sdb_close(file)
	util.sdb_free(file)
	util.free(rawptr(conventions.path))
	conventions.path = util.rz_str_dup(path)
}

// Adds the convention which the profile of the registers gives.
@(private = "file")
derive_convention :: proc "contextless" (analysis: ^arch.Analysis) {
	convention := regs.rz_reg_profile_to_cc(arch.rz_analysis_get_reg(analysis))
	message: cstring
	if convention == nil {
		message = "core: cannot derive CC from reg profile.\n"
	} else if !arch.rz_analysis_cc_set(analysis, convention) {
		message = "core: invalid CC from reg profile.\n"
	}
	if message != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
	}
	util.free(rawptr(convention))
}

// Loads the conventions for the architecture from the files in both directories.
@(export)
rz_core_analysis_cc_init_by_path :: proc "c" (core: ^Core, path, homepath: cstring) {
	analysis := core.analysis
	architecture := arch.rz_analysis_get_arch(analysis)
	conventions := arch.rz_analysis_get_sdb_cc(analysis)
	if architecture == "null" {
		reset_conventions(conventions)
		return
	}
	buffer: [40]u8
	util.snprintf(
		&buffer[0],
		len(buffer),
		"cc-%s-%d.sdb",
		architecture,
		arch.rz_analysis_get_bits(analysis),
	)
	name := cstring(&buffer[0])
	system_file := cstring(util.rz_file_path_join(text_or_empty(path), name))
	home_file := cstring(util.rz_file_path_join(text_or_empty(homepath), name))
	defer util.free(rawptr(system_file))
	defer util.free(rawptr(home_file))
	if loaded := conventions.path;
	   loaded != nil && (loaded == system_file || loaded == home_file) {
		return
	}
	reset_conventions(conventions)
	load_conventions(conventions, system_file)
	load_conventions(conventions, home_file)
	derive_convention(analysis)
	if util.sdb_isempty(conventions) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"core: missing calling conventions for '%s'. Deriving it from the regprofile.\n",
			architecture,
		)
	}
}

// Loads the conventions of the installation and of the user.
@(export)
rz_core_analysis_cc_init :: proc "c" (core: ^Core) {
	directory := util.rz_path_system(core.sys_path, TYPES_DIRECTORY)
	if directory == nil {
		return
	}
	home_directory := util.rz_path_home_prefix(TYPES_DIRECTORY)
	rz_core_analysis_cc_init_by_path(core, cstring(directory), cstring(home_directory))
	util.free(directory)
	util.free(home_directory)
}

@(private = "file")
print_property :: proc "contextless" (
	console: ^cons.Cons,
	pj: ^util.Pj,
	key, value: cstring,
) {
	if value == nil {
		return
	}
	if pj != nil {
		util.pj_ks(pj, key, value)
	} else {
		cons.rz_cons_printf(console, "%s: %s\n", key, value)
	}
}

// Prints where the calling convention has the arguments and results, as JSON if pj is not nil.
@(export)
rz_core_analysis_cc_print :: proc "c" (core: ^Core, cc: cstring, pj: ^util.Pj) {
	if !util.precondition(core != nil && cc != nil) {
		return
	}
	analysis := core.analysis
	if pj != nil {
		util.pj_o(pj)
	}
	print_property(core.cons, pj, "name", cc)
	print_property(core.cons, pj, "ret", arch.rz_analysis_cc_ret(analysis, cc))
	if pj != nil {
		util.pj_ka(pj, "args")
	}
	count := arch.rz_analysis_cc_max_arg(analysis, cc)
	for i in 0 ..< count {
		place := arch.rz_analysis_cc_arg(analysis, cc, i)
		if pj != nil {
			util.pj_s(pj, place)
		} else {
			cons.rz_cons_printf(core.cons, "arg%d: %s\n", i, place)
		}
	}
	if pj != nil {
		util.pj_end(pj)
	}
	print_property(core.cons, pj, "self", arch.rz_analysis_cc_self(analysis, cc))
	print_property(core.cons, pj, "error", arch.rz_analysis_cc_error(analysis, cc))
	if pj != nil {
		util.pj_end(pj)
	}
}

// Runs the functions with ESIL to give their variables the types which they are used with.
@(export)
rz_core_analysis_types_propagation :: proc "c" (core: ^Core) -> c.bool {
	settings := core.config
	if config.rz_config_get_b(settings, "cfg.debug") {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"core: analysis propagation type can't be exectured when in debugger mode.\n",
		)
		return false
	}
	reg := arch.rz_analysis_get_reg(core.analysis)
	esil := arch.rz_analysis_get_esil(core.analysis)
	hold := config.rz_config_hold_new(settings)
	config.rz_config_hold_var(
		hold,
		cstring("io.va"),
		cstring("io.pcache.write"),
		cstring(nil),
	)
	config.rz_config_set_b(settings, "io.pcache.write", true)
	deletes_registers := util.rz_spaces_count(&core.flags.spaces, "registers") == 0
	seek := core.offset
	regs.rz_reg_arena_push(reg)
	regs.rz_reg_arena_zero(reg, REGISTER_TYPE_ANY)
	rz_core_analysis_esil_init(core)
	rz_core_analysis_esil_init_mem(core, nil, max(u64), max(u32))
	registers := regs.rz_reg_arena_peek(reg)
	visits := util.ht_uu_new()
	// From the end, so that callers come before what they call
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.tail; node != nil; node = node.prev {
		fcn := (^arch.Analysis_Function)(node.val)
		if !rz_core_seek(core, fcn.addr, true) {
			continue
		}
		regs.rz_reg_arena_poke(reg, registers)
		arch.rz_analysis_esil_set_pc(esil, fcn.addr)
		rz_core_analysis_type_match(core, fcn, visits)
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		arch.rz_analysis_fcn_vars_add_types(core.analysis, fcn)
	}
	if deletes_registers {
		rz_core_debug_clear_register_flags(core)
	}
	rz_core_seek(core, seek, true)
	regs.rz_reg_arena_pop(reg)
	rz_core_analysis_esil_init_mem_del(core, nil, max(u64), max(u32))
	config.rz_config_hold_restore(hold)
	config.rz_config_hold_free(hold)
	util.free(registers)
	util.ht_uu_free(visits)
	return true
}
