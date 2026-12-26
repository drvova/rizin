// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of modules which are ported at the same time.
package rz_core

import "core:c"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_core_plugin_add :: proc(core: ^Core, plugin: ^Core_Plugin) -> c.bool ---
	rz_core_plugin_del :: proc(core: ^Core, plugin: ^Core_Plugin) -> c.bool ---
	rz_core_analysis_fcn :: proc(core: ^Core, address, from: u64, reference: c.int, depth: c.int) -> c.int ---
	rz_core_seek :: proc(core: ^Core, address: u64, read_block: c.bool) -> c.bool ---
	rz_core_seek_opt :: proc(core: ^Core, address: u64, read_block, save: c.bool) -> c.bool ---
	rz_core_seek_to_register :: proc(core: ^Core, name: cstring, is_silent: c.bool) -> c.bool ---
	rz_core_block_read :: proc(core: ^Core) -> c.int ---
	rz_core_debug_step_one :: proc(core: ^Core, times: c.int) -> c.bool ---
	rz_core_debug_map_update_flags :: proc(core: ^Core) ---
	rz_core_reg_update_flags :: proc(core: ^Core) ---
	rz_core_setup_debugger :: proc(core: ^Core, backend: cstring, attach: c.bool) -> c.int ---
	rz_core_analysis_type_init :: proc(core: ^Core) ---
	rz_core_analysis_cc_init :: proc(core: ^Core) ---
	rz_types_define :: proc(core: ^Core, definition: cstring) -> c.bool ---
	rz_basefind :: proc(core: ^Core, options: ^Basefind_Options) -> ^util.List ---
}

// Types of rz_basefind(), with the names of the module which owns them.

// Mirrors RzBaseFindScore.
Basefind_Score :: struct {
	candidate: u64,
	score:     u32,
}

// Mirrors RzBaseFindThreadInfo.
Basefind_Thread_Info :: struct {
	n_threads:       u32,
	thread_idx:      u32,
	begin_address:   u64,
	current_address: u64,
	end_address:     u64,
	percentage:      u32,
}

// Mirrors RzBaseFindOpt.
Basefind_Options :: struct {
	max_threads:    util.Thread_Count,
	// In bits
	pointer_size:   u32,
	start_address:  u64,
	end_address:    u64,
	alignment:      u64,
	min_score:      u32,
	min_string_len: u32,
	callback:       proc "c" (info: ^Basefind_Thread_Info, user: rawptr) -> c.bool,
	user:           rawptr,
}

#assert(size_of(Basefind_Score) == 16)
#assert(size_of(Basefind_Thread_Info) == 40)
#assert(size_of(Basefind_Options) == 56)
