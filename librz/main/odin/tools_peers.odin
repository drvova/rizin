// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of modules which are ported at the same time.
package rz_main

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_core_version :: proc() -> cstring ---
	rz_core_new :: proc() -> ^core.Core ---
	rz_core_free :: proc(target: ^core.Core) ---
	rz_core_init :: proc(target: ^core.Core) -> c.bool ---
	rz_core_fini :: proc(target: ^core.Core) ---
	rz_core_file_open :: proc(target: ^core.Core, uri: cstring, perm: c.int, address: u64) -> ^core.Core_File ---
	rz_core_file_close :: proc(file: ^core.Core_File) ---
	rz_core_bin_update_arch_bits :: proc(target: ^core.Core) -> c.int ---
	rz_core_bin_apply_config :: proc(target: ^core.Core, file: ^binary.Bin_File) -> c.bool ---
	rz_core_bin_plugins_print :: proc(bin: ^binary.Bin, state: ^core.Command_Output, console: ^cons.Cons) -> core.Command_Status ---
	rz_core_bin_archs_print :: proc(target: ^core.Core, bin: ^binary.Bin, state: ^core.Command_Output) -> c.bool ---
	rz_core_bin_class_as_source_print :: proc(target: ^core.Core, file: ^binary.Bin_File, class_name: cstring) -> c.bool ---
	rz_core_bin_print :: proc(target: ^core.Core, file: ^binary.Bin_File, mask: u32, filter: ^core.Bin_Filter, state: ^core.Command_Output, hashes: ^util.List) -> c.bool ---
	rz_core_bin_apply_all_info :: proc(target: ^core.Core, file: ^binary.Bin_File) -> c.bool ---
	rz_core_bin_load :: proc(target: ^core.Core, uri: cstring, base: u64) -> c.bool ---
	rz_core_bin_load_structs :: proc(target: ^core.Core, path: cstring) -> c.bool ---
	rz_core_bin_options_init :: proc(target: ^core.Core, options: ^binary.Bin_Options, descriptor: c.int, base, load: u64) ---
	rz_core_block_read :: proc(target: ^core.Core) -> c.int ---
	rz_core_block_size :: proc(target: ^core.Core, size: u32) -> c.bool ---
	rz_core_cmd0 :: proc(target: ^core.Core, command: cstring) -> c.int ---
	rz_core_cmd_file :: proc(target: ^core.Core, path: cstring) -> c.int ---
	rz_core_cmd_lines_rzshell :: proc(target: ^core.Core, lines: cstring) -> core.Command_Status ---
	rz_core_debug_map_update_flags :: proc(target: ^core.Core) ---
	rz_core_debug_plugins_print :: proc(target: ^core.Core, state: ^core.Command_Output) -> core.Command_Status ---
	rz_core_fortune_print_random :: proc(target: ^core.Core) ---
	rz_core_io_plugins_print :: proc(input: ^io.Io, state: ^core.Command_Output, console: ^cons.Cons) -> core.Command_Status ---
	rz_core_loadlibs :: proc(target: ^core.Core, places: c.int) -> c.int ---
	rz_core_parse_rizinrc :: proc(target: ^core.Core) ---
	rz_core_perform_auto_analysis :: proc(target: ^core.Core, type: core.Analysis_Type) ---
	rz_core_project_load_for_cli :: proc(target: ^core.Core, path: cstring, load_bin_io: c.bool) -> c.bool ---
	rz_core_prompt_loop :: proc(target: ^core.Core) ---
	rz_core_rtr_add :: proc(target: ^core.Core, uri: cstring) ---
	rz_core_rtr_enable :: proc(target: ^core.Core, remote: cstring) ---
	rz_core_run_script :: proc(target: ^core.Core, path: cstring) -> c.bool ---
	rz_core_seek :: proc(target: ^core.Core, address: u64, read_block: c.bool) -> c.bool ---
	rz_core_setup_debugger :: proc(target: ^core.Core, backend: cstring, attach: c.bool) -> c.int ---
	rz_core_task_break_all :: proc(tasks: ^core.Task_Scheduler) ---
	rz_core_task_join :: proc(tasks: ^core.Task_Scheduler, current: ^core.Task, id: c.int) -> c.int ---
	rz_core_task_running_tasks_count :: proc(tasks: ^core.Task_Scheduler) -> c.int ---
	rz_core_task_sync_begin :: proc(tasks: ^core.Task_Scheduler) ---
	rz_core_task_sync_end :: proc(tasks: ^core.Task_Scheduler) ---
	rz_project_save_file :: proc(target: ^core.Core, path: cstring, compress: c.bool) -> c.int ---
	rz_project_err_message :: proc(error: c.int) -> cstring ---
	rz_core_asm_plugins_print :: proc(target: ^core.Core, state: ^core.Command_Output, flags: cstring) -> core.Command_Status ---
	rz_core_asm_cpu_plugin_print :: proc(target: ^core.Core, state: ^core.Command_Output, arch: cstring) -> core.Command_Status ---
	rz_core_cpu_descs_print :: proc(target: ^core.Core, plugin: cstring) -> core.Command_Status ---
}
