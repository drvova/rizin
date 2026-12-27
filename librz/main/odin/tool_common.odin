// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// What rizin, rz-asm, rz-ax, rz-bin and rz-hash have in common: errors, numbers and the
// loading of plugins.
package rz_main

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import core "rz:core/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_init :: proc(state: ^core.Command_Output, mode: core.Output_Mode, target: ^core.Core) -> c.bool ---
	rz_cmd_state_output_fini :: proc(state: ^core.Command_Output) ---
	rz_cmd_state_output_print :: proc(state: ^core.Command_Output, console: ^cons.Cons) ---
}

// Mirrors Color_CYAN of rz_cons.h, in which the help prints its titles.
TITLE_COLOR :: "\x1b[36m"
TITLE_RESET :: util.COLOR_RESET_ALL

// Mirrors RZ_PLUGINS of rz_userconf.h, the directory of the plugins below a prefix.
PLUGIN_DIRECTORY :: #config(RZ_PLUGINS, "lib/rizin/plugins")
// Mirrors RZ_LIB_ENV, the variable with a further directory of plugins.
@(private = "file")
PLUGIN_VARIABLE :: "RZ_LIB_PLUGINS"

// Mirrors RzLibType, the kinds of plugins which these programs load.
LIB_ASM: util.Lib_Type : 3
LIB_ANALYSIS: util.Lib_Type : 4
LIB_BIN: util.Lib_Type : 6
LIB_BIN_XTR: util.Lib_Type : 7
LIB_CRYPTO: util.Lib_Type : 12
LIB_HASH: util.Lib_Type : 13
LIB_DEMANGLER: util.Lib_Type : 16
LIB_ARCH: util.Lib_Type : 17

// Counterpart of RZ_LOG_ERROR.
log_tool_error :: proc "c" (format: cstring, #c_vararg args: ..any) {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	util.rz_vlog("rz_main", #file, #line, .Error, nil, nil, format, util.va_list_argument(&arguments))
}

// Counterpart of the other RZ_LOG_* macros.
log_tool_message :: proc "c" (level: util.Log_Level, format: cstring, #c_vararg args: ..any) {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	util.rz_vlog("rz_main", #file, #line, level, nil, nil, format, util.va_list_argument(&arguments))
}

// Returns the exit code.
print_tool_version :: proc "contextless" (program: cstring) -> c.int {
	sys_path := util.rz_path_new()
	if sys_path == nil {
		return 1
	}
	defer util.rz_path_free(sys_path)
	rz_main_version_print(sys_path, program)
	return 0
}

// Like strtoull() and strtoll() with base 0 in C, which know binary numbers. Numbers
// out of range saturate.
parse_u64 :: proc "contextless" (text: cstring) -> u64 {
	if digits, is_negative := util.binary_digits(text); digits != nil {
		number := u64(libc.strtoull(digits, nil, 2))
		return -number if is_negative else number
	}
	return u64(libc.strtoull(text, nil, 0))
}

parse_i64 :: proc "contextless" (text: cstring) -> i64 {
	if digits, is_negative := util.binary_digits(text); digits != nil {
		number := i64(libc.strtoll(digits, nil, 2))
		return -number if is_negative else number
	}
	return i64(libc.strtoll(text, nil, 0))
}

// Loads the plugins, for which lib has handlers, from the directory of the environment
// variable, then from those of the user, the system and the extra prefix.
open_plugin_directories :: proc "contextless" (lib: ^util.Lib, sys_path: ^util.Path) {
	open_directory :: proc "contextless" (lib: ^util.Lib, path: [^]u8) {
		if !util.str_is_empty(cstring(path)) {
			util.rz_lib_opendir(lib, cstring(path), false)
		}
		util.free(path)
	}
	open_directory(lib, util.rz_sys_getenv(PLUGIN_VARIABLE))
	open_directory(lib, util.rz_path_home_prefix(PLUGIN_DIRECTORY))
	open_directory(lib, util.rz_path_system(sys_path, PLUGIN_DIRECTORY))
	open_directory(lib, util.rz_path_extra(PLUGIN_DIRECTORY))
}
