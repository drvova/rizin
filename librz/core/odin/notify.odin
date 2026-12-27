// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
COLOR_RED :: "\x1b[31m"
@(private = "file")
COLOR_GREEN :: "\x1b[32m"
@(private = "file")
COLOR_YELLOW :: "\x1b[33m"

// Texts before and after a message, with and without colors.
@(private = "file")
Notification :: struct {
	colored_prefix, colored_suffix: cstring,
	prefix, suffix:                 cstring,
}

// The suffix returns to the start of the line, which the final notification replaces.
@(private = "file", rodata)
BEGIN := Notification{"[ ] " + COLOR_YELLOW, "\r[" + util.COLOR_RESET_ALL, "[ ] ", "\r["}
@(private = "file", rodata)
DONE := Notification{"\r" + COLOR_GREEN + "[x]" + util.COLOR_RESET_ALL + " ", "\n", "\r[x] ", "\n"}
@(private = "file", rodata)
FAILED := Notification{"\r" + COLOR_RED + "[!]" + util.COLOR_RESET_ALL + " ", "\n", "\r[!] ", "\n"}

@(private = "file")
notify :: proc "contextless" (core: ^Core, kind: ^Notification, format: cstring, arguments: ^c.va_list) {
	use_color := config.rz_config_get_i(core.config, "scr.color") > 0
	if !config.rz_config_get_b(core.config, "scr.prompt") {
		return
	}
	libc.fprintf(libc.stderr, "%s", kind.colored_prefix if use_color else kind.prefix)
	libc.vfprintf(libc.stderr, format, arguments)
	libc.fprintf(libc.stderr, "%s", kind.colored_suffix if use_color else kind.suffix)
}

// Shows on stderr that something begins, if there is a prompt.
@(export)
rz_core_notify_begin :: proc "c" (core: ^Core, format: cstring, #c_vararg args: ..any) {
	if !util.precondition(core != nil && format != nil) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	notify(core, &BEGIN, format, &arguments)
	intrinsics.c_va_end(&arguments)
}

@(export)
rz_core_notify_done :: proc "c" (core: ^Core, format: cstring, #c_vararg args: ..any) {
	if !util.precondition(core != nil && format != nil) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	notify(core, &DONE, format, &arguments)
	intrinsics.c_va_end(&arguments)
}

@(export)
rz_core_notify_error :: proc "c" (core: ^Core, format: cstring, #c_vararg args: ..any) {
	if !util.precondition(core != nil && format != nil) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	notify(core, &FAILED, format, &arguments)
	intrinsics.c_va_end(&arguments)
}

@(export)
rz_core_notify_begin_str :: proc "c" (core: ^Core, text: cstring) {
	rz_core_notify_begin(core, "%s", text)
}

@(export)
rz_core_notify_done_str :: proc "c" (core: ^Core, text: cstring) {
	rz_core_notify_done(core, "%s", text)
}

@(export)
rz_core_notify_error_str :: proc "c" (core: ^Core, text: cstring) {
	rz_core_notify_error(core, "%s", text)
}

// Keeps a warning until the current command is done. For the macros RZ_LOG_*_AFTER.
@(export)
rz_core_log_after :: proc "c" (
	core: ^Core,
	function, file: cstring,
	line: u32,
	level: util.Log_Level,
	format: cstring,
	#c_vararg args: ..any,
) {
	if !util.precondition(core != nil) {
		return
	}
	message: cstring
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	util.rz_vlog(function, file, line, level, "", &message, format, util.va_list_argument(&arguments))
	intrinsics.c_va_end(&arguments)
	if message == nil {
		// The level is not shown.
		return
	}
	if level == .Warn {
		util.rz_list_append(core.warnings_after, rawptr(message))
	} else {
		util.free(rawptr(message))
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_core_log_after: Not implemented")
	}
}

@(export)
rz_core_print_warnings_after :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil) {
		return
	}
	for {
		message := cstring(util.rz_list_pop_head(core.warnings_after))
		if message == nil {
			return
		}
		util.rz_log(#procedure, #file, #line, .Warn, nil, "%s", message)
		util.free(rawptr(message))
	}
}
