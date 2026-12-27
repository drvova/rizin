// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands of `R`, which start the servers and use the connections to other instances.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(export)
rz_remote_webserver_start_fg_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	open_browser := argv[1] != nil && argv[1] == "yes"
	if !rz_core_rtr_http(core, open_browser) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Webserver exited with an error.\n")
		return .Error
	}
	return .Ok
}

@(export)
rz_remote_webserver_restart_fg_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_log(#procedure, #file, #line, .Error, nil, "Rh* is only handled by the HTTP server.\n")
	return .Error
}

@(export)
rz_remote_webserver_stop_fg_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.rz_log(#procedure, #file, #line, .Error, nil, "Rh-- is only handled by the HTTP server.\n")
	return .Error
}

// The arguments as one text, for the functions which parse their input themselves.
@(private = "file")
with_joined_arguments :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	action: proc "c" (core: ^Core, input: cstring),
) -> Command_Status {
	input := util.rz_str_array_join(argv[1:], c.size_t(argc - 1), " ")
	defer util.free(input)
	action(core, cstring(input))
	return .Ok
}

@(export)
rz_remote_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	switch argc {
	case 1:
		rz_core_rtr_list(core)
		return .Ok
	case 3:
		return with_joined_arguments(core, argc, argv, rz_core_rtr_cmd)
	}
	return .Error
}

@(private = "file")
serve_gdb :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring, shows_messages: bool) -> Command_Status {
	port := u32(util.rz_num_math_ut64(core.num, argv[1]))
	arguments := argv[3] if argc > 3 else nil
	return .Ok if rz_core_rtr_gdb(core, port, argv[2], arguments, shows_messages) else .Error
}

@(export)
rz_remote_gdb_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return serve_gdb(core, argc, argv, false)
}

@(export)
rz_remote_gdb_debug_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return serve_gdb(core, argc, argv, true)
}

@(export)
rz_remote_io_system_run_cmd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if result := io.rz_io_system(core.io, argv[1]); result != nil {
		cons.rz_cons_printf(core.cons, "%s\n", result)
		util.free(rawptr(result))
	}
	return .Ok
}

@(export)
rz_remote_send_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return with_joined_arguments(core, argc, argv, rz_core_rtr_pushout)
}

@(export)
rz_remote_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return with_joined_arguments(core, argc, argv, rz_core_rtr_add)
}

@(export)
rz_remote_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return with_joined_arguments(core, argc, argv, rz_core_rtr_remove)
}

@(export)
rz_remote_open_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return with_joined_arguments(core, argc, argv, rz_core_rtr_session)
}

@(export)
rz_remote_mode_enable_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	command := util.rz_str_trim_dup(argv[1] if argc > 1 else "0")
	defer util.free(command)
	rz_core_rtr_enable(core, cstring(command))
	return .Ok
}

@(export)
rz_remote_mode_disable_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	util.free(rawptr(core.cmdremote))
	core.cmdremote = nil
	return .Ok
}

@(export)
rz_remote_tcp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	switch argc {
	case 2:
		rz_core_rtr_cmds(core, argv[1])
		return .Ok
	case 3:
		host, port: cstring
		if colon := libc.strchr(argv[1], ':'); colon != nil {
			host = util.rz_str_ndup(([^]u8)(argv[1]), int(uintptr(colon) - uintptr(rawptr(argv[1]))))
			port = util.rz_str_dup(cstring(colon[1:]))
		} else {
			host = util.rz_str_dup("localhost")
			port = util.rz_str_dup(argv[1])
		}
		defer util.free(rawptr(host))
		defer util.free(rawptr(port))
		if answer := rz_core_rtr_cmds_query(core, host, port, argv[2]); answer != nil {
			cons.rz_cons_strcat(core.cons, answer)
			util.free(rawptr(answer))
		}
		return .Ok
	}
	return .Error
}

// Commands are sent to the peer instead of being run here.
@(export)
rz_core_rtr_enable :: proc "c" (core: ^Core, cmdremote: cstring) {
	if core == nil || cmdremote == nil {
		util.warn_if_reached()
		return
	}
	util.free(rawptr(core.cmdremote))
	core.cmdremote = util.rz_str_dup(cmdremote)
}
