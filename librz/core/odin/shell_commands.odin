// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands which resemble programs of a shell. See list_files_command.odin for ls.
package rz_core

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import diff "rz:diff/odin"
import util "rz:util/odin"

@(export)
rz_cmd_shell_ascii_table_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%s", util.rz_get_ascii_table())
	return .Ok
}

@(export)
rz_cmd_shell_env_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	switch argc {
	case 1:
		environment := util.rz_sys_get_environ()
		for i := 0; environment != nil && environment[i] != nil; i += 1 {
			cons.rz_cons_println(core.cons, environment[i])
		}
	case 2:
		value := util.rz_sys_getenv(argv[1])
		if value != nil {
			cons.rz_cons_println(core.cons, cstring(value))
			util.free(value)
		}
	case 3:
		util.rz_sys_setenv(argv[1], argv[2])
	case:
		return .Wrong_Args
	}
	return .Ok
}

@(export)
rz_cmd_shell_exit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	core.num.value = 0
	return .Exit
}

// Prints a text and releases it.
@(private = "file")
print_result :: proc "contextless" (core: ^Core, text: cstring) -> Command_Status {
	if text == nil {
		return .Error
	}
	cons.rz_cons_strcat(core.cons, text)
	util.free(rawptr(text))
	return .Ok
}

@(export)
rz_cmd_shell_rm_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(util.rz_file_rm(argv[1])))
}

@(export)
rz_cmd_shell_sleep_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	interrupt := core.intr
	bed: rawptr
	if interrupt != nil && interrupt.sleep_begin != nil {
		bed = interrupt.sleep_begin(interrupt.user)
	}
	util.rz_sys_sleep(libc.atoi(argv[1]))
	if interrupt != nil && interrupt.sleep_end != nil {
		interrupt.sleep_end(interrupt.user, bed)
	}
	return .Ok
}

@(export)
rz_cmd_shell_uniq_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_result(core, util.rz_syscmd_uniq(argv[1])) if argc > 1 else .Ok
}

@(export)
rz_cmd_shell_sort_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_result(core, util.rz_syscmd_sort(argv[1])) if argc > 1 else .Ok
}

@(export)
rz_cmd_shell_uname_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	info := util.rz_sys_info()
	if info == nil {
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%s", info.sysname)
	if argc > 1 && argv[1] == "-r" {
		cons.rz_cons_printf(core.cons, " %s", info.release)
	}
	cons.rz_cons_newline(core.cons)
	util.rz_sys_info_free(info)
	return .Ok
}

@(export)
rz_cmd_shell_echo_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc > 1 {
		text := util.rz_str_array_join(argv[1:], uint(argc - 1), " ")
		util.rz_str_unescape(text)
		print_result(core, cstring(text))
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

// Returns the path of the copy of source in destination if that is a directory. The caller
// owns the result.
@(private = "file")
target_path :: proc "contextless" (source, destination: cstring) -> cstring {
	target: cstring
	if util.rz_file_is_directory(destination) {
		target = util.rz_str_newf("%s/%s", destination, util.rz_file_basename(source))
	} else {
		target = util.rz_str_dup(destination)
	}
	if target == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed allocate memory for new destination path\n")
	}
	return target
}

@(export)
rz_cmd_shell_cp_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	target := target_path(argv[1], argv[2])
	if target == nil {
		return .Error
	}
	defer util.free(rawptr(target))
	if !util.rz_file_copy(argv[1], target) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to copy %s to %s\n", argv[1], argv[2])
		return .Error
	}
	return .Ok
}

@(export)
rz_cmd_shell_mv_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	target := target_path(argv[1], argv[2])
	if target == nil {
		return .Error
	}
	defer util.free(rawptr(target))
	return data_status(bool(util.rz_file_move(argv[1], target)))
}

// Of the last cd, for `cd -`.
@(private = "file")
previous_directory: cstring

@(export)
rz_cmd_shell_cd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	target := argv[1] if argc > 1 else "~"
	if target == "-" {
		if previous_directory == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "No old directory found\n")
			return .Error
		}
		target = previous_directory
	}
	current := cstring(util.rz_sys_getdir())
	if !util.rz_sys_chdir(target) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot chdir to %s\n", target)
		util.free(rawptr(current))
		return .Error
	}
	util.free(rawptr(previous_directory))
	previous_directory = current
	return .Ok
}

@(export)
rz_cmd_shell_cat_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	path := argv[1]
	if !util.rz_str_startswith(path, "$") {
		print_result(core, util.rz_syscmd_cat(path))
		return .Ok
	}
	text := rz_cmd_alias_get(core.rcmd, path, 1)
	if text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid alias\n")
		return .Error
	}
	// behind the '$' of an alias for a text
	cons.rz_cons_printf(core.cons, "%s\n", ([^]u8)(text)[1:])
	return .Ok
}

@(export)
rz_cmd_shell_mkdir_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arguments := util.rz_strbuf_new(nil)
	for argument in argv[1:argc] {
		util.rz_strbuf_appendf(arguments, " %s", argument)
	}
	command := util.rz_strbuf_drain(arguments)
	print_result(core, util.rz_syscmd_mkdir(cstring(command)))
	util.free(command)
	return .Ok
}

@(export)
rz_cmd_shell_pwd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	directory := util.rz_sys_getdir()
	if directory != nil {
		cons.rz_cons_println(core.cons, cstring(directory))
		util.free(directory)
	}
	return .Ok
}

@(export)
rz_cmd_shell_clear_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_clear00(core.cons)
	return .Ok
}

@(export)
rz_cmd_shell_flush_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_flush(core.cons)
	return .Ok
}

@(export)
rz_cmd_shell_which_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	path := util.rz_file_path(argv[1])
	if path == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not get the full path of '%s'\n", argv[1])
		return .Error
	}
	cons.rz_cons_println(core.cons, cstring(path))
	util.free(path)
	return .Ok
}

@(export)
rz_cmd_shell_fortune_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_fortune_print_random(core)
	return .Ok
}

@(export)
rz_cmd_shell_diff_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	a := util.rz_file_slurp(argv[1], nil)
	if a == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot open file A: \"%s\"\n", argv[1])
		return .Error
	}
	defer util.free(a)
	b := util.rz_file_slurp(argv[2], nil)
	if b == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot open file B: \"%s\"\n", argv[2])
		return .Error
	}
	defer util.free(b)
	difference := diff.rz_diff_lines_new(cstring(a), cstring(b), nil)
	defer diff.rz_diff_free(difference)
	has_color := config.rz_config_get_i(core.config, "scr.color") > 0
	text := diff.rz_diff_unified_text(difference, argv[1], argv[2], false, c.bool(has_color))
	cons.rz_cons_printf(core.cons, "%s\n", text)
	util.free(text)
	return .Ok
}

@(export)
rz_cmd_shell_date_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	now := util.rz_time_date_now_to_string()
	cons.rz_cons_printf(core.cons, "%s\n", now)
	util.free(rawptr(now))
	return .Ok
}

@(export)
rz_cmd_shell_pkill_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	plugin := core.dbg.cur
	if plugin == nil || plugin.pids == nil {
		return .Ok
	}
	processes := plugin.pids(core.dbg, 0)
	if processes == nil {
		return .Ok
	}
	defer util.rz_list_free(processes)
	for node := processes.head; node != nil; node = node.next {
		process := (^debug.Debug_Process)(node.val)
		if process.path != nil && libc.strstr(process.path, argv[1]) != nil {
			debug.rz_debug_kill(core.dbg, process.pid, 0, c.int(posix.Signal.SIGKILL))
		}
	}
	return .Ok
}

@(export)
rz_print_init_time_values_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	times := core.times
	cons.rz_cons_printf(
		core.cons,
		"plug.init = %lld\nplug.load = %lld\nfile.load = %lld\n",
		times.loadlibs_init_time,
		times.loadlibs_time,
		times.file_open_time,
	)
	return .Ok
}

@(export)
rz_calculate_command_time_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	start := util.rz_time_now_mono()
	rz_core_cmd(core, argv[1], 0)
	seconds := f64(util.rz_time_now_mono() - start) / 1000000
	core.num.value = u64(seconds)
	cons.rz_cons_printf(core.cons, "%lf\n", seconds)
	return .Ok
}
