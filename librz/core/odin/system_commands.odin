// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands `!` and `!!`, which run programs. They get the state in variables like RZ_FILE,
// and `${RZ_FILE}` is replaced in their arguments.
package rz_core

import "core:c"
import "core:sys/posix"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the syntax of Windows for variables and its line ends are missing")
}

@(private = "file")
System_Variable :: struct {
	name:   cstring,
	// `${name}`
	key:    cstring,
	// The option with the value. The others are set by set_state_values().
	option: cstring,
}

@(rodata, private = "file")
SYSTEM_VARIABLES := [?]System_Variable {
	{"RZ_FILE", "${RZ_FILE}", "file.path"},
	{"RZ_SIZE", "${RZ_SIZE}", nil},
	{"RZ_ARCH", "${RZ_ARCH}", "asm.arch"},
	{"RZ_BITS", "${RZ_BITS}", "asm.bits"},
	{"RZ_OFFSET", "${RZ_OFFSET}", nil},
	{"RZ_ENDIAN", "${RZ_ENDIAN}", nil},
	{"RZ_BIN_DEMANGLE", "${RZ_BIN_DEMANGLE}", "bin.demangle"},
	{"RZ_BIN_LANG", "${RZ_BIN_LANG}", "bin.lang"},
	{"RZ_BIN_PDBSERVER", "${RZ_BIN_PDBSERVER}", "pdb.server"},
	{"RZ_IOVA", "${RZ_IOVA}", "io.va"},
	{"RZ_COLOR", "${RZ_COLOR}", "scr.color"},
	{"RZ_BSIZE", "${RZ_BSIZE}", nil},
	{"RZ_DEBUG", "${RZ_DEBUG}", "cfg.debug"},
	{"RZ_CONFIG", "${RZ_CONFIG}", nil},
}

@(private = "file")
System_State :: struct {
	values:      [len(SYSTEM_VARIABLES)]cstring,
	// The temporary file of RZ_CONFIG, which can be nil
	config_path: cstring,
}

// Saves all options in a temporary file.
@(private = "file")
save_config :: proc "contextless" (core: ^Core) -> cstring {
	name: [^]u8
	fd := util.rz_file_mkstemp(nil, &name)
	if fd >= 0 {
		posix.close(posix.FD(fd))
	}
	path := cstring(name)
	if path == nil {
		return nil
	}
	sdb := util.sdb_new(nil, path, 0)
	if sdb == nil {
		util.free(name)
		return nil
	}
	config.rz_serialize_config_save(sdb, core.config, nil)
	util.sdb_sync(sdb)
	util.sdb_free(sdb)
	return path
}

@(private = "file")
new_system_state :: proc "contextless" (core: ^Core) -> (state: System_State) {
	state.config_path = save_config(core)
	for variable, i in SYSTEM_VARIABLES {
		value: cstring
		if variable.option != nil {
			value = config.rz_config_get_as_string(core.config, variable.option)
		} else {
			switch string(variable.name) {
			case "RZ_SIZE":
				size := io.rz_io_fd_size(core.io, core.file.fd) if core.file != nil else 0
				value = util.rz_str_newf("%llu", size)
			case "RZ_OFFSET":
				value = util.rz_str_newf("%llu", core.offset)
			case "RZ_ENDIAN":
				value = util.rz_str_dup(util.rz_str_bool(c.int(arch.rz_asm_is_big_endian_set(core.rasm))))
			case "RZ_BSIZE":
				value = util.rz_str_newf("%u", core.blocksize)
			case "RZ_CONFIG":
				value = util.rz_str_dup(text_or_empty(state.config_path))
			}
		}
		state.values[i] = value
	}
	return
}

@(private = "file")
free_system_state :: proc "contextless" (state: ^System_State) {
	for value in state.values {
		util.free(rawptr(value))
	}
	if state.config_path != nil {
		util.rz_file_rm(state.config_path)
		util.free(rawptr(state.config_path))
	}
}

// Returns a copy of an argument with the values of the variables.
@(private = "file")
expand_argument :: proc "contextless" (state: ^System_State, argument: cstring) -> cstring {
	text := ([^]u8)(util.rz_str_dup(argument))
	for variable, i in SYSTEM_VARIABLES {
		text = util.rz_str_replace(text, variable.key, text_or_empty(state.values[i]), 1)
	}
	return cstring(text)
}

// Runs a program and waits for its end. Returns its output if it is captured, else nil.
@(private = "file")
run_program :: proc "contextless" (
	core: ^Core,
	arguments: []cstring,
	is_captured: bool,
) -> (
	output: [^]u8,
	length, status: c.int,
	ok: bool,
) {
	status = -1
	state := new_system_state(core)
	defer free_system_state(&state)
	expanded := ([^]cstring)(util.calloc(c.size_t(len(arguments)), size_of(cstring)))
	if expanded == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate list of args.\n")
		return
	}
	defer {
		for argument in expanded[:len(arguments)] {
			util.free(rawptr(argument))
		}
		util.free(expanded)
	}
	if !util.rz_subprocess_init() {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot initialize subprocess.\n")
		return
	}
	defer util.rz_subprocess_fini()

	for argument, i in arguments {
		expanded[i] = expand_argument(&state, argument)
	}
	names: [len(SYSTEM_VARIABLES)]cstring
	for variable, i in SYSTEM_VARIABLES {
		names[i] = variable.name
	}
	options := util.Subprocess_Options {
		file        = expanded[0],
		args        = expanded[1:],
		args_size   = c.size_t(len(arguments) - 1),
		envvars     = raw_data(&names),
		envvals     = raw_data(&state.values),
		env_size    = len(SYSTEM_VARIABLES),
		stdout_pipe = .Create if is_captured else .None,
	}
	process := util.rz_subprocess_start_opt(&options)
	if process == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot start subprocess.\n")
		return
	}
	defer util.rz_subprocess_free(process)
	util.rz_subprocess_wait(process, max(u64))
	status = util.rz_subprocess_ret(process)
	if is_captured {
		output = util.rz_subprocess_out(process, &length)
	}
	return output, length, status, true
}

// The last value becomes the exit status of the program.
@(private = "file")
run_system_command :: proc "contextless" (core: ^Core, arguments: []cstring, is_captured: bool) -> Command_Status {
	needs_output := is_captured || bool(core.is_pipe)
	interrupt := core.intr
	bed: rawptr
	if interrupt != nil && interrupt.sleep_begin != nil {
		bed = interrupt.sleep_begin(interrupt.user)
	}
	output, length, status, ok := run_program(core, arguments, needs_output)
	if interrupt != nil && interrupt.sleep_end != nil {
		interrupt.sleep_end(interrupt.user, bed)
	}
	if needs_output {
		cons.rz_cons_memcat(core.cons, output, length)
	}
	util.free(output)
	core.num.value = u64(i64(status))
	return status_from_success(ok)
}

@(export)
rz_system_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return run_system_command(core, argv[1:argc], false)
}

@(export)
rz_system_to_cons_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return run_system_command(core, argv[1:argc], true)
}
