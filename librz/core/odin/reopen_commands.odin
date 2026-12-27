// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands oo, which open files again.
package rz_core

import "core:c"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The file descriptor of the argument.
@(private = "file")
descriptor_number :: proc "contextless" (text: cstring) -> (fd: c.int, ok: bool) {
	fd = c.int(util.rz_num_math_ut64(nil, text))
	if fd < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid negative fd %d\n", fd)
	}
	return fd, fd >= 0
}

@(private = "file")
current_descriptor :: proc "contextless" (core: ^Core) -> ^io.Descriptor {
	descriptor := core.io.descriptor if core.io != nil else nil
	if descriptor == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find current file.\n")
	}
	return descriptor
}

@(export)
rz_reopen_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd: c.int
	if argc > 1 {
		ok: bool
		fd, ok = descriptor_number(argv[1])
		if !ok {
			return .Error
		}
	} else {
		descriptor := current_descriptor(core)
		if descriptor == nil {
			return .Error
		}
		fd = descriptor.fd
	}
	rz_core_io_file_open(core, fd)
	return .Ok
}

@(export)
rz_reopen_write_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd: c.int
	perm: c.int = io.PERM_RW
	if argc > 1 {
		ok: bool
		fd, ok = descriptor_number(argv[1])
		if !ok {
			return .Error
		}
	} else {
		descriptor := current_descriptor(core)
		if descriptor == nil {
			return .Error
		}
		fd = descriptor.fd
		perm |= descriptor.perm
	}
	rz_core_io_file_reopen(core, fd, perm)
	return .Ok
}

@(export)
rz_reopen_binary_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_file_reopen(core, argv[1], 0, 2)))
}

@(export)
rz_reopen_core_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.io == nil || core.io.descriptor == nil || core.io.descriptor.uri == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find current file\n")
		return .Error
	}
	return open_in_new_core(core, core.io.descriptor.uri)
}

@(export)
rz_reopen_debug_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arguments: util.String_Buffer
	util.rz_strbuf_init(&arguments)
	defer util.rz_strbuf_fini(&arguments)
	for argument, i in argv[1:argc] {
		escaped := rz_cmd_escape_arg(argument, .Double_Quoted_Arg)
		util.rz_strbuf_appendf(&arguments, "%s\"%s\"", cstring(" " if i > 0 else ""), escaped)
		util.free(rawptr(escaped))
	}
	rz_core_file_reopen_debug(core, cstring(util.rz_strbuf_get(&arguments)))
	return .Ok
}

@(export)
rz_reopen_debug_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := data_number(core, argv[2]) if argc > 2 else 0
	rz_core_file_reopen_remote_debug(core, argv[1], addr)
	return .Ok
}

// The lines of the profile are separated by ',' in the argument.
@(export)
rz_reopen_debug_rzrun_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	file := cstring(util.rz_file_temp("rz-run"))
	defer util.free(rawptr(file))
	profile := util.rz_str_newf("%s\n", argv[1])
	defer util.free(rawptr(profile))
	util.rz_str_replace_char(([^]u8)(profile), ',', '\n')
	config.rz_config_set(core.config, "dbg.profile", file)
	util.rz_file_dump(file, ([^]u8)(profile), c.int(len(profile)), false)
	rz_core_file_reopen_debug(core, "")
	return .Ok
}

@(export)
rz_reopen_malloc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_file_reopen_in_malloc(core)
	return .Ok
}

@(export)
rz_reopen_nobin_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_file_reopen(core, nil, 0, 0)))
}

@(export)
rz_reopen_nobin_write_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_file_reopen(core, nil, io.PERM_RW, 0)))
}

@(private = "file")
reopen_with_headers :: proc "contextless" (core: ^Core, added_perm: c.int) -> Command_Status {
	descriptor := io.rz_io_desc_get(core.io, core.file.fd) if core.file != nil else nil
	if descriptor == nil || core.io.descriptor == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find current file.\n")
		return .Error
	}
	perm := core.io.descriptor.perm | added_perm
	name := util.rz_str_dup(descriptor.name)
	if name == nil {
		return .Error
	}
	defer util.free(rawptr(name))
	if !rz_core_bin_load_structs(core, name) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Could not load file format information for '%s'.\n",
			name,
		)
	}
	return data_status(bool(rz_core_file_reopen(core, name, perm, 0)))
}

@(export)
rz_reopen_nobin_headers_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return reopen_with_headers(core, 0)
}

@(export)
rz_reopen_nobin_write_headers_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return reopen_with_headers(core, io.PERM_RW)
}
