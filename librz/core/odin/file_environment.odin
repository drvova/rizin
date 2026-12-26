// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Passes the state of the core to child processes by environment variables.
package rz_core

import "core:sys/posix"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
Text_Variable :: struct {
	name: cstring,
	key:  cstring,
}

@(rodata, private = "file")
text_variables := []Text_Variable {
	{"RZ_BIN_LANG", "bin.lang"},
	{"RZ_BIN_DEMANGLE", "bin.demangle"},
	{"RZ_ARCH", "asm.arch"},
	{"RZ_BITS", "asm.bits"},
}

@(rodata, private = "file")
switch_variables := []Text_Variable{{"RZ_COLOR", "scr.color"}, {"RZ_DEBUG", "cfg.debug"}, {"RZ_IOVA", "io.va"}}

@(private = "file")
set_number :: proc "contextless" (name, format: cstring, value: u64) {
	buffer: [64]u8
	util.snprintf(&buffer[0], len(buffer), format, value)
	util.rz_sys_setenv(name, cstring(&buffer[0]))
}

// Other tools read the configuration from the file whose path is in RZ_CONFIG.
@(private = "file")
export_config :: proc "contextless" (core: ^Core) {
	path: [^]u8
	if fd := util.rz_file_mkstemp(nil, &path); fd >= 0 {
		posix.close(posix.FD(fd))
	}
	defer util.free(path)
	db := util.sdb_new(nil, cstring(path), 0)
	config.rz_serialize_config_save(db, core.config, nil)
	util.sdb_sync(db)
	util.sdb_free(db)
	util.rz_sys_setenv("RZ_CONFIG", cstring(path))
}

@(export)
rz_core_sysenv_begin :: proc "c" (core: ^Core) {
	util.rz_sys_setenv("RZ_BIN_PDBSERVER", config.rz_config_get_string(core.config, "pdb.server"))
	if core.file != nil {
		descriptor := io.rz_io_desc_get(core.io, core.file.fd)
		if descriptor != nil && descriptor.name != nil {
			util.rz_sys_setenv("RZ_FILE", descriptor.name)
			set_number("RZ_SIZE", "%lld", io.rz_io_desc_size(descriptor))
		}
	}
	set_number("RZ_OFFSET", "%lld", core.offset)
	set_number("RZ_XOFFSET", "0x%08llx", core.offset)
	util.rz_sys_setenv("RZ_ENDIAN", "big" if arch.rz_asm_is_big_endian_set(core.rasm) else "little")
	set_number("RZ_BSIZE", "%lld", u64(i64(i32(core.blocksize))))
	export_config(core)
	for variable in text_variables {
		util.rz_sys_setenv(variable.name, config.rz_config_get(core.config, variable.key))
	}
	for variable in switch_variables {
		is_set := config.rz_config_get_i(core.config, variable.key) != 0
		util.rz_sys_setenv(variable.name, "1" if is_set else "0")
	}
}

@(export)
rz_core_sysenv_end :: proc "c" (core: ^Core) {
	util.rz_sys_setenv("RZ_FILE", nil)
	util.rz_sys_setenv("RZ_OFFSET", nil)
	if path := util.rz_sys_getenv("RZ_CONFIG"); path != nil {
		util.rz_file_rm(cstring(path))
		util.rz_sys_setenv("RZ_CONFIG", nil)
		util.free(path)
	}
}
