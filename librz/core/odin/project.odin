// SPDX-FileCopyrightText: 2020-2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import "core:sys/posix"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors RZ_PROJECT_VERSION. Raise both by one for each change of the format, and add a migration
// to MIGRATIONS and tests to test/integration/test_project_migrate.c.
PROJECT_VERSION :: 29

@(private = "file")
KEY_TYPE :: "type"
@(private = "file")
KEY_VERSION :: "version"
@(private = "file")
PROJECT_TYPE :: "rizin rz-db project"

// Mirrors RzProjectErr.
Project_Error :: enum c.int {
	Success,
	File,
	Invalid_Type,
	Invalid_Version,
	Newer_Version,
	Invalid_Contents,
	Migration_Failed,
	Compression_Failed,
	Unknown,
}

@(export)
rz_project_err_message :: proc "c" (error: Project_Error) -> cstring {
	switch error {
	case .Success:
		return "success"
	case .File:
		return "file access error"
	case .Invalid_Type:
		return "invalid file type"
	case .Invalid_Version:
		return "invalid project version"
	case .Newer_Version:
		return "newer project version"
	case .Invalid_Contents:
		return "invalid content encountered"
	case .Migration_Failed:
		return "migration failed"
	case .Compression_Failed:
		return "project file compression failed"
	case .Unknown:
	}
	return "unknown error"
}

@(export)
rz_project_save :: proc "c" (core: ^Core, project: ^util.Sdb, file: cstring) -> Project_Error {
	version: [32]u8
	util.snprintf(raw_data(&version), size_of(version), "%u", c.uint(PROJECT_VERSION))
	util.sdb_set(project, KEY_TYPE, PROJECT_TYPE)
	util.sdb_set(project, KEY_VERSION, cstring(raw_data(&version)))
	rz_serialize_core_save(util.sdb_ns(project, "core", 1), core, file)
	return .Success
}

// Creates an empty temporary file. The caller owns the name.
@(private = "file")
new_temporary_file :: proc "contextless" (prefix: cstring) -> (name: cstring, ok: bool) {
	path: [^]u8
	fd := util.rz_file_mkstemp(prefix, &path)
	if fd == -1 || path == nil {
		util.free(path)
		return nil, false
	}
	posix.close(posix.FD(fd))
	return cstring(path), true
}

@(private = "file")
remove_temporary_file :: proc "contextless" (name: cstring) {
	if name != nil {
		util.rz_file_rm(name)
		util.free(rawptr(name))
	}
}

// destination is where the project is written to, file the name which it will have.
@(private = "file")
write_project :: proc "contextless" (core: ^Core, destination, file: cstring) -> Project_Error {
	project := util.sdb_new0()
	if project == nil {
		return .Unknown
	}
	defer util.sdb_free(project)
	if error := rz_project_save(core, project, file); error != .Success {
		return error
	}
	return .Success if util.sdb_text_save(project, destination, true) else .File
}

@(export)
rz_project_save_file :: proc "c" (core: ^Core, file: cstring, compress: c.bool) -> Project_Error {
	temporary: cstring
	if compress {
		ok: bool
		temporary, ok = new_temporary_file("svprj")
		if !ok {
			return .File
		}
	}
	defer remove_temporary_file(temporary)
	if error := write_project(core, temporary if compress else file, file); error != .Success {
		return error
	}
	if compress && !util.rz_file_deflate(temporary, file) {
		return .Compression_Failed
	}
	config.rz_config_set(core.config, "prj.file", file)
	return .Success
}

@(private = "file")
read_project :: proc "contextless" (file: cstring) -> ^util.Sdb {
	project := util.sdb_new0()
	if project != nil && !util.sdb_text_load(project, file) {
		util.sdb_free(project)
		return nil
	}
	return project
}

// Reads a project, but neither migrates it nor loads it into a core.
@(export)
rz_project_load_file_raw :: proc "c" (file: cstring) -> ^util.Sdb {
	if !util.rz_file_exists(file) {
		return nil
	}
	if !util.rz_file_is_deflated(file) {
		return read_project(file)
	}
	temporary, ok := new_temporary_file("ldprj")
	if !ok {
		return nil
	}
	defer remove_temporary_file(temporary)
	return read_project(temporary) if util.rz_file_inflate(file, temporary) else nil
}

@(export)
rz_project_free :: proc "c" (project: ^util.Sdb) {
	util.sdb_free(project)
}

@(private = "file")
check_version :: proc "contextless" (project: ^util.Sdb) -> (version: u64, error: Project_Error) {
	type := util.sdb_const_get(project, KEY_TYPE)
	if type == nil || type != PROJECT_TYPE {
		return 0, .Invalid_Type
	}
	text := util.sdb_const_get(project, KEY_VERSION)
	if text == nil {
		return 0, .Invalid_Version
	}
	version = parse_unsigned(text)
	if version == 0 || version == max(u64) {
		return 0, .Invalid_Version
	}
	return version, .Success if version <= PROJECT_VERSION else .Newer_Version
}

// Migrates the project in place and loads it. file is where the project comes from, to find
// the file which it belongs to. If load_bin_io is false, the files of the core are kept.
@(export)
rz_project_load :: proc "c" (
	core: ^Core,
	project: ^util.Sdb,
	load_bin_io: c.bool,
	file: cstring,
	result: ^util.List,
) -> Project_Error {
	if !util.precondition(core != nil && project != nil) {
		return .Unknown
	}
	version, error := check_version(project)
	if error != .Success {
		return error
	}
	if !rz_project_migrate(project, c.ulong(version), result) {
		return .Migration_Failed
	}
	core_db := find_namespace(project, "core", result)
	if core_db == nil || !rz_serialize_core_load(core_db, core, load_bin_io, file, result) {
		return .Invalid_Contents
	}
	config.rz_config_set(core.config, "prj.file", file)
	return .Success
}

@(export)
rz_project_load_file :: proc "c" (
	core: ^Core,
	file: cstring,
	load_bin_io: c.bool,
	result: ^util.List,
) -> Project_Error {
	project := rz_project_load_file_raw(file)
	if project == nil {
		add_message(result, util.rz_str_dup("failed to read database file"))
		return .File
	}
	defer util.sdb_free(project)
	return rz_project_load(core, project, load_bin_io, file, result)
}

@(export)
rz_core_project_load_for_cli :: proc "c" (core: ^Core, file: cstring, load_bin_io: c.bool) -> c.bool {
	result := util.rz_list_newf(util.free)
	error := rz_project_load_file(core, file, load_bin_io, result)
	if error != .Success {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Failed to load project: %s\n",
			rz_project_err_message(error),
		)
	} else if result != nil && result.length > 0 {
		cons.rz_cons_printf(core.cons, "Detailed project load info:\n")
	}
	for node := result.head if result != nil else nil; node != nil; node = node.next {
		cons.rz_cons_printf(core.cons, "  %s\n", cstring(node.val))
	}
	util.rz_list_free(result)
	return error == .Success
}
