// SPDX-FileCopyrightText: 2021 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:sys/posix"

when ODIN_OS != .Linux {
	#panic("path.odin has no Windows version and is only tested on Linux")
}

@(private = "file")
HOME_VARIABLE :: "HOME"

// PATH_MAX, the size which realpath() needs.
@(private = "file")
MAX_PATH_SIZE :: 4096

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_sys_getenv :: proc(name: cstring) -> [^]u8 ---
	rz_sys_getpid :: proc() -> c.int ---
	rz_sys_pid_to_path :: proc(pid: c.int) -> [^]u8 ---
	rz_th_lock_new :: proc(recursive: c.bool) -> rawptr ---
	rz_th_lock_enter :: proc(lock: rawptr) ---
	rz_th_lock_leave :: proc(lock: rawptr) ---
	rz_th_lock_free :: proc(lock: rawptr) ---
}

// Mirrors PathConfig in path_config.c, which takes the values from rz_userconf.h.
@(private = "file")
Path_Config :: struct {
	prefix:             cstring,
	// Can be nil.
	extra_prefix:       cstring,
	bindir:             cstring,
	libdir:             cstring,
	incdir:             cstring,
	global_rc:          cstring,
	home_prefix:        cstring,
	home_config_dir:    cstring,
	home_cache_dir:     cstring,
	home_history:       cstring,
	home_rc:            cstring,
	home_config_rc:     cstring,
	home_config_rc_dir: cstring,
	// Number of components in bindir.
	bindir_depth:       c.int,
	// Whether the prefix depends on where the executable is.
	is_portable:        b32,
}

@(private = "file")
foreign {
	rz_path_config: Path_Config
}

// Mirrors RzPath in rz_path.h.
Path :: struct {
	// Only used if Rizin is portable. nil if it was not found.
	prefix:          [^]u8,
	prefix_searched: c.bool,
	prefix_mutex:    rawptr,
}

// test_path_layout checks the C side of the same layout.
#assert(offset_of(Path, prefix) == 0)
#assert(offset_of(Path, prefix_searched) == size_of(rawptr))
#assert(offset_of(Path, prefix_mutex) == 2 * size_of(rawptr))
#assert(size_of(Path) == 3 * size_of(rawptr))

// Returns the prefix which the executable is installed in, or nil if it is not
// in the directory for binaries of a prefix.
@(private = "file")
find_portable_prefix :: proc "contextless" () -> [^]u8 {
	executable := rz_sys_pid_to_path(rz_sys_getpid())
	if executable == nil {
		return nil
	}
	defer free(executable)

	prefix := rz_file_dirname(cstring(executable))
	for _ in 0 ..< rz_path_config.bindir_depth {
		if prefix == nil {
			return nil
		}
		parent := rz_file_dirname(cstring(prefix))
		free(prefix)
		prefix = parent
	}
	if prefix != nil && !is_prefix_of(cstring(prefix), cstring(executable)) {
		free(prefix)
		return nil
	}
	return prefix
}

@(private = "file")
is_prefix_of :: proc "contextless" (prefix, executable: cstring) -> bool {
	directory := rz_file_path_join(prefix, rz_path_config.bindir)
	defer free(directory)
	resolved := rz_path_realpath(cstring(directory))
	if resolved == nil {
		return false
	}
	defer free(resolved)
	path := rz_file_path_join(cstring(resolved), rz_file_basename(executable))
	defer free(path)
	resolved_path := rz_path_realpath(cstring(path))
	defer free(resolved_path)
	return resolved_path != nil && rz_file_is_directory(prefix)
}

// Set the prefix of a portable installation. It is searched if prefix is empty
// or nil. Does nothing if Rizin is not portable.
@(export)
rz_path_set_prefix :: proc "c" (path: ^Path, prefix: cstring) {
	if !rz_path_config.is_portable || !precondition(path != nil && path.prefix_mutex != nil) {
		return
	}
	rz_th_lock_enter(path.prefix_mutex)
	defer rz_th_lock_leave(path.prefix_mutex)
	free(path.prefix)
	path.prefix = find_portable_prefix() if str_is_empty(prefix) else ([^]u8)(rz_str_dup(prefix))
	path.prefix_searched = true
}

// Returns the install prefix, which path keeps if Rizin is portable.
@(export)
rz_path_prefix :: proc "c" (path: ^Path) -> cstring {
	if !rz_path_config.is_portable || !precondition(path != nil && path.prefix_mutex != nil) {
		return rz_path_config.prefix
	}
	rz_th_lock_enter(path.prefix_mutex)
	if !path.prefix_searched {
		path.prefix = find_portable_prefix()
		path.prefix_searched = true
	}
	rz_th_lock_leave(path.prefix_mutex)
	return cstring(path.prefix) if path.prefix != nil else rz_path_config.prefix
}

@(export)
rz_path_incdir :: proc "c" (path: ^Path) -> [^]u8 {
	return rz_path_system(path, rz_path_config.incdir)
}

@(export)
rz_path_bindir :: proc "c" (path: ^Path) -> [^]u8 {
	return rz_path_system(path, rz_path_config.bindir)
}

@(export)
rz_path_libdir :: proc "c" (path: ^Path) -> [^]u8 {
	return rz_path_system(path, rz_path_config.libdir)
}

// Returns the path of subpath in the install prefix, or the prefix if subpath is
// nil.
@(export)
rz_path_system :: proc "c" (path: ^Path, subpath: cstring) -> [^]u8 {
	return rz_file_path_join(rz_path_prefix(path), subpath)
}

// Same as rz_path_system() with the extra prefix. Returns nil if there is none.
@(export)
rz_path_extra :: proc "c" (subpath: cstring) -> [^]u8 {
	if rz_path_config.extra_prefix == nil {
		return nil
	}
	return rz_file_path_join(rz_path_config.extra_prefix, subpath)
}

@(export)
rz_path_system_rc :: proc "c" (path: ^Path) -> [^]u8 {
	return rz_path_system(path, rz_path_config.global_rc)
}

// Returns the home directory, or the one for temporary files if it is not known.
@(private = "file")
home_directory :: proc "contextless" () -> [^]u8 {
	home := rz_sys_getenv(HOME_VARIABLE)
	return home if home != nil else rz_file_tmpdir()
}

// Returns the path of subpath in the home prefix, which is usually ~/.local, or
// that prefix if subpath is nil.
@(export)
rz_path_home_prefix :: proc "c" (subpath: cstring) -> [^]u8 {
	home := home_directory()
	if home == nil {
		return nil
	}
	defer free(home)
	if subpath == nil {
		return ([^]u8)(rz_str_newf("%s/%s", home, rz_path_config.home_prefix))
	}
	return ([^]u8)(rz_str_newf("%s/%s/%s", home, rz_path_config.home_prefix, subpath))
}

@(export)
rz_path_home_config :: proc "c" () -> [^]u8 {
	return rz_path_home(rz_path_config.home_config_dir)
}

@(export)
rz_path_home_cache :: proc "c" () -> [^]u8 {
	return rz_path_home(rz_path_config.home_cache_dir)
}

@(export)
rz_path_home_history :: proc "c" () -> [^]u8 {
	return rz_path_home(rz_path_config.home_history)
}

@(export)
rz_path_home_rc :: proc "c" () -> [^]u8 {
	return rz_path_home(rz_path_config.home_rc)
}

@(export)
rz_path_home_config_rc :: proc "c" () -> [^]u8 {
	return rz_path_home(rz_path_config.home_config_rc)
}

@(export)
rz_path_home_config_rcdir :: proc "c" () -> [^]u8 {
	return rz_path_home(rz_path_config.home_config_rc_dir)
}

// Returns the path of subpath in the home directory, or that directory if
// subpath is nil.
@(export)
rz_path_home :: proc "c" (subpath: cstring) -> [^]u8 {
	home := home_directory()
	if home == nil || subpath == nil {
		return home
	}
	defer free(home)
	return rz_file_path_join(cstring(home), subpath)
}

// Returns a copy of path, in which a "~" component at the start is replaced by
// the home directory.
@(export)
rz_path_home_expand :: proc "c" (path: cstring) -> [^]u8 {
	if path == nil {
		return nil
	}
	bytes := ([^]u8)(path)
	if bytes[0] != '~' || (bytes[1] != 0 && bytes[1] != '/') {
		return ([^]u8)(rz_str_dup(path))
	}
	return rz_path_home(cstring(bytes[1:]))
}

// Returns the absolute path without symbolic links and "." or ".." components,
// or nil if it does not exist.
@(export)
rz_path_realpath :: proc "c" (path: cstring) -> [^]u8 {
	if path == nil {
		return nil
	}
	buffer: [MAX_PATH_SIZE]u8 = ---
	return ([^]u8)(rz_str_dup(posix.realpath(path, raw_data(&buffer))))
}

@(export)
rz_path_new :: proc "c" () -> ^Path {
	path := (^Path)(calloc(1, size_of(Path)))
	if path != nil {
		path.prefix_mutex = rz_th_lock_new(false)
	}
	return path
}

// Returns the first length bytes of input as an unambiguous path: it is expanded
// like by rz_path_home_expand(), is "." if it is empty, and starts with "./" if
// it is relative and does not start with a dot.
@(export)
rz_path_normalize_expand :: proc "c" (input: [^]u8, length: c.size_t) -> [^]u8 {
	copied := rz_str_ndup(input, int(length))
	path := rz_path_home_expand(copied)
	free(rawptr(copied))
	if str_is_empty(cstring(path)) {
		free(path)
		return ([^]u8)(rz_str_dup("."))
	}
	if path[0] == '.' || rz_file_is_abspath(cstring(path)) {
		return path
	}
	defer free(path)
	return ([^]u8)(rz_str_newf("./%s", path))
}

@(export)
rz_path_free :: proc "c" (path: ^Path) {
	if path != nil {
		free(path.prefix)
		rz_th_lock_free(path.prefix_mutex)
		free(path)
	}
}
