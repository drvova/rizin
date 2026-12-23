// SPDX-FileCopyrightText: 2023-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"
import "core:sys/posix"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_file_is_regular :: proc(path: cstring) -> c.bool ---
	rz_path_home_expand :: proc(path: cstring) -> [^]u8 ---

	chdir :: proc(path: cstring) -> c.int ---
	getcwd :: proc(buffer: [^]u8, size: c.size_t) -> [^]u8 ---
	mkdir :: proc(path: cstring, mode: c.uint) -> c.int ---
	opendir :: proc(path: cstring) -> posix.DIR ---
	closedir :: proc(directory: posix.DIR) -> c.int ---
	readdir :: proc(directory: posix.DIR) -> ^posix.dirent ---
	open :: proc(path: cstring, flags: c.int, #c_vararg mode: ..any) -> c.int ---
	fopen :: proc(path, mode: cstring) -> ^libc.FILE ---
	truncate :: proc(path: cstring, size: i64) -> c.int ---
	ftruncate :: proc(fd: c.int, size: i64) -> c.int ---
}

// Mirrors RZ_PERM_* in rz_types.h.
@(private = "file")
Permission :: enum c.int {
	Execute = 0,
	Write   = 1,
	Read    = 2,
	Create  = 6,
}

// Returns a list of the names in the directory, or nil if it can't be opened or
// there is not enough memory.
@(export)
rz_sys_dir :: proc "c" (path: cstring) -> ^List {
	if !precondition(path != nil) {
		return nil
	}
	directory := opendir(path)
	if directory == nil {
		return nil
	}
	defer closedir(directory)
	list := rz_list_newf(free)
	if list == nil {
		return nil
	}
	for entry := readdir(directory); entry != nil; entry = readdir(directory) {
		name := rawptr(rz_str_dup(cstring(raw_data(&entry.d_name))))
		if name == nil || rz_list_append(list, name) == nil {
			free(name)
			rz_list_free(list)
			return nil
		}
	}
	return list
}

// The caller releases the working directory with free().
@(export)
rz_sys_getdir :: proc "c" () -> [^]u8 {
	return getcwd(nil, 0)
}

// Change the working directory. A leading ~ is the home directory.
@(export)
rz_sys_chdir :: proc "c" (path: cstring) -> c.bool {
	if !precondition(path != nil) {
		return false
	}
	expanded := rz_path_home_expand(path)
	defer free(expanded)
	return chdir(cstring(expanded) if expanded != nil else path) == 0
}

@(export)
rz_sys_mkdir :: proc "c" (path: cstring) -> c.bool {
	return mkdir(path, 0o755) != -1
}

@(private = "file")
make_directory :: proc "contextless" (path: cstring) -> bool {
	return rz_sys_mkdir(path) || posix.errno() == .EEXIST
}

// Create the directory and its missing parents. Slashes and backslashes
// separate them. Succeeds if the path exists.
@(export)
rz_sys_mkdirp :: proc "c" (path: cstring) -> c.bool {
	copied := ([^]u8)(rz_str_dup(path))
	if copied == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_mkdirp: Unable to allocate memory\n")
		return false
	}
	defer free(copied)
	for i := 1 if copied[0] == '/' else 0; copied[i] != 0; i += 1 {
		separator := copied[i]
		if separator != '/' && separator != '\\' {
			continue
		}
		copied[i] = 0
		if !make_directory(cstring(copied)) {
			rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_mkdirp: fail '%s' of '%s'\n", copied, path)
			return false
		}
		copied[i] = separator
	}
	return c.bool(make_directory(cstring(copied)))
}

@(export)
rz_sys_truncate_fd :: proc "c" (fd: c.int, length: u64) -> c.int {
	return ftruncate(fd, i64(length))
}

// Returns whether it succeeded, unlike rz_sys_truncate_fd().
@(export)
rz_sys_truncate :: proc "c" (path: cstring, size: u64) -> c.int {
	return c.int(truncate(path, i64(size)) == 0)
}

// Convert RZ_PERM_* to the flags of rz_sys_open(). Writing includes the
// permission to create the file.
@(export)
rz_sys_open_perms :: proc "c" (permissions: c.int) -> c.int {
	permissions := transmute(bit_set[Permission;c.int])permissions
	flags: c.int
	switch {
	case permissions >= {.Read, .Write}:
		flags = posix.O_RDWR
	case .Write in permissions:
		flags = posix.O_WRONLY
	case .Read in permissions:
		flags = posix.O_RDONLY
	}
	if permissions & {.Write, .Create} != {} {
		flags |= posix.O_CREAT
	}
	return flags
}

// Open a file with the flags and the mode of open(). A leading ~ is the home
// directory.
@(export)
rz_sys_open :: proc "c" (path: cstring, flags, mode: c.int) -> c.int {
	if !precondition(path != nil) {
		return -1
	}
	expanded := rz_path_home_expand(path)
	defer free(expanded)
	return open(cstring(expanded), flags, mode)
}

// Open a file with the mode of fopen(). Only regular files can be read. A
// leading ~ is the home directory.
@(export)
rz_sys_fopen :: proc "c" (path, mode: cstring) -> ^libc.FILE {
	if !precondition(path != nil && mode != nil) {
		return nil
	}
	expanded := rz_path_home_expand(path)
	defer free(expanded)
	may_create := libc.strchr(mode, 'w') != nil || libc.strchr(mode, 'a') != nil
	if may_create || rz_file_is_regular(cstring(expanded)) {
		return fopen(cstring(expanded), mode)
	}
	return nil
}
