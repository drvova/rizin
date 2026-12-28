// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"

// rz_file_rm(), rz_file_tmpdir(), rz_file_copy(), the mappings and all handling
// of paths have another implementation for Windows in file.c.
when ODIN_OS != .Linux {
	#panic("file.odin has no Windows version and is only tested on Linux")
}

// Number of symbolic links which are followed, same as in the Linux kernel.
@(private = "file")
MAX_LINKS :: 40

@(private = "file")
LINK_BUFFER_SIZE :: 4096

@(private = "file", default_calling_convention = "c")
foreign _ {
	mkstemps :: proc(template: cstring, suffix_length: c.int) -> c.int ---
}

// Whether text has no characters or is nil.
str_is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

// Returns the status of the file which path leads to.
@(private = "file")
file_status :: proc "contextless" (path: cstring) -> (status: posix.stat_t, ok: bool) {
	ok = posix.stat(path, &status) == .OK
	return
}

// Check if both paths lead to the same regular file, so that writing to one of
// them destroys the other.
is_same_file :: proc "contextless" (a, b: cstring) -> bool {
	a_status, a_ok := file_status(a)
	b_status, b_ok := file_status(b)
	return(
		a_ok &&
		b_ok &&
		posix.S_ISREG(a_status.st_mode) &&
		a_status.st_dev == b_status.st_dev &&
		a_status.st_ino == b_status.st_ino \
	)
}

// Check if the content of source would be lost by removing destination before it
// is moved there.
is_lost_without :: proc "contextless" (source, destination: cstring) -> bool {
	if !is_same_file(source, destination) {
		return false
	}
	source_status, destination_status: posix.stat_t
	if posix.lstat(source, &source_status) != .OK || posix.lstat(destination, &destination_status) != .OK {
		return true
	}
	if posix.S_ISLNK(destination_status.st_mode) {
		// source may be a link to the link destination.
		return posix.S_ISLNK(source_status.st_mode)
	}
	if destination_status.st_nlink > 1 {
		source_path := rz_path_realpath(source)
		defer free(source_path)
		destination_path := rz_path_realpath(destination)
		defer free(destination_path)
		is_other_hard_link :=
			source_path != nil && destination_path != nil && cstring(source_path) != cstring(destination_path)
		return !is_other_hard_link
	}
	return true
}

@(export)
rz_file_is_regular :: proc "c" (path: cstring) -> c.bool {
	if str_is_empty(path) {
		return false
	}
	status, ok := file_status(path)
	return ok && posix.S_ISREG(status.st_mode)
}

@(export)
rz_file_is_directory :: proc "c" (path: cstring) -> c.bool {
	if str_is_empty(path) {
		return false
	}
	status, ok := file_status(path)
	return ok && posix.S_ISDIR(status.st_mode)
}

// Whether path, which can start with "~", is a regular file.
@(export)
rz_file_exists :: proc "c" (path: cstring) -> c.bool {
	if str_is_empty(path) {
		return false
	}
	absolute := rz_file_abspath(path)
	defer free(absolute)
	return rz_file_is_regular(cstring(absolute))
}

// Same as rz_file_exists() with a formatted path.
@(export)
rz_file_fexists :: proc "c" (format: cstring, #c_vararg args: ..any) -> c.bool {
	path: String_Buffer
	defer rz_strbuf_fini(&path)
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	return rz_file_exists(cstring(rz_strbuf_vsetf(&path, format, va_list_argument(&arguments))))
}

// Returns the size, or 0 if the file does not exist.
@(export)
rz_file_size :: proc "c" (path: cstring) -> u64 {
	if !precondition(!str_is_empty(path)) {
		return 0
	}
	status, ok := file_status(path)
	return u64(status.st_size) if ok else 0
}

// Check the extension of a C source file.
@(export)
rz_file_is_c :: proc "c" (path: cstring) -> c.bool {
	if !precondition(path != nil) {
		return false
	}
	switch rz_str_lchr(path, '.') {
	case ".cparse", ".c", ".h":
		return true
	}
	return false
}

// Whether path starts with a slash or a drive letter.
@(export)
rz_file_is_abspath :: proc "c" (path: cstring) -> c.bool {
	if !precondition(!str_is_empty(path)) {
		return false
	}
	bytes := ([^]u8)(path)
	return bytes[1] == ':' || bytes[0] == '/'
}

// Returns the part of path after the last slash.
@(export)
rz_file_basename :: proc "c" (path: cstring) -> cstring {
	if !precondition(path != nil) {
		return nil
	}
	slash := rz_str_lchr(path, '/')
	return cstring(([^]u8)(slash)[1:]) if slash != nil else path
}

// Same as rz_file_basename(), but backslashes separate components too.
@(export)
rz_file_dos_basename :: proc "c" (path: cstring) -> cstring {
	if !precondition(path != nil) {
		return nil
	}
	name := rz_file_basename(path)
	backslash := rz_str_lchr(name, '\\')
	return cstring(([^]u8)(backslash)[1:]) if backslash != nil else name
}

// Returns a copy of path up to the last slash, or backslash if it has no slash.
// Without both it is empty, or the dots which path starts with.
@(export)
rz_file_dirname :: proc "c" (path: cstring) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	length: uintptr
	bytes := ([^]u8)(path)
	if slash := rz_str_lchr(path, '/'); slash != nil {
		length = max(uintptr(rawptr(slash)) - uintptr(rawptr(path)), 1)
	} else {
		if backslash := rz_str_lchr(path, '\\'); backslash != nil {
			length = uintptr(rawptr(backslash)) - uintptr(rawptr(path))
		}
		if length == 0 && bytes[0] == '.' {
			length = 2 if bytes[1] == '.' else 1
		}
	}
	return str_new(bytes, c.size_t(length))
}

// Returns the absolute path of a file, relative to directory. Symbolic links are
// resolved if the file exists. A URL is returned unchanged.
@(export)
rz_file_abspath_rel :: proc "c" (directory, path: cstring) -> [^]u8 {
	if str_is_empty(path) || path == "." || path == "./" {
		return ([^]u8)(rz_str_dup(directory))
	}
	if strstr(path, "://") != nil {
		return ([^]u8)(rz_str_dup(path))
	}
	absolute := rz_path_home_expand(path)
	if absolute == nil {
		return nil
	}
	if directory != nil && absolute[0] != '/' {
		joined := ([^]u8)(rz_str_newf("%s/%s", directory, absolute))
		free(absolute)
		if joined == nil {
			return nil
		}
		absolute = joined
	}
	resolved := rz_path_realpath(cstring(absolute))
	if resolved == nil {
		return absolute
	}
	free(absolute)
	return resolved
}

// Same as rz_file_abspath_rel() with the working directory. Returns nil if that
// is needed but was removed.
@(export)
rz_file_abspath :: proc "c" (path: cstring) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	directory := rz_sys_getdir()
	defer free(directory)
	absolute := rz_file_abspath_rel(cstring(directory), path)
	if directory == nil && absolute != nil && (absolute[0] == 0 || !rz_file_is_abspath(cstring(absolute))) {
		free(absolute)
		return nil
	}
	return absolute
}

@(private = "file")
skip_slashes :: proc "contextless" (path: []u8) -> []u8 {
	path := path
	for len(path) != 0 && path[0] == '/' {
		path = path[1:]
	}
	return path
}

// Split path into its first component, which is empty if there is none, and the
// rest.
@(private = "file")
split_component :: proc "contextless" (path: []u8) -> (component, rest: []u8) {
	relative := skip_slashes(path)
	length := 0
	for length < len(relative) && relative[length] != '/' {
		length += 1
	}
	return relative[:length], relative[length:]
}

// Returns the path which leads from the directory base to path. Both must be
// absolute or relative to the same directory. They are only compared as strings.
@(export)
rz_file_relpath :: proc "c" (base, path: cstring) -> [^]u8 {
	base, path := str_slice(base), str_slice(path)
	for {
		base_component, base_rest := split_component(base)
		component, rest := split_component(path)
		if len(component) == 0 || string(base_component) != string(component) {
			break
		}
		base, path = base_rest, rest
	}
	path = skip_slashes(path)

	levels := 0
	for {
		component: []u8
		component, base = split_component(base)
		if len(component) == 0 {
			break
		}
		levels += 1
	}

	UP :: "../"
	relative := ([^]u8)(malloc(c.size_t(levels * len(UP) + len(path) + 1)))
	if relative == nil {
		return nil
	}
	for i in 0 ..< levels {
		copy_slice(relative[i * len(UP):][:len(UP)], transmute([]u8)string(UP))
	}
	end := relative[levels * len(UP):]
	copy_slice(end[:len(path)], path)
	end[len(path)] = 0
	return relative
}

// Convert between the separators of this system and slashes, which are the same.
@(export)
rz_file_path_local_to_unix :: proc "c" (path: cstring) -> [^]u8 {
	return ([^]u8)(rz_str_dup(path))
}

@(export)
rz_file_path_unix_to_local :: proc "c" (path: cstring) -> [^]u8 {
	return ([^]u8)(rz_str_dup(path))
}

// Returns both paths with one separator between them. base is returned unchanged
// if path is nil, and path if base is empty.
@(export)
rz_file_path_join :: proc "c" (base, path: cstring) -> [^]u8 {
	if !precondition(base != nil) {
		return nil
	}
	base := str_slice(base)
	if len(base) == 0 {
		return ([^]u8)(rz_str_dup(path))
	}
	if path == nil {
		return str_new(raw_data(base), c.size_t(len(base)))
	}
	path := str_slice(path)
	separator := 0 if base[len(base) - 1] == '/' else 1
	length := len(base) + separator + len(path)
	joined := ([^]u8)(malloc(c.size_t(length) + 1))
	if joined == nil {
		return nil
	}
	copy_slice(joined[:len(base)], base)
	joined[len(base)] = '/'
	end := joined[len(base) + separator:]
	copy_slice(end[:len(path)], path)
	joined[length] = 0
	return joined
}

// Search a file in the directories of the environment variable PATH. Returns its
// path, or a copy of name if it is not found. A name which starts with "./" is not
// searched, and the result is nil if it does not exist.
@(export)
rz_file_path :: proc "c" (name: cstring) -> [^]u8 {
	if !precondition(name != nil) {
		return nil
	}
	if rz_str_startswith(name, "./") {
		return rz_file_abspath(name) if rz_file_exists(name) else nil
	}
	directories := rz_sys_getenv("PATH")
	defer free(directories)
	next := directories
	for next != nil {
		directory := next
		next = libc.strchr(cstring(directory), ':')
		if next != nil {
			next[0] = 0
			next = next[1:]
		}
		if directory[0] == 0 {
			continue
		}
		path := ([^]u8)(rz_str_newf("%s/%s", directory, name))
		if rz_file_exists(cstring(path)) {
			return path
		}
		free(path)
	}
	return ([^]u8)(rz_str_dup(name))
}

// Returns the path of the shell.
@(export)
rz_file_binsh :: proc "c" () -> [^]u8 {
	shell := rz_sys_getenv("SHELL")
	if !str_is_empty(cstring(shell)) {
		return shell
	}
	free(shell)
	shell = rz_file_path("sh")
	if !str_is_empty(cstring(shell)) {
		return shell
	}
	free(shell)
	return ([^]u8)(rz_str_dup("/bin/sh"))
}

// Returns the path of a file in root, which path can't leave with "..".
@(export)
rz_file_root :: proc "c" (root, path: cstring) -> [^]u8 {
	if !precondition(root != nil && path != nil) {
		return nil
	}
	inner := ([^]u8)(rz_str_dup(path))
	defer free(inner)
	for key in ([3]cstring{"..", "./", "//"}) {
		for inner != nil && strstr(cstring(inner), key) != nil {
			inner = rz_str_replace(inner, key, "", 1)
		}
	}
	if inner == nil {
		return nil
	}
	return ([^]u8)(rz_str_newf("%s/%s", root, inner))
}

// Follow symbolic links. Returns the target of the last one, or path if it is no
// link. Relative targets are looked up in the working directory. Returns nil if
// there are too many links.
@(export)
rz_file_readlink :: proc "c" (path: cstring) -> [^]u8 {
	if !precondition(!str_is_empty(path)) {
		return nil
	}
	buffers: [2][LINK_BUFFER_SIZE]u8 = ---
	rz_str_ncpy(raw_data(&buffers[0]), path, LINK_BUFFER_SIZE)
	link := path
	for i in 0 ..= MAX_LINKS {
		current, target := &buffers[i % 2], &buffers[(i + 1) % 2]
		length := posix.readlink(link, raw_data(target), LINK_BUFFER_SIZE - 1)
		if length < 0 {
			return ([^]u8)(rz_str_dup(cstring(raw_data(current))))
		}
		target[length] = 0
		link = cstring(raw_data(target))
	}
	return nil
}

// Remove a file or an empty directory.
@(export)
rz_file_rm :: proc "c" (path: cstring) -> c.bool {
	if str_is_empty(path) {
		return false
	}
	if rz_file_is_directory(path) {
		return posix.rmdir(path) == .OK
	}
	return posix.unlink(path) == .OK
}

// Returns the directory for temporary files, also if it does not exist.
@(export)
rz_file_tmpdir :: proc "c" () -> [^]u8 {
	path := rz_sys_getenv("TMPDIR")
	if str_is_empty(cstring(path)) {
		free(path)
		path = ([^]u8)(rz_str_dup("/tmp"))
	}
	if !rz_file_is_directory(cstring(path)) {
		libc.fprintf(libc.stderr, "Cannot find temporary directory '%s'\n", path)
	}
	return path
}

// Returns a path for a temporary file, which is not created. The name is different for each
// call and process, but another program can create a file with it first, so prefer
// rz_file_mkstemp().
@(export)
rz_file_temp :: proc "c" (prefix: cstring) -> [^]u8 {
	directory := rz_file_tmpdir()
	defer free(directory)
	return(
		([^]u8)(
			rz_str_newf(
				"%s/%s.%llx.%x.%08x",
				directory,
				prefix if prefix != nil else "",
				c.ulonglong(rz_time_now()),
				rz_sys_getpid(),
				rz_num_rand32(max(u32)),
			),
		) \
	)
}

// Create a temporary file with a unique name. A "*" in prefix separates the start
// of the name from its end. Returns a descriptor and stores the path in name,
// which can be nil. Returns -1 and stores nil on failure.
@(export)
rz_file_mkstemp :: proc "c" (prefix: cstring, name: ^[^]u8) -> c.int {
	directory := rz_file_tmpdir()
	defer free(directory)
	start := str_slice(prefix if prefix != nil else "rz")
	suffix: cstring = ""
	for character, i in start {
		if character == '*' {
			suffix = cstring(raw_data(start[i:])[1:])
			start = start[:i]
			break
		}
	}
	path := rz_str_newf("%s/rz.%.*s.XXXXXX%s", directory, c.int(len(start)), raw_data(start), suffix)
	mask := posix.umask({.IWGRP, .IWOTH})
	fd := mkstemps(path, c.int(strlen(suffix)))
	posix.umask(mask)
	if name != nil {
		name^ = ([^]u8)(path) if fd != -1 else nil
	}
	if name == nil || fd == -1 {
		free(rawptr(path))
	}
	return fd
}

// Append the paths of all files in directory whose name matches pattern. directory
// ends with a slash. depth is the number of levels to search.
@(private = "file")
search_files :: proc "contextless" (directory, pattern: cstring, files: ^List, depth: c.int) {
	if depth < 1 {
		return
	}
	names := rz_sys_dir(directory)
	if names == nil {
		return
	}
	defer rz_list_free(names)
	for node := names.head; node != nil; node = node.next {
		name := cstring(node.val)
		if name == "." || name == ".." {
			continue
		}
		path := rz_str_newf("%s%s", directory, name)
		if path == nil {
			return
		}
		if rz_file_is_directory(path) {
			subdirectory := rz_str_newf("%s/", path)
			if subdirectory != nil {
				search_files(subdirectory, pattern, files, depth - 1)
				free(rawptr(subdirectory))
			}
		} else if rz_str_glob(name, pattern) {
			if rz_list_append(files, rawptr(path)) != nil {
				continue
			}
		}
		free(rawptr(path))
	}
}

// Returns a list of the files whose name matches the part of pattern after the
// last slash before its first "*". If that is a "**", max_depth levels of
// directories are searched, otherwise only one. A pattern without "*" is the only
// element, also if there is no such file.
@(export)
rz_file_globsearch :: proc "c" (pattern: cstring, max_depth: c.int) -> ^List {
	files := rz_list_newf(free)
	pattern_bytes := ([^]u8)(pattern)
	star := libc.strchr(pattern, '*')
	if star == nil {
		rz_list_append(files, rawptr(rz_str_dup(pattern)))
		return files
	}
	length := int(uintptr(star) - uintptr(pattern_bytes))
	for length > 0 && pattern_bytes[length - 1] != '/' {
		length -= 1
	}
	directory: [^]u8
	switch {
	case length == 0:
		directory = ([^]u8)(rz_str_dup("./"))
	case pattern_bytes[0] == '~' && pattern_bytes[1] == '/':
		subpath := str_new(pattern_bytes[2:], c.size_t(length - 2))
		directory = rz_str_home(cstring(subpath) if subpath != nil else "")
		free(subpath)
	case:
		directory = str_new(pattern_bytes, c.size_t(length))
	}
	if directory == nil {
		rz_list_free(files)
		return nil
	}
	defer free(directory)
	search_files(cstring(directory), cstring(pattern_bytes[length:]), files, max_depth if star[1] == '*' else 1)
	return files
}
