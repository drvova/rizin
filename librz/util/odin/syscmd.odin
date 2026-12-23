// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"
import "core:sys/posix"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_file_slurp :: proc(path: cstring, size: ^c.size_t) -> [^]u8 ---
	rz_file_slurp_lines :: proc(path: cstring, line, count: c.int) -> [^]u8 ---
	rz_file_slurp_lines_from_bottom :: proc(path: cstring, line: c.int) -> [^]u8 ---
	rz_sys_mkdirp :: proc(path: cstring) -> c.bool ---
}

@(private = "file")
NO_FILE :: "No such file or directory\n"

@(private = "file")
print_error :: proc "contextless" (message: cstring) {
	libc.fprintf(libc.stderr, "%s", message)
}

// Returns a new string with what follows the first space of command, or all of it
// if there is none, without surrounding white space. Returns nil if there is
// nothing.
@(private = "file")
path_argument :: proc "contextless" (command: cstring) -> [^]u8 {
	argument := cstring(libc.strchr(command, ' '))
	argument = cstring(([^]u8)(argument)[1:]) if argument != nil else command
	if ([^]u8)(argument)[0] == 0 {
		return nil
	}
	path := ([^]u8)(rz_str_dup(argument))
	if path != nil {
		rz_str_trim(path)
	}
	return path
}

@(private = "file")
compare_lines :: proc "c" (a, b, user: rawptr) -> c.int {
	return strcmp(cstring(a), cstring(b))
}

@(private = "file")
is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

// Returns the trimmed lines of text and the string which contains them. The last
// newline ends a line and does not start another one. lines is nil on failure.
@(private = "file")
split_lines :: proc "contextless" (text: cstring) -> (lines: ^List, storage: [^]u8) {
	length := strlen(text)
	if length > 0 && ([^]u8)(text)[length - 1] == '\n' {
		length -= 1
	}
	storage = str_new(([^]u8)(text), length)
	if storage == nil {
		return nil, nil
	}
	return rz_str_split_list(storage, "\n", 0), storage
}

// Read the file whose path is the argument of command and transform its content.
@(private = "file")
transform_file :: proc "contextless" (
	command: cstring,
	usage: cstring,
	transform: proc "c" (_: cstring) -> cstring,
) -> cstring {
	path := path_argument(command)
	if path == nil {
		print_error(usage)
		return nil
	}
	defer free(path)
	data := rz_file_slurp(cstring(path), nil)
	if data == nil {
		print_error(NO_FILE)
		return nil
	}
	defer free(data)
	return transform(cstring(data))
}

// The functions for files take a path, or a command followed by a space and the
// path. They return a new string, or nil after printing an error.

@(export)
rz_syscmd_sort :: proc "c" (file: cstring) -> cstring {
	if !precondition(file != nil) {
		return nil
	}
	return transform_file(file, "Usage: sort [file]\n", rz_syscmd_sort_str)
}

// Same as rz_syscmd_sort_str(). length is only written if input is not empty.
@(export)
rz_syscmd_sort_pipe :: proc "c" (input: cstring, length: ^c.int) -> cstring {
	sorted := rz_syscmd_sort_str(input)
	if sorted != nil {
		length^ = c.int(strlen(sorted))
	}
	return sorted
}

// Returns a new string with the sorted lines, or nil if input is empty.
@(export)
rz_syscmd_sort_str :: proc "c" (input: cstring) -> cstring {
	if is_empty(input) {
		return nil
	}
	lines, storage := split_lines(input)
	defer free(storage)
	if lines == nil {
		return nil
	}
	defer rz_list_free(lines)
	rz_list_sort(lines, compare_lines, nil)
	return rz_list_to_str(lines, '\n', true)
}

@(export)
rz_syscmd_head :: proc "c" (file: cstring, count: c.int) -> cstring {
	if !precondition(file != nil) {
		return nil
	}
	path := path_argument(file)
	if path == nil {
		print_error("Usage: head 7 [file]\n")
		return nil
	}
	defer free(path)
	data := rz_file_slurp_lines(cstring(path), 1, count)
	if data == nil {
		print_error(NO_FILE)
		return nil
	}
	return cstring(data)
}

@(export)
rz_syscmd_tail :: proc "c" (file: cstring, count: c.int) -> cstring {
	if !precondition(file != nil) {
		return nil
	}
	path := path_argument(file)
	if path == nil {
		print_error("Usage: tail 7 [file]\n")
		return nil
	}
	defer free(path)
	data := rz_file_slurp_lines_from_bottom(cstring(path), count)
	if data == nil {
		print_error(NO_FILE)
		return nil
	}
	return cstring(data)
}

@(export)
rz_syscmd_uniq :: proc "c" (file: cstring) -> cstring {
	if !precondition(file != nil) {
		return nil
	}
	return transform_file(file, "Usage: uniq [file]\n", rz_syscmd_uniq_str)
}

// Same as rz_syscmd_uniq_str(). length is only written if input is not empty.
@(export)
rz_syscmd_uniq_pipe :: proc "c" (input: cstring, length: ^c.int) -> cstring {
	unique := rz_syscmd_uniq_str(input)
	if unique != nil {
		length^ = c.int(strlen(unique))
	}
	return unique
}

// Returns a new string with the first of all equal lines, which do not need to be
// adjacent, or nil if input is empty.
@(export)
rz_syscmd_uniq_str :: proc "c" (input: cstring) -> cstring {
	if is_empty(input) {
		return nil
	}
	lines, storage := split_lines(input)
	defer free(storage)
	if lines == nil {
		return nil
	}
	defer rz_list_free(lines)
	unique := rz_list_uniq(lines, compare_lines, nil)
	if unique == nil {
		return nil
	}
	defer rz_list_free(unique)
	return rz_list_to_str(unique, '\n', true)
}

// Join the lines whose first fields, which end at a space, are equal. Both texts
// are modified.
@(private = "file")
join_lines :: proc "contextless" (text, other: [^]u8) -> cstring {
	lines := rz_str_split_list(text, "\n", 0)
	other_lines := rz_str_split_list(other, "\n", 0)
	joined := rz_list_newf(free)
	defer {
		rz_list_free(lines)
		rz_list_free(other_lines)
		rz_list_free(joined)
	}
	if lines == nil || other_lines == nil || joined == nil {
		return nil
	}
	for node := lines.head; node != nil; node = node.next {
		line := str_slice(cstring(node.val))
		field := 0
		for field < len(line) && line[field] != ' ' {
			field += 1
		}
		if field == len(line) {
			continue
		}
		for other_node := other_lines.head; other_node != nil; other_node = other_node.next {
			other_line := str_slice(cstring(other_node.val))
			if len(other_line) < field || string(other_line[:field]) != string(line[:field]) {
				continue
			}
			rest: cstring = " "
			if len(other_line) > field {
				if other_line[field] != ' ' {
					continue
				}
				rest = cstring(raw_data(other_line[field:]))
			}
			if result := rz_str_newf("%s%s", raw_data(line), rest); result != nil {
				rz_list_append(joined, rawptr(result))
			}
		}
	}
	return rz_list_to_str(joined, '\n', true)
}

@(export)
rz_syscmd_join :: proc "c" (file, other: cstring) -> cstring {
	if !precondition(file != nil && other != nil) {
		return nil
	}
	path, other_path := path_argument(file), path_argument(other)
	defer free(path)
	defer free(other_path)
	if path == nil || other_path == nil {
		print_error("Usage: join file1 file2\n")
		return nil
	}
	data := rz_file_slurp(cstring(path), nil)
	defer free(data)
	other_data := rz_file_slurp(cstring(other_path), nil)
	defer free(other_data)
	if data == nil || other_data == nil {
		print_error("No such files or directory\n")
		return nil
	}
	return join_lines(data, other_data)
}

@(export)
rz_syscmd_cat :: proc "c" (file: cstring) -> cstring {
	if !precondition(file != nil) {
		return nil
	}
	path := path_argument(file)
	if path == nil {
		print_error("Usage: cat [file]\n")
		return nil
	}
	defer free(path)
	data := rz_file_slurp(cstring(path), nil)
	if data == nil {
		print_error(NO_FILE)
	}
	return cstring(data)
}

// Create the directory in "mkdir [-p] directory" and its parents, which are
// created without "-p" as well. Returns nil, or a new string with an error.
@(export)
rz_syscmd_mkdir :: proc "c" (command: cstring) -> cstring {
	if !precondition(command != nil) {
		return nil
	}
	arguments := cstring(libc.strchr(command, ' '))
	if arguments != nil {
		arguments = rz_str_trim_head_ro(arguments)
	}
	if arguments == nil || strcmp(arguments, "-p") == 0 {
		return rz_str_dup("Usage: mkdir [-p] [directory]\n")
	}
	if rz_str_startswith(arguments, "-p ") {
		arguments = cstring(([^]u8)(arguments)[3:])
	}
	path := ([^]u8)(rz_str_dup(arguments))
	if path == nil {
		return nil
	}
	defer free(path)
	rz_str_trim(path)
	if !rz_sys_mkdirp(cstring(path)) && posix.errno() != .EEXIST {
		return rz_str_newf("Cannot create \"%s\"\n", path)
	}
	return nil
}
