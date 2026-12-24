#+build linux amd64
// SPDX-FileCopyrightText: 2009-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads the files in /proc/<pid>.
package rz_debug

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

// The size of the buffers for most files. They are read only partially if they
// are larger.
PROCESS_FILE_SIZE :: 4096

@(private = "file")
Process_Path :: [64]u8

@(private = "file")
process_path :: proc "contextless" (path: ^Process_Path, pid: c.int, name: cstring) -> cstring {
	libc.snprintf(raw_data(path), len(path), "/proc/%d/%s", pid, name)
	return cstring(raw_data(path))
}

// Reads the start of /proc/<pid>/<name> without the last byte, which is a
// newline or a NUL. Fails if the file is empty.
read_process_file :: proc "contextless" (pid: c.int, name: cstring, buffer: []u8) -> (text: string, ok: bool) {
	path: Process_Path
	// O_RDONLY
	fd := util.rz_sys_open(process_path(&path, pid, name), 0, 0)
	if fd == -1 {
		return "", false
	}
	defer posix.close(posix.FD(fd))
	length := posix.read(posix.FD(fd), raw_data(buffer), len(buffer))
	if length < 0 {
		util.rz_sys_perror_str("read")
	}
	if length < 1 {
		return "", false
	}
	return string(buffer[:length - 1]), true
}

// Returns the whole file, or nil. The caller has to free it. There is a NUL
// after its end.
slurp_process_file :: proc "contextless" (pid: c.int, name: cstring) -> []u8 {
	path: Process_Path
	size: c.size_t
	data := util.rz_file_slurp(process_path(&path, pid, name), &size)
	return data[:size] if data != nil else nil
}

// Returns the value of a field of /proc/<pid>/status. The name includes the
// colon. The file starts with the name of the process, which can contain any
// text except for a newline.
status_field :: proc "contextless" (status, name: string) -> (value: string, found: bool) {
	rest := status
	for line in next_procfs_line(&rest) {
		if len(line) >= len(name) && line[:len(name)] == name {
			return skip_procfs_spaces(line[len(name):]), true
		}
	}
	return "", false
}

// Returns 0 if there is no such field.
status_number :: proc "contextless" (status, name: string) -> c.int {
	value, _ := status_field(status, name)
	number, _ := take_procfs_number(&value, 10)
	return c.int(number)
}

// Returns the part of /proc/<pid>/stat behind the name of the process. The name
// is in parentheses and can contain any text.
stat_fields :: proc "contextless" (stat: string) -> string {
	#reverse for character, i in transmute([]u8)stat {
		if character == ')' {
			return stat[i + 1:]
		}
	}
	return ""
}

next_procfs_line :: proc "contextless" (text: ^string) -> (line: string, ok: bool) {
	if len(text) == 0 {
		return "", false
	}
	for i in 0 ..< len(text) {
		if text[i] == '\n' {
			line = text[:i]
			text^ = text[i + 1:]
			return line, true
		}
	}
	line = text^
	text^ = ""
	return line, true
}

skip_procfs_spaces :: proc "contextless" (text: string) -> string {
	start := 0
	for start < len(text) && (text[start] == ' ' || text[start] == '\t') {
		start += 1
	}
	return text[start:]
}

// Returns the next part of the text without spaces, "" at the end.
take_procfs_word :: proc "contextless" (text: ^string) -> string {
	rest := skip_procfs_spaces(text^)
	end := 0
	for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' && rest[end] != '\n' {
		end += 1
	}
	text^ = rest[end:]
	return rest[:end]
}

// Reads a number in base 10 or 16 behind spaces and removes it from the text.
// Negative ones are in two's complement.
take_procfs_number :: proc "contextless" (text: ^string, base: u64) -> (number: u64, ok: bool) {
	rest := skip_procfs_spaces(text^)
	is_negative := len(rest) > 0 && rest[0] == '-'
	i := int(is_negative)
	for ; i < len(rest); i += 1 {
		digit: u64
		switch character := rest[i]; character {
		case '0' ..= '9':
			digit = u64(character - '0')
		case 'a' ..= 'f':
			digit = u64(character - 'a') + 10
		case:
			digit = max(u64)
		}
		if digit >= base {
			break
		}
		number = number * base + digit
		ok = true
	}
	if ok {
		text^ = rest[i:]
	}
	return -number if is_negative else number, ok
}
