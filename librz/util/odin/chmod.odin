// SPDX-FileCopyrightText: 2011-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"
import "core:sys/posix"

when ODIN_OS != .Linux {
	#panic("chmod.odin is only tested on Linux")
}

// The bits of a mode without the file type.
@(private = "file")
ALL_PERMISSIONS :: 0o7777

@(private = "file")
Mode_Change :: struct {
	// '+', '-' or '='.
	operator: u8,
	bits:     u32,
	// The bits which '=' replaces.
	mask:     u32,
}

// Parse an octal number, or the letters "ugoa", "+-=" and "rwxs" in any order.
@(private = "file")
parse_mode :: proc "contextless" (text: cstring) -> (change: Mode_Change, ok: bool) {
	change = {'=', 0, ALL_PERMISSIONS}
	end: [^]u8
	octal := libc.strtol(text, &end, 8)
	if end[0] == 0 {
		change.bits = u32(octal & (ALL_PERMISSIONS ~ 0o1000))
		return change, true
	}
	mask: u32
	for letter in str_slice(text) {
		switch letter {
		case 'u':
			mask |= 0o4700
		case 'g':
			mask |= 0o2070
		case 'o':
			mask |= 0o0007
		case 'a':
			mask |= 0o6777
		case '+', '-', '=':
			change.operator = letter
		case 'r':
			change.bits |= 0o0444
		case 'w':
			change.bits |= 0o0222
		case 'x':
			change.bits |= 0o0111
		case 's':
			change.bits |= 0o6000
		case:
			libc.fprintf(libc.stderr, "%s: invalid mode\n", text)
			return
		}
	}
	if mask != 0 {
		change.bits &= mask
		change.mask = mask
	}
	return change, true
}

@(private = "file")
change_content :: proc "contextless" (path: cstring, change: Mode_Change) {
	status: posix.stat_t
	if posix.lstat(path, &status) != .OK || !posix.S_ISDIR(status.st_mode) {
		return
	}
	directory := posix.opendir(path)
	if directory == nil {
		libc.fprintf(libc.stderr, "opendir %s:", path)
		return
	}
	defer posix.closedir(directory)
	for entry := posix.readdir(directory); entry != nil; entry = posix.readdir(directory) {
		name := cstring(raw_data(&entry.d_name))
		if name == "." || name == ".." {
			continue
		}
		child := rz_file_path_join(path, name)
		if child != nil {
			change_mode(cstring(child), change, true)
			free(child)
		}
	}
}

@(private = "file")
change_mode :: proc "contextless" (path: cstring, change: Mode_Change, recursive: bool) -> bool {
	status: posix.stat_t
	if posix.stat(path, &status) != .OK {
		return false
	}
	mode := transmute(u32)status.st_mode
	switch change.operator {
	case '+':
		mode |= change.bits
	case '-':
		mode &~= change.bits
	case '=':
		mode = mode &~ change.mask | change.bits
	}
	if posix.chmod(path, transmute(posix.mode_t)mode) != .OK {
		libc.fprintf(libc.stderr, "chmod %s:", path)
		return false
	}
	if recursive {
		change_content(path, change)
	}
	return true
}

// Change the permissions of a file, and of everything in a directory if
// recursive is not 0. mode is an octal number or a symbolic mode like "u+x".
@(export)
rz_file_chmod :: proc "c" (path, mode: cstring, recursive: c.int) -> c.bool {
	change, ok := parse_mode(mode)
	return ok && change_mode(path, change, recursive != 0)
}
