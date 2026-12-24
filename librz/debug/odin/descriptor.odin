// SPDX-FileCopyrightText: 2010-2013 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import util "rz:util/odin"

@(export)
rz_debug_desc_new :: proc "c" (fd: c.int, path: cstring, perm, type, offset: c.int) -> ^Debug_Descriptor {
	descriptor := (^Debug_Descriptor)(util.malloc(size_of(Debug_Descriptor)))
	if descriptor != nil {
		descriptor^ = {
			fd     = fd,
			path   = util.rz_str_dup(path),
			perm   = perm,
			type   = type,
			offset = u64(offset),
		}
	}
	return descriptor
}

@(export)
rz_debug_desc_free :: proc "c" (descriptor: ^Debug_Descriptor) {
	if descriptor != nil {
		util.free(rawptr(descriptor.path))
		util.free(descriptor)
	}
}

// The descriptors of the debugged process. nil if there is no plugin.
@(private = "file")
operations :: proc "contextless" (debug: ^Debug) -> ^Debug_Descriptor_Plugin {
	return &debug.cur.desc if debug != nil && debug.cur != nil else nil
}

@(export)
rz_debug_desc_open :: proc "c" (debug: ^Debug, path: cstring) -> c.int {
	desc := operations(debug)
	return desc.open(path) if desc != nil && desc.open != nil else 0
}

@(export)
rz_debug_desc_close :: proc "c" (debug: ^Debug, fd: c.int) -> c.int {
	desc := operations(debug)
	return desc.close(fd) if desc != nil && desc.close != nil else 0
}

@(export)
rz_debug_desc_dup :: proc "c" (debug: ^Debug, fd, new_fd: c.int) -> c.int {
	desc := operations(debug)
	return desc.dup(fd, new_fd) if desc != nil && desc.dup != nil else 0
}

@(export)
rz_debug_desc_read :: proc "c" (debug: ^Debug, fd: c.int, addr: u64, length: c.int) -> c.int {
	desc := operations(debug)
	return desc.read(fd, addr, length) if desc != nil && desc.read != nil else 0
}

@(export)
rz_debug_desc_seek :: proc "c" (debug: ^Debug, fd: c.int, addr: u64) -> c.int {
	desc := operations(debug)
	return desc.seek(fd, addr) if desc != nil && desc.seek != nil else 0
}

@(export)
rz_debug_desc_write :: proc "c" (debug: ^Debug, fd: c.int, addr: u64, length: c.int) -> c.int {
	desc := operations(debug)
	return desc.write(fd, addr, length) if desc != nil && desc.write != nil else 0
}
