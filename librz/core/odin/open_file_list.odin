// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the files which are open in the core.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
access_name :: proc "contextless" (descriptor: ^io.Descriptor) -> cstring {
	return "rw" if descriptor.perm & io.PERM_W != 0 else "r"
}

@(private = "file")
print_file_as_json :: proc "contextless" (pj: ^util.Pj, descriptor: ^io.Descriptor, fd: c.int, is_current: bool) {
	util.pj_o(pj)
	util.pj_kb(pj, "raised", c.bool(is_current))
	util.pj_ki(pj, "fd", fd)
	util.pj_ks(pj, "uri", descriptor.uri)
	util.pj_kn(pj, "from", 0)
	util.pj_kb(pj, "writable", descriptor.perm & io.PERM_W != 0)
	util.pj_ki(pj, "size", c.int(io.rz_io_desc_size(descriptor)))
	util.pj_end(pj)
}

@(private = "file")
print_file :: proc "contextless" (
	console: ^cons.Cons,
	descriptor: ^io.Descriptor,
	fd: c.int,
	index: c.int,
	is_current: bool,
) {
	size := io.rz_io_desc_size(descriptor)
	cons.rz_cons_printf(
		console,
		// An unknown size is printed as -1.
		"%c %d %d %s @ 0x0 ; %s size=%lld\n" if size == max(u64) else "%c %d %d %s @ 0x0 ; %s size=%llu\n",
		c.int('*' if is_current else '-'),
		index,
		fd,
		descriptor.uri,
		access_name(descriptor),
		size,
	)
}

@(export)
rz_core_file_print :: proc "c" (core: ^Core, mode: Output_Mode) -> c.bool {
	pj: ^util.Pj
	if mode == .Json {
		pj = util.pj_new()
		util.pj_a(pj)
	}
	current := io.rz_io_fd_get_current(core.io)
	index: c.int
	for node := core.files.head; node != nil; node = node.next {
		fd := (^Core_File)(node.val).fd
		descriptor := io.rz_io_desc_get(core.io, fd)
		if descriptor == nil {
			continue
		}
		if mode == .Json {
			print_file_as_json(pj, descriptor, fd, fd == current)
		} else {
			print_file(core.cons, descriptor, fd, index, fd == current)
		}
		index += 1
	}
	if mode == .Json {
		util.pj_end(pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
		util.pj_free(pj)
	}
	return true
}

@(private = "file")
has_binary_file :: proc "contextless" (core: ^Core, fd: c.int) -> bool {
	for node := core.bin.binfiles.head; node != nil; node = node.next {
		if (^binary.Bin_File)(node.val).fd == fd {
			return true
		}
	}
	return false
}

// Prints commands which open the files that were not loaded as a binary.
@(export)
rz_core_raw_file_print :: proc "c" (core: ^Core) -> c.bool {
	for node := core.files.head; node != nil; node = node.next {
		fd := (^Core_File)(node.val).fd
		descriptor := io.rz_io_desc_get(core.io, fd)
		if descriptor == nil || has_binary_file(core, fd) {
			continue
		}
		path := util.rz_file_abspath(descriptor.uri)
		defer util.free(path)
		maps := io.rz_io_map_get_for_fd(core.io, fd)
		if maps == nil {
			continue
		}
		defer util.rz_list_free(maps)
		for item := maps.head; item != nil; item = item.next {
			if mapped := (^io.Map)(item.val); mapped != nil {
				cons.rz_cons_printf(core.cons, "on %s 0x%llx\n", cstring(path), mapped.interval.addr)
			}
		}
	}
	return true
}

// Always returns 0.
@(export)
rz_core_file_binlist :: proc "c" (core: ^Core) -> c.int {
	if core.bin == nil || core.bin.binfiles == nil {
		return 0
	}
	for node := core.bin.binfiles.head; node != nil; node = node.next {
		fd := (^binary.Bin_File)(node.val).fd
		descriptor := io.rz_io_desc_get(core.io, fd)
		if descriptor == nil || rz_core_file_get_by_fd(core, fd) == nil {
			continue
		}
		cons.rz_cons_printf(
			core.cons,
			"%c %d %s ; %s\n",
			c.int('*' if core.io.descriptor == descriptor else '-'),
			fd,
			descriptor.uri,
			access_name(descriptor),
		)
	}
	rz_core_file_set_by_file(core, core.file)
	return 0
}
