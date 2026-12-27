// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands wc for the cache of all files and wcp for the one of a file.
package rz_core

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The range of the arguments, which starts at the current offset and has the size of a block
// by default.
@(private = "file")
range_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (from, to: u64) {
	from = data_number(core, argv[1]) if argc > 1 else core.offset
	to = data_number(core, argv[2]) if argc > 2 else from + u64(core.blocksize)
	return
}

@(export)
rz_write_cache_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_io_cache_print(core, state)
}

@(export)
rz_write_cache_remove_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	from, to := range_argument(core, argc, argv)
	count := io.rz_io_cache_invalidate(core.io, from, to)
	util.rz_log(#procedure, #file, #line, .Info, nil, "Invalidated %d cache(s)\n", count)
	rz_core_block_read(core)
	return .Ok
}

@(export)
rz_write_cache_remove_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	io.rz_io_cache_reset(core.io, core.io.cached)
	return .Ok
}

@(export)
rz_write_cache_commit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	from, to := range_argument(core, argc, argv)
	io.rz_io_cache_commit(core.io, from, to)
	return .Ok
}

@(export)
rz_write_cache_commit_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	io.rz_io_cache_commit(core.io, 0, max(u64))
	rz_core_block_read(core)
	return .Ok
}

// The file of the first argument, or the current one.
@(private = "file")
descriptor_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> ^io.Descriptor {
	descriptor := core.io.descriptor
	if argc > 1 {
		fd := c.int(data_number(core, argv[1]))
		if fd < 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid fd argument %d.\n", fd)
			return nil
		}
		descriptor = io.rz_io_desc_get(core.io, fd)
	}
	if descriptor == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot retrieve valid file.\n")
	}
	return descriptor
}

@(export)
rz_write_pcache_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	descriptor := descriptor_argument(core, argc, argv)
	return rz_core_io_pcache_print(core, descriptor, state) if descriptor != nil else .Error
}

@(export)
rz_write_pcache_commit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	descriptor := descriptor_argument(core, argc, argv)
	return data_status(descriptor != nil && bool(io.rz_io_desc_cache_commit(descriptor)))
}
