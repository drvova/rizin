// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands o for files. See also open_map_commands.odin, open_binary_commands.odin and
// reopen_commands.odin.
package rz_core

import "core:c"
import "core:c/libc"
import analysis "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
address_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> u64 {
	return data_number(core, argv[2]) if argc > 2 else 0
}

@(private = "file")
permission_argument :: proc "contextless" (argc: c.int, argv: [^]cstring, default: c.int) -> c.int {
	return util.rz_str_rwx(argv[3]) if argc > 3 else default
}

@(private = "file")
open_with_binary :: proc "contextless" (
	core: ^Core,
	file: cstring,
	addr: u64,
	perm: c.int,
	is_writable: c.bool,
) -> Command_Status {
	if util.str_is_empty(file) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open empty file name\n")
		return .Error
	}
	return data_status(bool(rz_core_file_open_load(core, file, addr, perm, is_writable)))
}

@(export)
rz_open_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := address_argument(core, argc, argv)
	perm := permission_argument(argc, argv, io.PERM_R)
	return open_with_binary(core, argv[1], addr, perm, false)
}

@(export)
rz_open_write_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := address_argument(core, argc, argv)
	perm := permission_argument(argc, argv, io.PERM_RW)
	return open_with_binary(core, argv[1], addr, perm, true)
}

@(private = "file")
open_without_binary :: proc "contextless" (core: ^Core, uri: cstring, addr: u64, perm: c.int) -> Command_Status {
	if util.str_is_empty(uri) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open empty file name\n")
		return .Error
	}
	uri := cstring("malloc://512") if uri == "=" else uri
	descriptor := io.rz_io_open_at(core.io, uri, perm, 0o644, addr, nil)
	if descriptor == nil || descriptor.fd == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open '%s' at %llx.\n", uri, addr)
		return .Error
	}
	core.num.value = u64(descriptor.fd)
	rz_core_block_read(core)
	return .Ok
}

@(export)
rz_open_nobin_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := address_argument(core, argc, argv)
	return open_without_binary(core, argv[1], addr, permission_argument(argc, argv, io.PERM_R))
}

@(export)
rz_open_nobin_write_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := address_argument(core, argc, argv)
	return open_without_binary(core, argv[1], addr, permission_argument(argc, argv, io.PERM_RW))
}

// Opens a copy of the bytes at the current offset.
@(export)
rz_open_malloc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := c.int(data_number(core, argv[1]))
	if length <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid length %d.\n", length)
		return .Error
	}
	return data_status(bool(rz_core_file_malloc_copy_chunk(core, c.size_t(length), core.offset)))
}

// Starts again with an empty core and the file.
open_in_new_core :: proc "contextless" (core: ^Core, file: cstring) -> Command_Status {
	if core.tasks.current_task != core.tasks.main_task {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"This command can only be executed on the main task!\n",
		)
		return .Error
	}
	if util.str_is_empty(file) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open empty file name\n")
		return .Error
	}
	// the name can belong to the core
	path := util.rz_str_dup(file)
	if path == nil {
		return .Error
	}
	defer util.free(rawptr(path))
	rz_core_task_sync_end(&core.tasks)
	rz_core_fini(core)
	rz_core_init(core)
	rz_core_task_sync_begin(&core.tasks)
	if rz_core_file_open(core, path, io.PERM_R, 0) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file '%s'\n", path)
		return .Error
	}
	base := config.rz_config_get_i(core.config, "bin.baddr")
	return data_status(bool(rz_core_bin_load(core, nil, base)))
}

@(export)
rz_open_core_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return open_in_new_core(core, argv[1])
}

@(export)
rz_open_close_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if util.rz_num_is_valid_input(nil, argv[1]) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid fd: %s\n", argv[1])
		return .Error
	}
	fd := c.int(util.rz_num_math_ut64(nil, argv[1]))
	if !rz_core_file_close_fd(core, fd) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unable to find file descriptor %d\n", fd)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_close_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_file_close_fd(core, -1)
	io.rz_io_close_all(core.io)
	binary.rz_bin_file_delete_all(core.bin)
	analysis.rz_analysis_purge(core.analysis)
	flag.rz_flag_unset_all(core.flags)
	util.rz_log(#procedure, #file, #line, .Info, nil, "Close all files\n")
	return .Ok
}

@(export)
rz_open_arch_bits_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	bits := u16(data_number(core, argv[2]))
	file := data_argument(argc, argv, 3)
	return data_status(bool(rz_core_bin_set_arch_bits(core, file, argv[1], bits)))
}

@(export)
rz_open_use_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := c.int(util.rz_num_math_ut64(nil, argv[1]))
	for node := core.files.head; node != nil; node = node.next {
		file := (^Core_File)(node.val)
		if file.fd != fd {
			continue
		}
		core.file = file
		io.rz_io_use_fd(core.io, fd)
		bin_file := binary.rz_bin_file_find_by_fd(core.bin, u32(fd))
		if bin_file == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find binfile with fd %d\n", fd)
			return .Error
		}
		rz_core_bin_raise(core, bin_file.id)
		rz_core_block_read(core)
		util.rz_log(#procedure, #file, #line, .Info, nil, "Switched to fd %d (%s)\n", fd, bin_file.file)
		return .Ok
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find any opened file with fd %d\n", fd)
	return .Error
}

@(private = "file")
prioritize :: proc "contextless" (core: ^Core, fd: c.int) -> Command_Status {
	if fd <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Wrong file descriptor %d\n", fd)
		return .Error
	}
	if fd == io.rz_io_fd_get_current(core.io) {
		return .Ok
	}
	if !io.rz_io_use_fd(core.io, fd) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not use IO fd %d\n", fd)
		return .Error
	}
	rz_core_block_read(core)
	file := binary.rz_bin_file_find_by_fd(core.bin, u32(fd))
	if file != nil && !rz_core_bin_raise(core, file.id) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not use bin id %d\n", file.id)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_prioritize_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return prioritize(core, libc.atoi(argv[1]))
}

@(export)
rz_open_prioritize_next_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return prioritize(core, io.rz_io_fd_get_next(core.io, io.rz_io_fd_get_current(core.io)))
}

@(export)
rz_open_prioritize_prev_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return prioritize(core, io.rz_io_fd_get_prev(core.io, io.rz_io_fd_get_current(core.io)))
}

@(export)
rz_open_prioritize_next_rotate_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := io.rz_io_fd_get_next(core.io, io.rz_io_fd_get_current(core.io))
	return prioritize(core, fd if fd != -1 else io.rz_io_fd_get_lowest(core.io))
}

// Whether fd is a file made of the content of source, like one with patched relocations. It
// reads from the fd of the binary, so it would read from itself after an exchange.
@(private = "file")
is_derived_file :: proc "contextless" (core: ^Core, fd, source: c.int) -> bool {
	descriptor := io.rz_io_desc_get(core.io, fd)
	if descriptor == nil ||
	   !util.rz_str_startswith(descriptor.uri, "vfile://") ||
	   util.rz_str_endswith(descriptor.uri, "/reloc-targets") {
		return false
	}
	id := u32(libc.strtoul(cstring(([^]u8)(descriptor.uri)[len("vfile://"):]), nil, 10))
	file := binary.rz_bin_file_find_by_id(core.bin, id)
	return file != nil && file.fd == source
}

@(export)
rz_open_exchange_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	a := c.int(util.rz_num_math_ut64(nil, argv[1]))
	b := c.int(util.rz_num_math_ut64(nil, argv[2]))
	is_valid := a != -1 && b != -1 && a != b && !is_derived_file(core, a, b) && !is_derived_file(core, b, a)
	if !is_valid || !io.rz_io_desc_exchange(core.io, a, b) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not exchange file descriptor %d and %d.\n",
			a,
			b,
		)
		return .Error
	}
	rz_core_block_read(core)
	return .Ok
}

@(private = "file")
print_descriptor :: proc "contextless" (core: ^Core, state: ^Command_Output, descriptor: ^io.Descriptor) {
	is_raised := descriptor.io != nil && descriptor.io.descriptor == descriptor
	size := io.rz_io_desc_size(descriptor)
	access := util.rz_str_rwx_i(descriptor.perm)
	#partial switch state.mode {
	case .Standard:
		mark := c.int('*' if is_raised else '-')
		cons.rz_cons_printf(
			core.cons,
			"%2d %c %s 0x%08llx %s\n",
			descriptor.fd,
			mark,
			access,
			size,
			descriptor.uri,
		)
	case .Quiet:
		cons.rz_cons_printf(core.cons, "%d\n", descriptor.fd)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_kb(pj, "raised", c.bool(is_raised))
		util.pj_kN(pj, "fd", i64(descriptor.fd))
		util.pj_ks(pj, "uri", descriptor.uri)
		util.pj_kn(pj, "from", 0)
		util.pj_kb(pj, "writable", descriptor.perm & io.PERM_W != 0)
		util.pj_kN(pj, "size", i64(size))
		util.pj_end(pj)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"dbsXs",
			descriptor.fd,
			c.int(is_raised),
			access,
			size,
			descriptor.uri,
		)
	}
}

@(private = "file")
set_columns :: proc "contextless" (state: ^Command_Output) {
	rz_cmd_state_output_set_columnsf(
		state,
		"dbsXs",
		cstring("fd"),
		cstring("raised"),
		cstring("perm"),
		cstring("size"),
		cstring("uri"),
	)
}

@(export)
rz_open_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	set_columns(state)
	descriptors := util.rz_id_storage_list(core.io.files)
	defer util.rz_list_free(descriptors)
	if descriptors != nil {
		for node := descriptors.head; node != nil; node = node.next {
			print_descriptor(core, state, (^io.Descriptor)(node.val))
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_open_show_current_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	mapped := io.rz_io_map_get(core.io, core.offset)
	if mapped == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not find any map at current address %llx.\n",
			core.offset,
		)
		return .Error
	}
	descriptor := io.rz_io_desc_get(core.io, mapped.fd)
	if descriptor == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find file for map fd %d.\n", mapped.fd)
		return .Error
	}
	set_columns(state)
	print_descriptor(core, state, descriptor)
	return .Ok
}

// Shows a bar for the size of a file in relation to the largest one.
@(private = "file")
print_size_bar :: proc "contextless" (core: ^Core, descriptor: ^io.Descriptor, largest: u64) {
	is_raised := descriptor.io != nil && descriptor.io.descriptor == descriptor
	size := io.rz_io_desc_size(descriptor)
	mark := c.int('*' if is_raised else '-')
	cons.rz_cons_printf(
		core.cons,
		"%2d %c %s 0x%08llx ",
		descriptor.fd,
		mark,
		util.rz_str_rwx_i(descriptor.perm),
		size,
	)
	options := cons.Bar_Options {
		unicode  = config.rz_config_get_b(core.config, "scr.utf8"),
		thinline = !config.rz_config_get_b(core.config, "scr.hist.block"),
		offset   = config.rz_config_get_b(core.config, "hex.offset"),
		color    = config.rz_config_get_i(core.config, "scr.color") != 0,
	}
	percent := c.int(100.0 * f64(size) / f64(largest)) if largest != 0 else 0
	bar := cons.rz_progressbar(&options, percent, cons.rz_cons_get_size(core.cons, nil) - 40)
	if bar == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot generate progressbar\n")
	} else {
		text := util.rz_strbuf_drain(bar)
		cons.rz_cons_strcat(core.cons, cstring(text))
		util.free(text)
	}
	cons.rz_cons_printf(core.cons, " %s\n", descriptor.uri)
}

@(export)
rz_open_list_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	descriptors := util.rz_id_storage_list(core.io.files)
	if descriptors == nil {
		return .Ok
	}
	defer util.rz_list_free(descriptors)
	largest: u64
	for node := descriptors.head; node != nil; node = node.next {
		largest = max(largest, io.rz_io_desc_size((^io.Descriptor)(node.val)))
	}
	for node := descriptors.head; node != nil; node = node.next {
		print_size_bar(core, (^io.Descriptor)(node.val), largest)
	}
	return .Ok
}
