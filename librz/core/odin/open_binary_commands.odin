// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ob for binaries.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(export)
rz_open_binary_select_id_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := u32(util.rz_num_math_ut64(nil, argv[1]))
	if !rz_core_bin_raise(core, id) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not select binary file with id %d\n", id)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_binary_select_fd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := u32(util.rz_num_math_ut64(nil, argv[1]))
	file := binary.rz_bin_file_find_by_fd(core.bin, fd)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find any binary file for fd %d.\n", fd)
		return .Error
	}
	if !rz_core_bin_raise(core, file.id) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Could not select the binary file for fd %d.\n",
			fd,
		)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_binary_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	id := u32(util.rz_num_math_ut64(nil, argv[1]))
	file := binary.rz_bin_file_find_by_id(core.bin, id)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not find any binary file with id %d.\n", id)
		return .Error
	}
	if !rz_core_binfiles_delete(core, file) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not delete binary file with id %d\n", id)
		return .Error
	}
	return .Ok
}

@(export)
rz_open_binary_del_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	binary.rz_bin_file_delete_all(core.bin)
	return .Ok
}

@(export)
rz_open_binary_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_core_binfiles_print(core, state)
	return .Ok
}

@(export)
rz_open_binary_show_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if file := binary.rz_bin_file_at(core.bin, core.offset); file != nil {
		cons.rz_cons_printf(core.cons, "%d\n", file.id)
	}
	return .Ok
}

@(export)
rz_open_binary_list_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.bin == nil {
		return .Error
	}
	ranges := util.rz_list_newf(open_range_free)
	if ranges == nil {
		return .Error
	}
	defer util.rz_list_free(ranges)
	for node := core.bin.binfiles.head; node != nil; node = node.next {
		file := (^binary.Bin_File)(node.val)
		if file.o == nil {
			continue
		}
		interval := util.Address_Interval{file.o.opts.baseaddr, file.o.size}
		fd := util.rz_str_newf("%d", file.fd)
		range := debug.rz_debug_listinfo_new(file.file, interval, interval, -1, fd)
		util.free(rawptr(fd))
		if range == nil {
			break
		}
		util.rz_list_append(ranges, range)
	}
	text := open_ranges_text(core, ranges)
	cons.rz_cons_printf(core.cons, "\n%s\n", text)
	util.free(text)
	return .Ok
}

@(export)
rz_open_binary_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := data_number(core, argv[1])
	fd := io.rz_io_fd_get_current(core.io)
	if io.rz_io_desc_get(core.io, fd) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not determine any opened file with fd %d\n",
			fd,
		)
		return .Error
	}
	if !load_binary(core, fd, addr) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not load the binary of fd %d\n", fd)
		return .Error
	}
	return .Ok
}

@(private = "file")
load_binary :: proc "contextless" (core: ^Core, fd: c.int, addr: u64) -> bool {
	options: binary.Bin_Options
	rz_core_bin_options_init(core, &options, fd, core.offset, addr)
	file := binary.rz_bin_open_io(core.bin, &options)
	if file == nil {
		return false
	}
	rz_core_bin_apply_all_info(core, file)
	return true
}

// Loads a file only for its binary information, or uses all open files.
@(export)
rz_open_binary_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	current_fd := io.rz_io_fd_get_current(core.io)
	defer io.rz_io_use_fd(core.io, current_fd)
	if argc > 1 {
		descriptor := io.rz_io_open(core.io, argv[1], io.PERM_R, 0)
		if descriptor == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not open file %s\n", argv[1])
			return .Error
		}
		is_loaded := load_binary(core, descriptor.fd, 0)
		if !is_loaded {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not load the binary of %s\n", argv[1])
		}
		io.rz_io_desc_close(descriptor)
		return data_status(is_loaded)
	}
	files := util.rz_id_storage_list(core.io.files)
	if files == nil {
		return .Ok
	}
	defer util.rz_list_free(files)
	// Loading opens and can close files, so only keep the numbers
	for node := files.head; node != nil; node = node.next {
		node.val = rawptr(uintptr((^io.Descriptor)(node.val).fd))
	}
	for node := files.head; node != nil; node = node.next {
		load_binary(core, c.int(uintptr(node.val)), 0)
	}
	return .Ok
}

// A version of a binary in the form "arch_bits_machine", for example "ppc_32_7400".
@(private = "file")
Version_Selection :: struct {
	arch:    cstring,
	bits:    c.int,
	// nil for any
	machine: cstring,
}

@(private = "file")
parse_selection :: proc "contextless" (parts: ^util.List) -> (selection: Version_Selection, ok: bool) {
	if parts == nil || parts.length < 2 {
		return {}, false
	}
	selection.arch = cstring(util.rz_list_get_n(parts, 0))
	selection.bits = libc.atoi(cstring(util.rz_list_get_n(parts, 1)))
	if parts.length > 2 {
		selection.machine = cstring(util.rz_list_get_n(parts, 2))
	}
	return selection, true
}

@(private = "file")
is_selected :: proc "contextless" (selection: Version_Selection, version: ^binary.Bin_Xtr_Metadata) -> bool {
	return(
		version.arch != nil &&
		selection.arch == version.arch &&
		selection.bits == version.bits &&
		(selection.machine == nil ||
				util.str_is_empty(version.machine) ||
				selection.machine == version.machine) \
	)
}

@(private = "file")
select_version :: proc "contextless" (
	core: ^Core,
	file: ^binary.Bin_File,
	selection: Version_Selection,
	name: cstring,
) -> bool {
	// The flags of sections and so on belong to the old version
	backup := util.rz_str_newf("flags.%s.sdb", name)
	defer util.free(rawptr(backup))
	if !flag.rz_flag_reset_obj_flags(core.flags, backup) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to backup and reset flag spaces. Refusing to switch object.\n",
		)
		return false
	}
	cons.rz_cons_printf(
		core.cons,
		"Backed up flag space into '%s'. You can restore the flags with the 'ko' command.\n",
		backup,
	)
	return(
		bool(binary.rz_bin_select(core.bin, selection.arch, selection.bits, selection.machine, nil)) &&
		bool(rz_core_bin_apply_all_info(core, file)) \
	)
}

@(private = "file")
print_versions :: proc "contextless" (core: ^Core, versions: ^util.List) {
	for node := versions.head; node != nil; node = node.next {
		version := (^binary.Bin_Xtr_Data)(node.val).metadata
		cons.rz_cons_printf(core.cons, "%s_%i_%s\n", version.arch, version.bits, version.machine)
	}
}

// Selects one of the versions in a fat binary, or lists all.
@(export)
rz_open_binary_select_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.bin == nil {
		return .Error
	}
	parts := util.rz_str_split_duplist(argv[1], "_", false) if argc > 1 else nil
	defer util.rz_list_free(parts)
	for node := core.bin.binfiles.head; node != nil; node = node.next {
		file := (^binary.Bin_File)(node.val)
		if file.xtr_data == nil || file.xtr_data.length == 0 {
			continue
		}
		if argc == 1 {
			print_versions(core, file.xtr_data)
			continue
		}
		selection, ok := parse_selection(parts)
		if !ok {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Invalid argument.\n")
			return .Error
		}
		for version := file.xtr_data.head; version != nil; version = version.next {
			if !is_selected(selection, (^binary.Bin_Xtr_Data)(version.val).metadata) {
				continue
			}
			if !select_version(core, file, selection, argv[1]) {
				return .Error
			}
			break
		}
	}
	return .Ok
}

// Loads the binary of the current file again at another address.
@(export)
rz_open_binary_reload_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := data_number(core, argv[1])
	defer rz_core_block_read(core)
	core_file := rz_core_file_cur(core)
	if core_file == nil {
		return .Ok
	}
	file := binary.rz_bin_file_find_by_fd(core.bin, u32(core_file.fd))
	if file == nil {
		return .Ok
	}
	if reloaded := binary.rz_bin_reload(core.bin, file, addr); reloaded != nil {
		rz_core_bin_apply_all_info(core, reloaded)
	}
	return .Ok
}
