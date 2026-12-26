// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Selects, removes and lists the loaded binary files.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

// Without a file, the binary of the current file is selected.
@(export)
rz_core_bin_set_cur :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && core.bin != nil) {
		return false
	}
	selected := file
	if selected == nil {
		if fd := rz_core_file_cur_fd(core); fd != max(u32) {
			selected = binary.rz_bin_file_find_by_fd(core.bin, fd)
		}
		if selected == nil {
			return false
		}
	}
	binary.rz_bin_file_set_obj(selected, selected.o)
	binary.rz_bin_set_cur_binfile(core.bin, selected)
	return true
}

@(export)
rz_core_bin_set_by_fd :: proc "c" (core: ^Core, fd: u64) -> c.int {
	if !binary.rz_bin_file_set_cur_by_fd(core.bin, u32(fd)) {
		return 0
	}
	rz_core_bin_set_cur(core, binary.rz_bin_cur(core.bin))
	return 1
}

@(export)
rz_core_bin_set_by_name :: proc "c" (core: ^Core, name: cstring) -> c.int {
	if !binary.rz_bin_file_set_cur_by_name(core.bin, name) {
		return 0
	}
	rz_core_bin_set_cur(core, binary.rz_bin_cur(core.bin))
	return 1
}

@(export)
rz_core_bin_set_arch_bits :: proc "c" (core: ^Core, name, arch_name: cstring, bits: u16) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	if !arch.rz_asm_is_valid(core.rasm, arch_name) {
		return false
	}
	file := binary.rz_bin_file_find_by_arch_bits(core.bin, arch_name, c.int(bits), nil, name)
	if file == nil || !binary.rz_bin_use_arch(core.bin, arch_name, c.int(bits), nil, name) {
		return false
	}
	// An archive can have several binaries for the same file.
	if binary.rz_bin_cur(core.bin) == file && file.curxtr == nil {
		return true
	}
	rz_core_bin_set_cur(core, file)
	return rz_core_bin_apply_all_info(core, file)
}

@(export)
rz_core_bin_update_arch_bits :: proc "c" (core: ^Core) -> c.int {
	if core == nil {
		return 0
	}
	name: cstring
	bits: u16
	if core.rasm != nil {
		bits = u16(arch.rz_asm_get_bits(core.rasm))
		name = arch.rz_asm_get_arch(core.rasm)
	}
	file := binary.rz_bin_cur(core.bin)
	if file != nil && file.curxtr != nil {
		arch.rz_analysis_hint_clear(core.analysis)
	}
	return c.int(rz_core_bin_set_arch_bits(core, file.file if file != nil else nil, name, bits))
}

// Applies the information about the file and reads the block again.
@(private = "file")
show_file :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) -> bool {
	if file == nil {
		return false
	}
	io.rz_io_use_fd(core.io, file.fd)
	return bool(rz_core_bin_apply_all_info(core, file)) && rz_core_block_read(core) > 0
}

@(export)
rz_core_bin_raise :: proc "c" (core: ^Core, id: u32) -> c.bool {
	if !binary.rz_bin_select_bfid(core.bin, id) {
		return false
	}
	return c.bool(show_file(core, binary.rz_bin_cur(core.bin)))
}

@(export)
rz_core_binfiles_delete :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	binary.rz_bin_file_delete(core.bin, file)
	return c.bool(show_file(core, binary.rz_bin_file_at(core.bin, core.offset)))
}

@(private = "file")
print_file :: proc "contextless" (core: ^Core, file: ^binary.Bin_File, state: ^Command_Output) {
	if !util.precondition(file.o != nil) {
		return
	}
	object, info := file.o, file.o.info
	name: cstring = "unknown"
	bits: u8
	if info != nil {
		name = info.arch if info.arch != nil else config.rz_config_get(core.config, "asm.arch")
		bits = u8(info.bits)
	}
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_printf(core.cons, "%d\n", file.id)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "name", text_or_empty(file.file))
		util.pj_ki(pj, "iofd", file.fd)
		util.pj_ki(pj, "bfid", c.int(file.id))
		util.pj_ki(pj, "size", file.size)
		util.pj_ko(pj, "obj")
		util.pj_ks(pj, "arch", name)
		util.pj_ki(pj, "bits", c.int(bits))
		util.pj_kn(pj, "binoffset", object.boffset)
		util.pj_kn(pj, "objsize", object.obj_size)
		util.pj_end(pj)
		util.pj_end(pj)
	case .Standard:
		cons.rz_cons_printf(
			core.cons,
			"%d %d %s-%d ba:0x%08llx sz:%lld %s\n",
			file.id,
			file.fd,
			name,
			c.int(bits),
			object.opts.baseaddr,
			object.size,
			file.file,
		)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"ddsXxs",
			file.id,
			file.fd,
			name,
			object.opts.baseaddr,
			object.size,
			file.file,
		)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_binfiles_print :: proc "c" (core: ^Core, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"ddsXxs",
		cstring("id"),
		cstring("fd"),
		cstring("arch"),
		cstring("baddr"),
		cstring("size"),
		cstring("name"),
	)
	if core.bin != nil && core.bin.binfiles != nil {
		for node := core.bin.binfiles.head; node != nil; node = node.next {
			print_file(core, (^binary.Bin_File)(node.val), state)
		}
	}
	rz_cmd_state_output_array_end(state)
	return true
}
