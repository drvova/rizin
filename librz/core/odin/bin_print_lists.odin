// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints short lists about a binary: entry points, the main function,
// libraries, memory, exception handlers, architectures and the size.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

@(private = "file")
print_entries :: proc "contextless" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	only_init_fini: bool,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	base := binary.rz_bin_get_baddr(core.bin)
	load_address := binary.rz_bin_get_laddr(core.bin)
	addressing := bin_shown_addressing(core)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"XXXXs",
		cstring("vaddr"),
		cstring("paddr"),
		cstring("hvaddr"),
		cstring("haddr"),
		cstring("type"),
	)
	for entry in binary.elements(binary.rz_bin_object_get_entries(file.o), binary.Bin_Addr) {
		if only_init_fini && binary.Bin_Entry_Type(entry.type) == .Program {
			continue
		}
		// Where the address of the entry point is stored
		pointer_offset, pointer := max(u64), max(u64)
		if entry.hpaddr != 0 {
			pointer_offset = entry.hpaddr
			if entry.hvaddr != 0 {
				pointer = bin_address(file.o, entry.hpaddr, entry.hvaddr, addressing)
			}
		}
		address := bin_address(file.o, entry.paddr, entry.vaddr, addressing)
		type := binary.rz_bin_entry_type_string(entry.type)
		if type == nil {
			type = "unknown"
		}
		#partial switch state.mode {
		case .Quiet:
			cons.rz_cons_printf(core.cons, "0x%08llx\n", address)
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kn(pj, "vaddr", address)
			util.pj_kn(pj, "paddr", entry.paddr)
			util.pj_kn(pj, "baddr", base)
			util.pj_kn(pj, "laddr", load_address)
			if pointer != max(u64) {
				util.pj_kn(pj, "hvaddr", pointer)
			}
			util.pj_kn(pj, "haddr", pointer_offset)
			util.pj_ks(pj, "type", type)
			util.pj_end(pj)
		case .Table:
			util.rz_table_add_rowf(state.d.t, "XXXXs", address, entry.paddr, pointer, pointer_offset, type)
		case:
			util.warn_if_reached()
		}
	}
	return true
}

@(export)
rz_core_bin_initfini_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	return print_entries(core, file, state, true)
}

@(export)
rz_core_bin_entries_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	return print_entries(core, file, state, false)
}

@(export)
rz_core_bin_main_print :: proc "c" (core: ^Core, file: ^binary.Bin_File, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	entry := binary.rz_bin_object_get_special_symbol(file.o, .Main)
	if entry == nil {
		return false
	}
	address := entry.paddr
	if bin_shown_addressing(core) == .Virtual {
		address = binary.rz_bin_object_addr_with_base(file.o, entry.vaddr)
	}
	rz_cmd_state_output_set_columnsf(state, "XX", cstring("vaddr"), cstring("paddr"))
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_printf(core.cons, "%lld", address)
	case .Json:
		util.pj_o(state.d.pj)
		util.pj_kn(state.d.pj, "vaddr", address)
		util.pj_kn(state.d.pj, "paddr", entry.paddr)
		util.pj_end(state.d.pj)
	case .Table:
		util.rz_table_add_rowf(state.d.t, "XX", address, entry.paddr)
	case:
		util.warn_if_reached()
	}
	return true
}

@(export)
rz_core_bin_libs_print :: proc "c" (core: ^Core, file: ^binary.Bin_File, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(state, "s", cstring("library"))
	for item in binary.elements(binary.rz_bin_object_get_libs(file.o), u8) {
		library := cstring(item)
		#partial switch state.mode {
		case .Json:
			util.pj_s(state.d.pj, library)
		case .Table:
			util.rz_table_add_rowf(state.d.t, "s", library)
		case .Quiet:
			cons.rz_cons_printf(core.cons, "%s\n", library)
		case:
			util.warn_if_reached()
		}
	}
	return true
}

// A mirror has at most the permissions of the memory it shows.
@(private = "file")
print_memory :: proc "contextless" (
	console: ^cons.Cons,
	state: ^Command_Output,
	memory: ^util.Pointer_Vector,
	mirrored: ^binary.Bin_Mem,
	permissions: c.int,
) {
	for item in binary.elements(memory, binary.Bin_Mem) {
		item_permissions := item.perms & permissions
		#partial switch state.mode {
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_ks(pj, "name", item.name)
			util.pj_ki(pj, "size", item.size)
			util.pj_kn(pj, "address", item.addr)
			util.pj_ks(pj, "flags", util.rz_str_rwx_i(item_permissions))
			if mirrored != nil {
				util.pj_ks(pj, "mirror", mirrored.name)
			}
			util.pj_end(pj)
		case .Table:
			util.rz_table_add_rowf(
				state.d.t,
				"sxXss",
				item.name,
				u64(u32(item.size)),
				item.addr,
				util.rz_str_rwx_i(item_permissions),
				mirrored.name if mirrored != nil else "",
			)
		case .Quiet:
			cons.rz_cons_printf(console, "0x%08llx\n", item.addr)
		case:
			util.warn_if_reached()
		}
		print_memory(console, state, item.mirrors, item, item_permissions)
	}
}

@(export)
rz_core_bin_memory_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"sxXss",
		cstring("name"),
		cstring("size"),
		cstring("address"),
		cstring("flags"),
		cstring("mirror"),
	)
	print_memory(core.cons, state, binary.rz_bin_object_get_mem(file.o), nil, 0o7)
	return true
}

@(export)
rz_core_bin_trycatch_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && state != nil) {
		return false
	}
	rz_cmd_state_output_set_columnsf(
		state,
		"XXXXX",
		cstring("source"),
		cstring("from"),
		cstring("to"),
		cstring("handler"),
		cstring("filter"),
	)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	for item in binary.elements(binary.rz_bin_file_get_trycatch(file), binary.Bin_Trycatch) {
		#partial switch state.mode {
		case .Table:
			util.rz_table_add_rowf(
				state.d.t,
				"XXXXX",
				item.source,
				item.from,
				item.to,
				item.handler,
				item.filter,
			)
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kn(pj, "source", item.source)
			util.pj_kn(pj, "from", item.from)
			util.pj_kn(pj, "to", item.to)
			util.pj_kn(pj, "handler", item.handler)
			util.pj_kn(pj, "filter", item.filter)
			util.pj_end(pj)
		case:
			util.warn_if_reached()
		}
	}
	return true
}

@(export)
rz_core_bin_size_print :: proc "c" (core: ^Core, _: ^binary.Bin_File, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	size := binary.rz_bin_get_size(core.bin)
	#partial switch state.mode {
	case .Json:
		util.pj_n(state.d.pj, size)
	case .Standard:
		cons.rz_cons_printf(core.cons, "%llu\n", size)
	case:
		util.warn_if_reached()
	}
	return true
}

@(private = "file")
Bin_Architecture :: struct {
	name:       cstring,
	// Details from the header of the file, or nil
	flags:      cstring,
	machine:    cstring,
	offset:     u64,
	size:       u64,
	bits:       c.int,
	big_endian: c.bool,
}

@(private = "file")
print_architecture :: proc "contextless" (
	console: ^cons.Cons,
	state: ^Command_Output,
	architecture: Bin_Architecture,
	info: ^binary.Bin_Info,
) {
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_printf(console, "%s\n", architecture.name)
	case .Json:
		pj := state.d.pj
		util.pj_o(pj)
		util.pj_ks(pj, "arch", architecture.name)
		util.pj_ki(pj, "bits", architecture.bits)
		util.pj_kb(pj, "big_endian", architecture.big_endian)
		util.pj_kn(pj, "offset", architecture.offset)
		util.pj_kn(pj, "size", architecture.size)
		if info != nil {
			util.pj_ks(pj, "cpu", text_or_empty(info.cpu))
			util.pj_ks(pj, "features", text_or_empty(info.features))
		}
		if architecture.machine != nil {
			util.pj_ks(pj, "machine", architecture.machine)
		}
		util.pj_end(pj)
	case .Table:
		name: [30]u8
		flags := architecture.flags
		if flags != nil && flags != "unknown_flag" {
			util.snprintf(&name[0], len(name), "%s %s", architecture.name, flags)
		} else {
			util.snprintf(&name[0], len(name), "%s", architecture.name)
		}
		util.rz_table_add_rowf(
			state.d.t,
			"Xnsisb",
			architecture.offset,
			architecture.size,
			cstring(&name[0]),
			architecture.bits,
			architecture.machine,
			c.int(architecture.big_endian),
		)
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
architecture_of_object :: proc "contextless" (object: ^binary.Bin_Object) -> Bin_Architecture {
	architecture := Bin_Architecture {
		name    = "unk_0",
		machine = "unknown_machine",
		offset  = object.boffset,
		size    = object.obj_size,
	}
	if info := object.info; info != nil {
		if info.arch != nil {
			architecture.name = info.arch
		}
		architecture.flags = info.head_flag
		architecture.machine = info.machine
		architecture.bits = info.bits
		architecture.big_endian = info.big_endian
	}
	return architecture
}

// Prints the architecture of the file, or those of all files of an archive.
@(export)
rz_core_bin_archs_print :: proc "c" (core: ^Core, bin: ^binary.Bin, state: ^Command_Output) -> c.bool {
	if !util.precondition(core != nil && bin != nil && state != nil) {
		return false
	}
	file := binary.rz_bin_cur(bin)
	if file == nil {
		return false
	}
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"Xnsisb",
		cstring("offset"),
		cstring("size"),
		cstring("arch"),
		cstring("bits"),
		cstring("machine"),
		cstring("big_endian"),
	)
	if file.curxtr == nil {
		if file.o != nil {
			print_architecture(core.cons, state, architecture_of_object(file.o), file.o.info)
		}
		return true
	}
	if file.xtr_data == nil {
		return true
	}
	for node := file.xtr_data.head; node != nil; node = node.next {
		member := (^binary.Bin_Xtr_Data)(node.val)
		if member == nil || member.metadata == nil || member.metadata.arch == nil {
			continue
		}
		metadata := member.metadata
		architecture := Bin_Architecture {
			name       = metadata.arch,
			machine    = metadata.machine,
			offset     = member.offset,
			size       = member.size,
			bits       = metadata.bits,
			big_endian = metadata.big_endian,
		}
		print_architecture(core.cons, state, architecture, nil)
	}
	return true
}
