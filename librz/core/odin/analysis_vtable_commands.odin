// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands acv and av: the tables of virtual functions and the RTTI of classes.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
vtable_status :: proc "contextless" (err: arch.Analysis_Class_Err) -> Command_Status {
	return class_status(err, "Vtable does not exist.\n", "Vtable already exists.\n")
}

// Arguments: the class, the address and optionally the offset inside the class and the size.
@(export)
rz_analysis_class_vtable_add_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	vtable := arch.Class_Vtable {
		addr   = evaluate(core, argv[2]),
		offset = evaluate_argument(core, argc, argv, 3, 0),
		size   = evaluate_argument(core, argc, argv, 4, 0),
	}
	err := arch.rz_analysis_class_vtable_set(core.analysis, argv[1], &vtable)
	arch.rz_analysis_class_vtable_fini(&vtable)
	return vtable_status(err)
}

@(export)
rz_analysis_class_vtable_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return vtable_status(arch.rz_analysis_class_vtable_delete(core.analysis, argv[1], argv[2]))
}

@(export)
rz_analysis_class_vtable_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !begin_class_list(core, argv[1], state.mode) {
		return .Error
	}
	list := arch.rz_analysis_class_vtable_get_all(core.analysis, argv[1])
	if list == nil {
		return .Error
	}
	defer util.rz_vector_free(list)
	vtables := vector_elements(list, arch.Class_Vtable)
	if state.mode == .Json {
		put_vtables(state.d.pj, vtables, true)
		return .Ok
	}
	for &vtable in vtables {
		cons.rz_cons_printf(
			core.cons,
			"  %4s vtable 0x%llx @ +0x%llx size:+0x%llx\n",
			vtable.id,
			vtable.addr,
			vtable.offset,
			vtable.size,
		)
	}
	return .Ok
}

// Reads the pointer at the offset if it is inside of the table. All of its bytes must exist, so
// that padding does not get a part of the address.
@(private = "file")
read_vtable :: proc "contextless" (
	core: ^Core,
	vtable: ^arch.Class_Vtable,
	offset, word_size: u64,
) -> (
	addr: u64,
	ok: bool,
) {
	if vtable.size < word_size || offset > vtable.size - word_size {
		return
	}
	if vtable.addr > max(u64) - (offset + word_size - 1) {
		return
	}
	data: [size_of(u64)]u8
	size := c.size_t(word_size)
	if io.rz_io_nread_at(core.io, vtable.addr + offset, &data[0], size) != c.int(word_size) {
		return
	}
	is_big_endian := bool(arch.rz_analysis_is_big_endian_set(core.analysis))
	return read_word(data[:word_size], is_big_endian), true
}

// Prints the function at the offset for each table of the class, also if they share the function.
@(private = "file")
look_up_in_class :: proc "contextless" (
	core: ^Core,
	class: cstring,
	offset, word_size: u64,
	state: ^Command_Output,
) -> bool {
	vtables := arch.rz_analysis_class_vtable_get_all(core.analysis, class)
	if vtables == nil {
		return false
	}
	for &vtable in vector_elements(vtables, arch.Class_Vtable) {
		addr := read_vtable(core, &vtable, offset, word_size) or_continue
		if state.mode == .Json {
			util.pj_o(state.d.pj)
			util.pj_ks(state.d.pj, "class", class)
			util.pj_ks(state.d.pj, "vtable", vtable.id)
			util.pj_kn(state.d.pj, "addr", addr)
			util.pj_end(state.d.pj)
		} else {
			cons.rz_cons_printf(
				core.cons,
				"Function address: 0x%08llx, in %s vtable %s\n",
				addr,
				class,
				vtable.id,
			)
		}
	}
	util.rz_vector_free(vtables)
	return true
}

// Same for all classes in the order of acl.
@(private = "file")
look_up_in_all_classes :: proc "contextless" (
	core: ^Core,
	offset, word_size: u64,
	state: ^Command_Output,
) -> bool {
	classes := arch.rz_analysis_class_get_all(core.analysis, true)
	if classes == nil {
		return false
	}
	defer util.rz_pvector_free(classes)
	for item in vector_pointers(classes) {
		name := cstring((^util.SdbKv)(item).key)
		look_up_in_class(core, name, offset, word_size, state) or_return
	}
	return true
}

// Arguments: the offset in the table and optionally the class.
@(export)
rz_analysis_class_vtable_lookup_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	class := argv[2] if argc == 3 else nil
	if class != nil && !class_exists(core, class) {
		return .Error
	}
	offset: u64
	if !util.rz_num_math_ut64_checked(core.num, argv[1], &offset) {
		log_failure("Invalid vtable offset '%s'.\n", argv[1])
		return .Error
	}
	ctx: arch.Vtable_Context
	if !arch.rz_analysis_vtable_begin(core.analysis, &ctx) {
		log_failure("Unsupported vtable pointer size.\n")
		return .Error
	}

	word_size := u64(ctx.word_size)
	ok := true
	rz_cmd_state_output_array_start(state)
	if offset % word_size == 0 {
		if class != nil {
			// The same name as without the argument, which is the key in the database
			key := util.rz_str_sanitize_sdb_key(class)
			ok = key != nil && look_up_in_class(core, cstring(key), offset, word_size, state)
			util.free(key)
		} else {
			ok = look_up_in_all_classes(core, offset, word_size, state)
		}
	}
	rz_cmd_state_output_array_end(state)
	return status_of(ok)
}

@(export)
rz_analysis_list_vtables_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	arch.rz_analysis_list_vtables(core.analysis, c.int(mode), core.cons)
	return .Ok
}

@(export)
rz_analysis_print_rtti_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	arch.rz_analysis_rtti_print_at_vtable(core.analysis, core.offset, c.int(mode), core.cons)
	return .Ok
}

@(export)
rz_analysis_print_rtti_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	arch.rz_analysis_rtti_print_all(core.analysis, c.int(mode), core.cons)
	return .Ok
}

@(export)
rz_analysis_recover_all_classes_from_bin_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	arch.rz_analysis_class_recover_from_rzbin(core.analysis)
	return .Ok
}

@(export)
rz_analysis_recover_rtti_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	arch.rz_analysis_rtti_recover_all(core.analysis)
	return .Ok
}

// Prints from where a virtual function is called.
@(export)
rz_analysis_virtual_xrefs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	#partial switch state.mode {
	case .Standard:
		return status_of(rz_core_analysis_virtual_xrefs_print(core, argv[1]))
	case .Table:
		rz_cmd_state_output_set_columnsf(state, "X", cstring("from"))
		return status_of(rz_core_analysis_virtual_xrefs_print_table(core, argv[1], state.d.t))
	case .Json:
		return status_of(rz_core_analysis_virtual_xrefs_print_json(core, argv[1], state.d.pj))
	}
	return .Error
}

@(export)
rz_analysis_rtti_demangle_class_name_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if argc != 2 {
		return .Error
	}
	if name := arch.rz_analysis_rtti_demangle_class_name(core.analysis, argv[1]); name != nil {
		cons.rz_cons_println(core.cons, name)
		util.free(rawptr(name))
	}
	return .Ok
}
