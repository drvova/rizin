// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds data by the references of the code: flags for pointers, global variables from symbols
// and marks for the referenced bytes.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Lower addresses are mostly numbers.
@(private = "file")
MIN_POINTER :: 256

@(private = "file")
is_in_data_map :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	if addr < MIN_POINTER || addr == max(u64) {
		return false
	}
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return false
	}
	mapping := binary.rz_bin_object_get_map_at(object, addr, core.io.va != 0)
	return mapping != nil && mapping.psize > 2 && bool(binary.rz_bin_map_is_data(mapping))
}

// Adds a flag and a reference if the first instruction has a pointer to data. Returns the size
// of the instruction.
@(private = "file")
add_pointer :: proc "contextless" (core: ^Core, bytes: []u8, addr: u64) -> int {
	analysis := core.analysis
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	if arch.rz_analysis_op(
		   analysis,
		   &op,
		   addr,
		   raw_data(bytes),
		   u64(len(bytes)),
		   arch.OP_MASK_DISASM,
	   ) <
	   1 {
		return int(arch.rz_analysis_archinfo(analysis, .Min_Op_Size))
	}
	pointer := u64(op.ptr)
	if pointer == addr ||
	   !is_in_data_map(core, pointer) ||
	   flag.rz_flag_get_list(core.flags, pointer) != nil ||
	   arch.rz_analysis_get_function_at(analysis, pointer) != nil {
		return int(op.size)
	}
	name: [32]u8
	util.snprintf(&name[0], len(name), "data.%08llx", pointer)
	util.rz_spaces_push(&core.flags.spaces, "pointers")
	size := u32(arch.rz_analysis_get_bits(analysis) / 8)
	flag.rz_flag_set(core.flags, cstring(&name[0]), pointer, size)
	util.rz_spaces_pop(&core.flags.spaces)
	arch.rz_analysis_xrefs_set(analysis, addr, pointer, .Data)
	return int(op.size)
}

@(private = "file")
add_pointers_of_block :: proc "contextless" (core: ^Core, block: ^arch.Analysis_Block) -> bool {
	if block.size < 1 {
		return true
	}
	data := ([^]u8)(util.malloc(c.size_t(block.size)))
	defer util.free(data)
	if data == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed allocate basic block bytes buffer\n",
		)
		return false
	}
	if io.rz_io_nread_at(core.io, block.addr, data, c.size_t(block.size)) < 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to read function basic block at address %llx\n",
			block.addr,
		)
		return false
	}
	bytes := data[:block.size]
	for i := 0; i < len(bytes); {
		size := add_pointer(core, bytes[i:], block.addr + u64(i))
		if size <= 0 {
			return false
		}
		i += size
	}
	return true
}

// Adds flags data.* for all constant pointers to data in the functions.
@(private)
resolve_pointers_to_data :: proc "contextless" (core: ^Core) {
	analysis := core.analysis
	if arch.rz_analysis_archinfo(analysis, .Can_Use_Pointers) == 0 {
		return
	}
	// Hints do not matter here
	bind := arch.rz_analysis_get_core_bind(analysis)
	archbits := bind.archbits
	bind.archbits = nil
	defer bind.archbits = archbits
	functions := arch.rz_analysis_function_list(analysis)
	for node := functions.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			return
		}
		for block in util.pointers((^arch.Analysis_Function)(node.val).bbs) {
			if !add_pointers_of_block(core, (^arch.Analysis_Block)(block)) {
				return
			}
		}
	}
}

@(private = "file")
add_global_of_symbol :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	symbol: ^binary.Bin_Symbol,
	is_virtual: bool,
) {
	if symbol.name == nil ||
	   symbol.is_imported ||
	   symbol.type == nil ||
	   symbol.type != "OBJ" ||
	   symbol.size == 0 {
		return
	}
	addr := symbol.paddr
	if is_virtual {
		addr = binary.rz_bin_object_get_vaddr(object, symbol.paddr, symbol.vaddr)
	}
	if addr == max(u64) ||
	   addr == 0 ||
	   arch.rz_analysis_var_global_get_byaddr_in(core.analysis, addr) != nil {
		return
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	type: ^types.Type
	if symbol.size == 1 {
		type = types.rz_type_identifier_of_base_type_str(typedb, "uint8_t")
	} else {
		type = types.rz_type_array_of_base_type_str(typedb, "uint8_t", c.size_t(symbol.size))
	}
	if type != nil {
		arch.rz_analysis_var_global_create(core.analysis, symbol.name, type, addr)
	}
}

// Creates global variables without a real type for the symbols of objects. DWARF and PDB have
// better ones.
@(private)
add_globals_of_symbols :: proc "contextless" (core: ^Core) {
	information := arch.rz_analysis_get_debug_info(core.analysis)
	if information != nil && information.dw != nil {
		return
	}
	object := binary.rz_bin_cur_object(core.bin)
	symbols := binary.rz_bin_object_get_symbols(object) if object != nil else nil
	if symbols == nil {
		return
	}
	is_virtual := bool(config.rz_config_get_b(core.config, "io.va"))
	for symbol in util.pointers(symbols) {
		add_global_of_symbol(core, object, (^binary.Bin_Symbol)(symbol), is_virtual)
	}
}

// How an instruction refers to an address.
@(private = "file")
Reference_Kind :: enum {
	// Computes the address, jumps to it, ...
	Other,
	// Loads or stores what is there
	Memory_Access,
	// Has a number which is only by chance the same, as in `sub sp, sp, 0x810`
	Coincidence,
}

@(private = "file")
kind_of_reference :: proc "contextless" (core: ^Core, from, target: u64) -> Reference_Kind {
	op := rz_core_analysis_op(core, from, arch.OP_MASK_VAL)
	if op == nil {
		return .Other
	}
	defer arch.rz_analysis_op_free(op)
	switch op.type & arch.OP_TYPE_MASK {
	case arch.OP_TYPE_LOAD, arch.OP_TYPE_STORE:
		return .Memory_Access
	case arch.OP_TYPE_MOV, arch.OP_TYPE_LEA:
		return .Other
	}
	return .Coincidence if op.val == target else .Other
}

// Marks the bytes outside of functions which their instructions refer to.
@(private = "file")
Marker :: struct {
	core:         ^Core,
	object:       ^binary.Bin_Object,
	pointer_size: u64,
	// Addresses which are called or jumped to
	code:         ^util.Integer_Set,
	targets:      ^util.Integer_Set,
	// Targets between code, for which at most a pointer is marked
	pool_entries: ^util.Integer_Set,
}

@(private = "file")
is_executable :: proc "contextless" (section: ^binary.Bin_Section) -> bool {
	return section != nil && section.perm & io.PERM_X != 0
}

// Whether the bytes between code are data. An entry of a literal pool holds the address of data,
// a number, or can be the padding of a function.
@(private = "file")
is_pool_entry :: proc "contextless" (
	marker: ^Marker,
	fcn: ^arch.Analysis_Function,
	target: u64,
	kind: Reference_Kind,
) -> bool {
	core := marker.core
	buffer: [8]u8
	size := marker.pointer_size
	if !io.rz_io_read_at_mapped(core.io, target, &buffer[0], c.size_t(size)) {
		return false
	}
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	value := read_word(buffer[:size], is_big_endian)
	section := binary.rz_bin_get_section_at(marker.object, value, true)
	if is_executable(section) {
		return false
	}
	if kind == .Memory_Access || section != nil {
		return true
	}
	end := fcn.addr + arch.rz_analysis_function_linear_size(fcn)
	return target >= end && target - end < size
}

@(private = "file")
add_target :: proc "contextless" (marker: ^Marker, xref: ^arch.Xref) {
	analysis := marker.core.analysis
	target := xref.to
	if util.rz_set_u_contains(marker.code, target) {
		return
	}
	fcn := arch.rz_analysis_get_fcn_in(analysis, xref.from, arch.FCN_TYPE_NULL)
	if fcn == nil {
		return
	}
	kind := kind_of_reference(marker.core, xref.from, target)
	if kind == .Coincidence {
		return
	}
	is_in_code := is_executable(binary.rz_bin_get_section_at(marker.object, target, true))
	if is_in_code && !is_pool_entry(marker, fcn, target, kind) {
		return
	}
	if arch.rz_meta_get_at(analysis, target, .Any, nil) != nil ||
	   arch.rz_analysis_get_fcn_in(analysis, target, arch.FCN_TYPE_ANY) != nil {
		return
	}
	util.rz_set_u_add(marker.targets, target)
	if is_in_code {
		util.rz_set_u_add(marker.pool_entries, target)
	}
}

@(private = "file")
collect_targets :: proc "contextless" (marker: ^Marker, xrefs: ^util.List) {
	for node := xrefs.head; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type == .Code || xref.type == .Call {
			util.rz_set_u_add(marker.code, xref.to)
		}
	}
	for node := xrefs.head; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type == .Data || xref.type == .String {
			add_target(marker, xref)
		}
	}
}

@(private = "file")
compare_words :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_addresses((^u64)(a)^, (^u64)(b)^)
}

@(private = "file")
push_key :: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool {
	key := key
	util.rz_vector_push((^util.Vector)(user), &key)
	return true
}

@(private = "file")
addresses_of :: proc "contextless" (vector: ^util.Vector) -> []u64 {
	return ([^]u64)(vector.a)[:vector.len]
}

@(private = "file")
sorted_function_addresses :: proc "contextless" (analysis: ^arch.Analysis) -> ^util.Vector {
	addresses := util.rz_vector_new(size_of(u64), nil, nil)
	functions := arch.rz_analysis_function_list(analysis)
	for node := functions.head; node != nil; node = node.next {
		util.rz_vector_push(addresses, &(^arch.Analysis_Function)(node.val).addr)
	}
	util.rz_vector_sort(addresses, compare_words, false, nil)
	return addresses
}

// The end of the section with the address. Outside of sections it is the start of the next one
// or the end of the map.
@(private = "file")
end_of_region :: proc "contextless" (marker: ^Marker, addr: u64) -> u64 {
	object := marker.object
	if section := binary.rz_bin_get_section_at(object, addr, true); section != nil {
		return section.vaddr + section.vsize
	}
	end := max(u64)
	for item in util.pointers(object.sections) {
		section := (^binary.Bin_Section)(item)
		if section.is_segment {
			continue
		}
		start := binary.rz_bin_object_addr_with_base(object, section.vaddr)
		if start > addr {
			end = min(end, start)
		}
	}
	if mapping := io.rz_io_map_get(marker.core.io, addr); mapping != nil {
		// 0 for a map up to the end of the address space, as the C code has it
		end = min(end, mapping.interval.addr + mapping.interval.size)
	}
	return end
}

// Marks each target up to the next target, function or end of the region.
@(private = "file")
mark_targets :: proc "contextless" (marker: ^Marker) {
	analysis := marker.core.analysis
	targets := util.rz_vector_new(size_of(u64), nil, nil)
	defer util.rz_vector_free(targets)
	util.ht_up_foreach(marker.targets, push_key, targets)
	util.rz_vector_sort(targets, compare_words, false, nil)
	functions := sorted_function_addresses(analysis)
	defer util.rz_vector_free(functions)
	starts := addresses_of(functions)
	addresses := addresses_of(targets)
	for target, i in addresses {
		end := addresses[i + 1] if i + 1 < len(addresses) else max(u64)
		for len(starts) > 0 && starts[0] <= target {
			starts = starts[1:]
		}
		if len(starts) > 0 {
			end = min(end, starts[0])
		}
		end = min(end, end_of_region(marker, target))
		size := marker.pointer_size
		if end != max(u64) {
			is_pool := bool(util.rz_set_u_contains(marker.pool_entries, target))
			size = min(end - target, size) if is_pool else end - target
		}
		arch.rz_meta_set(analysis, .Data, target, size, nil)
	}
}

@(private)
mark_referenced_data :: proc "contextless" (core: ^Core) {
	object := binary.rz_bin_cur_object(core.bin)
	xrefs := arch.rz_analysis_xrefs_list(core.analysis)
	defer util.rz_list_free(xrefs)
	if xrefs == nil || object == nil {
		return
	}
	marker := Marker {
		core         = core,
		object       = object,
		pointer_size = 8 if arch.rz_asm_get_bits(core.rasm) == 64 else 4,
		code         = util.rz_set_u_new(),
		targets      = util.rz_set_u_new(),
		pool_entries = util.rz_set_u_new(),
	}
	if marker.code != nil && marker.targets != nil && marker.pool_entries != nil {
		collect_targets(&marker, xrefs)
		mark_targets(&marker)
	}
	util.rz_set_u_free(marker.code)
	util.rz_set_u_free(marker.targets)
	util.rz_set_u_free(marker.pool_entries)
}
