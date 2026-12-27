// SPDX-FileCopyrightText: 2021 Pulak Malhotra <pulakmalhotra2000@gmail.com>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dmhw for a dump of an NT heap.
package rz_core

when ODIN_OS == .Windows {
	#panic("the heaps of a debugged process are not ported")
}

import "core:c"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
front_end_name :: proc "contextless" (type: u8) -> cstring {
	switch type {
	case 1:
		return "Lookaside"
	case 2:
		return "LFH"
	}
	return "None"
}

// Shows a summary of the heap.
@(export)
rz_cmd_debug_process_heaps_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	heap_config := windows_heap_config(core)
	info := windows_heap_info(core, &heap_config)
	if info == nil {
		return .Error
	}
	defer util.free(info)
	blocks := rz_w32_heap_blocks_list(core.io, info, &heap_config)
	defer util.rz_list_free(blocks)
	count := u64(list_length(blocks))

	if state.mode == .Json {
		json := state.d.pj
		util.pj_a(json)
		util.pj_o(json)
		util.pj_kN(json, "address", i64(info.base_address))
		util.pj_kN(json, "count", i64(count))
		util.pj_kN(json, "flags", i64(info.flags))
		util.pj_kN(json, "signature", i64(info.heap_signature))
		util.pj_end(json)
		util.pj_end(json)
		return .Ok
	}
	table := state.d.t
	util.rz_table_add_column(table, .Number, "Address")
	util.rz_table_add_column(table, .Number, "Blocks")
	util.rz_table_add_column(table, .Number, "Pages")
	util.rz_table_add_column(table, .String, "FrontEnd")
	util.rz_table_add_rowf(
		table,
		"xnns",
		info.base_address,
		count,
		u64(info.number_of_pages),
		front_end_name(info.front_end_heap_type),
	)
	return .Ok
}

// The heap in the open file and its blocks. The caller owns both.
@(private = "file")
read_heap :: proc "contextless" (core: ^Core) -> (info: ^Windows_Heap_Info, blocks: ^util.List, ok: bool) {
	heap_config := windows_heap_config(core)
	info = windows_heap_info(core, &heap_config)
	if info == nil {
		return
	}
	blocks = rz_w32_heap_blocks_list(core.io, info, &heap_config)
	if blocks == nil {
		util.free(info)
		return
	}
	return info, blocks, true
}

@(private = "file")
add_block_columns :: proc "contextless" (table: ^util.Table) {
	util.rz_table_add_column(table, .Number, "HeaderAddress")
	util.rz_table_add_column(table, .Number, "UserAddress")
	util.rz_table_add_column(table, .Number, "Size")
	util.rz_table_add_column(table, .Number, "Unused")
	util.rz_table_add_column(table, .String, "Type")
}

@(private = "file")
add_block :: proc "contextless" (state: ^Command_Output, block: ^Windows_Heap_Entry) {
	type := cstring("BUSY") if block.is_busy else cstring("FREE")
	if state.mode != .Json {
		util.rz_table_add_rowf(
			state.d.t,
			"xxnns",
			block.header_address,
			block.user_address,
			block.size,
			u64(block.unused_bytes),
			type,
		)
		return
	}
	json := state.d.pj
	util.pj_o(json)
	util.pj_kN(json, "header_address", i64(block.header_address))
	util.pj_kN(json, "user_address", i64(block.user_address))
	util.pj_kN(json, "size", i64(block.size))
	util.pj_kN(json, "unused", i64(block.unused_bytes))
	util.pj_ks(json, "type", type)
	util.pj_end(json)
}

@(private = "file")
find_block :: proc "contextless" (blocks: ^util.List, addr: u64) -> ^Windows_Heap_Entry {
	for node := blocks.head; node != nil; node = node.next {
		block := (^Windows_Heap_Entry)(node.val)
		is_inside := addr >= block.header_address && addr < block.header_address + block.size
		if is_inside || addr == block.header_address || addr == block.user_address {
			return block
		}
	}
	return nil
}

// Shows the blocks of the heap, or the one with an address.
@(export)
rz_cmd_debug_process_heap_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	info, blocks, ok := read_heap(core)
	if !ok {
		return .Error
	}
	defer util.free(info)
	defer util.rz_list_free(blocks)

	if argc == 2 {
		addr := util.rz_num_math_ut64(core.num, argv[1])
		block := find_block(blocks, addr)
		if block == nil {
			message := cstring("core: Heap block not found at 0x%llx\n")
			util.rz_log(#procedure, #file, #line, .Error, nil, message, addr)
			return .Error
		}
		if state.mode != .Json {
			add_block_columns(state.d.t)
		}
		add_block(state, block)
		return .Ok
	}

	if state.mode == .Json {
		util.pj_o(state.d.pj)
		util.pj_kN(state.d.pj, "heap", i64(info.base_address))
		util.pj_k(state.d.pj, "blocks")
		util.pj_a(state.d.pj)
	} else {
		add_block_columns(state.d.t)
	}
	for node := blocks.head; node != nil; node = node.next {
		add_block(state, (^Windows_Heap_Entry)(node.val))
	}
	if state.mode == .Json {
		util.pj_end(state.d.pj)
		util.pj_end(state.d.pj)
	}
	return .Ok
}

// Creates a flag for each block.
@(export)
rz_cmd_debug_heap_block_flag_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	blocks := rz_heap_windows_blocks_list(core)
	if blocks == nil {
		return .Error
	}
	defer util.rz_list_free(blocks)
	for node := blocks.head; node != nil; node = node.next {
		block := (^Windows_Heap_Entry)(node.val)
		if name := util.rz_str_newf("alloc.%llx", block.header_address); name != nil {
			flag.rz_flag_set(core.flags, name, block.header_address, u32(block.size))
			util.free(rawptr(name))
		}
	}
	return .Ok
}
