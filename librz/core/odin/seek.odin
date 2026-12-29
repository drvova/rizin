// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(export)
rz_core_seek_item_free :: proc "c" (item: ^Seek_Item) {
	util.free(item)
}

@(private = "file")
history_items :: proc "contextless" (vector: ^util.Vector) -> []Seek_Item {
	return ([^]Seek_Item)(vector.a)[:vector.len]
}

@(private = "file")
current_state :: proc "contextless" (core: ^Core) -> Seek_Item {
	return Seek_Item {
		offset = core.offset,
		cursor = util.rz_print_get_cursor(core.print) if core.print.cur_enabled else 0,
	}
}

@(private = "file")
restore_state :: proc "contextless" (core: ^Core, item: ^Seek_Item) {
	rz_core_seek(core, item.offset, true)
	core.print.cur = item.cursor
}

@(private = "file")
add_saved_item :: proc "contextless" (core: ^Core) {
	undos := &core.seek_history.undos
	item := &core.seek_history.saved_item
	limit := config.rz_config_get_i(core.config, "cfg.seek.histsize")
	if undos.len > 0 {
		last := &history_items(undos)[undos.len - 1]
		if item.offset == last.offset && item.cursor == last.cursor {
			return
		}
	}
	if limit != 0 && u64(undos.len) >= limit {
		util.rz_vector_remove_at(undos, 0, nil)
	}
	util.rz_vector_push(undos, item)
	util.rz_vector_clear(&core.seek_history.redos)
}

// Marks the current state (offset and cursor) as the next one to save in the history, which
// rz_core_seek_and_save() does. cfg.seek.silent disables this.
@(export)
rz_core_seek_mark :: proc "c" (core: ^Core) -> c.bool {
	history := &core.seek_history
	history.saved_set = config.rz_config_get_i(core.config, "cfg.seek.silent") == 0
	if history.saved_set {
		// the index is not part of the state
		index := history.saved_item.idx
		history.saved_item = current_state(core)
		history.saved_item.idx = index
	}
	return history.saved_set
}

@(private = "file")
save_marked_item :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	history := &core.seek_history
	is_needed := bool(history.saved_set) && (addr != history.saved_item.offset || history.saved_item.cursor != 0)
	if is_needed {
		add_saved_item(core)
	}
	history.saved_set = false
	return is_needed
}

// Saves the last marked position, if any.
@(export)
rz_core_seek_save :: proc "c" (core: ^Core) -> c.bool {
	return c.bool(save_marked_item(core, core.offset))
}

// Saves the marked state, or the current one if none is marked, and seeks to addr.
@(export)
rz_core_seek_and_save :: proc "c" (core: ^Core, addr: u64, read_block: c.bool) -> c.bool {
	if !core.seek_history.saved_set {
		rz_core_seek_mark(core)
	}
	save_marked_item(core, addr)
	return rz_core_seek(core, addr, read_block)
}

@(export)
rz_core_seek :: proc "c" (core: ^Core, addr: u64, read_block: c.bool) -> c.bool {
	core.offset = io.rz_io_seek(core.io, addr, io.SEEK_SET)
	if read_block {
		rz_core_block_read(core)
	}
	if core.binat {
		file := binary.rz_bin_file_at(core.bin, core.offset)
		core.bin.cur = file
		if file != nil {
			binary.rz_bin_select_bfid(core.bin, file.id)
		}
	}
	return core.offset == addr
}

@(export)
rz_core_seek_opt :: proc "c" (core: ^Core, addr: u64, read_block, save: c.bool) -> c.bool {
	if save {
		return rz_core_seek_and_save(core, addr, read_block)
	}
	return rz_core_seek(core, addr, read_block)
}

// Seeks relative to the current offset, but not over the ends of the address space.
@(export)
rz_core_seek_delta :: proc "c" (core: ^Core, delta: i64, save: c.bool) -> c.bool {
	target := core.offset + u64(delta)
	if delta > 0 && target < core.offset {
		target = max(u64)
	} else if delta < 0 && core.offset < -u64(delta) {
		target = 0
	}
	return rz_core_seek_opt(core, target, true, save)
}

// Seeks to the current offset with its last digits replaced by those of hex.
@(export)
rz_core_seek_base :: proc "c" (core: ^Core, hex: cstring, save: c.bool) -> c.int {
	addr := util.rz_num_tail(core.num, core.offset, hex)
	return c.int(rz_core_seek_opt(core, addr, true, save))
}

@(private = "file")
Direction :: enum {
	Next,
	Previous,
}

// The closest address in one direction. found is max(u64) or 0 if there is none.
@(private = "file")
Closest :: struct {
	offset:    u64,
	found:     u64,
	direction: Direction,
}

@(private = "file")
consider :: proc "contextless" (closest: ^Closest, addr: u64) {
	switch closest.direction {
	case .Next:
		if addr < closest.found && addr > closest.offset {
			closest.found = addr
		}
	case .Previous:
		if addr > closest.found && addr < closest.offset {
			closest.found = addr
		}
	}
}

@(private = "file")
consider_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	consider((^Closest)(user), item.offset)
	return true
}

@(private = "file")
has_type :: proc "contextless" (type, name: cstring) -> bool {
	return libc.strstr(type, name) != nil
}

@(private = "file")
find_closest :: proc "contextless" (core: ^Core, type: cstring, direction: Direction) -> u64 {
	closest := Closest {
		offset    = core.offset,
		found     = max(u64) if direction == .Next else 0,
		direction = direction,
	}
	if has_type(type, "fun") {
		functions := arch.rz_analysis_function_list(core.analysis)
		for node := functions.head if functions != nil else nil; node != nil; node = node.next {
			consider(&closest, (^arch.Analysis_Function)(node.val).addr)
		}
	} else if has_type(type, "hit") {
		prefix := config.rz_config_get(core.config, "search.prefix")
		flag.rz_flag_foreach_prefix(core.flags, prefix, -1, consider_flag, &closest)
	} else {
		flag.rz_flag_foreach(core.flags, consider_flag, &closest)
	}
	return closest.found
}

@(private = "file")
find_next_opcode :: proc "contextless" (core: ^Core) -> u64 {
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	if arch.rz_analysis_op(core.analysis, &op, core.offset, loaded_block(core), u64(core.blocksize), arch.OP_MASK_BASIC) > 0 {
		return core.offset + u64(i64(op.size))
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: invalid opcode\n")
	return max(u64)
}

// Seeks to the next item of a type: "opc", "fun", "hit", everything else is a flag.
@(export)
rz_core_seek_next :: proc "c" (core: ^Core, type: cstring, save: c.bool) -> c.bool {
	addr := find_next_opcode(core) if has_type(type, "opc") else find_closest(core, type, .Next)
	return addr != max(u64) && rz_core_seek_opt(core, addr, true, save)
}

// Like rz_core_seek_next(), but "opc" is not supported.
@(export)
rz_core_seek_prev :: proc "c" (core: ^Core, type: cstring, save: c.bool) -> c.bool {
	if has_type(type, "opc") {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: TODO: rz_core_seek_prev (opc)\n")
		return false
	}
	addr := find_closest(core, type, .Previous)
	return addr != 0 && rz_core_seek_opt(core, addr, true, save)
}

@(export)
rz_core_seek_align :: proc "c" (core: ^Core, align: u64, save: c.bool) -> c.bool {
	if align < 2 {
		return false
	}
	return rz_core_seek_opt(core, core.offset - core.offset % align, true, save)
}

// Seeks to the basic block which contains addr. The block of the core is not read.
@(export)
rz_core_seek_analysis_bb :: proc "c" (core: ^Core, addr: u64, save: c.bool) -> c.bool {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr)
	if block == nil {
		return false
	}
	rz_core_seek_opt(core, block.addr, false, save)
	return true
}

// Moves the current state to one part of the history and restores the last one of the other.
@(private = "file")
exchange_state :: proc "contextless" (core: ^Core, from, to: ^util.Vector) -> bool {
	if from.len == 0 {
		return false
	}
	item := current_state(core)
	util.rz_vector_push(to, &item)
	util.rz_vector_pop(from, &item)
	restore_state(core, &item)
	return true
}

@(export)
rz_core_seek_undo :: proc "c" (core: ^Core) -> c.bool {
	return c.bool(exchange_state(core, &core.seek_history.undos, &core.seek_history.redos))
}

@(export)
rz_core_seek_redo :: proc "c" (core: ^Core) -> c.bool {
	return c.bool(exchange_state(core, &core.seek_history.redos, &core.seek_history.undos))
}

@(private = "file")
new_item :: proc "contextless" (value: Seek_Item) -> ^Seek_Item {
	item := (^Seek_Item)(util.calloc(1, size_of(Seek_Item)))
	if item != nil {
		item^ = value
	}
	return item
}

@(private = "file")
new_current_item :: proc "contextless" (core: ^Core) -> ^Seek_Item {
	item := current_state(core)
	item.is_current = true
	return new_item(item)
}

@(private = "file")
new_history_item :: proc "contextless" (item: Seek_Item, index: c.int) -> ^Seek_Item {
	result := item
	result.idx = index
	return new_item(result)
}

// Returns a copy of an element of the history, which the caller has to free. 0 is the current
// state, a negative index an undo and a positive one a redo.
@(export)
rz_core_seek_peek :: proc "c" (core: ^Core, index: c.int) -> ^Seek_Item {
	if index == 0 {
		return new_current_item(core)
	}
	items := history_items(&core.seek_history.undos if index < 0 else &core.seek_history.redos)
	distance := abs(int(index))
	if distance > len(items) {
		return nil
	}
	return new_history_item(items[len(items) - distance], index)
}

@(export)
rz_core_seek_reset :: proc "c" (core: ^Core) {
	rz_core_seek_free(core)
	util.rz_vector_init(&core.seek_history.undos, size_of(Seek_Item), nil, nil)
	util.rz_vector_init(&core.seek_history.redos, size_of(Seek_Item), nil, nil)
}

@(export)
rz_core_seek_free :: proc "c" (core: ^Core) {
	util.rz_vector_fini(&core.seek_history.undos)
	util.rz_vector_fini(&core.seek_history.redos)
}

@(private = "file")
release_item :: proc "c" (item: rawptr) {
	rz_core_seek_item_free((^Seek_Item)(item))
}

@(private = "file")
append_item :: proc "contextless" (list: ^util.List, item: ^Seek_Item) -> bool {
	if item == nil {
		return false
	}
	util.rz_list_append(list, item)
	return true
}

@(private = "file")
append_history :: proc "contextless" (core: ^Core, list: ^util.List) -> bool {
	undos := history_items(&core.seek_history.undos)
	for item, i in undos {
		append_item(list, new_history_item(item, c.int(i - len(undos)))) or_return
	}
	append_item(list, new_current_item(core)) or_return
	redos := history_items(&core.seek_history.redos)
	for i in 1 ..= len(redos) {
		append_item(list, new_history_item(redos[len(redos) - i], c.int(i))) or_return
	}
	return true
}

// Returns a list of ^Seek_Item: the undos with negative indices, the current state and the
// redos with positive ones.
@(export)
rz_core_seek_list :: proc "c" (core: ^Core) -> ^util.List {
	list := util.rz_list_newf(release_item)
	if list == nil {
		return nil
	}
	if !append_history(core, list) {
		util.rz_list_free(list)
		return nil
	}
	return list
}

// Seeks to an instruction of the current basic block. A negative index counts from the end.
rz_core_seek_bb_instruction :: proc "contextless" (core: ^Core, index: c.int) -> c.bool {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
	if block == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Can't find a basic block for 0x%08llx\n", core.offset)
		return false
	}
	position := block.ninstr + index if index < 0 else index
	if position < 0 || position >= block.ninstr {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"The current basic block has %d instructions\n",
			block.ninstr,
		)
		return false
	}
	return rz_core_seek(core, arch.rz_analysis_block_get_op_addr(block, c.size_t(position)), true)
}
