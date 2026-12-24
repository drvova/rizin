// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2017 rkx1209 <rkx1209dev@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import util "rz:util/odin"

// The capacity of Breakpoint.bps_idx is a multiple of this.
@(private = "file")
INDEX_STEP :: 16

@(private = "file")
item_free :: proc "c" (value: rawptr) {
	item := (^Breakpoint_Item)(value)
	util.free(rawptr(item.name))
	util.free(item.bbytes)
	util.free(item.obytes)
	util.free(rawptr(item.module_name))
	util.free(rawptr(item.data))
	util.free(rawptr(item.cond))
	util.free(rawptr(item.expr))
	util.free(item)
}

// The caller releases the result with rz_bp_free(). ctx is copied.
@(export)
rz_bp_new :: proc "c" (ctx: ^Breakpoint_Context) -> ^Breakpoint {
	if !util.precondition(ctx != nil) {
		return nil
	}
	bp := (^Breakpoint)(util.calloc(1, size_of(Breakpoint)))
	if bp == nil {
		return nil
	}
	bp.ctx = ctx^
	bp.bps_idx_count = INDEX_STEP
	bp.bps_idx = ([^]^Breakpoint_Item)(util.calloc(INDEX_STEP, size_of(^Breakpoint_Item)))
	bp.traces = rz_bp_traptrace_new()
	bp.cb_printf = util.rz_cb_default_printf
	bp.bps = util.rz_list_newf(item_free)
	return bp
}

@(export)
rz_bp_free :: proc "c" (bp: ^Breakpoint) {
	if bp == nil {
		return
	}
	util.rz_list_free(bp.bps)
	util.rz_list_free(bp.traces)
	util.rz_strbuf_free(bp.opcode)
	util.free(bp.bps_idx)
	util.free(bp)
}

// Looks up the breakpoint instruction for addr, which is kept in bp.opcode.
@(export)
rz_bp_set_opcode :: proc "c" (bp: ^Breakpoint, addr: u64) -> c.bool {
	if !util.precondition(bp != nil) {
		return false
	}
	util.rz_strbuf_free(bp.opcode)
	bp.opcode = nil
	if bp.ctx.get_sw_breakpoint_at == nil {
		return false
	}
	bp.opcode = bp.ctx.get_sw_breakpoint_at(addr, bp.ctx.user)
	return bp.opcode != nil
}

// Writes at most length bytes of the breakpoint instruction for addr. Returns
// its whole length, or 0 on failure.
@(export)
rz_bp_get_bytes :: proc "c" (bp: ^Breakpoint, addr: u64, output: [^]u8, length: c.int) -> (size: c.size_t) {
	if !util.precondition(bp != nil && output != nil) || !rz_bp_set_opcode(bp, addr) {
		return 0
	}
	opcode := util.rz_strbuf_getbin(bp.opcode, &size)
	copy(output[:min(size, c.size_t(length))], opcode[:size])
	return size
}

// Returns the breakpoint which begins at addr.
@(export)
rz_bp_get_at :: proc "c" (bp: ^Breakpoint, addr: u64) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) {
		return nil
	}
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		if item.addr == addr {
			return item
		}
	}
	return nil
}

// Returns the software breakpoint which ends in front of addr: that is where the
// program counter is after the breakpoint was hit.
@(export)
rz_bp_get_ending_at :: proc "c" (bp: ^Breakpoint, addr: u64) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) {
		return nil
	}
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		if item.hw == 0 && item.addr + u64(item.size) == addr {
			return item
		}
	}
	return nil
}

// Returns the first breakpoint which covers addr. It needs any permission,
// unless perm is 0.
@(export)
rz_bp_get_in :: proc "c" (bp: ^Breakpoint, addr: u64, perm: c.int) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) {
		return nil
	}
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		// Not compared with the end, which wraps around for the last bytes of the
		// address space.
		if addr >= item.addr && addr - item.addr < u64(item.size) && (perm == 0 || item.perm != 0) {
			return item
		}
	}
	return nil
}

// Changes and returns the breakpoint which covers addr.
@(export)
rz_bp_enable :: proc "c" (bp: ^Breakpoint, addr: u64, set, count: c.int) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) {
		return nil
	}
	item := rz_bp_get_in(bp, addr, 0)
	if item != nil {
		item.enabled = set
		item.togglehits = count
	}
	return item
}

@(export)
rz_bp_enable_all :: proc "c" (bp: ^Breakpoint, set: c.int) -> c.bool {
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		item.enabled = set
	}
	return true
}

@(private = "file")
delete_item :: proc "contextless" (bp: ^Breakpoint, item: ^Breakpoint_Item) {
	for &slot in bp.bps_idx[:bp.bps_idx_count] {
		if slot == item {
			slot = nil
		}
	}
	if util.rz_list_delete_val(bp.bps, item) {
		bp.nbps -= 1
	}
}

// Adds item to the list and gives it the first free index.
@(private = "file")
insert_item :: proc "contextless" (bp: ^Breakpoint, item: ^Breakpoint_Item) {
	index := bp.bps_idx_count
	for slot, i in bp.bps_idx[:bp.bps_idx_count] {
		if slot == nil {
			index = c.int(i)
			break
		}
	}
	if index == bp.bps_idx_count {
		count := index + INDEX_STEP
		slots := ([^]^Breakpoint_Item)(util.realloc(bp.bps_idx, c.size_t(count) * size_of(^Breakpoint_Item)))
		if slots != nil {
			for &slot in slots[index:count] {
				slot = nil
			}
			bp.bps_idx = slots
			bp.bps_idx_count = count
		} else {
			index = 0
		}
	}
	bp.bps_idx[index] = item
	bp.nbps += 1
	util.rz_list_append(bp.bps, item)
}

// Reads the bytes for a software breakpoint, which replaces the original ones.
// Returns false if the breakpoint instruction does not have the size of item.
@(private = "file")
init_bytes :: proc "contextless" (bp: ^Breakpoint, item: ^Breakpoint_Item) -> bool {
	// The size may come from a file, so compare it before it is used for an
	// allocation.
	if !rz_bp_set_opcode(bp, item.addr) || rz_bp_size(bp) != c.size_t(item.size) {
		util.rz_log(
			"rz_bp_add",
			#file,
			#line,
			.Error,
			nil,
			"Cannot get breakpoint bytes at 0x%08llx\n",
			c.ulonglong(item.addr),
		)
		return false
	}
	size := c.size_t(item.size)
	item.bbytes = ([^]u8)(util.calloc(size + 16, 1))
	item.obytes = ([^]u8)(util.calloc(1, size))
	if item.bbytes == nil || item.obytes == nil {
		return false
	}
	copy(item.bbytes[:size], util.rz_strbuf_getbin(bp.opcode, nil)[:size])
	if bp.iob.read_at != nil {
		bp.iob.read_at(bp.iob.io, item.addr, item.obytes, size)
	}
	return true
}

@(private = "file")
is_free :: proc "contextless" (bp: ^Breakpoint, addr: u64, size: c.int, perm: c.int, saved := false) -> bool {
	if addr == max(u64) || size < 1 {
		return false
	}
	other := rz_bp_get_at(bp, addr) if saved else rz_bp_get_in(bp, addr, perm)
	if other != nil {
		util.rz_log("rz_bp_add", #file, #line, .Error, nil, "Breakpoint already set at this address.\n")
		return false
	}
	return true
}

// Creates a breakpoint which belongs to bp. See add_saved_breakpoint() for saved.
@(private = "file")
add :: proc "contextless" (bp: ^Breakpoint, addr: u64, size, hw, perm: c.int, saved := false) -> ^Breakpoint_Item {
	if !is_free(bp, addr, size, perm, saved) {
		return nil
	}
	item := (^Breakpoint_Item)(util.calloc(1, size_of(Breakpoint_Item)))
	if item == nil {
		return nil
	}
	item.addr = addr
	item.perm = perm
	if bp.baddr > addr {
		util.rz_log(
			"rz_bp_add",
			#file,
			#line,
			.Error,
			nil,
			"base addr should not be larger than the breakpoint address.\n",
		)
	}
	if bp.bpinmaps && !rz_bp_is_valid(bp, item) {
		util.rz_log(
			"rz_bp_add",
			#file,
			#line,
			.Warn,
			nil,
			"Breakpoint won't be placed since it's not in a valid map.\n" +
			"You can bypass this check by setting dbg.bpinmaps to false.\n",
		)
	}
	item.delta = addr - bp.baddr
	item.size = size
	item.enabled = 1
	item.hw = hw
	// There are no bytes to save and restore for hardware breakpoints.
	if hw == 0 && !init_bytes(bp, item) {
		item_free(item)
		return nil
	}
	insert_item(bp, item)
	return item
}

// Adds a breakpoint that was saved before. Saved breakpoints come back in any
// order. So one that covers addr is only an error if it is at the same address:
// it may have been added after this one.
add_saved_breakpoint :: proc "contextless" (bp: ^Breakpoint, addr: u64, size, hw, perm: c.int) -> ^Breakpoint_Item {
	size := size
	if hw == 0 && size < 1 {
		size = c.int(rz_bp_size_at(bp, addr))
	}
	return add(bp, addr, size, hw, perm, true)
}

// If size is less than 1, the one of the breakpoint instruction is used.
@(export)
rz_bp_add_sw :: proc "c" (bp: ^Breakpoint, addr: u64, size, perm: c.int) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) {
		return nil
	}
	size := size
	if size < 1 {
		size = c.int(rz_bp_size_at(bp, addr))
	}
	return add(bp, addr, size, BREAKPOINT_SW, perm)
}

@(export)
rz_bp_add_hw :: proc "c" (bp: ^Breakpoint, addr: u64, size, perm: c.int) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) {
		return nil
	}
	return add(bp, addr, size, BREAKPOINT_HW, perm)
}

// Adds a watchpoint. One for hardware is passed on to the debugger at once.
@(export)
rz_bp_watch_add :: proc "c" (bp: ^Breakpoint, addr: u64, size, hw, perm: c.int) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) || !is_free(bp, addr, size, perm) {
		return nil
	}
	item := (^Breakpoint_Item)(util.calloc(1, size_of(Breakpoint_Item)))
	if item == nil {
		return nil
	}
	item.addr = addr
	item.size = size
	item.enabled = 1
	item.perm = perm
	item.hw = hw
	if hw == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[TODO]: Software watchpoint is not implemented yet (use ESIL)\n",
		)
	} else if bp.breakpoint != nil {
		bp.breakpoint(bp, item, true)
	}
	insert_item(bp, item)
	return item
}

// Does nothing. Watchpoints are deleted like breakpoints.
@(export)
rz_bp_watch_del :: proc "c" () {
}

// Returns false if there were none.
@(export)
rz_bp_del_all :: proc "c" (bp: ^Breakpoint) -> c.bool {
	if first_node(bp.bps) == nil {
		return false
	}
	util.rz_list_purge(bp.bps)
	for &slot in bp.bps_idx[:bp.bps_idx_count] {
		slot = nil
	}
	bp.nbps = 0
	return true
}

// Deletes the first breakpoint which begins at addr.
@(export)
rz_bp_del :: proc "c" (bp: ^Breakpoint, addr: u64) -> c.bool {
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		if item.addr == addr {
			delete_item(bp, item)
			return true
		}
	}
	return false
}

@(export)
rz_bp_set_trace :: proc "c" (bp: ^Breakpoint, addr: u64, set: c.int) -> c.int {
	item := rz_bp_get_in(bp, addr, 0)
	if item == nil {
		return 0
	}
	item.trace = set
	return 1
}

@(export)
rz_bp_set_trace_all :: proc "c" (bp: ^Breakpoint, set: c.int) -> c.int {
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		item.trace = set
	}
	return 1
}

// Returns nil if the index is invalid or not used.
@(export)
rz_bp_get_index :: proc "c" (bp: ^Breakpoint, index: c.int) -> ^Breakpoint_Item {
	if !util.precondition(bp != nil) {
		return nil
	}
	return bp.bps_idx[index] if index >= 0 && index < bp.bps_idx_count else nil
}

// Returns the index of the breakpoint which begins at addr, or -1.
@(export)
rz_bp_get_index_at :: proc "c" (bp: ^Breakpoint, addr: u64) -> c.int {
	for item, i in bp.bps_idx[:bp.bps_idx_count] {
		if item != nil && item.addr == addr {
			return c.int(i)
		}
	}
	return -1
}

// Returns whether there was a breakpoint with this index.
@(export)
rz_bp_del_index :: proc "c" (bp: ^Breakpoint, index: c.int) -> c.int {
	item := rz_bp_get_index(bp, index)
	if item == nil {
		return 0
	}
	delete_item(bp, item)
	return 1
}

// Returns the size of the breakpoint instruction that was used last.
@(export)
rz_bp_size :: proc "c" (bp: ^Breakpoint) -> c.size_t {
	if !util.precondition(bp != nil) || bp.opcode == nil {
		return 0
	}
	return util.rz_strbuf_length(bp.opcode)
}

// Returns the size of a software breakpoint at addr.
@(export)
rz_bp_size_at :: proc "c" (bp: ^Breakpoint, addr: u64) -> c.size_t {
	if !util.precondition(bp != nil) || bp.ctx.get_sw_breakpoint_size_at == nil {
		return 0
	}
	return bp.ctx.get_sw_breakpoint_size_at(addr, bp.ctx.user)
}

// Whether the breakpoint may be set, which can depend on the maps.
@(export)
rz_bp_is_valid :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item) -> c.bool {
	if !bp.bpinmaps {
		return true
	}
	return bp.ctx.is_mapped != nil && bp.ctx.is_mapped(item.addr, item.perm, bp.ctx.user)
}

// Replaces a string of a breakpoint by a copy of text, which can be nil. Returns
// false without a change if there is not enough memory.
@(private = "file")
replace_text :: proc "contextless" (field: ^cstring, text: cstring) -> bool {
	duplicate := util.rz_str_dup(text)
	if text != nil && duplicate == nil {
		return false
	}
	util.free(rawptr(field^))
	field^ = duplicate
	return true
}

@(export)
rz_bp_item_set_cond :: proc "c" (item: ^Breakpoint_Item, condition: cstring) -> c.bool {
	return c.bool(util.precondition(item != nil) && replace_text(&item.cond, condition))
}

@(export)
rz_bp_item_set_data :: proc "c" (item: ^Breakpoint_Item, data: cstring) -> c.bool {
	return c.bool(util.precondition(item != nil) && replace_text(&item.data, data))
}

@(export)
rz_bp_item_set_expr :: proc "c" (item: ^Breakpoint_Item, expression: cstring) -> c.bool {
	return c.bool(util.precondition(item != nil) && replace_text(&item.expr, expression))
}

@(export)
rz_bp_item_set_name :: proc "c" (item: ^Breakpoint_Item, name: cstring) -> c.bool {
	return c.bool(util.precondition(item != nil) && replace_text(&item.name, name))
}
