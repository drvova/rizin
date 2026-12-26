// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_cmd0 :: proc(core: ^Core, command: cstring) -> c.int ---
}

// Mirrors RzCoreCmpWatcher.
Memory_Watcher :: struct {
	addr:  u64,
	size:  c.int,
	// Executed when the watcher is listed
	cmd:   [32]u8,
	// Before the last update, nil if there was none
	odata: [^]u8,
	ndata: [^]u8,
}

#assert(offset_of(Memory_Watcher, cmd) == 12)
#assert(offset_of(Memory_Watcher, odata) == 48)
#assert(size_of(Memory_Watcher) == 64)

// The address max(u64) selects all watchers.
@(private = "file")
is_selected :: #force_inline proc "contextless" (watcher: ^Memory_Watcher, addr: u64) -> bool {
	return addr == max(u64) || watcher.addr == addr
}

@(export)
rz_core_cmpwatch_free :: proc "c" (watcher_data: rawptr) {
	watcher := (^Memory_Watcher)(watcher_data)
	if watcher == nil {
		return
	}
	util.free(watcher.ndata)
	util.free(watcher.odata)
	util.free(watcher)
}

@(export)
rz_core_cmpwatch_get :: proc "c" (core: ^Core, addr: u64) -> ^Memory_Watcher {
	if !util.precondition(core != nil) {
		return nil
	}
	node := core.watchers.head
	for watcher in next_list_value(&node, ^Memory_Watcher) {
		if watcher.addr == addr {
			return watcher
		}
	}
	return nil
}

// Replaces the watcher which the address already has.
@(export)
rz_core_cmpwatch_add :: proc "c" (core: ^Core, addr: u64, size: c.int, command: cstring) -> c.bool {
	if !util.precondition(core != nil) || size < 1 {
		return false
	}
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return false
	}
	watcher := rz_core_cmpwatch_get(core, addr)
	if watcher != nil {
		util.free(watcher.odata)
		util.free(watcher.ndata)
	} else {
		watcher = new_zeroed(Memory_Watcher)
		if watcher == nil {
			util.free(data)
			return false
		}
		watcher.addr = addr
		util.rz_list_append(core.watchers, watcher)
	}
	watcher.size = size
	util.snprintf(&watcher.cmd[0], len(watcher.cmd), "%s", command)
	watcher.odata = nil
	watcher.ndata = data
	io.rz_io_nread_at(core.io, addr, data, c.size_t(size))
	return true
}

// Returns whether there was a watcher.
@(export)
rz_core_cmpwatch_del :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	is_deleted := false
	next := core.watchers.head
	for node := next; node != nil; node = next {
		next = node.next
		if is_selected((^Memory_Watcher)(node.val), addr) {
			util.rz_list_delete(core.watchers, node)
			is_deleted = true
		}
	}
	return is_deleted
}

@(private = "file")
is_modified :: proc "contextless" (watcher: ^Memory_Watcher) -> bool {
	return watcher.odata != nil && util.memcmp(watcher.odata, watcher.ndata, c.size_t(watcher.size)) != 0
}

@(private = "file")
show_watcher :: proc "contextless" (core: ^Core, watcher: ^Memory_Watcher) {
	suffix := cstring(" modified") if is_modified(watcher) else ""
	cons.rz_cons_printf(core.cons, "0x%08llx%s\n", watcher.addr, suffix)
	command: [128]u8
	util.snprintf(
		&command[0],
		len(command),
		"%s @ %lld @!%d",
		cstring(&watcher.cmd[0]),
		i64(watcher.addr),
		watcher.size,
	)
	rz_core_cmd0(core, cstring(&command[0]))
}

@(private = "file")
watcher_to_json :: proc "contextless" (pj: ^util.Pj, watcher: ^Memory_Watcher) {
	util.pj_o(pj)
	util.pj_kn(pj, "addr", watcher.addr)
	util.pj_ki(pj, "size", watcher.size)
	util.pj_ks(pj, "cmd", cstring(&watcher.cmd[0]))
	util.pj_kb(pj, "modified", is_modified(watcher))
	util.pj_end(pj)
}

// The command of a watcher can add and delete watchers, so no node may be kept while it runs.
@(private = "file")
next_watcher_to_show :: proc "contextless" (core: ^Core, addr: u64, shown: ^util.Integer_Set) -> ^Memory_Watcher {
	node := core.watchers.head
	for watcher in next_list_value(&node, ^Memory_Watcher) {
		if is_selected(watcher, addr) && !util.rz_set_u_contains(shown, watcher.addr) {
			util.rz_set_u_add(shown, watcher.addr)
			return watcher
		}
	}
	return nil
}

// Runs the commands of the watchers. The mode is .Standard or .Json.
@(export)
rz_core_cmpwatch_show :: proc "c" (core: ^Core, addr: u64, mode: Output_Mode) {
	if !util.precondition(core != nil) {
		return
	}
	shown := util.rz_set_u_new()
	if shown == nil {
		return
	}
	defer util.rz_set_u_free(shown)
	pj: ^util.Pj
	if mode == .Json {
		pj = util.pj_new()
		if pj == nil {
			return
		}
		util.pj_a(pj)
	}
	for {
		watcher := next_watcher_to_show(core, addr, shown)
		if watcher == nil {
			break
		}
		#partial switch mode {
		case .Standard:
			show_watcher(core, watcher)
		case .Json:
			watcher_to_json(pj, watcher)
		case:
			util.warn_if_reached()
		}
	}
	if pj != nil {
		util.pj_end(pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
		util.pj_free(pj)
	}
}

// Reads the memory again and keeps the data which was read before.
@(export)
rz_core_cmpwatch_update :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	is_updated := false
	node := core.watchers.head
	for watcher in next_list_value(&node, ^Memory_Watcher) {
		if !is_selected(watcher, addr) {
			continue
		}
		data := ([^]u8)(util.malloc(c.size_t(watcher.size)))
		if data == nil {
			return false
		}
		util.free(watcher.odata)
		watcher.odata = watcher.ndata
		watcher.ndata = data
		io.rz_io_nread_at(core.io, watcher.addr, data, c.size_t(watcher.size))
		is_updated = true
	}
	return is_updated
}

// Goes back to the data before the last update. Returns whether there was any.
@(export)
rz_core_cmpwatch_revert :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	is_reverted := false
	node := core.watchers.head
	for watcher in next_list_value(&node, ^Memory_Watcher) {
		if is_selected(watcher, addr) && watcher.odata != nil {
			util.free(watcher.ndata)
			watcher.ndata = watcher.odata
			watcher.odata = nil
			is_reverted = true
		}
	}
	return is_reverted
}
