// SPDX-FileCopyrightText: 2014 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Hooks which record the accesses of an ESIL VM in esil.stats, or which make its
// memory read-only.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
record_flag_read :: proc "c" (esil: ^Esil, name: cstring, number: ^u64) -> c.int {
	util.sdb_array_add(esil.stats, "flg.read", name)
	return 0
}

@(private = "file")
record_command :: proc "c" (esil: ^Esil, name: cstring) -> c.int {
	util.sdb_array_add(esil.stats, "ops.list", name)
	return 0
}

@(private = "file")
record_mem_read :: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	util.sdb_array_add_num(esil.stats, "mem.read", addr)
	return 0
}

@(private = "file")
record_mem_write :: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	util.sdb_array_add_num(esil.stats, "mem.write", addr)
	return 0
}

@(private = "file")
record_reg_read :: proc "c" (esil: ^Esil, name: cstring, number: ^u64, size: ^c.int) -> c.int {
	first := ([^]u8)(name)[0]
	util.sdb_array_add(esil.stats, "num.load" if first >= '0' && first <= '9' else "reg.read", name)
	return 0
}

@(private = "file")
record_reg_write :: proc "c" (esil: ^Esil, name: cstring, number: ^u64) -> c.int {
	util.sdb_array_add(esil.stats, "reg.write", name)
	return 0
}

// Not 0, so that the callback which writes the memory is not called.
@(private = "file")
ignore_mem_write :: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "esil: NOP write at 0x%08llx\n", addr)
	}
	return 1
}

@(export)
rz_analysis_esil_mem_ro :: proc "c" (esil: ^Esil, mem_readonly: c.int) {
	esil.cb.hook_mem_write = ignore_mem_write if mem_readonly != 0 else nil
}

// Starts new statistics or drops them. The latter keeps the hooks which other
// features can have set: those for registers and for reading memory.
@(export)
rz_analysis_esil_stats :: proc "c" (esil: ^Esil, enable: c.int) {
	if enable == 0 {
		esil.cb.hook_mem_write = nil
		esil.cb.hook_flag_read = nil
		esil.cb.hook_command = nil
		util.sdb_free(esil.stats)
		esil.stats = nil
		return
	}
	if esil.stats != nil {
		util.sdb_reset(esil.stats)
	} else {
		esil.stats = util.sdb_new0()
	}
	esil.cb.hook_reg_read = record_reg_read
	esil.cb.hook_mem_read = record_mem_read
	esil.cb.hook_mem_write = record_mem_write
	esil.cb.hook_reg_write = record_reg_write
	esil.cb.hook_flag_read = record_flag_read
	esil.cb.hook_command = record_command
}
