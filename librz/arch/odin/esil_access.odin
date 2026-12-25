// SPDX-FileCopyrightText: 2014-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// How ESIL reads and writes memory and registers. Each access calls the hook, and
// the callback only if the hook returns 0.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RZ_REG_NAME_*.
@(private = "file")
ROLE_PC :: 0
@(private = "file")
ROLE_SP :: 1
@(private = "file")
ROLE_BP :: 3

@(private = "file")
set_trap :: #force_inline proc "contextless" (esil: ^Esil, trap: c.int, addr: u64) {
	if esil.config.iotrap {
		esil.trap = trap
		esil.trap_code = u32(addr)
	}
}

// Runs the command for memory mapped devices if the address is in their range.
@(private = "file")
call_device_command :: proc "contextless" (esil: ^Esil, addr, is_write: u64) -> bool {
	config := esil.config
	if util.str_is_empty(config.mdev_range) || !util.rz_str_range_in(config.mdev_range, addr) {
		return false
	}
	return bool(rz_analysis_esil_call_cmd(esil, config.cmd_mdev, addr, is_write))
}

// io does not tell whether an access failed, so the address is checked for a map.
@(private = "file")
check_address :: proc "contextless" (esil: ^Esil, addr: u64, trap: c.int) -> bool {
	bind := &esil_analysis(esil).iob
	if bind.is_valid_offset(bind.io, addr, 0) {
		return true
	}
	set_trap(esil, trap, addr)
	return false
}

@(private = "file")
has_io :: #force_inline proc "contextless" (esil: ^Esil) -> bool {
	return esil != nil && esil.panalysis != nil && esil_analysis(esil).iob.io != nil
}

@(private = "file")
read_memory :: proc "c" (esil: ^Esil, address: u64, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(has_io(esil)) {
		return 0
	}
	addr := address & esil.addrmask
	if call_device_command(esil, addr, 0) {
		return length
	}
	bind := &esil_analysis(esil).iob
	bind.read_at(bind.io, addr, data, c.size_t(length))
	if !check_address(esil, addr, TRAP_READ_ERR) {
		rz_analysis_esil_call_cmd(esil, esil.config.cmd_ioer, esil.address, 0)
	}
	return length
}

// For esil.nonull, without the commands.
@(private = "file")
read_memory_no_null :: proc "c" (esil: ^Esil, address: u64, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(has_io(esil)) {
		return 0
	}
	addr := address & esil.addrmask
	bind := &esil_analysis(esil).iob
	bind.read_at(bind.io, addr, data, c.size_t(length))
	check_address(esil, addr, TRAP_READ_ERR)
	return length
}

@(private = "file")
write_memory :: proc "c" (esil: ^Esil, address: u64, data: [^]u8, length: c.int) -> c.int {
	if !has_io(esil) || esil.nowrite != 0 {
		return 0
	}
	addr := address & esil.addrmask
	if call_device_command(esil, addr, 1) {
		return length
	}
	bind := &esil_analysis(esil).iob
	written := length if bind.write_at(bind.io, addr, data, c.size_t(length)) else 0
	if !check_address(esil, addr, TRAP_WRITE_ERR) {
		rz_analysis_esil_call_cmd(esil, esil.config.cmd_ioer, esil.address, 0)
	}
	return written
}

@(private = "file")
write_memory_no_null :: proc "c" (esil: ^Esil, address: u64, data: [^]u8, length: c.int) -> c.int {
	if !has_io(esil) || address == 0 || esil.nowrite != 0 {
		return 0
	}
	addr := address & esil.addrmask
	bind := &esil_analysis(esil).iob
	written := length if bind.write_at(bind.io, addr, data, c.size_t(length)) else 0
	check_address(esil, addr, TRAP_WRITE_ERR)
	return written
}

@(private = "file")
read_register :: proc "c" (esil: ^Esil, name: cstring, number: ^u64, size: ^c.int) -> c.int {
	reg := esil_analysis(esil).reg
	item := regs.rz_reg_get(reg, name, -1)
	if item == nil {
		return 0
	}
	if size != nil {
		size^ = item.size
	}
	if number != nil {
		number^ = regs.rz_reg_get_value(reg, item)
	}
	return 1
}

@(private = "file")
write_register :: proc "c" (esil: ^Esil, name: cstring, number: u64) -> c.int {
	if esil == nil || esil.panalysis == nil {
		return 0
	}
	reg := esil_analysis(esil).reg
	item := regs.rz_reg_get(reg, name, -1)
	if item == nil {
		return 0
	}
	regs.rz_reg_set_value(reg, item, number)
	return 1
}

// Never writes 0 to PC, SP and BP.
@(private = "file")
write_register_no_null :: proc "c" (esil: ^Esil, name: cstring, number: u64) -> c.int {
	if !util.precondition(esil != nil && esil.panalysis != nil && esil_analysis(esil).reg != nil) {
		return 0
	}
	reg := esil_analysis(esil).reg
	item := regs.rz_reg_get(reg, name, -1)
	is_protected := false
	roles := [?]struct {
		role: c.int,
		name: cstring,
	}{{ROLE_PC, "PC"}, {ROLE_SP, "SP"}, {ROLE_BP, "BP"}}
	for role in roles {
		role_name := regs.rz_reg_get_name(reg, role.role)
		if role_name == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"RzReg profile does not contain %s register\n",
				role.name,
			)
			return 0
		}
		if item != nil && item.name != nil && util.strcmp(item.name, role_name) == 0 {
			is_protected = true
		}
	}
	if item == nil || item.name == nil || is_protected && number == 0 {
		return 0
	}
	regs.rz_reg_set_value(reg, item, number)
	return 1
}

esil_set_access_callbacks :: proc "contextless" (esil: ^Esil) {
	esil.cb.reg_read = read_register
	if esil.config.no_null {
		esil.cb.reg_write = write_register_no_null
		esil.cb.mem_read = read_memory_no_null
		esil.cb.mem_write = write_memory_no_null
	} else {
		esil.cb.reg_write = write_register
		esil.cb.mem_read = read_memory
		esil.cb.mem_write = write_memory
	}
}

// Returns the number of bytes which were read.
@(export)
rz_analysis_esil_mem_read :: proc "c" (esil: ^Esil, address: u64, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(data != nil && esil != nil) {
		return 0
	}
	addr := address & esil.addrmask
	count: c.int
	if esil.cb.hook_mem_read != nil {
		count = esil.cb.hook_mem_read(esil, addr, data, length)
	}
	if count == 0 && esil.cb.mem_read != nil {
		count = esil.cb.mem_read(esil, addr, data, length)
		if count != length {
			set_trap(esil, TRAP_READ_ERR, addr)
		}
	}
	return count
}

// Returns the number of bytes which were written.
@(export)
rz_analysis_esil_mem_write :: proc "c" (esil: ^Esil, address: u64, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(esil != nil && data != nil) {
		return 0
	}
	addr := address & esil.addrmask
	count: c.int
	if esil.cb.hook_mem_write != nil {
		count = esil.cb.hook_mem_write(esil, addr, data, length)
	}
	if count == 0 && esil.cb.mem_write != nil {
		count = esil.cb.mem_write(esil, addr, data, length)
	}
	return count
}

// number and size can be nil. They are 0 and the bits of the analysis if there is
// no such register.
@(export)
rz_analysis_esil_reg_read :: proc "c" (esil: ^Esil, name: cstring, number: ^u64, size: ^c.int) -> c.int {
	if esil == nil || name == nil {
		return 0
	}
	unused: u64
	value := number if number != nil else &unused
	value^ = 0
	if size != nil {
		size^ = esil_analysis(esil).bits
	}
	if esil.cb.hook_reg_read != nil && esil.cb.hook_reg_read(esil, name, value, size) != 0 {
		return 1
	}
	if esil.cb.reg_read != nil && esil.cb.reg_read(esil, name, value, size) != 0 {
		return 1
	}
	return 0
}

// Same as rz_analysis_esil_reg_read(), but without the hook.
@(export)
rz_analysis_esil_reg_read_nocallback :: proc "c" (
	esil: ^Esil,
	name: cstring,
	number: ^u64,
	size: ^c.int,
) -> c.int {
	hook := esil.cb.hook_reg_read
	esil.cb.hook_reg_read = nil
	result := rz_analysis_esil_reg_read(esil, name, number, size)
	esil.cb.hook_reg_read = hook
	return result
}

// The hook can replace the number.
@(export)
rz_analysis_esil_reg_write :: proc "c" (esil: ^Esil, name: cstring, number: u64) -> c.int {
	if esil == nil {
		return 0
	}
	value := number
	result: c.int
	if esil.cb.hook_reg_write != nil {
		result = esil.cb.hook_reg_write(esil, name, &value)
	}
	if result == 0 && esil.cb.reg_write != nil {
		result = esil.cb.reg_write(esil, name, value)
	}
	return result
}
