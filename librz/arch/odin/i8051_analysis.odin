// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2019 dkreuter <dkreuter@gmail.com>
// SPDX-FileCopyrightText: 2013-2019 astuder <github@adrianstuder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the 8051, and the memories which its ESIL uses.
package rz_arch

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
Memory :: enum u8 {
	Internal,
	Special,
	External,
}

@(private = "file")
Cpu :: struct {
	name:      cstring,
	addresses: [Memory]u32,
}

// The first one is the default.
@(rodata, private = "file")
CPUS := [?]Cpu {
	{"8051-generic", {.Internal = 0x1000_0000, .Special = 0x1000_0180, .External = 0x2000_0000}},
	{"8051-shared-code-xdata", {.Internal = 0x1000_0000, .Special = 0x1000_0180, .External = 0}},
}

@(private = "file")
Memory_Info :: struct {
	uri:      cstring,
	name:     cstring,
	// Contains the address of the memory minus the offset.
	register: cstring,
	offset:   u32,
}

@(rodata, private = "file")
MEMORIES := [Memory]Memory_Info {
	.Internal = {"malloc://256", "idata", "_idata", 0},
	.Special  = {"malloc://128", "sfr", "_sfr", 0x80},
	.External = {"malloc://65536", "xdata", "_xdata", 0},
}

@(private = "file")
Mapping :: struct {
	// Of the opened memory, or -1. The user can close it, and the number can
	// be used again.
	fd:      c.int,
	address: u32,
}

@(private = "file")
State :: struct {
	// Index into CPUS, or -1
	cpu:      int,
	mappings: [Memory]Mapping,
}

// Released with free(). nil without memory.
i8051_new_state :: proc "contextless" () -> rawptr {
	state := (^State)(libc.calloc(1, size_of(State)))
	if state == nil {
		return nil
	}
	state.cpu = -1
	for &mapping in state.mappings {
		mapping = {-1, max(u32)}
	}
	return state
}

@(private = "file")
write_register :: proc "contextless" (reg: ^regs.Reg, name: cstring, value: u32) {
	if item := regs.rz_reg_get(reg, name, c.int(regs.Register_Type.Gpr)); item != nil {
		regs.rz_reg_set_value(reg, item, u64(value))
	}
}

@(private = "file")
read_register :: proc "contextless" (reg: ^regs.Reg, name: cstring) -> u32 {
	if reg == nil {
		return 0
	}
	item := regs.rz_reg_get(reg, name, c.int(regs.Register_Type.Gpr))
	return u32(regs.rz_reg_get_value(reg, item)) if item != nil else 0
}

// Open a memory, or move it if its address changed or if force is set.
@(private = "file")
map_memory :: proc "contextless" (analysis: ^Analysis, mapping: ^Mapping, info: ^Memory_Info, address: u32, force: bool) {
	iob := &analysis.iob
	current: cstring
	if mapping.fd >= 0 {
		current = iob.fd_get_name(iob.io, mapping.fd)
	}
	if current != nil && current == info.uri {
		if force || address != mapping.address {
			iob.fd_remap(iob.io, mapping.fd, u64(address))
		}
		mapping.address = address
		return
	}
	descriptor := iob.open_at(iob.io, info.uri, io.PERM_RW, 0, u64(address), nil)
	mapping^ = {descriptor.fd if descriptor != nil else -1, address}
	if descriptor == nil || iob.fd_get_name(iob.io, mapping.fd) == nil {
		return
	}
	maps := iob.fd_get_map(iob.io, mapping.fd)
	if maps == nil {
		return
	}
	for node := maps.head; node != nil; node = node.next {
		command := util.rz_str_newf("omni %d %s", c.int((^io.Map)(node.val).id), info.name)
		analysis.coreb.cmd(analysis.coreb.core, command)
		libc.free(rawptr(command))
	}
	util.rz_list_free(maps)
}

// Initialize the addresses of the memories if the cpu changed or if force is
// set, and open the memories which are missing. The code is a part of the file.
@(private = "file")
update_memories :: proc "contextless" (analysis: ^Analysis, force: bool) {
	if analysis.reg == nil {
		return
	}
	cpu := rz_analysis_get_cpu(analysis)
	if util.str_is_empty(cpu) {
		cpu = CPUS[0].name
	}
	state := (^State)(analysis.plugin_data)
	addresses: [Memory]u32
	if force || state.cpu < 0 || util.rz_str_casecmp(cpu, CPUS[state.cpu].name) != 0 {
		state.cpu = 0
		for &known, i in CPUS {
			if util.rz_str_casecmp(cpu, known.name) == 0 {
				state.cpu = i
				break
			}
		}
		addresses = CPUS[state.cpu].addresses
		write_register(analysis.reg, "_code", 0)
		for address, memory in addresses {
			write_register(analysis.reg, MEMORIES[memory].register, address - MEMORIES[memory].offset)
		}
		write_register(analysis.reg, "_pdata", 0)
	} else {
		for &address, memory in addresses {
			address = read_register(analysis.reg, MEMORIES[memory].register) + MEMORIES[memory].offset
		}
	}

	if analysis.iob.fd_get_name == nil || analysis.coreb.cmd == nil {
		return
	}
	for address, memory in addresses {
		map_memory(analysis, &state.mappings[memory], &MEMORIES[memory], address, force)
	}
}

i8051_esil_init :: proc "c" (user: rawptr) -> c.bool {
	esil := (^Esil)(user)
	update_memories((^Analysis)(esil.panalysis), true)
	if esil.cb.user != nil {
		return true
	}
	callbacks := (^Esil_Callbacks)(libc.calloc(1, size_of(Esil_Callbacks)))
	if callbacks == nil {
		return false
	}
	callbacks^ = esil.cb
	esil.cb.user = callbacks
	return true
}

i8051_esil_fini :: proc "c" (user: rawptr) -> c.bool {
	esil := (^Esil)(user)
	libc.free(esil.cb.user)
	esil.cb.user = nil
	return true
}

// Where the byte with a direct address is emulated.
@(private = "file")
get_direct_address :: proc "contextless" (analysis: ^Analysis, address: u8) -> i64 {
	memory: Memory = .Internal if address < 0x80 else .Special
	return i64(u32(address) + read_register(analysis.reg, MEMORIES[memory].register))
}

@(private = "file")
get_condition :: proc "contextless" (flow: I8051_Flow) -> types.Condition {
	#partial switch flow {
	case .Branch_Equal:
		return .Eq
	case .Branch_Not_Equal:
		return .Ne
	case .Branch_Carry:
		return .Hs
	case .Branch_No_Carry:
		return .Lo
	}
	return .Al
}

@(private = "file")
set_stack :: proc "contextless" (op: ^Analysis_Op, change: i64) {
	op.stackop = .Inc
	op.stackptr = change
}

i8051_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if data == nil || length < 1 {
		return -1
	}
	update_memories(analysis, false)

	code := data[:length]
	instruction := i8051_find(code[0])
	op.cycles = c.int(instruction.cycles)
	op.failcycles = c.int(instruction.cycles)
	op.nopcode = 1
	op.size = c.int(instruction.size)
	op.type = instruction.type
	op.family = .Cpu
	op.id = i8051_id(instruction)
	if len(code) < int(instruction.size) {
		op.mnemonic = util.rz_str_dup(I8051_TRUNCATED)
		op.size = -1
		return -1
	}

	op.cond = get_condition(instruction.flow)
	#partial switch instruction.flow {
	case .Other, .Call, .Return, .Push, .Pop:
		op.eob = false
	case:
		op.eob = true
	}
	#partial switch instruction.flow {
	case .Push:
		set_stack(op, 1)
	case .Pop:
		set_stack(op, -1)
	case .Return:
		set_stack(op, -2)
	case .Call:
		set_stack(op, 2)
	}

	for operand in i8051_decode(instruction, code, address) {
		switch operand.kind {
		case .None, .Indirect, .Register:
		case .Page_Target, .Long_Target, .Relative_Target:
			op.jump = operand.value
			op.fail = address + u64(instruction.size)
		case .Direct:
			// The source if there are two
			op.ptr = get_direct_address(analysis, u8(operand.value))
		case .Bit:
			op.ptr = get_direct_address(analysis, i8051_bit_byte(u8(operand.value)))
		case .Immediate:
			op.val = operand.value
		case .Immediate16:
			// Most likely a pointer into the external memory
			op.val = operand.value
			op.ptr = i64(operand.value + u64(read_register(analysis.reg, "_xdata")))
		}
	}
	if op.ptr != -1 && op.refptr == 0 {
		op.refptr = 1
	}

	if mask & OP_MASK_ESIL != 0 {
		i8051_esil(op, code)
	}
	if instruction.size == 0 {
		return 0
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = i8051_lift(code, address)
	}
	buffer: [I8051_TEXT_SIZE]u8
	op.mnemonic = util.rz_str_dup(i8051_print(&buffer, instruction, code, address))
	return op.size
}
