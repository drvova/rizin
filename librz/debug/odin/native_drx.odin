#+build linux amd64
// SPDX-FileCopyrightText: 2014 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Hardware breakpoints with the debug registers of x86.
package rz_debug

import "core:c"
import "core:c/libc"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_debug_reg_sync :: proc(debug: ^Debug, type, write: c.int) -> c.bool ---
	rz_debug_drx_set :: proc(debug: ^Debug, index: c.int, addr: u64, size, rwx, global: c.int) -> c.int ---
	rz_debug_drx_unset :: proc(debug: ^Debug, index: c.int) -> c.int ---
}

// The registers which hold an address, the first ones.
@(private = "file")
ADDRESS_COUNT :: 4

// Index of the register that enables the breakpoints. From its lowest bit on it
// has a local and a global enable bit for each address. From bit 16 on it has 2
// bits for the access and 2 for the size of each address.
@(private = "file")
CONTROL :: 7
@(private = "file")
CONTROL_RESERVED :: 0xfc00

// dr4 and dr5 are other names of dr6 and dr7.
@(private = "file")
Debug_Register :: struct {
	index: int,
	name:  cstring,
}
@(private = "file", rodata)
debug_registers := [?]Debug_Register{{0, "dr0"}, {1, "dr1"}, {2, "dr2"}, {3, "dr3"}, {6, "dr6"}, {7, "dr7"}}

// The sizes in the order of their encoding
@(private = "file", rodata)
sizes := [4]c.int{1, 2, 8, 4}

@(private = "file")
Registers :: [8]u64

// Removes the breakpoint if size is -1. rwx is one of the PERM_* bits, where
// reading includes writing. All others are for execution.
@(private = "file")
set_breakpoint :: proc "contextless" (registers: ^Registers, index: c.int, addr: u64, size, rwx: c.int, is_global: bool) {
	if index < 0 || index >= ADDRESS_COUNT {
		libc.fprintf(libc.stderr, "Invalid DRX index (0-%d)\n", c.int(ADDRESS_COUNT - 1))
		return
	}
	control := u32(registers[CONTROL])
	enable_shift := u32(index) * 2
	if size == -1 {
		control &~= 3 << enable_shift
		registers[index] = 0
		registers[CONTROL] = u64(control &~ CONTROL_RESERVED)
		return
	}
	access: u32
	switch rwx {
	case 2:
		access = 1
	case 4:
		access = 3
	}
	for encoded_size, encoding in sizes {
		if encoded_size != size {
			continue
		}
		field_shift := 16 + u32(index) * 4
		control &~= 0xf << field_shift
		control |= (u32(encoding) << 2 | access) << field_shift
		control |= (2 if is_global else 1) << enable_shift
		registers[index] = addr
		registers[CONTROL] = u64(control &~ CONTROL_RESERVED)
		return
	}
	libc.fprintf(libc.stderr, "Invalid DRX length (%d) must be 1, 2, 4, 8 bytes\n", size)
}

@(private = "file")
find_breakpoint :: proc "contextless" (registers: ^Registers, addr: u64) -> c.int {
	for register in debug_registers {
		if registers[register.index] == addr {
			return c.int(register.index)
		}
	}
	return -1
}

@(private = "file")
print_breakpoints :: proc "contextless" (registers: ^Registers) {
	control := registers[CONTROL]
	access_names := "xwir"
	for register in debug_registers {
		i := register.index
		enabled := control >> (uint(i) * 2) & 3
		field := control >> (16 + uint(i) * 4) & 0xf
		libc.printf(
			"%c dr%d %c%c 0x%08llx %d\n",
			c.int('*' if enabled != 0 else '-'),
			c.int(i),
			c.int('G' if enabled & 2 != 0 else 'L'),
			c.int(access_names[field & 3]),
			registers[i],
			sizes[field >> 2],
		)
	}
}

// Implements Debug_Plugin.drx. It only changes the registers in Debug.reg.
native_drx :: proc "c" (debug: ^Debug, index: c.int, addr: u64, size, rwx, global, operation: c.int) -> c.int {
	registers: Registers
	for register in debug_registers {
		registers[register.index] = reg.rz_reg_getv(debug.reg, register.name)
	}
	result := c.int(0)
	switch operation {
	case DRX_LIST:
		print_breakpoints(&registers)
	case DRX_GET_BP:
		result = find_breakpoint(&registers, addr)
	case DRX_REMOVE_BP:
		set_breakpoint(&registers, index, addr, -1, 0, false)
		result = 1
	case DRX_SET_BP:
		set_breakpoint(&registers, index, addr, size, rwx, global != 0)
		result = 1
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "drx: Unsupported api type in rz_debug_native_drx\n")
	}
	for register in debug_registers {
		reg.rz_reg_setv(debug.reg, register.name, registers[register.index])
	}
	return result
}

// Implements Debug_Plugin.breakpoint. The breakpoints are a stack: the one that
// was set last is removed first.
native_breakpoint :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item, set: c.bool) -> c.int {
	if item == nil || item.hw == 0 {
		return 0
	}
	if set && bp.nhwbps >= ADDRESS_COUNT {
		return 0
	}
	if !set && bp.nhwbps <= 0 {
		return 1
	}
	debug := (^Debug)(bp.user)
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Drx), 0)
	if set {
		rz_debug_drx_set(debug, bp.nhwbps, item.addr, item.size, item.perm, 0)
	} else {
		rz_debug_drx_unset(debug, bp.nhwbps - 1)
	}
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Drx), 1)
	bp.nhwbps += 1 if set else -1
	return 1
}
