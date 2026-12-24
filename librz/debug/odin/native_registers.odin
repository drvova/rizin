#+build linux amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads and writes the registers of the current thread.
package rz_debug

import "base:intrinsics"
import "core:c"
import "core:sys/posix"
import cons "rz:cons/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// The C headers with the register profiles, whose content is a sequence of
// string literals.
@(private = "file", rodata)
profile_64 := #load("../p/native/reg/linux-x64.h", string)
@(private = "file", rodata)
profile_32 := #load("../p/native/reg/linux-x64-32.h", string)

@(private = "file")
Token :: enum {
	Literal,
	Line_Comment,
	Block_Comment,
	Disabled_Block,
}

// What starts and ends the parts of a header. All other characters are skipped.
@(private = "file", rodata)
delimiters := [Token][2]string {
	.Literal        = {"\"", "\""},
	.Line_Comment   = {"//", "\n"},
	.Block_Comment  = {"/*", "*/"},
	.Disabled_Block = {"#if 0", "#endif"},
}

@(private = "file")
starts_with :: #force_inline proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

// Joins the string literals of a C header. They have no other escapes than \n.
@(private = "file")
join_literals :: proc "contextless" (header: string) -> cstring {
	// The profile is shorter than the header.
	profile := ([^]u8)(util.malloc(len(header) + 1))
	if profile == nil {
		return nil
	}
	length := 0
	rest := header
	for len(rest) > 0 {
		token: Maybe(Token)
		for delimiter, candidate in delimiters {
			if starts_with(rest, delimiter[0]) {
				token = candidate
				break
			}
		}
		current, found := token.?
		if !found {
			rest = rest[1:]
			continue
		}
		rest = rest[len(delimiters[current][0]):]
		end := delimiters[current][1]
		for len(rest) > 0 && !starts_with(rest, end) {
			character, size := rest[0], 1
			if starts_with(rest, "\\n") {
				character, size = '\n', 2
			}
			if current == .Literal {
				profile[length] = character
				length += 1
			}
			rest = rest[size:]
		}
		rest = rest[min(len(end), len(rest)):]
	}
	profile[length] = 0
	return cstring(profile)
}

// Implements Debug_Plugin.reg_profile.
native_register_profile :: proc "c" (debug: ^Debug) -> cstring {
	return join_literals(profile_32 if debug.bits & BITS_32 != 0 else profile_64)
}

// Reads the extended state of the thread, which the CPU may not support. Its
// size depends on the CPU, the kernel sets state.length to it.
read_native_extended_state :: proc "contextless" (debug: ^Debug, tid: c.int, state: ^Io_Vector) -> bool {
	if !debug.nt_x86_xstate_supported {
		return false
	}
	if native_ptrace(debug, PTRACE_GETREGSET, tid, NT_X86_XSTATE, state) != -1 {
		return true
	}
	if posix.get_errno() == .ENODEV {
		debug.nt_x86_xstate_supported = false
		util.rz_sys_perror_str("PTRACE_GETREGSET/NT_X86_XSTATE")
	} else {
		util.rz_sys_perror_str("rz_debug_ptrace_get_x86_xstate")
	}
	return false
}

// The register area of a va_list, see the System V ABI for x86-64. Odin has no
// type for the long double which printf() expects for the x87 registers, so
// this passes them on the stack, where C would have them.
@(private = "file")
Va_List_Fields :: struct {
	gp_offset:     u32,
	fp_offset:     u32,
	overflow_area: rawptr,
	register_area: rawptr,
}

#assert(size_of(Va_List_Fields) == size_of(c.va_list))

// Prints an x87 register as a decimal number, with and without exponent.
@(private = "file")
print_x87_number :: proc "contextless" (console: ^cons.Cons, register: [16]u8) {
	// The largest number has 4933 digits.
	text: [5120]u8 = ---
	area: struct #align (16) {
		values: [2][16]u8,
	}
	area.values = {register, register}
	arguments := Va_List_Fields {
		// No argument is left in a register.
		gp_offset     = 6 * 8,
		fp_offset     = 6 * 8 + 8 * 16,
		overflow_area = &area,
	}
	util.vsnprintf(raw_data(&text), len(text), " %Le %Lf\n", util.va_list_argument((^c.va_list)(&arguments)))
	cons.rz_cons_printf(console, "%s", cstring(raw_data(&text)))
}

@(private = "file")
print_float_registers :: proc "contextless" (console: ^cons.Cons, registers: ^User_Float_Registers) {
	cons.rz_cons_printf(
		console,
		"---- x86-64 ----\n" +
		"cwd = 0x%04x  ; control   swd = 0x%04x  ; status\n" +
		"ftw = 0x%04x              fop = 0x%04x\n" +
		"rip = 0x%016llx  rdp = 0x%016llx\n" +
		"mxcsr = 0x%08x        mxcr_mask = 0x%08x\n" +
		"size = 0x%08x\n",
		u32(registers.cwd),
		u32(registers.swd),
		u32(registers.ftw),
		u32(registers.fop),
		registers.rip,
		registers.rdp,
		registers.mxcsr,
		registers.mxcr_mask,
		u32(size_of(User_Float_Registers)),
	)
	for xmm, i in registers.xmm {
		cons.rz_cons_printf(console, "xmm%d = %08x %08x %08x %08x   ", c.int(i), xmm[0], xmm[1], xmm[2], xmm[3])
		if i >= len(registers.st) {
			cons.rz_cons_printf(console, "\n")
			continue
		}
		st := registers.st[i]
		mantissa := intrinsics.unaligned_load((^u64)(&st))
		exponent := intrinsics.unaligned_load((^u16)(raw_data(st[8:])))
		cons.rz_cons_printf(
			console,
			"mm%d = 0x%016llx | st%d = %04x%016llx",
			c.int(i),
			mantissa,
			c.int(i),
			u32(exponent),
			mantissa,
		)
		print_x87_number(console, st)
	}
}

// Copies as much of the registers as fits and returns the size.
@(private = "file")
copy_registers :: #force_inline proc "contextless" (data: [^]u8, size: c.int, registers: ^$T) -> c.int {
	count := min(size, size_of(T))
	intrinsics.mem_copy_non_overlapping(data, registers, count)
	return count
}

@(private = "file")
read_debug_registers :: proc "contextless" (debug: ^Debug, data: [^]u8, size: c.int) -> c.int {
	for i in 0 ..< 8 {
		// dr4 and dr5 are other names of dr6 and dr7.
		if i == 4 || i == 5 {
			continue
		}
		if c.int(i + 1) * 8 > size {
			util.rz_log(#procedure, #file, #line, .Error, nil, "linux_reg_get: Buffer too small %d\n", size)
			break
		}
		value := u64(native_ptrace(debug, PTRACE_PEEKUSER, debug.tid, uintptr(USER_DEBUG_REGISTERS + i * 8)))
		intrinsics.unaligned_store((^u64)(data[i * 8:]), value)
	}
	return 8 * 8
}

@(private = "file")
read_ymm_registers :: proc "contextless" (debug: ^Debug, data: [^]u8, size: c.int) -> c.int {
	// The kernel does not write states which the CPU does not have.
	state: Extended_State
	target := Io_Vector{&state, size_of(state)}
	if !read_native_extended_state(debug, debug.tid, &target) {
		return 0
	}
	registers: [16][2][4]u32
	for &ymm, i in registers {
		ymm = {state.xmm[i], state.ymm_upper[i]}
	}
	return copy_registers(data, size, &registers)
}

// Implements Debug_Plugin.reg_read. Returns the size of what was read, 0 on
// failure. The negated type of the FPU also prints its registers.
native_read_registers :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	if size < 1 {
		return 0
	}
	#partial switch reg.Register_Type(-type if type < -1 else type) {
	case .Drx:
		return read_debug_registers(debug, data, size)
	case .Fpu:
		registers: User_Float_Registers
		if native_ptrace(debug, PTRACE_GETFPREGS, debug.tid, data = &registers) != 0 {
			util.rz_sys_perror_str("PTRACE_GETFPREGS")
			return 0
		}
		if type < -1 {
			print_float_registers(debug.cons, &registers)
		}
		return copy_registers(data, size, &registers)
	case .Gpr, .Seg, .Flg:
		registers: User_Registers
		util.memset(data, 0, uint(size))
		// "No such process" for one that exists means that nobody has waited for it.
		if native_ptrace(debug, PTRACE_GETREGS, debug.tid, data = &registers) != 0 {
			util.rz_sys_perror_str("PTRACE_GETREGS")
			return 0
		}
		return copy_registers(data, size, &registers)
	case .Ymm:
		return read_ymm_registers(debug, data, size)
	}
	return 0
}

// Replaces the start of a set of registers. Those behind the data keep their
// values.
@(private = "file")
write_register_set :: proc "contextless" (
	debug: ^Debug,
	$T: typeid,
	get_request, set_request: c.int,
	data: [^]u8,
	size: c.int,
) -> bool {
	registers: T
	if size < size_of(T) && native_ptrace(debug, get_request, debug.tid, data = &registers) == -1 {
		return false
	}
	intrinsics.mem_copy_non_overlapping(&registers, data, min(size, size_of(T)))
	return native_ptrace(debug, set_request, debug.tid, data = &registers) != -1
}

@(private = "file")
write_debug_registers :: proc "contextless" (debug: ^Debug, data: [^]u8, size: c.int) {
	for i in 0 ..< min(8, size / 8) {
		if i == 4 || i == 5 {
			continue
		}
		value := intrinsics.unaligned_load((^uintptr)(data[i * 8:]))
		if native_ptrace(debug, PTRACE_POKEUSER, debug.tid, uintptr(USER_DEBUG_REGISTERS + i * 8), rawptr(value)) != 0 {
			util.rz_sys_perror_str("ptrace POKEUSER")
		}
	}
}

// Implements Debug_Plugin.reg_write. The registers which are not in the data do
// not change. Returns 0 on failure.
native_write_registers :: proc "c" (debug: ^Debug, type: c.int, data: [^]u8, size: c.int) -> c.int {
	if size < 1 {
		return 0
	}
	#partial switch reg.Register_Type(type) {
	case .Drx:
		write_debug_registers(debug, data, size)
		return size_of(User_Registers)
	case .Gpr:
		if !write_register_set(debug, User_Registers, PTRACE_GETREGS, PTRACE_SETREGS, data, size) {
			util.rz_sys_perror_str("reg_write")
			return 0
		}
		return 1
	case .Fpu:
		return c.int(write_register_set(debug, User_Float_Registers, PTRACE_GETFPREGS, PTRACE_SETFPREGS, data, size))
	}
	util.rz_log(#procedure, #file, #line, .Debug, nil, "TODO: reg_write_non-gpr (%d)\n", type)
	return 0
}
