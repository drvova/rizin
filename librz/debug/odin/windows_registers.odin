// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Copies the registers of a thread of Windows from its CONTEXT structure.
package rz_debug

import "core:c"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
Field :: struct {
	name:   cstring,
	offset: uintptr,
}

@(rodata, private = "file")
arm64_fields := [?]Field {
	{"cpsr", offset_of(Context_Arm64, cpsr)},
	{"x0", offset_of(Context_Arm64, x)},
	{"x1", offset_of(Context_Arm64, x) + 1 * 8},
	{"x2", offset_of(Context_Arm64, x) + 2 * 8},
	{"x3", offset_of(Context_Arm64, x) + 3 * 8},
	{"x4", offset_of(Context_Arm64, x) + 4 * 8},
	{"x5", offset_of(Context_Arm64, x) + 5 * 8},
	{"x6", offset_of(Context_Arm64, x) + 6 * 8},
	{"x7", offset_of(Context_Arm64, x) + 7 * 8},
	{"x8", offset_of(Context_Arm64, x) + 8 * 8},
	{"x9", offset_of(Context_Arm64, x) + 9 * 8},
	{"x10", offset_of(Context_Arm64, x) + 10 * 8},
	{"x11", offset_of(Context_Arm64, x) + 11 * 8},
	{"x12", offset_of(Context_Arm64, x) + 12 * 8},
	{"x13", offset_of(Context_Arm64, x) + 13 * 8},
	{"x14", offset_of(Context_Arm64, x) + 14 * 8},
	{"x15", offset_of(Context_Arm64, x) + 15 * 8},
	{"x16", offset_of(Context_Arm64, x) + 16 * 8},
	{"x17", offset_of(Context_Arm64, x) + 17 * 8},
	{"x18", offset_of(Context_Arm64, x) + 18 * 8},
	{"x19", offset_of(Context_Arm64, x) + 19 * 8},
	{"x20", offset_of(Context_Arm64, x) + 20 * 8},
	{"x21", offset_of(Context_Arm64, x) + 21 * 8},
	{"x22", offset_of(Context_Arm64, x) + 22 * 8},
	{"x23", offset_of(Context_Arm64, x) + 23 * 8},
	{"x24", offset_of(Context_Arm64, x) + 24 * 8},
	{"x25", offset_of(Context_Arm64, x) + 25 * 8},
	{"x26", offset_of(Context_Arm64, x) + 26 * 8},
	{"x27", offset_of(Context_Arm64, x) + 27 * 8},
	{"x28", offset_of(Context_Arm64, x) + 28 * 8},
	{"fp", offset_of(Context_Arm64, fp)},
	{"lr", offset_of(Context_Arm64, lr)},
	{"sp", offset_of(Context_Arm64, sp)},
	{"pc", offset_of(Context_Arm64, pc)},
	// floating point/neon registers
	{"v0", offset_of(Context_Arm64, v)},
	{"v1", offset_of(Context_Arm64, v) + 1 * 16},
	{"v2", offset_of(Context_Arm64, v) + 2 * 16},
	{"v3", offset_of(Context_Arm64, v) + 3 * 16},
	{"v4", offset_of(Context_Arm64, v) + 4 * 16},
	{"v5", offset_of(Context_Arm64, v) + 5 * 16},
	{"v6", offset_of(Context_Arm64, v) + 6 * 16},
	{"v7", offset_of(Context_Arm64, v) + 7 * 16},
	{"v8", offset_of(Context_Arm64, v) + 8 * 16},
	{"v9", offset_of(Context_Arm64, v) + 9 * 16},
	{"v10", offset_of(Context_Arm64, v) + 10 * 16},
	{"v11", offset_of(Context_Arm64, v) + 11 * 16},
	{"v12", offset_of(Context_Arm64, v) + 12 * 16},
	{"v13", offset_of(Context_Arm64, v) + 13 * 16},
	{"v14", offset_of(Context_Arm64, v) + 14 * 16},
	{"v15", offset_of(Context_Arm64, v) + 15 * 16},
	{"v16", offset_of(Context_Arm64, v) + 16 * 16},
	{"v17", offset_of(Context_Arm64, v) + 17 * 16},
	{"v18", offset_of(Context_Arm64, v) + 18 * 16},
	{"v19", offset_of(Context_Arm64, v) + 19 * 16},
	{"v20", offset_of(Context_Arm64, v) + 20 * 16},
	{"v21", offset_of(Context_Arm64, v) + 21 * 16},
	{"v22", offset_of(Context_Arm64, v) + 22 * 16},
	{"v23", offset_of(Context_Arm64, v) + 23 * 16},
	{"v24", offset_of(Context_Arm64, v) + 24 * 16},
	{"v25", offset_of(Context_Arm64, v) + 25 * 16},
	{"v26", offset_of(Context_Arm64, v) + 26 * 16},
	{"v27", offset_of(Context_Arm64, v) + 27 * 16},
	{"v28", offset_of(Context_Arm64, v) + 28 * 16},
	{"v29", offset_of(Context_Arm64, v) + 29 * 16},
	{"v30", offset_of(Context_Arm64, v) + 30 * 16},
	{"v31", offset_of(Context_Arm64, v) + 31 * 16},
	{"fpcr", offset_of(Context_Arm64, fpcr)},
	{"fpsr", offset_of(Context_Arm64, fpsr)},
	// debug registers
	{"bcr0", offset_of(Context_Arm64, bcr)},
	{"bcr1", offset_of(Context_Arm64, bcr) + 1 * 4},
	{"bcr2", offset_of(Context_Arm64, bcr) + 2 * 4},
	{"bcr3", offset_of(Context_Arm64, bcr) + 3 * 4},
	{"bcr4", offset_of(Context_Arm64, bcr) + 4 * 4},
	{"bcr5", offset_of(Context_Arm64, bcr) + 5 * 4},
	{"bcr6", offset_of(Context_Arm64, bcr) + 6 * 4},
	{"bcr7", offset_of(Context_Arm64, bcr) + 7 * 4},
	{"bvr0", offset_of(Context_Arm64, bvr)},
	{"bvr1", offset_of(Context_Arm64, bvr) + 1 * 8},
	{"bvr2", offset_of(Context_Arm64, bvr) + 2 * 8},
	{"bvr3", offset_of(Context_Arm64, bvr) + 3 * 8},
	{"bvr4", offset_of(Context_Arm64, bvr) + 4 * 8},
	{"bvr5", offset_of(Context_Arm64, bvr) + 5 * 8},
	{"bvr6", offset_of(Context_Arm64, bvr) + 6 * 8},
	{"bvr7", offset_of(Context_Arm64, bvr) + 7 * 8},
	{"wcr0", offset_of(Context_Arm64, wcr)},
	{"wcr1", offset_of(Context_Arm64, wcr) + 1 * 4},
	{"wvr0", offset_of(Context_Arm64, wvr)},
	{"wvr1", offset_of(Context_Arm64, wvr) + 1 * 8},
}

@(rodata, private = "file")
arm_fields := [?]Field {
	{"r0", offset_of(Context_Arm, r)},
	{"r1", offset_of(Context_Arm, r) + 1 * 4},
	{"r2", offset_of(Context_Arm, r) + 2 * 4},
	{"r3", offset_of(Context_Arm, r) + 3 * 4},
	{"r4", offset_of(Context_Arm, r) + 4 * 4},
	{"r5", offset_of(Context_Arm, r) + 5 * 4},
	{"r6", offset_of(Context_Arm, r) + 6 * 4},
	{"r7", offset_of(Context_Arm, r) + 7 * 4},
	{"r8", offset_of(Context_Arm, r) + 8 * 4},
	{"r9", offset_of(Context_Arm, r) + 9 * 4},
	{"r10", offset_of(Context_Arm, r) + 10 * 4},
	{"r11", offset_of(Context_Arm, r) + 11 * 4},
	{"ip", offset_of(Context_Arm, r) + 12 * 4},
	{"sp", offset_of(Context_Arm, sp)},
	{"lr", offset_of(Context_Arm, lr)},
	{"pc", offset_of(Context_Arm, pc)},
	{"cpsr", offset_of(Context_Arm, cpsr)},
	{"fpscr", offset_of(Context_Arm, fpscr)},
	// neon registers
	{"q0", offset_of(Context_Arm, q)},
	{"q1", offset_of(Context_Arm, q) + 1 * 16},
	{"q2", offset_of(Context_Arm, q) + 2 * 16},
	{"q3", offset_of(Context_Arm, q) + 3 * 16},
	{"q4", offset_of(Context_Arm, q) + 4 * 16},
	{"q5", offset_of(Context_Arm, q) + 5 * 16},
	{"q6", offset_of(Context_Arm, q) + 6 * 16},
	{"q7", offset_of(Context_Arm, q) + 7 * 16},
	{"q8", offset_of(Context_Arm, q) + 8 * 16},
	{"q9", offset_of(Context_Arm, q) + 9 * 16},
	{"q10", offset_of(Context_Arm, q) + 10 * 16},
	{"q11", offset_of(Context_Arm, q) + 11 * 16},
	{"q12", offset_of(Context_Arm, q) + 12 * 16},
	{"q13", offset_of(Context_Arm, q) + 13 * 16},
	{"q14", offset_of(Context_Arm, q) + 14 * 16},
	{"q15", offset_of(Context_Arm, q) + 15 * 16},
	// debug registers
	{"bcr0", offset_of(Context_Arm, bcr)},
	{"bcr1", offset_of(Context_Arm, bcr) + 1 * 4},
	{"bcr2", offset_of(Context_Arm, bcr) + 2 * 4},
	{"bcr3", offset_of(Context_Arm, bcr) + 3 * 4},
	{"bcr4", offset_of(Context_Arm, bcr) + 4 * 4},
	{"bcr5", offset_of(Context_Arm, bcr) + 5 * 4},
	{"bcr6", offset_of(Context_Arm, bcr) + 6 * 4},
	{"bcr7", offset_of(Context_Arm, bcr) + 7 * 4},
	{"bvr0", offset_of(Context_Arm, bvr)},
	{"bvr1", offset_of(Context_Arm, bvr) + 1 * 4},
	{"bvr2", offset_of(Context_Arm, bvr) + 2 * 4},
	{"bvr3", offset_of(Context_Arm, bvr) + 3 * 4},
	{"bvr4", offset_of(Context_Arm, bvr) + 4 * 4},
	{"bvr5", offset_of(Context_Arm, bvr) + 5 * 4},
	{"bvr6", offset_of(Context_Arm, bvr) + 6 * 4},
	{"bvr7", offset_of(Context_Arm, bvr) + 7 * 4},
	{"wcr0", offset_of(Context_Arm, wcr)},
	{"wvr0", offset_of(Context_Arm, wvr)},
}

@(rodata, private = "file")
amd64_fields := [?]Field {
	// segment + flags registers
	{"mxcsr", offset_of(Context_Amd64, mxcsr)},
	{"cs", offset_of(Context_Amd64, cs)},
	{"ds", offset_of(Context_Amd64, ds)},
	{"es", offset_of(Context_Amd64, es)},
	{"fs", offset_of(Context_Amd64, fs)},
	{"gs", offset_of(Context_Amd64, gs)},
	{"ss", offset_of(Context_Amd64, ss)},
	{"eflags", offset_of(Context_Amd64, eflags)},
	// debug registers
	{"dr0", offset_of(Context_Amd64, dr0)},
	{"dr1", offset_of(Context_Amd64, dr1)},
	{"dr2", offset_of(Context_Amd64, dr2)},
	{"dr3", offset_of(Context_Amd64, dr3)},
	{"dr6", offset_of(Context_Amd64, dr6)},
	{"dr7", offset_of(Context_Amd64, dr7)},
	// gpr registers
	{"rax", offset_of(Context_Amd64, rax)},
	{"rcx", offset_of(Context_Amd64, rcx)},
	{"rdx", offset_of(Context_Amd64, rdx)},
	{"rbx", offset_of(Context_Amd64, rbx)},
	{"rsp", offset_of(Context_Amd64, rsp)},
	{"rbp", offset_of(Context_Amd64, rbp)},
	{"rsi", offset_of(Context_Amd64, rsi)},
	{"rdi", offset_of(Context_Amd64, rdi)},
	{"r8", offset_of(Context_Amd64, r8)},
	{"r9", offset_of(Context_Amd64, r9)},
	{"r10", offset_of(Context_Amd64, r10)},
	{"r11", offset_of(Context_Amd64, r11)},
	{"r12", offset_of(Context_Amd64, r12)},
	{"r13", offset_of(Context_Amd64, r13)},
	{"r14", offset_of(Context_Amd64, r14)},
	{"r15", offset_of(Context_Amd64, r15)},
	{"rip", offset_of(Context_Amd64, rip)},
}

@(rodata, private = "file")
i386_fields := [?]Field {
	// debug registers
	{"dr0", offset_of(Context_I386, dr0)},
	{"dr1", offset_of(Context_I386, dr1)},
	{"dr2", offset_of(Context_I386, dr2)},
	{"dr3", offset_of(Context_I386, dr3)},
	{"dr6", offset_of(Context_I386, dr6)},
	{"dr7", offset_of(Context_I386, dr7)},
	// windows floating point save area
	{"ctw", offset_of(Context_I386, control_word)},
	{"stw", offset_of(Context_I386, status_word)},
	{"tag", offset_of(Context_I386, tag_word)},
	{"ero", offset_of(Context_I386, error_offset)},
	{"ers", offset_of(Context_I386, error_selector)},
	{"dao", offset_of(Context_I386, data_offset)},
	{"das", offset_of(Context_I386, data_selector)},
	{"st0", offset_of(Context_I386, st)},
	{"st1", offset_of(Context_I386, st) + 1 * 10},
	{"st2", offset_of(Context_I386, st) + 2 * 10},
	{"st3", offset_of(Context_I386, st) + 3 * 10},
	{"st4", offset_of(Context_I386, st) + 4 * 10},
	{"st5", offset_of(Context_I386, st) + 5 * 10},
	{"st6", offset_of(Context_I386, st) + 6 * 10},
	{"st7", offset_of(Context_I386, st) + 7 * 10},
	{"spare", offset_of(Context_I386, spare)},
	// segment registers
	{"gs", offset_of(Context_I386, gs)},
	{"fs", offset_of(Context_I386, fs)},
	{"es", offset_of(Context_I386, es)},
	{"ds", offset_of(Context_I386, ds)},
	{"cs", offset_of(Context_I386, cs)},
	{"ss", offset_of(Context_I386, ss)},
	// gpr registers
	{"edi", offset_of(Context_I386, edi)},
	{"esi", offset_of(Context_I386, esi)},
	{"ebx", offset_of(Context_I386, ebx)},
	{"edx", offset_of(Context_I386, edx)},
	{"ecx", offset_of(Context_I386, ecx)},
	{"eax", offset_of(Context_I386, eax)},
	{"ebp", offset_of(Context_I386, ebp)},
	{"eip", offset_of(Context_I386, eip)},
	{"esp", offset_of(Context_I386, esp)},
	{"eflags", offset_of(Context_I386, eflags)},
	// mmx regs
	{"xmm0", offset_of(Context_I386, xmm)},
	{"xmm1", offset_of(Context_I386, xmm) + 1 * 16},
	{"xmm2", offset_of(Context_I386, xmm) + 2 * 16},
	{"xmm3", offset_of(Context_I386, xmm) + 3 * 16},
	{"xmm4", offset_of(Context_I386, xmm) + 4 * 16},
	{"xmm5", offset_of(Context_I386, xmm) + 5 * 16},
	{"xmm6", offset_of(Context_I386, xmm) + 6 * 16},
	{"xmm7", offset_of(Context_I386, xmm) + 7 * 16},
}

@(private = "file")
set_register :: proc "contextless" (registers: ^reg.Reg, name: cstring, data: []u8) {
	item := reg.rz_reg_get(registers, name, c.int(reg.Register_Type.Any))
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "debug: dmp: find register '%s'\n", name)
		return
	}
	// The user can change the size in the profile.
	value: ^util.Bit_Vector
	if item.size > 0 && int(item.size) <= len(data) * 8 {
		value = util.rz_bv_new_from_bytes_le(raw_data(data), 0, u32(item.size))
	}
	if value == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"debug: dmp: Failed to allocate RzBitVector for register '%s'\n",
			name,
		)
		return
	}
	reg.rz_reg_set_bv(registers, item, value)
	util.rz_bv_free(value)
}

// Returns the size of the CONTEXT structure of the target.
windows_context_size :: proc "contextless" (windows: ^Windows_Context) -> int {
	if windows.is_arm {
		return size_of(Context_Arm64) if windows.is_64bit else size_of(Context_Arm)
	}
	return size_of(Context_Amd64) if windows.is_64bit else size_of(Context_I386)
}

// data is the CONTEXT structure of the target, at least windows_context_size()
// bytes.
set_windows_registers :: proc "contextless" (windows: ^Windows_Context, registers: ^reg.Reg, data: []u8) {
	fields := i386_fields[:]
	if windows.is_arm {
		fields = arm64_fields[:] if windows.is_64bit else arm_fields[:]
	} else if windows.is_64bit {
		fields = amd64_fields[:]
	}
	for &field in fields {
		set_register(registers, field.name, data[field.offset:])
	}
}

// Sets a register that is not in a CONTEXT structure.
set_windows_register :: proc "contextless" (registers: ^reg.Reg, name: cstring, value: u64) {
	value := value
	set_register(registers, name, ([^]u8)(&value)[:size_of(value)])
}
