// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The flavors of the states which contain the program counter.
@(private = "file")
X86_32_FLAVOR :: 1
@(private = "file")
X86_64_FLAVOR :: 4
// The real flavor and the size follow.
@(private = "file")
X86_GENERIC_FLAVOR :: 7
@(private = "file")
NEXT_I386_FLAVOR :: 0xffffffff
@(private = "file")
PPC_32_FLAVOR :: 1
@(private = "file")
PPC_64_FLAVOR :: 5
@(private = "file")
ARM_32_FLAVOR :: 1
@(private = "file")
ARM_64_FLAVOR :: 6
@(private = "file")
M68K_FLAVOR :: 1
@(private = "file")
SPARC_FLAVOR :: 1
@(private = "file")
HPPA_FLAVOR :: 2
@(private = "file")
M88K_FLAVOR :: 1
@(private = "file")
I860_FLAVOR :: 4

// These bits of the program counter of HP-PA and m88k are not part of the address.
@(private = "file")
PC_FLAGS :: 3

@(private = "file")
Program_Counter :: struct {
	address: u64,
	// Where it is in the file.
	offset:  u64,
}

@(private = "file")
read_ppc_64 :: proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	state: ^Mach0_Thread_Ppc_64,
) -> bool {
	// There is no padding after cr in the file.
	return(
		mach0_read(source, offset, state, Mach0_Run{8, 34}, Mach0_Run{4, 1}) &&
		mach0_read(source, offset, &state.xer, Mach0_Run{8, 3}, Mach0_Run{4, 1}) \
	)
}

// Reads the state at the offset if it has the program counter. end is the end of
// the state.
@(private = "file")
read_program_counter :: proc "contextless" (
	object: ^Mach0_Object($W),
	source: Mach0_Source,
	flavor: u32,
	offset, end: u64,
) -> (
	pc: Program_Counter,
	ok: bool,
) {
	cpu := object.hdr.cputype
	x86 := cpu == .X86 || cpu == .X86_64
	ppc := cpu == .Powerpc || cpu == .Powerpc64
	flavor := flavor
	start := offset
	if x86 && flavor == X86_GENERIC_FLAVOR {
		inner: struct {
			flavor, count: u32,
		}
		if !mach0_read_words(source, &start, &inner) || inner.flavor == X86_GENERIC_FLAVOR {
			return
		}
		flavor = inner.flavor
	}
	state := &object.thread_state
	cursor := start
	complete: bool
	name: cstring
	switch {
	case x86 && (flavor == X86_32_FLAVOR || flavor == NEXT_I386_FLAVOR):
		name = "struct x86_thread_state32"
		complete = mach0_read_words(source, &cursor, &state.x86_32)
		pc = {u64(state.x86_32.eip), u64(offset_of(Mach0_Thread_X86_32, eip))}
	case x86 && flavor == X86_64_FLAVOR:
		name = "struct x86_thread_state64"
		complete = mach0_read_longs(source, &cursor, &state.x86_64)
		pc = {state.x86_64.rip, u64(offset_of(Mach0_Thread_X86_64, rip))}
	case ppc && flavor == PPC_32_FLAVOR:
		name = "struct ppc_thread_state32"
		complete = mach0_read_words(source, &cursor, &state.ppc_32)
		pc = {u64(state.ppc_32.srr0), u64(offset_of(Mach0_Thread_Ppc_32, srr0))}
	case ppc && flavor == PPC_64_FLAVOR:
		name = "struct ppc_thread_state64"
		complete = read_ppc_64(source, &cursor, &state.ppc_64)
		pc = {state.ppc_64.srr0, u64(offset_of(Mach0_Thread_Ppc_64, srr0))}
	case cpu == .Arm && flavor == ARM_32_FLAVOR:
		name = "struct arm_thread_state32"
		complete = mach0_read_words(source, &cursor, &state.arm_32)
		pc = {u64(state.arm_32.r[15]), 15 * size_of(u32)}
	case cpu == .Arm64 && flavor == ARM_64_FLAVOR:
		name = "struct arm_thread_state64"
		complete = mach0_read(source, &cursor, &state.arm_64, Mach0_Run{8, 33}, Mach0_Run{4, 2})
		pc = {state.arm_64.pc, u64(offset_of(Mach0_Thread_Arm_64, pc))}
	case cpu == .Mc680x0 && flavor == M68K_FLAVOR:
		name = "struct mc680x0_thread_state"
		complete = mach0_read(
			source,
			&cursor,
			&state.mc680x0,
			Mach0_Run{4, 16},
			Mach0_Run{2, 2},
			Mach0_Run{4, 1},
		)
		pc = {u64(state.mc680x0.pc), u64(offset_of(Mach0_Thread_Mc680x0, pc))}
	case cpu == .Sparc && flavor == SPARC_FLAVOR:
		name = "struct sparc_thread_state_regs"
		complete = mach0_read_words(source, &cursor, &state.sparc)
		pc = {u64(state.sparc.pc), u64(offset_of(Mach0_Thread_Sparc, pc))}
	case cpu == .Hppa && flavor == HPPA_FLAVOR:
		name = "struct hppa_frame_thread_state"
		complete = mach0_read_words(source, &cursor, &state.hppa)
		pc = {u64(state.hppa.pcoq_front &~ PC_FLAGS), u64(offset_of(Mach0_Thread_Hppa, pcoq_front))}
	case cpu == .Mc88000 && flavor == M88K_FLAVOR:
		name = "struct m88k_thread_state_grf"
		complete = mach0_read_words(source, &cursor, &state.m88k)
		pc = {u64(state.m88k.xip &~ PC_FLAGS), u64(offset_of(Mach0_Thread_M88k, xip))}
	case cpu == .I860 && flavor == I860_FLAVOR:
		name = "struct i860_thread_state_regs"
		complete = mach0_read_words(source, &cursor, &state.i860)
		pc = {u64(state.i860.pc), u64(offset_of(Mach0_Thread_I860, pc))}
	case:
		return
	}
	if !complete || cursor > end {
		log_text(.Warn, "mach0: cannot read the thread state %s\n", name, #procedure)
		return
	}
	pc.offset += start
	return pc, true
}

// Parses the command at the offset, LC_THREAD or LC_UNIXTHREAD. Its data are the
// states of the thread, the first one with the program counter is used. The
// first thread of the file sets the entrypoint. No entrypoint is not an error.
mach0_parse_thread :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	command: Mach0_Command_Header,
	offset: u64,
	is_first: bool,
) -> bool {
	State_Header :: struct {
		flavor, count: u32,
	}
	if offset > object.size || offset + size_of(Mach0_Command_Header) > object.size {
		return false
	}
	source := mach0_source(object, buffer)
	cursor := offset
	if !mach0_read_words(source, &cursor, &object.thread) {
		log_error("mach0: read (thread)\n", #procedure)
		return false
	}
	if cursor + size_of(State_Header) > object.size {
		return false
	}

	end := min(offset + u64(command.cmdsize), object.size)
	pc: Program_Counter
	has_state, has_pc: bool
	for cursor + size_of(State_Header) <= end {
		header: State_Header
		if !mach0_read_words(source, &cursor, &header) {
			break
		}
		next := cursor + u64(header.count) * size_of(u32)
		has_state = true
		pc, has_pc = read_program_counter(object, source, header.flavor, cursor, min(next, end))
		if has_pc || header.count == 0 {
			break
		}
		cursor = next
	}
	if !has_state {
		log_error("mach0: read (thread)\n", #procedure)
		return false
	}
	has_address := has_pc && pc.address != max(u64)
	if !has_address {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"mach0: cannot find the program counter of the thread (cputype %u)\n",
			u32(object.hdr.cputype),
		)
	}
	if is_first {
		object.main_cmd = command
		if has_address {
			object.entry = pc.address
		}
		if has_pc {
			util.sdb_num_set(object.kv, "mach0.entry.offset", pc.offset)
		}
	}
	return true
}
