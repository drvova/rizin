// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Backtraces for the debug plugins that only have registers and memory. The
// algorithm is dbg.btalgo.
package rz_debug

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// The part of the stack which the fuzzy algorithm searches.
@(private = "file")
FUZZY_STACK_SIZE :: 512 * 1024

// Size of the relative call instruction of x86, whose opcode is CALL_OPCODE
@(private = "file")
CALL_SIZE :: 5
@(private = "file")
CALL_OPCODE :: 0xe8

// The start of a function, "push %rbp; mov %esp, %ebp", and one byte later.
@(private = "file")
PROLOGUES :: [2][3]u8{{0x55, 0x89, 0xe5}, {0x89, 0xe5, 0x57}}

@(private = "file")
Algorithm :: proc "contextless" (debug: ^Debug, at: u64) -> ^util.List

@(private = "file")
new_frame :: proc "contextless" (frame: Debug_Frame) -> ^Debug_Frame {
	copy := (^Debug_Frame)(util.malloc(size_of(Debug_Frame)))
	if copy != nil {
		copy^ = frame
	}
	return copy
}

@(private = "file")
append_frame :: proc "contextless" (frames: ^util.List, frame: Debug_Frame) {
	if copy := new_frame(frame); copy != nil {
		util.rz_list_append(frames, copy)
	}
}

// Memory that is not readable keeps the value which the variable had before.
@(private = "file")
read_into :: #force_inline proc "contextless" (debug: ^Debug, addr: u64, variable: ^$T) -> bool {
	return bool(debug.iob.read_at(debug.iob.io, addr, ([^]u8)(variable), size_of(T)))
}

@(private = "file")
gpr_value :: proc "contextless" (debug: ^Debug, name: cstring) -> u64 {
	return reg.rz_reg_get_value(debug.reg, reg.rz_reg_get(debug.reg, name, c.int(reg.Register_Type.Gpr)))
}

// Returns whether an x86 call instruction ends at addr.
@(private = "file")
follows_x86_call :: proc "contextless" (debug: ^Debug, addr: u64) -> bool {
	code: [CALL_SIZE]u8
	read_into(debug, addr - CALL_SIZE, &code)
	if code[0] == CALL_OPCODE {
		return true
	}
	// "call reg" and "call [reg]": the modrm byte has 2 in the bits of the register.
	if code[3] == 0xff {
		modrm := code[4]
		if modrm & 0xf0 == 0xd0 || modrm & 0xf0 == 0x10 && modrm & 0x06 != 0x04 {
			return true
		}
	}
	// "call [address]"
	indirect: [7]u8
	read_into(debug, addr - size_of(indirect), &indirect)
	return indirect[0] == 0xff && indirect[1] == 0x14 && indirect[2] == 0x25
}

@(private = "file")
is_call :: #force_inline proc "contextless" (op: ^Analysis_Op) -> bool {
	return op.type == OP_TYPE_CALL || op.type == OP_TYPE_UCALL
}

@(private = "file")
follows_riscv_call :: proc "contextless" (debug: ^Debug, addr: u64) -> bool {
	code: [4]u8
	read_into(debug, addr - size_of(code), &code)
	op: Analysis_Op
	rz_analysis_op_init(&op)
	defer rz_analysis_op_fini(&op)
	rz_analysis_op(debug.analysis, &op, addr - size_of(code), raw_data(&code), size_of(code), ALL_OP_FLAGS)
	if !is_call(&op) {
		return false
	}
	// A known target has to be a function.
	is_target_known := op.jump != 0 && op.jump != max(u64)
	return !is_target_known || rz_analysis_get_function_at(debug.analysis, op.jump) != nil
}

// Mirrors RZ_ANALYSIS_OP_MASK_ALL.
@(private = "file")
ALL_OP_FLAGS :: Analysis_Op_Mask{.Esil, .Val, .Hint, .Opex, .Disasm, .Il}

@(private = "file")
follows_other_call :: proc "contextless" (debug: ^Debug, addr: u64) -> bool {
	code: [8]u8
	// The second distance is for a call with a delay slot of one instruction.
	for distance := u64(len(code)); distance >= 4; distance -= 4 {
		debug.iob.read_at(debug.iob.io, addr - distance, raw_data(&code), c.size_t(distance))
		op: Analysis_Op
		rz_analysis_op_init(&op)
		rz_analysis_op(debug.analysis, &op, addr - distance, raw_data(&code), distance, {})
		found := is_call(&op)
		rz_analysis_op_fini(&op)
		if found {
			return true
		}
	}
	return false
}

@(private = "file")
is_return_address :: proc "contextless" (debug: ^Debug, addr: u64) -> bool {
	if addr == 0 || addr == max(u64) {
		return false
	}
	if debug.arch != nil {
		switch debug.arch {
		case "x86":
			return follows_x86_call(debug, addr)
		case "riscv":
			return follows_riscv_call(debug, addr)
		}
	}
	return follows_other_call(debug, addr)
}

// Takes each word of the stack that is a return address.
@(private = "file")
fuzzy_frames :: proc "contextless" (debug: ^Debug, at: u64) -> ^util.List {
	stack_pointer := at
	if at == max(u64) {
		item := reg.rz_reg_get_by_role(debug.reg, ROLE_SP)
		if item == nil {
			libc.fprintf(libc.stderr, "Cannot find stack pointer register\n")
			return nil
		}
		stack_pointer = reg.rz_reg_get_value(debug.reg, item)
	}
	word_size := int(debug.bits)
	count := max(int(debug.btdepth), 0)
	if count > 0 && word_size != 2 && word_size != 4 && word_size != 8 {
		libc.fprintf(libc.stderr, "Invalid word size with asm.bits\n")
		return nil
	}
	frames := util.rz_list_newf(util.free)
	if frames == nil || count == 0 {
		return frames
	}
	count = min(count, (FUZZY_STACK_SIZE - size_of(u64)) / word_size + 1)
	stack := ([^]u8)(util.calloc(uint(count), uint(word_size)))
	if stack == nil {
		return frames
	}
	defer util.free(stack)
	debug.iob.read_at(debug.iob.io, stack_pointer, stack, uint(count * word_size))

	previous := stack_pointer
	for i in 0 ..< count {
		word := stack[i * word_size:]
		addr: u64
		switch word_size {
		case 8:
			addr = intrinsics.unaligned_load((^u64)(word))
		case 4:
			addr = u64(intrinsics.unaligned_load((^u32)(word)))
		case 2:
			addr = u64(intrinsics.unaligned_load((^u16)(word)))
		}
		if is_return_address(debug, addr) {
			position := stack_pointer + u64(i * word_size)
			append_frame(frames, {addr = addr, size = c.int(position - previous), sp = position, bp = previous})
			previous = position
		}
	}
	return frames
}

// Follows the chain of saved frame pointers. It ends at memory that is not
// readable. sp and bp of the frames are only set if with_pointers is true.
@(private = "file")
append_frame_chain :: proc "contextless" (debug: ^Debug, frames: ^util.List, frame_pointer: u64, with_pointers: bool) {
	pointer := frame_pointer
	for _ in 1 ..< debug.btdepth {
		next := max(u64)
		return_address: u64
		read_into(debug, pointer, &next)
		if next == max(u64) {
			return
		}
		read_into(debug, pointer + 8, &return_address)
		if return_address == 0 || pointer == 0 {
			return
		}
		frame := Debug_Frame {
			addr = return_address,
		}
		if with_pointers {
			frame.sp = pointer
			frame.bp = pointer + 8
		}
		append_frame(frames, frame)
		pointer = next
	}
}

@(private = "file")
x86_64_frames :: proc "contextless" (debug: ^Debug, at: u64) -> ^util.List {
	pc := gpr_value(debug, "rip")
	stack_pointer, frame_pointer := at, at
	if at == max(u64) {
		stack_pointer = gpr_value(debug, "rsp")
		frame_pointer = gpr_value(debug, "rbp")
	}
	frames := util.rz_list_newf(util.free)
	if frames == nil {
		return nil
	}
	code: [8]u8
	read_into(debug, pc, &code)
	prologues := PROLOGUES
	start := [3]u8{code[0], code[1], code[2]}
	if start == prologues[0] || start == prologues[1] {
		return_address: u64
		if !read_into(debug, stack_pointer, &return_address) {
			libc.fprintf(libc.stderr, "read error at 0x%08llx\n", stack_pointer)
			util.rz_list_free(frames)
			return nil
		}
		append_frame(frames, {addr = return_address})
		frame_pointer = return_address
	}
	append_frame_chain(debug, frames, frame_pointer, false)
	return frames
}

@(private = "file")
x86_64_analysis_frames :: proc "contextless" (debug: ^Debug, at: u64) -> ^util.List {
	pc := gpr_value(debug, "rip")
	frame_pointer := gpr_value(debug, "rbp") if at == max(u64) else at
	frames := util.rz_list_newf(util.free)
	if frames == nil {
		return nil
	}
	if rz_analysis_get_fcn_in(debug.analysis, pc, 0) != nil {
		append_frame(frames, {addr = pc, sp = frame_pointer, bp = frame_pointer + 8})
	}
	append_frame_chain(debug, frames, frame_pointer, true)
	return frames
}

// Takes each of the words above the frame pointer that follows a call.
@(private = "file")
append_x86_32_calls :: proc "contextless" (debug: ^Debug, frames: ^util.List, start: u32, count: c.int, with_pointers: bool) {
	position := start
	for _ in 0 ..< count {
		addr := max(u32)
		read_into(debug, u64(position), &addr)
		if addr == max(u32) {
			return
		}
		call := addr - CALL_SIZE
		code: [4]u8
		read_into(debug, u64(call - call % 4), &code)
		if code[call % 4] == CALL_OPCODE {
			frame := Debug_Frame {
				addr = u64(addr),
				size = c.int(position - start),
			}
			if with_pointers {
				frame.sp = u64(start)
				frame.bp = u64(start + u32(frame.size))
			}
			append_frame(frames, frame)
		}
		position += 4
	}
}

@(private = "file")
x86_32_frame_pointer :: proc "contextless" (debug: ^Debug, at: u64) -> u32 {
	if at == max(u64) {
		if item := reg.rz_reg_get(debug.reg, "ebp", c.int(reg.Register_Type.Gpr)); item != nil {
			return u32(reg.rz_reg_get_value(debug.reg, item))
		}
	}
	return u32(at)
}

@(private = "file")
x86_32_frames :: proc "contextless" (debug: ^Debug, at: u64) -> ^util.List {
	frames := util.rz_list_newf(util.free)
	if frames != nil {
		append_x86_32_calls(debug, frames, x86_32_frame_pointer(debug, at), debug.btdepth, false)
	}
	return frames
}

@(private = "file")
x86_32_analysis_frames :: proc "contextless" (debug: ^Debug, at: u64) -> ^util.List {
	frames := util.rz_list_newf(util.free)
	if frames == nil {
		return nil
	}
	start := x86_32_frame_pointer(debug, at)
	pc := u64(u32(gpr_value(debug, "eip")))
	if rz_analysis_get_fcn_in(debug.analysis, pc, 0) != nil {
		append_frame(frames, {addr = pc})
	}
	// The function counts for the depth even if there is none.
	append_x86_32_calls(debug, frames, start, max(debug.btdepth, 1) - 1, true)
	return frames
}

@(private = "file")
copy_frames :: proc "contextless" (frames: ^util.List) -> ^util.List {
	if frames == nil {
		return nil
	}
	copy := util.rz_list_newf(util.free)
	if copy != nil {
		node := frames.head
		for frame in next_value(&node, ^Debug_Frame) {
			append_frame(copy, frame^)
		}
	}
	return copy
}

@(private = "file")
Algorithm_Call :: struct {
	algorithm: Algorithm,
	debug:     ^Debug,
	at:        u64,
}

// Runs the whole algorithm in the thread that calls ptrace(), which is faster
// than to change the thread for each read.
@(private = "file")
run :: proc "contextless" (algorithm: Algorithm, debug: ^Debug, at: u64) -> ^util.List {
	when io.HAVE_PTRACE {
		call := Algorithm_Call{algorithm, debug, at}
		callback :: proc "c" (user: rawptr) -> rawptr {
			call := (^Algorithm_Call)(user)
			return call.algorithm(call.debug, call.at)
		}
		return (^util.List)(debug.iob.ptrace_func(debug.iob.io, callback, &call))
	} else {
		return algorithm(debug, at)
	}
}

@(private = "file")
prepend_register :: proc "contextless" (debug: ^Debug, frames: ^util.List, role: c.int) {
	name := reg.rz_reg_get_name(debug.reg, role)
	if name == nil {
		return
	}
	if frame := new_frame({addr = reg.rz_reg_getv(debug.reg, name)}); frame != nil {
		util.rz_list_prepend(frames, frame)
	}
}

// Implements Debug_Plugin.frames. at is the stack or frame pointer, or max(u64)
// to use the registers. The first frame is always the program counter.
native_frames :: proc "c" (debug: ^Debug, at: u64) -> ^util.List {
	is_64_bit := debug.bits == BITS_64
	algorithm: Algorithm = x86_64_frames if is_64_bit else x86_32_frames
	frames: ^util.List
	name := debug.btalgo if debug.btalgo != nil else ""
	if name == "trace" {
		frames = copy_frames(debug.call_frames)
	} else {
		switch name {
		case "fuzzy":
			algorithm = fuzzy_frames
		case "analysis":
			if debug.arch == nil || debug.arch != "x86" {
				libc.fprintf(
					libc.stderr,
					"Analysis backtrace not available for current architecture (%s)\n",
					debug.arch if debug.arch != nil else "",
				)
				return nil
			}
			algorithm = x86_64_analysis_frames if is_64_bit else x86_32_analysis_frames
		}
		frames = run(algorithm, debug, at)
	}
	if frames == nil {
		return nil
	}
	if debug.arch != nil && debug.arch == "riscv" {
		prepend_register(debug, frames, ROLE_LR)
	}
	prepend_register(debug, frames, ROLE_PC)
	return frames
}
