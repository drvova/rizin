// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the C6000 in its image.
//
// The C6000 executes the instructions of an execute packet in the same cycle, and a
// branch takes effect six cycles after it was issued. What a branch does and where it
// returns to depends on the code around it, which is read through the IO binding of the
// analysis.
package rz_arch

import "core:c"
import il "rz:il/odin"

// The cycles from a branch to the execution of its target
@(private = "file")
BRANCH_CYCLES :: 6

// More packets than that are not searched, whatever their number of cycles is.
@(private = "file")
MAX_PACKETS :: 8

// The code around an instruction: the map of the IO which has it. A packet does not
// continue beyond that, and the bytes there are other data or the filler for addresses
// without a map, which could look like instructions.
@(private = "file")
View :: struct {
	analysis:   ^Analysis,
	start, end: u64,
}

@(private = "file")
view_around :: proc "contextless" (analysis: ^Analysis, address: u64) -> View {
	view := View{analysis, 0, max(u64)}
	io := analysis.iob.io
	if io != nil && io.va != 0 && analysis.iob.map_get != nil {
		// Without a map there is nothing to read.
		view.start, view.end = 1, 0
		if io_map := analysis.iob.map_get(io, address); io_map != nil {
			view.start = io_map.interval.addr
			view.end = io_map.interval.addr + io_map.interval.size
		}
	}
	return view
}

@(private = "file")
read_view :: proc "c" (user: rawptr, address: u64, output: [^]u8, length: c.size_t) -> c.bool {
	view := (^View)(user)
	bind := &view.analysis.iob
	if address < view.start || address > view.end || u64(length) > view.end - address || bind.read_at == nil {
		return false
	}
	return bind.read_at(bind.io, address, output, length)
}

// What reads the execute packets for the lifter and for the analysis of branches
@(private = "file")
Reader :: struct {
	analysis:     ^Analysis,
	architecture: ^C6x_Architecture,
}

@(private = "file")
Decoded_Packet :: struct {
	using packet: C6x_Packet,
	instructions: [C6X_FETCH_PACKET_SLOTS]C6x_Instruction,
}

// Decode all instructions of the execute packet at the address. Returns their number, or
// zero if one of them is unknown: nothing is done with a part of a packet.
@(private = "file")
decode_packet :: proc "c" (user: rawptr, address: u64, instructions: [^]C6x_Instruction, packet: ^C6x_Packet) -> c.size_t {
	reader := (^Reader)(user)
	big_endian := bool(reader.analysis.big_endian)
	view := view_around(reader.analysis, address)
	if !c6x_packet_at(read_view, &view, address, big_endian, packet) {
		return 0
	}
	for slot, i in packet.slots[:packet.n] {
		// The decoder gets the rest of the fetch packet with its header, not only the bytes
		// of the slot: four bytes of a compact instruction look like another instruction.
		code: [C6X_FETCH_PACKET_SIZE]u8 = ---
		length := c6x_packet_base(slot.addr) + C6X_FETCH_PACKET_SIZE - slot.addr
		if !read_view(&view, slot.addr, &code[0], c.size_t(length)) {
			return 0
		}
		instruction := &instructions[i]
		is_valid := c6x_decode(
			reader.architecture,
			&code[0],
			c.int(length),
			slot.addr,
			big_endian,
			read_view,
			&view,
			instruction,
		)
		if !is_valid || instruction.size != u32(slot.size) {
			return 0
		}
	}
	return c.size_t(packet.n)
}

@(private = "file")
read_packet :: proc "contextless" (reader: ^Reader, address: u64, packet: ^Decoded_Packet) -> bool {
	return decode_packet(reader, address, &packet.instructions[0], &packet.packet) != 0
}

// The cycles which the packet takes in addition to its own one
@(private = "file")
extra_cycles :: proc "contextless" (packet: ^Decoded_Packet) -> (result: u32) {
	for &instruction in packet.instructions[:packet.n] {
		result = max(result, u32(c6x_nop_cycles(&instruction)))
	}
	return
}

// The cycles of the packet. The header of a fetch packet is none.
@(private = "file")
packet_cycles :: proc "contextless" (packet: ^Decoded_Packet) -> u32 {
	if packet.n == 1 && packet.slots[0].header {
		return 0
	}
	return 1 + extra_cycles(packet)
}

@(private = "file")
is_register :: proc "contextless" (operand: ^C6x_Operand, side: C6x_Side, number: u8) -> bool {
	return operand.kind == .Reg && operand.v.reg.side == side && operand.v.reg.num == number
}

// Whether the instruction is the ADDKPC which sets the return address of a call.
@(private = "file")
is_link :: proc "contextless" (instruction: ^C6x_Instruction) -> bool {
	return(
		instruction.id == .Addkpc &&
		instruction.nops >= 2 &&
		instruction.ops[0].kind == .Pcrel &&
		is_register(&instruction.ops[1], .B, 3) \
	)
}

// The address to which an instruction at `address` refers
@(private = "file")
target_of :: proc "contextless" (instruction: ^C6x_Instruction, address: u64) -> u64 {
	return c6x_packet_base(address) + u64(instruction.ops[0].v.imm.value)
}

// What is between a branch and its target
@(private = "file")
Delay :: struct {
	slots:      c.int, // the instructions and headers behind the branch
	end:        u64, // where the code continues if the branch is not taken
	has_link:   bool,
	link:       u64, // the return address, if has_link
	link_cycle: u32, // the cycle in which it is set, counted from the branch
}

// Collect the delay slots of the branch at the address. The analysis of functions counts
// instructions instead of cycles, and a header like any of them.
@(private = "file")
find_delay :: proc "contextless" (reader: ^Reader, address: u64) -> (delay: Delay, ok: bool) {
	pc := address
	cycle: u32
	for count := 0; count < MAX_PACKETS && cycle < BRANCH_CYCLES; count += 1 {
		packet: Decoded_Packet = ---
		if !read_packet(reader, pc, &packet) {
			return delay, false
		}
		for slot, i in packet.slots[:packet.n] {
			if slot.addr < pc || count == 0 && slot.addr == address {
				continue
			}
			delay.slots += 1
			if instruction := &packet.instructions[i]; is_link(instruction) {
				delay.has_link = true
				delay.link = target_of(instruction, slot.addr)
				delay.link_cycle = cycle
			}
		}
		last := packet.slots[packet.n - 1]
		if packet.next != last.addr + u64(last.size) {
			delay.slots += 1 // the header at the end of the fetch packet
		}
		cycle += 1 + extra_cycles(&packet)
		pc = packet.next
	}
	delay.end = pc
	return delay, true
}

// The return address that the code at the address sets in its first cycles
@(private = "file")
find_link :: proc "contextless" (reader: ^Reader, address: u64, cycles: u32) -> (link: u64, ok: bool) {
	pc := address
	cycle: u32
	for count := 0; count < MAX_PACKETS && cycle < cycles; count += 1 {
		packet: Decoded_Packet = ---
		if !read_packet(reader, pc, &packet) {
			break
		}
		for slot, i in packet.slots[:packet.n] {
			if instruction := &packet.instructions[i]; slot.addr >= pc && is_link(instruction) {
				link, ok = target_of(instruction, slot.addr), true
			}
		}
		cycle += packet_cycles(&packet)
		pc = packet.next
	}
	return
}

// The register that a predicate tests (SPRUFE8, table 3-11)
@(private = "file")
predicate_register :: proc "contextless" (code: u8) -> (side: C6x_Side, number: u8, ok: bool) {
	switch code {
	case 1, 2, 3:
		return .B, code - 1, true
	case 4, 5:
		return .A, code - 3, true
	case 6:
		return .A, 0, true
	}
	return
}

// Whether the packet copies the register of the predicate `from` to that of `to`. A
// branch in the packet which tests `from` then tests the same value as a branch in the
// next packet which tests `to`.
@(private = "file")
copies_predicate :: proc "contextless" (packet: ^Decoded_Packet, from, to: u8) -> bool {
	from_side, from_number, from_ok := predicate_register(from)
	to_side, to_number, to_ok := predicate_register(to)
	if from == to || !from_ok || !to_ok {
		return false
	}
	for &move in packet.instructions[:packet.n] {
		is_move := move.id == .Mv && move.creg == 0 && move.nops == 2
		if is_move && is_register(&move.ops[0], from_side, from_number) && is_register(&move.ops[1], to_side, to_number) {
			return true
		}
	}
	return false
}

@(private = "file")
is_direct_branch :: proc "contextless" (instruction: ^C6x_Instruction) -> bool {
	return (instruction.id == .B || instruction.id == .Bnop) && instruction.nops >= 1 && instruction.ops[0].kind == .Pcrel
}

// The compiler shares the code that prepares a call among several calls. It branches
// there, and up to five cycles later to the called function, so that the shared code
// runs in the last delay slots of the second branch.
//
// Search for such branches in front of the branch at the address, and for the return
// address in the code at their targets. The cycles are those for which the code behind
// the branch still runs, until the first of the others takes over.
@(private = "file")
find_shared_link :: proc "contextless" (
	reader: ^Reader,
	branch: ^C6x_Instruction,
	address: u64,
) -> (
	link: u64,
	has_link: bool,
	cycles: u32,
) {
	packet: Decoded_Packet = ---
	if !read_packet(reader, address, &packet) {
		return 0, false, BRANCH_CYCLES
	}
	distance: u32 // in cycles, from the packet to the branch at the address
	nearest: u32 // the distance of the last branch that was found
	steps := 0 // in packets
	for packet.addr != 0 {
		if !read_packet(reader, packet.addr - 1, &packet) {
			break
		}
		if packet.n > 1 || !packet.slots[0].header {
			steps += 1
		}
		distance += packet_cycles(&packet)
		if distance >= BRANCH_CYCLES {
			break // the target of a branch there runs already
		}
		for &other, i in packet.instructions[:packet.n] {
			if !is_direct_branch(&other) || other.z != branch.z {
				continue
			}
			// A branch with another predicate belongs to this one only if it is right in front of
			// it and its predicate is copied: "mv a0,a2 || [a0] b shared", "[a2] b function".
			// Others are those of if and else.
			is_same := other.creg == branch.creg
			if !is_same && (steps != 1 || !copies_predicate(&packet, other.creg, branch.creg)) {
				continue
			}
			// The target runs until the next branch takes over. What a nearer branch leads to
			// sets the return address later.
			target := target_of(&other, packet.slots[i].addr)
			target_link, target_has_link := find_link(reader, target, distance - nearest)
			if !is_same && !target_has_link {
				continue
			}
			if target_has_link && !has_link {
				link, has_link = target_link, true
			}
			nearest = distance
			break
		}
	}
	return link, has_link, BRANCH_CYCLES - nearest
}

@(private = "file")
as_call :: proc "contextless" (type: u32) -> (result: u32, ok: bool) {
	switch type {
	case OP_TYPE_JMP:
		return OP_TYPE_CALL, true
	case OP_TYPE_CJMP:
		return OP_TYPE_CCALL, true
	case OP_TYPE_RJMP:
		return OP_TYPE_RCALL, true
	case OP_TYPE_RCJMP:
		return OP_TYPE_UCCALL, true
	}
	return type, false
}

// Set the delay slots of a branch, where the code continues behind them, and make a
// branch a call if the return address is set until it takes effect.
@(private = "file")
fill_delay :: proc "contextless" (reader: ^Reader, instruction: ^C6x_Instruction, address: u64, op: ^Analysis_Op) {
	if op.delay == 0 {
		return
	}
	delay, ok := find_delay(reader, address)
	if !ok {
		return
	}
	op.delay = delay.slots
	if op.fail != max(u64) {
		op.fail = delay.end
	}
	if instruction.id != .B && instruction.id != .Bnop {
		return
	}
	link, has_link, cycles := find_shared_link(reader, instruction, address)
	if !has_link {
		if !delay.has_link || delay.link_cycle >= cycles {
			return
		}
		link = delay.link
	}
	if type, is_branch := as_call(op.type); is_branch {
		op.type = type
		op.fail = link
	}
}

// Lift the code from the address to where all of its effects are visible, see
// c6x_lift_window(). `end` is the address behind it, or zero if the image is not
// available, as for a buffer: then it is only the instruction. Unless `is_sized`, a jump
// behind the code ends the IL if that is not the next instruction.
@(private = "file")
lift :: proc "contextless" (
	reader: ^Reader,
	instruction: ^C6x_Instruction,
	address: u64,
	is_sized: bool,
) -> (
	effect: ^il.Effect,
	end: u64,
) {
	fall := C6X_FALL_TO_END if is_sized else address + u64(instruction.size)
	effect = c6x_lift_window(decode_packet, reader, address, fall, &end)
	if effect == nil && end == 0 {
		effect = il_nop() if instruction.is_header else c6x_lift(instruction, address)
	}
	return
}

// Analyse one instruction. Returns its size, or -1 if it is unknown.
tms320_analyse_c6x :: proc "contextless" (
	analysis: ^Analysis,
	parallel: ^Tms320_Parallel_State,
	architecture: ^C6x_Architecture,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	big_endian := bool(analysis.big_endian)
	view := view_around(analysis, address)
	instruction: C6x_Instruction
	if !c6x_decode(architecture, data, length, address, big_endian, read_view, &view, &instruction) {
		return -1
	}
	c6x_fill_analysis(architecture, &instruction, address, op)
	// This only knows the last instruction. The image tells for any address whether the
	// instruction continues an execute packet, and whether its unit is masked there.
	c6x_mark_parallel(&instruction, address, &parallel.previous_end, &parallel.is_parallel, &parallel.masks)
	continues: c.bool
	if c6x_continues_packet(read_view, &view, address, big_endian, &continues) {
		instruction.cont = bool(continues)
		units: u8
		unit := c6x_unit_bit(&instruction)
		if continues && unit < 8 && c6x_packet_masks(architecture, read_view, &view, address, big_endian, &units) {
			instruction.masked = units >> unit & 1 != 0
		}
	}
	reader := Reader{analysis, architecture}
	fill_delay(&reader, &instruction, address, op)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = c6x_opex(&instruction)
	}
	if mask & (OP_MASK_IL | OP_MASK_INSN_PKT) != 0 {
		is_sized := mask & OP_MASK_INSN_PKT != 0
		effect, end := lift(&reader, &instruction, address, is_sized)
		if is_sized && end > address {
			// The operation is the code of the IL, with the delay slots.
			op.size = c.int(end - address)
			op.delay = 0
		}
		if mask & OP_MASK_IL != 0 {
			op.il_op = effect
		} else {
			il.rz_il_op_effect_free(effect)
		}
	}
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = c6x_format(architecture, &instruction, address)
	}
	return op.size
}
