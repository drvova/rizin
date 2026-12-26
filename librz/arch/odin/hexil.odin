// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the packets of Hexagon to RzIL. The instructions of a packet are executed
// at once, so the RzIL of the whole packet belongs to one address. Its operations
// are brought into an order in which every .new value is written before it is read.
//
// The operations of the instructions are in hexil_ops_*.odin, which
// sys/odin_hexagon_il.py generates from the C version.
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

// An entry of the table with the operations of all instructions. The attributes
// are empty if there is no operation or it is not implemented.
Hexil_Operation :: struct {
	get:        Hexagon_Il_Getter,
	attributes: Hexagon_Il_Attributes,
}

@(private = "file")
Operation :: Hexagon_Il_Operation

// The operations of a packet which do not belong to an instruction.
@(rodata, private = "file")
init_jump_flags := Operation {
	get        = hexil_init_jump_flags,
	attributes = {.Valid},
}

@(rodata, private = "file")
jump_to_next_packet := Operation {
	get        = hexil_jump_to_next_packet,
	attributes = {.Branch, .Condition},
}

@(rodata, private = "file")
set_jump_target_0 := Operation {
	get        = hexil_set_jump_target_0,
	attributes = {.Valid},
}

@(rodata, private = "file")
set_jump_target_1 := Operation {
	get        = hexil_set_jump_target_1,
	attributes = {.Valid},
}

@(rodata, private = "file")
commit := Operation {
	get        = hexil_commit_packet,
	attributes = {.Valid},
}

@(rodata, private = "file")
end_loop0 := Operation {
	get        = hexil_end_loop0,
	attributes = {.Branch, .Condition},
}

@(rodata, private = "file")
end_loop1 := Operation {
	get        = hexil_end_loop1,
	attributes = {.Branch, .Condition},
}

@(rodata, private = "file")
end_loop01 := Operation {
	get        = hexil_end_loop01,
	attributes = {.Branch, .Condition},
}

@(private = "file")
get_operations :: proc "contextless" (packet: ^Hexagon_Packet) -> []^Operation {
	vector := &packet.il_operations.v
	return ([^]^Operation)(vector.a)[:vector.len]
}

@(private = "file")
add_operation :: proc "contextless" (packet: ^Hexagon_Packet, operation: ^Operation) {
	operation := operation
	util.rz_vector_push(&packet.il_operations.v, &operation)
}

@(private = "file")
insert_operation :: proc "contextless" (packet: ^Hexagon_Packet, index: int, operation: ^Operation) {
	operation := operation
	util.rz_vector_insert(&packet.il_operations.v, c.size_t(index), &operation)
}

@(private = "file")
move_operation :: proc "contextless" (operations: []^Operation, from, to: int) {
	moved := operations[from]
	if from < to {
		copy(operations[from:to], operations[from + 1:][:to - from])
	} else {
		copy(operations[to + 1:][:from - to], operations[to:from])
	}
	operations[to] = moved
}

// Bring the operations of the instructions into the order in which they are
// executed. The first operation, which resets the flags of the jumps, stays there.
//
// The algorithm is decode_shuffle_for_execution() of QEMU by Qualcomm with these changes:
// * The ends of loops are added afterwards.
// * Compound jumps are split into two operations, so there is no special case for them.
// * Only a new-value jump, which is the last instruction, goes behind the stores.
//   Other jumps keep their order, because the first of two taken jumps wins.
@(private = "file")
sort_operations :: proc "contextless" (operations: []^Operation) {
	COMPARISON :: Hexagon_Il_Attributes{.Writes_Predicate, .Writes_P3, .Writes_P0}

	last := len(operations) - 1
	last_operation := operations[last]
	for is_changed := true; is_changed; {
		is_changed = false
		// Stores go last. They keep their order and must not go behind loads.
		is_other_seen := false
		memory_count := 0
		for i := last; i >= 0; i -= 1 {
			attributes := operations[i].attributes
			switch {
			case .Memory_Write in attributes:
				if is_other_seen {
					move_operation(operations, i, last - memory_count)
					is_changed = true
				}
				memory_count += 1
			case .Memory_Read in attributes:
				memory_count += 1
			case .New in attributes: // stores must not go behind it
			case:
				is_other_seen = true
			}
		}
		if is_changed {
			continue
		}
		// Comparisons go first, in any order.
		is_other_seen = false
		for i in 1 ..= last {
			attributes := operations[i].attributes
			if attributes & COMPARISON == {} || .Memory_Write in attributes {
				is_other_seen = true
			} else if is_other_seen {
				move_operation(operations, i, 1)
				is_changed = true
			}
		}
	}

	if last_operation.attributes & {.New, .Branch, .Memory_Read} == {.New, .Branch} {
		for operation, i in operations {
			if operation == last_operation {
				move_operation(operations, i, last)
				break
			}
		}
	}
}

// Append the operations of an instruction. Gives false if it is not implemented.
@(private = "file")
add_instruction :: proc "contextless" (packet: ^Hexagon_Packet, instruction: ^Hexagon_Instruction) -> bool {
	instruction.il = {}
	entry := &hexil_operations[instruction.id]
	for operation, i in entry {
		if operation.attributes == {} {
			return i > 0
		}
		instruction.il[i] = {operation.get, operation.attributes, instruction}
		add_operation(packet, &instruction.il[i])
	}
	return true
}

// This could be done when the instruction is decoded, but the disassembler does
// not depend on the lifter.
@(private = "file")
add_instructions :: proc "contextless" (packet: ^Hexagon_Packet) -> bool {
	for node := packet.containers.head; node != nil; node = node.next {
		container := (^Hexagon_Container)(node.val)
		is_implemented := add_instruction(packet, container.instruction.sub[0])
		if is_implemented && container.is_duplex {
			is_implemented = add_instruction(packet, container.instruction.sub[1])
		}
		if !is_implemented {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Info,
				nil,
				"Hexagon instruction %d not implemented.\n",
				c.int(container.instruction.single.id),
			)
			return false
		}
	}
	return true
}

// Insert the effects which set the targets of the jumps behind the jumps.
@(private = "file")
add_jump_targets :: proc "contextless" (packet: ^Hexagon_Packet) -> bool {
	MAX_JUMPS :: 2

	jump_count := 0
	for i := 0; i < int(packet.il_operations.v.len); i += 1 {
		operation := get_operations(packet)[i]
		if .Branch not_in operation.attributes {
			continue
		}
		// It has a jump for each of the loops.
		is_both_loops := operation == &end_loop01
		if jump_count + (2 if is_both_loops else 1) > MAX_JUMPS {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Packet 0x%x contains more than two branch instructions.\n",
				packet.address,
			)
			return false
		}
		i += 1
		insert_operation(packet, i, &set_jump_target_0 if jump_count == 0 else &set_jump_target_1)
		jump_count += 1
		if is_both_loops {
			i += 1
			insert_operation(packet, i, &set_jump_target_1)
			jump_count += 1
		}
	}
	return true
}

// Combine the predicates which an operation writes with their values from before
// it with AND. An operation can write a predicate several times, so this is done
// with its last value.
@(private = "file")
combine_predicates :: proc "contextless" (effect: ^il.Effect, predicates: u32) -> ^il.Effect {
	@(rodata, static)
	PREVIOUS := [?]cstring{"p0_previous", "p1_previous", "p2_previous", "p3_previous"}

	effect := effect
	for previous, i in PREVIOUS {
		if predicates & (1 << uint(i)) == 0 {
			continue
		}
		name := hex_get_reg_in_class(c.uint(Hexagon_Register_Class.Pred_Regs), c.int(i), false, true, true)
		effect = il_seq(
			il_setl(previous, il_varg(name)),
			effect,
			il_setg(name, il_logand(il_varl(previous), il_varg(name))),
		)
	}
	return effect
}

// The operations of a packet as one effect, or nil if one of them failed.
@(private = "file")
lift_packet :: proc "contextless" (packet: ^Hexagon_Packet) -> ^il.Effect {
	// The effects are built anew for each request, so the accesses are logged anew as well.
	hex_il_pkt_stats_reset(&packet.il_statistics)
	bundle := Hexagon_Bundle {
		packet       = packet,
		jump_targets = {"jump_target_0", "jump_target_1"},
		jump_flags   = {"jump_flag_0", "jump_flag_1"},
	}
	result := il_empty()
	// While the effect of an operation is built these hold only what it writes,
	// for the commit what all operations have written.
	predicates := packet.il_statistics.predicate_written
	registers := packet.il_statistics.general_written
	all_predicates, all_registers: u32
	for operation in get_operations(packet) {
		is_commit := operation == &commit
		util.rz_bv_set_from_ut64(predicates, u64(all_predicates) if is_commit else 0)
		util.rz_bv_set_from_ut64(registers, u64(all_registers) if is_commit else 0)
		bundle.instruction = operation.instruction
		effect := operation.get(&bundle)
		if effect == nil {
			il.rz_il_op_effect_free(result)
			return nil
		}
		written := util.rz_bv_to_ut32(predicates)
		if !is_commit {
			effect = combine_predicates(effect, written & all_predicates)
		}
		all_predicates |= written
		all_registers |= util.rz_bv_to_ut32(registers)
		result = il_seq(result, effect)
	}
	return result
}

// Whether the packet starts at the address and its end is known.
@(private = "file")
can_execute :: proc "contextless" (packet: ^Hexagon_Packet, address: u32) -> bool {
	if packet.containers.length == 1 {
		container := (^Hexagon_Container)(packet.containers.head.val)
		if container.id == u32(Hexagon_Instruction_Id.Invalid_Decode) {
			return false
		}
	}
	return address == packet.address && packet.is_valid && packet.last_instruction_present
}

// Collect the operations of a packet in the order of their execution.
@(private = "file")
prepare_packet :: proc "contextless" (packet: ^Hexagon_Packet, address: u32) -> bool {
	add_operation(packet, &init_jump_flags)
	if !add_instructions(packet) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"IL ops at 0x%x contain not implemented instructions.\n",
			address,
		)
		return false
	}
	sort_operations(get_operations(packet))
	switch hex_get_loop_flag(packet) {
	case .None:
	case .Loop_0:
		add_operation(packet, &end_loop0)
	case .Loop_1:
		add_operation(packet, &end_loop1)
	case .Loop_01:
		add_operation(packet, &end_loop01)
	}
	if !add_jump_targets(packet) {
		util.warn_if_reached()
		return false
	}
	add_operation(packet, &commit)
	add_operation(packet, &jump_to_next_packet)
	return true
}

@(export)
hex_get_il_op :: proc "c" (address: u32, get_packet_op: c.bool, state: ^Hexagon_State) -> ^il.Effect {
	if !util.precondition(state != nil) {
		return nil
	}
	packet := hex_get_pkt(state, address)
	if packet == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Packet was NULL although it should have been disassembled at this point.\n",
		)
		return nil
	}
	container := hex_get_hic_at_addr(state, address)
	if container == nil {
		return il_empty()
	}
	if container.id == u32(Hexagon_Instruction_Id.Invalid_Decode) {
		return nil
	}
	is_start := bool(get_packet_op)
	if state.just_init || state.might_have_jumped {
		// The VM starts at the first instruction of a packet, and jumps lead to one.
		packet.is_valid = true
		is_start = true
		container.packet_info.is_first = true
		state.just_init = false
		state.might_have_jumped = false
	}
	// The whole packet is executed at its first instruction.
	if !is_start || !can_execute(packet, address) {
		return il_empty()
	}

	if packet.il_operations.v.len == 0 && !prepare_packet(packet, address) {
		util.rz_pvector_clear(packet.il_operations)
		return nil
	}
	for operation in get_operations(packet) {
		if .Branch in operation.attributes {
			state.might_have_jumped = true
		}
	}
	return lift_packet(packet)
}
