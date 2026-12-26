// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the VFP and Advanced SIMD of the 32 bit ARM: loads and stores
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

// Returns the bits that a vldr or vstr transfers. The one of 16 bits has an S register too.
@(private = "file")
transfer_bits :: proc "contextless" (i: ^Armil32_Instruction) -> u32 {
	return 16 if i.vector_size == 16 else armil32_width(i, 0)
}

armil32_lift_vldr :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 1) || !armil32_is_memory(i, 1) {
		return nil
	}
	address := armil32_load_address(i, 1)
	return armil32_write(i, 0, il_loadw(transfer_bits(i), address)) if address != nil else nil
}

armil32_lift_vstr :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 1) || !armil32_is_memory(i, 1) {
		return nil
	}
	address := armil32_operand(i, 1)
	if address == nil {
		return nil
	}
	return il_storew(address, armil32_read_lane(armil32_register(i, 0), 0, transfer_bits(i)))
}

// The elements that a vldN or vstN transfers. Its registers are the first
// operands. The ones of a structure are not next to each other if there are
// several structures: of vld2 {d0, d1, d2, d3} the pairs are d0 with d2 and d1
// with d3.
@(private = "file")
Structures :: struct {
	// Number of registers, and the index of the memory operand
	registers: int,
	// Elements of one structure, which is the N of the mnemonic
	size:      int,
	bits:      u32,
}

// Returns nothing if the list runs past d31, where it is unpredictable: Capstone
// continues it with other registers or again with d0.
@(private = "file")
structures :: proc "contextless" (i: ^Armil32_Instruction, size: int) -> (s: Structures, ok: bool) {
	for s.registers < int(i.op_count) && !armil32_is_memory(i, s.registers) {
		n := s.registers
		if !armil32_is_register(i, n) || !armil32_is_double(armil32_register(i, n)) {
			return
		}
		if n > 0 && armil32_register(i, n) <= armil32_register(i, n - 1) {
			return
		}
		s.registers += 1
	}
	s.size = size
	s.bits = u32(i.vector_size)
	if s.registers == 0 || s.registers == int(i.op_count) || s.registers % size != 0 || s.bits == 0 {
		return
	}
	return s, armil32_is_writable(i.operands[s.registers].mem.base)
}

// Returns the address of an element in memory.
@(private = "file")
element_address :: proc "contextless" (i: ^Armil32_Instruction, s: Structures, index: int) -> ^il.Pure {
	base := armil32_read_register(i.operands[s.registers].mem.base)
	offset := u64(index) * u64(s.bits / 8)
	return il_add(base, il_u32(offset)) if offset != 0 else base
}

@(private = "file")
append_effect :: proc "contextless" (effect: ^^il.Effect, next: ^il.Effect) {
	effect^ = il_seq(effect^, next) if effect^ != nil else next
}

// Appends the writeback of an instruction that transfers some bytes. A register
// as index replaces their number.
@(private = "file")
append_writeback :: proc "contextless" (i: ^Armil32_Instruction, s: Structures, effect: ^^il.Effect, size: int) {
	if !i.raw.detail.writeback {
		return
	}
	memory := i.operands[s.registers].mem
	step := armil32_read_register(memory.index)
	if step == nil {
		step = il_u32(u64(size))
	}
	append_effect(effect, armil32_write_register(memory.base, il_add(armil32_read_register(memory.base), step)))
}

// vld1, vld2, vld3, vld4
armil32_lift_vload :: proc "contextless" (i: ^Armil32_Instruction) -> (effect: ^il.Effect) {
	s, ok := structures(i, int(i.raw.id - cs.ARM_INS_VLD1) + 1)
	if !ok {
		return nil
	}
	structure_bytes := s.size * int(s.bits / 8)
	lanes := int(64 / s.bits)
	if i.operands[0].neon_lane != -1 {
		// vld1.8 {d0[1]}, [r0]
		for n in 0 ..< s.registers {
			element := il_loadw(s.bits, element_address(i, s, n))
			append_effect(&effect, armil32_write_lane(armil32_register(i, n), u32(i.operands[0].neon_lane), s.bits, element))
		}
		append_writeback(i, s, &effect, structure_bytes)
		return
	}
	if armil32_has_text(i, "[]") {
		// vld1.8 {d0[], d1[]}, [r0] fills the registers. The details do not tell it from vld1.8 {d0, d1}, [r0].
		for n in 0 ..< s.registers {
			element := il_loadw(s.bits, element_address(i, s, 0 if s.size == 1 else n))
			append_effect(&effect, armil32_write(i, n, il_let("x", element, armil32_repeat("x", u32(lanes)))))
		}
		append_writeback(i, s, &effect, structure_bytes)
		return
	}
	count := s.registers / s.size
	for first in 0 ..< count {
		for member in 0 ..< s.size {
			vector: ^il.Pure
			for lane in 0 ..< lanes {
				index := (first * lanes + lane) * s.size + member
				armil32_append(&vector, il_loadw(s.bits, element_address(i, s, index)))
			}
			append_effect(&effect, armil32_write(i, first + member * count, vector))
		}
	}
	append_writeback(i, s, &effect, s.registers * 8)
	return
}

// vst1, vst2, vst3, vst4
armil32_lift_vstore :: proc "contextless" (i: ^Armil32_Instruction) -> (effect: ^il.Effect) {
	s, ok := structures(i, int(i.raw.id - cs.ARM_INS_VST1) + 1)
	if !ok {
		return nil
	}
	if i.operands[0].neon_lane != -1 {
		// vst1.8 {d0[1]}, [r0]
		for n in 0 ..< s.registers {
			element := armil32_read_lane(armil32_register(i, n), u32(i.operands[0].neon_lane), s.bits)
			append_effect(&effect, il_storew(element_address(i, s, n), element))
		}
		append_writeback(i, s, &effect, s.size * int(s.bits / 8))
		return
	}
	lanes := int(64 / s.bits)
	count := s.registers / s.size
	index := 0
	for first in 0 ..< count {
		for lane in 0 ..< lanes {
			for member in 0 ..< s.size {
				element := armil32_read_lane(armil32_register(i, first + member * count), u32(lane), s.bits)
				append_effect(&effect, il_storew(element_address(i, s, index), element))
				index += 1
			}
		}
	}
	append_writeback(i, s, &effect, s.registers * 8)
	return
}
