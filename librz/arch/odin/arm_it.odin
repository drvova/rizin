// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2013-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The blocks of conditional Thumb instructions that IT, VPT and VPST begin.
//
// Instructions are disassembled one by one and in any order, so the blocks which
// were seen are kept with their addresses. This is a guess: the length of the
// instructions in a block is only known when they are disassembled.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:encoding/endian"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
MAX_INSTRUCTIONS :: 4

Arm_It_State :: struct {
	// Address of the IT to Block
	blocks:     ^util.HtUU,
	// Address of a conditional instruction to Condition
	conditions: ^util.HtUU,
}

@(private = "file")
Block :: struct {
	// From the address of the block to its instructions, 0 if there are fewer.
	offsets: [MAX_INSTRUCTIONS]u8,
	// The bytes of the instruction that began the block, to notice when others are
	// at its address
	code:    u32,
}

@(private = "file")
Condition :: struct {
	// ARMCC_CondCodes, or ARMVCC_VPTCodes in a block of vector instructions
	code:      u32,
	// From the address of the block
	offset:    u8,
	is_vector: bool,
	_:         [2]u8,
}

// The tables hold them as numbers.
#assert(size_of(Block) == size_of(u64))
#assert(size_of(Condition) == size_of(u64))

arm_it_init :: proc "contextless" (state: ^Arm_It_State) {
	state.conditions = util.ht_uu_new()
	state.blocks = util.ht_uu_new()
}

arm_it_fini :: proc "contextless" (state: ^Arm_It_State) {
	util.ht_uu_free(state.blocks)
	util.ht_uu_free(state.conditions)
}

@(private = "file")
find :: proc "contextless" (table: ^util.HtUU, address: u64, $T: typeid) -> (value: T, ok: bool) {
	found: c.bool
	bits := util.ht_uu_find(table, address, &found)
	return transmute(T)bits, bool(found)
}

@(private = "file")
remove_block :: proc "contextless" (state: ^Arm_It_State, address: u64) {
	block, found := find(state.blocks, address, Block)
	if !found {
		return
	}
	for offset in block.offsets {
		if offset == 0 {
			break
		}
		util.ht_uu_delete(state.conditions, address + u64(offset))
	}
	util.ht_uu_delete(state.blocks, address)
}

@(private = "file")
add_block :: proc "contextless" (state: ^Arm_It_State, instruction: ^cs.cs_insn) {
	block := Block {
		code = u32(endian.unchecked_get_u16le(instruction.bytes[:])),
	}
	if instruction.size > 2 {
		block.code = endian.unchecked_get_u32le(instruction.bytes[:])
	}
	if known, found := find(state.blocks, instruction.address, Block); found {
		if known.code == block.code {
			return
		}
		remove_block(state, instruction.address)
	}
	condition := Condition {
		is_vector = instruction.id != cs.ARM_INS_IT,
	}
	// The t and e in the mnemonic: itte, vptte.f32, vpst, ...
	letters := ([^]u8)(&instruction.mnemonic[1])
	// Only 2 is certain. arm_it_apply() corrects the offsets.
	size: u8 = 2
	if condition.is_vector {
		letters = ([^]u8)(libc.strchr(cstring(&instruction.mnemonic[0]), 't'))
		size = 4
	}
	if letters != nil {
		for i in 0 ..< MAX_INSTRUCTIONS {
			if letters[i] != 't' && letters[i] != 'e' {
				break
			}
			is_else := letters[i] == 'e'
			if condition.is_vector {
				condition.code = cs.ARMVCC_Else if is_else else cs.ARMVCC_Then
			} else {
				condition.code = instruction.detail.arm.cc
				if is_else && condition.code != cs.ARMCC_AL {
					// The opposite conditions differ in the lowest bit.
					condition.code ~= 1
				}
			}
			condition.offset = size * u8(i + 1)
			block.offsets[i] = condition.offset
			util.ht_uu_update(state.conditions, instruction.address + u64(condition.offset), transmute(u64)condition)
		}
	}
	util.ht_uu_update(state.blocks, instruction.address, transmute(u64)block)
}

// Adds the block that the instruction begins, or removes the one that was at its
// address before.
arm_it_update :: proc "contextless" (state: ^Arm_It_State, instruction: ^cs.cs_insn) {
	switch instruction.id {
	case cs.ARM_INS_IT, cs.ARM_INS_VPT, cs.ARM_INS_VPST:
		add_block(state, instruction)
	case:
		remove_block(state, instruction.address)
	}
}

// Prepares a handle, which has the mode, for the Thumb instruction at the address.
//
// Capstone applies the last block it decoded to the instructions it decodes next,
// at whatever address they are. So this drops that block and lets Capstone decode
// the beginning of one with the condition that is known for the address. Then the
// mnemonic and the details of the instruction have the condition.
arm_it_prepare :: proc "contextless" (state: ^Arm_It_State, handle: cs.csh, mode: cs.cs_mode, address: u64) {
	// The block is only dropped if the mode changes.
	cs.cs_option(handle, cs.CS_OPT_MODE, uintptr(mode ~ cs.CS_MODE_BIG_ENDIAN))
	cs.cs_option(handle, cs.CS_OPT_MODE, uintptr(mode))
	condition, found := find(state.conditions, address, Condition)
	if !found {
		return
	}
	code: [4]u16
	count: uint
	switch {
	case !condition.is_vector:
		code[0] = u16(0xbf08 | condition.code << 4) // it <cond>
		count = 1
	case condition.code == cs.ARMVCC_Then:
		code = {0xfe71, 0x0f4d, 0, 0} // vpst
		count = 2
	case:
		code = {0xfe71, 0x8f4d, 0xef00, 0x0840} // vpste; vaddt.i8 q0, q0, q0
		count = 4
	}
	bytes: [size_of(code)]u8
	for word, i in code {
		if mode & cs.CS_MODE_BIG_ENDIAN != 0 {
			endian.unchecked_put_u16be(bytes[2 * i:], word)
		} else {
			endian.unchecked_put_u16le(bytes[2 * i:], word)
		}
	}
	instructions: ^cs.cs_insn
	decoded := cs.cs_disasm(handle, raw_data(bytes[:]), count * 2, address, 0, &instructions)
	if decoded > 0 {
		cs.cs_free(instructions, decoded)
	}
}

// Moves the next instructions of a block if this one is longer than was assumed.
// Returns whether the instruction is in a block.
arm_it_apply :: proc "contextless" (state: ^Arm_It_State, instruction: ^cs.cs_insn) -> bool {
	_, is_conditional := find(state.conditions, instruction.address, Condition)
	if !is_conditional || instruction.size != 4 {
		return is_conditional
	}
	next, has_next := find(state.conditions, instruction.address + 2, Condition)
	if !has_next {
		return true
	}
	address := instruction.address + 2 - u64(next.offset)
	block, found := find(state.blocks, address, Block)
	if !found {
		return true
	}
	// From the last one on, so that none is overwritten.
	#reverse for &offset in block.offsets {
		if offset == 0 {
			continue
		}
		if offset < next.offset {
			break
		}
		condition := find(state.conditions, address + u64(offset), Condition) or_continue
		util.ht_uu_delete(state.conditions, address + u64(offset))
		offset += 2
		condition.offset = offset
		util.ht_uu_update(state.conditions, address + u64(offset), transmute(u64)condition)
	}
	util.ht_uu_update(state.blocks, address, transmute(u64)block)
	return true
}
