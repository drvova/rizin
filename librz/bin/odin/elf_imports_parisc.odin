// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The import stubs of PA-RISC. They are not in a PLT, but in the code near their callers.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
ADDIL :: 0x0a // addil L%x,b,r1
@(private = "file")
LDO_R1_R22 :: 0x34360000 // ldo x(r1),r22
@(private = "file")
LDW_R1_R21 :: 0x48350000 // ldw x(r1),r21
@(private = "file")
LDW_R1_R19 :: 0x48330000 // ldw x(r1),r19
@(private = "file")
LDW_R22 :: 0x0ec01095 // ldw 0(r22),r21
@(private = "file")
LDW_R22_GP :: 0x0ec81093 // ldw 4(r22),r19
@(private = "file")
BV_R21 :: 0xeaa0c000 // bv r0(r21)
@(private = "file")
LDD_DP_R1 :: 0x53610000 // ldd x(dp),r1
@(private = "file")
LDD_DP_DP :: 0x537b0000 // ldd x(dp),dp
@(private = "file")
BVE_R1 :: 0xe820d000 // bve (r1)
@(private = "file")
LDD_MASK :: 0xffff000e
@(private = "file")
IMMEDIATE_14_MASK :: 0xffffc000

@(private = "file")
REGISTER_R19 :: 19
@(private = "file")
REGISTER_DP :: 27

// The immediate of ADDIL with 21 bits, which is shifted into place.
@(private = "file")
immediate_21 :: proc "contextless" (word: u32) -> u32 {
	value := word & 1
	value = value << 11 | word >> 1 & 0x7ff
	value = value << 2 | word >> 14 & 3
	value = value << 5 | word >> 16 & 0x1f
	value = value << 2 | word >> 12 & 3
	return value << 11
}

// The displacement with 14 bits, whose sign is the lowest one.
@(private = "file")
immediate_14 :: proc "contextless" (word: u32) -> i32 {
	value := i32(word & 0x3fff >> 1)
	return value - 0x2000 if word & 1 != 0 else value
}

// Wide mode extends the displacement with two bits for the space register.
@(private = "file")
immediate_16 :: proc "contextless" (word: u32) -> i32 {
	high := i32(word >> 1 & 0x6000)
	return immediate_14(word) + (-high if word & 1 != 0 else high)
}

// ldd x(dp),r1; bve (r1); ldd x+8(dp),dp
@(private = "file")
wide_stub_slot :: proc "contextless" (words: []u32, gp: u64) -> (slot: u64, ok: bool) {
	if len(words) < 3 || words[0] & LDD_MASK != LDD_DP_R1 || words[1] != BVE_R1 || words[2] & LDD_MASK != LDD_DP_DP {
		return
	}
	offset := immediate_16(words[0])
	return gp + u64(i64(offset)), immediate_16(words[2]) == offset + 8
}

// addil L%x,gp,r1 and then one of
//     ldo R%x(r1),r22; ldw 0(r22),r21; bv r0(r21); ldw 4(r22),r19
//     ldw R%x(r1),r21; bv r0(r21); ldw R%x+4(r1),r19
// where gp is dp or r19.
@(private = "file")
narrow_stub_slot :: proc "contextless" (words: []u32, gp: u64) -> (slot: u64, ok: bool) {
	if len(words) < 4 || words[0] >> 26 != ADDIL {
		return
	}
	if base := words[0] >> 21 & 0x1f; base != REGISTER_DP && base != REGISTER_R19 {
		return
	}
	displacement := immediate_14(words[1])
	slot = u64(u32(gp) + immediate_21(words[0]) + u32(displacement))
	switch words[1] & IMMEDIATE_14_MASK {
	case LDO_R1_R22:
		ok = len(words) >= 5 && words[2] == LDW_R22 && words[3] == BV_R21 && words[4] == LDW_R22_GP
	case LDW_R1_R21:
		ok =
			words[2] == BV_R21 &&
			words[3] & IMMEDIATE_14_MASK == LDW_R1_R19 &&
			immediate_14(words[3]) == displacement + 4
	}
	return
}

// Adds the slots of all stubs in the code to stubs. The first stub of a slot is kept.
@(private = "file")
find_stubs :: proc "contextless" (object: ^Elf_Object($A, $P, $S), stubs: ^util.HtUU, offset, address, size: u64) -> bool {
	count := size / 4
	if count == 0 {
		return true
	}
	storage := ([^]u32)(util.malloc(uint(count) * size_of(u32)))
	if storage == nil {
		return false
	}
	defer util.free(storage)
	words := storage[:count]
	for &word, i in words {
		value, ok := elf_read(object, offset + u64(i) * 4, u32)
		if !ok {
			words = words[:i]
			break
		}
		word = value
	}
	gp := u64(object.elfctx.got_addr)
	for i in 0 ..< len(words) {
		when size_of(A) == 8 {
			slot, ok := wide_stub_slot(words[i:], gp)
		} else {
			slot, ok := narrow_stub_slot(words[i:], gp)
		}
		if ok && slot != max(u64) {
			util.ht_uu_insert(stubs, slot, address + u64(i) * 4)
		}
	}
	return true
}

// Maps the slot in the PLT of each import to the stub which its callers use.
@(private = "file")
new_stubs :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.HtUU {
	stubs := util.ht_uu_new()
	if stubs == nil {
		return nil
	}
	for &segment in elf_segments_of(object) {
		data := &segment.data
		if !segment.is_valid || data.p_type != PT_LOAD || data.p_flags & PF_X == 0 {
			continue
		}
		if !find_stubs(object, stubs, u64(data.p_offset), u64(data.p_vaddr), min(u64(data.p_filesz), object.size)) {
			util.ht_uu_free(stubs)
			return nil
		}
	}
	return stubs
}

// The address of the stub for the slot which is relocated, or max(u64).
elf_locate_parisc_stub :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	elf := object.elfctx
	if reloc.type != R_PARISC_IPLT || elf.got_addr == max(A) {
		return max(u64)
	}
	if elf.parisc_import_stubs == nil {
		elf.parisc_import_stubs = new_stubs(object)
		if elf.parisc_import_stubs == nil {
			return max(u64)
		}
	}
	found: c.bool
	address := util.ht_uu_find(elf.parisc_import_stubs, reloc.vaddr, &found)
	return address if found else max(u64)
}
