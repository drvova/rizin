// SPDX-FileCopyrightText: 2025 well-mannered-goat <takshformal@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Implicit addends of MIPS relocations.
package rz_bin

import "core:c"
import util "rz:util/odin"

// The dynamic relocation of MIPS64, a composition of two types.
ELF_MIPS_REL32_64 :: R_MIPS_REL32 | R_MIPS_64 << 8

@(private = "file")
is_local :: proc "contextless" (object: ^Elf_Object($A, $P, $S), ordinal: u64) -> bool {
	symbol := elf_find_symbol(elf_symbols_of(object), u32(ordinal))
	return symbol != nil && symbol.bind != nil && symbol.bind == BIN_BIND_LOCAL_STR
}

// The type of the low half which belongs to a high half of an AHL addend, or 0 if
// the relocation is no high half. A GOT16 with a local symbol loads the page of the
// GOT and leaves the offset in it to a LO16.
@(private = "file")
low_type_of :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u32 {
	low: u32
	switch u32(reloc.type) {
	case R_MIPS_HI16:
		return R_MIPS_LO16
	case R_MIPS_PCHI16:
		return R_MIPS_PCLO16
	case R_MICROMIPS_HI16:
		return R_MICROMIPS_LO16
	case R_MIPS16_HI16:
		return R_MIPS16_LO16
	case R_MIPS_GOT16:
		low = R_MIPS_LO16
	case R_MICROMIPS_GOT16:
		low = R_MICROMIPS_LO16
	case R_MIPS16_GOT16:
		low = R_MIPS16_LO16
	case:
		return 0
	}
	return low if is_local(object, reloc.sym) else 0
}

@(private = "file")
is_low_type :: proc "contextless" (type: u32) -> bool {
	return type == R_MIPS_LO16 || type == R_MIPS_PCLO16 || type == R_MICROMIPS_LO16 || type == R_MIPS16_LO16
}

// Whether the type changes a microMIPS or MIPS16 instruction, whose halfwords are in order.
@(private = "file")
is_compressed :: proc "contextless" (type: u32) -> bool {
	return type >= R_MIPS16_26 && type <= R_MIPS16_PC16_S1 || type >= R_MICROMIPS_26_S1 && type <= R_MICROMIPS_PC23_S2
}

// The immediate of an extended MIPS16 instruction. EXTEND holds bits 10:5 above bits 15:11.
@(private = "file")
extended_immediate :: proc "contextless" (code: u64) -> u64 {
	return elf_bits(code, 16, 5) << 11 | elf_bits(code, 21, 6) << 5 | elf_bits(code, 0, 5)
}

// The target of a MIPS16 JAL, which holds bits 20:16 above bits 25:21.
@(private = "file")
mips16_jump_target :: proc "contextless" (code: u64) -> u64 {
	return elf_bits(code, 16, 5) << 21 | elf_bits(code, 21, 5) << 16 | elf_bits(code, 0, 16)
}

@(private = "file")
field_size :: proc "contextless" (type: u32) -> uint {
	switch type {
	case R_MIPS_16, R_MICROMIPS_PC7_S1, R_MICROMIPS_PC10_S1, R_MICROMIPS_GPREL7_S2:
		return 2
	case R_MIPS_64, R_MIPS_TLS_DTPREL64, R_MIPS_TLS_TPREL64, ELF_MIPS_REL32_64:
		return 8
	}
	return 4
}

// Each half of an AHL addend only gets its own part, see elf_pair_mips_addends().
elf_read_mips_addend :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc, place: Elf_Reloc_Place) -> (addend: i64, ok: bool) {
	type := u32(reloc.type)
	switch type {
	case R_MIPS_NONE, R_MIPS_JALR, R_MICROMIPS_JALR, R_MIPS_COPY, R_MIPS_JUMP_SLOT, R_MIPS_TLS_DTPMOD32, R_MIPS_TLS_DTPMOD64:
		return 0, true
	}
	code: u64
	if is_compressed(type) && field_size(type) == 4 {
		code = elf_read_halfwords(place) or_return
	} else {
		code = elf_read_field(place, field_size(type)) or_return
	}
	if low_type_of(object, reloc) != 0 {
		is_extended := type == R_MIPS16_HI16 || type == R_MIPS16_GOT16
		return elf_sign_extend((extended_immediate(code) if is_extended else code) << 16, 32), true
	}
	target: u64
	target_width: uint
	switch type {
	case R_MIPS_32, R_MIPS_REL32, R_MIPS_GPREL32, R_MIPS_PC32, R_MIPS_TLS_DTPREL32, R_MIPS_TLS_TPREL32:
		return elf_sign_extend(code, 32), true
	case R_MIPS_64, R_MIPS_TLS_DTPREL64, R_MIPS_TLS_TPREL64, ELF_MIPS_REL32_64:
		return i64(code), true
	case R_MIPS_PC16:
		return elf_sign_extend(code << 2, 18), true
	case R_MIPS_PC21_S2:
		return elf_sign_extend(code << 2, 23), true
	case R_MIPS_PC26_S2:
		return elf_sign_extend(code << 2, 28), true
	case R_MIPS_PC18_S3:
		return elf_sign_extend(code << 3, 21), true
	case R_MIPS_PC19_S2:
		return elf_sign_extend(code << 2, 21), true
	case R_MICROMIPS_PC7_S1:
		return elf_sign_extend(code << 1, 8), true
	case R_MICROMIPS_PC10_S1:
		return elf_sign_extend(code << 1, 11), true
	case R_MICROMIPS_PC16_S1:
		return elf_sign_extend(code << 1, 17), true
	case R_MICROMIPS_PC23_S2:
		return elf_sign_extend(code << 2, 25), true
	case R_MICROMIPS_GPREL7_S2:
		return i64(elf_bits(code, 0, 7) << 2), true
	case R_MIPS16_PC16_S1:
		return elf_sign_extend(extended_immediate(code) << 1, 17), true
	case R_MIPS16_LO16, R_MIPS16_GPREL, R_MIPS16_GOT16, R_MIPS16_CALL16, R_MIPS16_TLS_GD, R_MIPS16_TLS_LDM,
	     R_MIPS16_TLS_DTPREL_HI16, R_MIPS16_TLS_DTPREL_LO16, R_MIPS16_TLS_GOTTPREL,
	     R_MIPS16_TLS_TPREL_HI16, R_MIPS16_TLS_TPREL_LO16:
		return elf_sign_extend(extended_immediate(code), 16), true
	case R_MIPS_16,
	     R_MIPS_LO16, R_MIPS_PCLO16, R_MIPS_GPREL16, R_MIPS_LITERAL, R_MIPS_GOT16, R_MIPS_CALL16,
	     R_MIPS_GOT_DISP, R_MIPS_GOT_PAGE, R_MIPS_GOT_OFST, R_MIPS_GOT_HI16, R_MIPS_GOT_LO16,
	     R_MIPS_CALL_HI16, R_MIPS_CALL_LO16, R_MIPS_TLS_GD, R_MIPS_TLS_LDM,
	     R_MIPS_TLS_DTPREL_HI16, R_MIPS_TLS_DTPREL_LO16, R_MIPS_TLS_GOTTPREL, R_MIPS_TLS_TPREL_HI16, R_MIPS_TLS_TPREL_LO16,
	     R_MICROMIPS_LO16, R_MICROMIPS_GPREL16, R_MICROMIPS_LITERAL, R_MICROMIPS_GOT16, R_MICROMIPS_CALL16,
	     R_MICROMIPS_GOT_DISP, R_MICROMIPS_GOT_PAGE, R_MICROMIPS_GOT_OFST, R_MICROMIPS_GOT_HI16, R_MICROMIPS_GOT_LO16,
	     R_MICROMIPS_CALL_HI16, R_MICROMIPS_CALL_LO16, R_MICROMIPS_HI0_LO16, R_MICROMIPS_TLS_GD, R_MICROMIPS_TLS_LDM,
	     R_MICROMIPS_TLS_DTPREL_HI16, R_MICROMIPS_TLS_DTPREL_LO16, R_MICROMIPS_TLS_GOTTPREL,
	     R_MICROMIPS_TLS_TPREL_HI16, R_MICROMIPS_TLS_TPREL_LO16:
		return elf_sign_extend(code, 16), true
	case R_MIPS_26:
		target, target_width = elf_bits(code, 0, 26) << 2, 28
	case R_MICROMIPS_26_S1:
		target, target_width = elf_bits(code, 0, 26) << 1, 27
	case R_MIPS16_26:
		target, target_width = mips16_jump_target(code) << 2, 28
	case:
		return
	}
	// With a local symbol it is an offset in the region of the jump, 256 MiB large.
	return i64(target) if is_local(object, reloc.sym) else elf_sign_extend(target, target_width), true
}

// The key of a half of an AHL addend: kind of the low half, section and symbol.
@(private = "file")
pair_key :: proc "contextless" (reloc: ^Elf_Reloc, low_type: u32) -> u64 {
	kind: u64 = 3
	switch low_type {
	case R_MIPS_LO16:
		kind = 0
	case R_MIPS_PCLO16:
		kind = 1
	case R_MICROMIPS_LO16:
		kind = 2
	}
	return kind << 48 | u64(reloc.section) << 32 | u64(u32(reloc.sym))
}

// Adds the low 16 bits of low to the part in the high half. The sum has 32 bits, a carry is lost.
@(private = "file")
join_addend :: proc "contextless" (high, low: i64) -> i64 {
	return elf_sign_extend(u64(high) + u64(elf_sign_extend(u64(low), 16)), 32)
}

// Joins the halves of the AHL addends, as R_MIPS_HI16 with R_MIPS_LO16.
//
// A high half takes the next low half of its kind with the same symbol in the same
// section, and a low half the previous high half, because either can be shared.
// A half without the other one keeps its own part.
elf_pair_mips_addends :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) {
	high, low := util.ht_uu_new(), util.ht_uu_new()
	defer util.ht_uu_free(high)
	defer util.ht_uu_free(low)
	if high == nil || low == nil {
		return
	}
	found: c.bool
	for &reloc in elf_relocs_of(object) {
		if reloc.mode != DT_REL {
			continue
		}
		if low_type := low_type_of(object, &reloc); low_type != 0 {
			util.ht_uu_update(high, pair_key(&reloc, low_type), u64(reloc.addend))
		} else if is_low_type(u32(reloc.type)) {
			part := util.ht_uu_find(high, pair_key(&reloc, u32(reloc.type)), &found)
			if found {
				reloc.addend = join_addend(i64(part), reloc.addend)
			}
		}
	}
	// Backwards, because the low half follows. Its low 16 bits are its own part, joined or not.
	#reverse for &reloc in elf_relocs_of(object) {
		if reloc.mode != DT_REL {
			continue
		}
		if is_low_type(u32(reloc.type)) {
			util.ht_uu_update(low, pair_key(&reloc, u32(reloc.type)), u64(reloc.addend))
		} else if low_type := low_type_of(object, &reloc); low_type != 0 {
			part := util.ht_uu_find(low, pair_key(&reloc, low_type), &found)
			if found {
				reloc.addend = join_addend(reloc.addend, i64(part))
			}
		}
	}
}
