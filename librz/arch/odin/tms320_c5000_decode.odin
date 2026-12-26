// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The decoder of the C5000 families (C2x, C5x, C54x, C55x, C55x+). It walks the
// instruction table of a C55_Family and fills the operands with the extractors
// which the rows of the table name.
package rz_arch

import "core:c"

// The longest code that the decoder reads: a parallel pair.
@(private = "file")
MAX_CODE :: 16

// The positions of the fields in `mods`. The value of a field is the position of
// a bit plus one, or zero if the instruction has no such variant.
C55_ROUND :: 0
C55_SIDE_LOAD :: 6
C55_M40 :: 12
C55_FRACTIONAL :: 18

// The values of `param` for c55_x_reg()
C55_CLASS_AC :: u8(C55_Register_Class.Ac)
C55_CLASS_T :: u8(C55_Register_Class.T)
C55_CLASS_TC :: u8(C55_Register_Class.Tc)
C55_CLASS_SPECIAL :: u8(C55_Register_Class.Special)

// The bits of `param` for c55_x_imm()
C55_SIGNED :: 1
C55_RELATIVE :: 2
C55_ADDRESS :: 4
C55_ABSOLUTE_TARGET :: 8

// The C54x, C2x and C5x consist of words of 16 bits. They count the program
// memory in words, and have no bit for the parallel execution.
c55_is_word_oriented :: proc "contextless" (arch: C55_Architecture) -> bool {
	return arch == .C54x || arch == .C2x || arch == .C5x
}

// The bytes as a number, the first one is the highest.
@(private = "file")
pack :: proc "contextless" (code: []u8) -> (bits: u64) {
	for byte in code[:min(len(code), 8)] {
		bits = bits << 8 | u64(byte)
	}
	return
}

// The first four bytes, which the masks of the table apply to.
@(private = "file")
leading_bytes :: proc "contextless" (code: []u8) -> (head: u32) {
	for index in 0 ..< 4 {
		head = head << 8 | (u32(code[index]) if index < len(code) else 0)
	}
	return
}

@(private = "file")
field :: proc "contextless" (bits: u64, low, width: u8) -> u64 {
	if width == 0 || width >= 64 {
		return bits >> low
	}
	return bits >> low & (1 << width - 1)
}

@(private = "file")
has_variant :: proc "contextless" (definition: ^C55_Instruction_Definition, #any_int variant: u32, bits: u64) -> bool {
	position := definition.mods >> variant & 0x3f
	return position != 0 && bits >> (position - 1) & 1 != 0
}

@(private = "file")
decode :: proc "contextless" (family: ^C55_Family, code: []u8, out: ^C55_Instruction) -> bool {
	return bool(c55_decode(family, raw_data(code), c.int(len(code)), out))
}

// Decode both halves of a parallel pair.
c55_decode_pair :: proc "contextless" (family: ^C55_Family, pair: ^C55_Instruction) -> (first, second: C55_Instruction, ok: bool) {
	code := pair.par_bytes[:pair.size]
	ok = decode(family, code[pair.par_off1:], &first) && decode(family, code[pair.par_off2:], &second)
	return
}

@(private = "file")
is_condition :: proc "contextless" (byte: u8) -> bool {
	return byte == 0x2e || byte == 0x2f
}

// 0x2e and 0x2f in front of a complete instruction are its condition. The text
// is the one of the instruction without them.
@(private = "file")
decode_conditional :: proc "contextless" (family: ^C55_Family, code: []u8, out: ^C55_Instruction) -> bool {
	instruction: C55_Instruction
	if !decode(family, code[1:], &instruction) || instruction.size == 0 || 1 + int(instruction.size) > len(code) {
		return false
	}
	out^ = instruction
	out.size += 1
	out.cond_exec = true
	return true
}

// The lower four bits of 0x30 to 0x3f are the length of the pair with this
// prefix, 0 to 3 stand for 15 to 18. Only the bytes are kept, the users decode
// the halves again.
@(private = "file")
decode_pair :: proc "contextless" (family: ^C55_Family, code: []u8, out: ^C55_Instruction) -> bool {
	total := int(code[0] & 0xf)
	if total < 4 {
		total += 0xf
	}
	if total > len(code) || total > len(out.par_bytes) {
		return false
	}
	first, second: C55_Instruction
	if !decode(family, code[1:total], &first) || first.size == 0 {
		return false
	}
	start := 1 + int(first.size)
	if start >= total || !decode(family, code[start:total], &second) || start + int(second.size) != total {
		return false
	}
	out.parallel_pair = true
	out.size = u8(total)
	copy(out.par_bytes[:], code[:total])
	out.par_off1 = 1
	out.par_off2 = u8(start)
	return true
}

// The constant of some addressing modes follows the instruction with the
// highest byte first. Such an instruction is never the parallel one.
@(private = "file")
read_extension :: proc "contextless" (code: []u8, length: int, operand: ^C55_Operand, out: ^C55_Instruction) -> bool {
	size: int
	#partial switch operand.amode {
	case .Const_Idx, .Const_Idx_Pre, .Abs16:
		size = 2
	case .Absolute:
		size = 3 if operand.abs_addr == C55_ABSOLUTE_EXTENSION else 0
	}
	if size == 0 {
		return true
	}
	if length + size > len(code) {
		return false
	}
	value := pack(code[length:][:size])
	#partial switch operand.amode {
	case .Absolute:
		operand.abs_addr = value
	case .Abs16:
		operand.disp = i32(value)
	case:
		operand.disp = i32(i16(value))
	}
	out.size = u8(length + size)
	out.parallel = false
	return true
}

// The table of the family. The initial value of an exported variable can not have
// the address of another variable.
c55_instructions :: proc "contextless" (family: ^C55_Family) -> []C55_Instruction_Definition {
	if len(family.table) == 0 {
		#partial switch family.arch {
		case .C55x:
			return C55X_INSTRUCTIONS[:]
		case .C55xplus:
			return C55XPLUS_INSTRUCTIONS[:]
		}
	}
	return family.table
}

@(private = "file")
fill :: proc "contextless" (family: ^C55_Family, definition: ^C55_Instruction_Definition, code: []u8, length: int, out: ^C55_Instruction) -> bool {
	head := leading_bytes(code)
	bits := pack(code[:length])
	out.id = definition.id
	out.lop = definition.lop
	out.square = definition.square
	out.shift16 = definition.shift16
	out.mac_mov = definition.mac_mov
	out.mant_nexp = definition.mant_nexp
	out.mac_store = definition.mac_store
	out.diff_pair = definition.diff_pair
	out.diff_form = definition.diff_form
	out.uns_all = definition.uns_all
	out.side_load = definition.side_load
	out.both = definition.both
	out.xcc_guard = definition.xcc_guard
	out.quad = definition.quad
	out.size = u8(length)
	// Bit 0 of the first byte is the marker "||" unless the row fixes it.
	out.parallel = !c55_is_word_oriented(family.arch) && !definition.no_parallel && definition.mask & 0x01000000 == 0 && head & 0x01000000 != 0
	if definition.alt_bit != 0 && field(bits, definition.alt_bit - 1, 1) != 0 {
		out.id = definition.alt_id
		out.lop = definition.alt_lop
	}
	if definition.dual && family.fill_dual != nil {
		return bool(family.fill_dual(family, bits, definition, out))
	}
	out.round = has_variant(definition, C55_ROUND, bits)
	if definition.mods >> C55_SIDE_LOAD & 0x3f != 0 {
		out.side_load = has_variant(definition, C55_SIDE_LOAD, bits)
	}
	out.m40 = has_variant(definition, C55_M40, bits)
	out.fract = has_variant(definition, C55_FRACTIONAL, bits)
	count: u8
	for &slot in definition.ops {
		if slot.fn == nil {
			break
		}
		slot.fn(family, bits, &slot, &out.ops[count])
		#partial switch out.ops[count].kind {
		case .Invalid:
			return false
		case .None:
			continue
		}
		count += 1
	}
	for &operand in out.ops[:count] {
		if !read_extension(code, length, &operand, out) {
			return false
		}
	}
	out.n_ops = count
	return true
}

// Decode the instruction at the start of the buffer. What `out` contains is
// undefined if this fails.
@(export)
c55_decode :: proc "c" (family: ^C55_Family, buffer: [^]u8, length: c.int, out: ^C55_Instruction) -> c.bool {
	if family == nil || buffer == nil || length <= 0 || out == nil {
		return false
	}
	out^ = {
		arch = family.arch,
	}
	code := buffer[:length]
	swapped: [MAX_CODE]u8 = ---
	if family.words_le {
		// The table has the words with the highest byte first.
		count := copy(swapped[:], code)
		code = swapped[:count]
		for index := 0; index + 1 < count; index += 2 {
			code[index], code[index + 1] = code[index + 1], code[index]
		}
	}
	if len(code) >= 2 {
		// There is only one condition, so that a run of these bytes is not decoded
		// recursively.
		if family.cond_exec_prefix && is_condition(code[0]) && !is_condition(code[1]) && decode_conditional(family, code, out) {
			return true
		}
		if family.parallel_prefix && code[0] & 0xf0 == 0x30 && decode_pair(family, code, out) {
			return true
		}
	}
	head := leading_bytes(code)
	for &definition in c55_instructions(family) {
		if head & definition.mask != definition.match {
			continue
		}
		size := int(definition.len)
		if size == 0 && family.insn_len != nil {
			size = int(family.insn_len(raw_data(code), c.int(len(code))))
		}
		if size > 0 && size <= len(code) {
			return c.bool(fill(family, &definition, code, size, out))
		}
	}
	return false
}

@(export)
c55_x_reg :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Reg
	out.reg = {
		cls = C55_Register_Class(definition.param),
		num = u8(field(bits, definition.lo, definition.width)),
	}
	info := c55_register_info(family, out.reg)
	out.width = info.width if info != nil else 16
}

@(export)
c55_x_imm :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = field(bits, definition.lo, definition.width)
	out.width = definition.width if definition.width != 0 else 16
	out.imm_signed = definition.param & C55_SIGNED != 0
	out.reltarget = definition.param & C55_RELATIVE != 0
	out.addr = definition.param & C55_ADDRESS != 0
	out.abs_target = definition.param & C55_ABSOLUTE_TARGET != 0
}

@(export)
c55_x_mem :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Mem
	out.reg = {
		cls = .Xar,
		num = u8(field(bits, definition.lo, definition.width)),
	}
	out.amode = .Indirect
	out.access = 16
}

@(export)
c55_x_cond :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Cond
	out.reg = {
		cls = .Ac,
		num = u8(field(bits, definition.lo, definition.width)),
	}
	out.relop = C55_Relation(definition.param % 6)
}
