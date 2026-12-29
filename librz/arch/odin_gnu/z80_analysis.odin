// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013 condret
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch_gnu

import "core:c"
import arch "rz:arch/odin"

// The number at the offset, or 0 if the instruction is cut off there
@(private = "file")
read_word :: proc "contextless" (data: []u8, offset: int) -> u64 {
	return u64(data[offset]) | u64(data[offset + 1]) << 8 if len(data) > offset + 1 else 0
}

@(private = "file")
set_memory :: proc "contextless" (op: ^arch.Analysis_Op, type: u32, size: c.int, address: u64) {
	op.type = type
	op.refptr = size
	op.ptr = i64(address)
}

@(private = "file")
set_return :: proc "contextless" (op: ^arch.Analysis_Op) {
	op.type = arch.OP_TYPE_RET
	op.eob = true
}

@(private = "file")
analyze_extended :: proc "contextless" (op: ^arch.Analysis_Op, data: []u8) {
	switch data[1] {
	case 0x43, 0x53, 0x63, 0x73: // ld [**], rr
		set_memory(op, arch.OP_TYPE_STORE, 2, read_word(data, 2))
	case 0x4b, 0x5b, 0x6b, 0x7b: // ld rr, [**]
		set_memory(op, arch.OP_TYPE_LOAD, 2, read_word(data, 2))
	case 0x45, 0x4d: // retn, reti
		set_return(op)
	}
}

@(private = "file")
analyze_index :: proc "contextless" (op: ^arch.Analysis_Op, data: []u8) {
	switch data[1] {
	case 0x22: // ld [**], ix
		set_memory(op, arch.OP_TYPE_STORE, 2, read_word(data, 2))
	case 0x2a: // ld ix, [**]
		set_memory(op, arch.OP_TYPE_LOAD, 2, read_word(data, 2))
	}
}

@(private = "file")
bit_type :: proc "contextless" (opcode: u8) -> u32 {
	switch opcode >> 6 {
	case 0:
		return arch.OP_TYPE_ROR if opcode & 8 != 0 else arch.OP_TYPE_ROL
	case 1:
		return arch.OP_TYPE_AND
	case 2:
		return arch.OP_TYPE_XOR
	}
	return arch.OP_TYPE_MOV
}

z80_analyze :: proc "c" (
	_: ^arch.Analysis,
	op: ^arch.Analysis_Op,
	address: u64,
	bytes: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	data := bytes[:max(length, 0)]
	layout := z80_layout(data)
	op.addr = address
	op.size = c.int(layout.size)
	op.type = arch.OP_TYPE_UNK
	if len(data) == 0 {
		return op.size
	}
	op.nopcode = c.int(layout.opcode_size)
	next := address + u64(layout.size)
	displacement := i8(data[1]) if len(data) > 1 else 0
	near := next + u64(i64(displacement))

	opcode := data[0]
	switch opcode {
	case 0x00:
		op.type = arch.OP_TYPE_NOP
	case 0x10, 0x20, 0x28, 0x30, 0x38: // djnz, jr cond
		op.type = arch.OP_TYPE_CJMP
		op.jump = near
		op.fail = next
	case 0x18: // jr
		op.type = arch.OP_TYPE_JMP
		op.jump = near
	case 0x22: // ld [**], hl
		set_memory(op, arch.OP_TYPE_STORE, 2, read_word(data, 1))
	case 0x2a: // ld hl, [**]
		set_memory(op, arch.OP_TYPE_LOAD, 2, read_word(data, 1))
	case 0x32: // ld [**], a
		set_memory(op, arch.OP_TYPE_STORE, 1, read_word(data, 1))
	case 0x3a: // ld a, [**]
		set_memory(op, arch.OP_TYPE_LOAD, 1, read_word(data, 1))
	case 0x01 ..< 0x40:
		switch opcode & 0xf {
		case 0x3, 0x4, 0x9, 0xc: // inc, add hl
			op.type = arch.OP_TYPE_ADD
		case 0x5, 0xb, 0xd: // dec
			op.type = arch.OP_TYPE_SUB
		}
	case 0x76: // halt
		op.type = arch.OP_TYPE_TRAP
	case 0x80 ..= 0x87, 0xc6:
		op.type = arch.OP_TYPE_ADD
	case 0x90 ..= 0x97, 0xd6:
		op.type = arch.OP_TYPE_SUB
	case 0xc3: // jp
		op.type = arch.OP_TYPE_JMP
		op.jump = read_word(data, 1)
	case 0xc9: // ret
		set_return(op)
		op.stackop = .Inc
		op.stackptr = -2
	case 0xcd: // call
		op.type = arch.OP_TYPE_CALL
		op.stackop = .Inc
		op.stackptr = 2
		op.jump = read_word(data, 1)
	case 0xe9: // jp [hl]
		op.type = arch.OP_TYPE_UJMP
	case Z80_PREFIX_BITS:
		if len(data) > 1 {
			op.type = bit_type(data[1])
		}
	case Z80_PREFIX_EXTENDED:
		if len(data) > 1 {
			analyze_extended(op, data)
		}
	case Z80_PREFIX_IX, Z80_PREFIX_IY:
		if len(data) > 1 {
			analyze_index(op, data)
		}
	case 0xc0 ..= 0xff:
		switch opcode & 7 {
		case 0: // ret cond
			op.type = arch.OP_TYPE_CRET
		case 1:
			if opcode & 8 == 0 {
				op.type = arch.OP_TYPE_POP
			}
		case 2: // jp cond
			op.type = arch.OP_TYPE_CJMP
			op.jump = read_word(data, 1)
			op.fail = next
		case 4: // call cond
			op.type = arch.OP_TYPE_CCALL
			op.jump = read_word(data, 1)
			op.fail = next
		case 5:
			op.type = arch.OP_TYPE_PUSH
		case 7: // rst, a call with one byte in every interrupt mode, whose routine returns behind it
			op.type = arch.OP_TYPE_CALL
			op.jump = u64(opcode & 0x38)
			op.fail = next
		}
	}
	return op.size
}
