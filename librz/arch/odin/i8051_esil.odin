// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2019 dkreuter <dkreuter@gmail.com>
// SPDX-FileCopyrightText: 2013-2019 astuder <github@adrianstuder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the 8051. A direct access to a special function register changes
// the memory _sfr, not the register of the profile.
package rz_arch

import util "rz:util/odin"

@(private = "file")
Writer :: struct {
	text:   [400]u8,
	length: int,
}

@(private = "file")
Memory :: struct {
	base:   string,
	// Of the register with the offset, or "" for a direct address
	prefix: string,
	offset: u16,
}

// Something that can be read and written, a memory if its base is not "".
@(private = "file")
Place :: struct {
	register:     string,
	using memory: Memory,
}

@(private = "file")
ACCUMULATOR :: Place {
	register = "a",
}

@(private = "file")
CARRY :: Place {
	register = "c",
}

@(private = "file")
EXTERNAL_DPTR :: Place {
	base     = "_xdata,",
	register = "dptr",
}

// P follows the accumulator.
@(private = "file")
PARITY :: "0xff,a,&=,$p,!,p,:=,"

@(private = "file")
ADD_FLAGS :: "7,$c,c,:=,3,$c,ac,:=,7,$c,6,$c,^,ov,:=," + PARITY

// The operand and c are added one after the other, because their sum can be
// 0x100. The carries of the first step stay on the stack, at most one of the
// steps has one.
@(private = "file")
ADD_WITH_CARRY :: "a,+=,7,$c,3,$c,6,$c," +
	"c,a,+=,6,$c,|,ov,:=,3,$c,|,ac,:=,7,$c,|,c,:=,c,ov,^,ov,:=," +
	PARITY

@(private = "file")
SUBTRACT_WITH_BORROW :: "a,-=,8,$b,4,$b,7,$b," +
	"c,a,-=,7,$b,|,ov,:=,4,$b,|,ac,:=,8,$b,|,c,:=,c,ov,^,ov,:=," +
	PARITY

@(private = "file")
DECIMAL_ADJUST :: "a,0x0f,&,9,==,4,$b,ac,|,?{,6,a,+=,7,$c,c,|,c,:=,}," +
	"a,0xf0,&,0x90,==,8,$b,c,|,?{,0x60,a,+=,7,$c,c,|,c,:=,}," +
	PARITY

@(private = "file")
write :: proc "contextless" (w: ^Writer, parts: ..string) {
	for part in parts {
		w.length += copy(w.text[w.length:], part)
	}
}

@(private = "file")
write_number :: proc "contextless" (w: ^Writer, value: u64) {
	digits: [20]u8
	first := len(digits)
	value := value
	for {
		first -= 1
		digits[first] = '0' + u8(value % 10)
		value /= 10
		if value == 0 {
			break
		}
	}
	write(w, string(digits[first:]), ",")
}

// Addresses are signed numbers in the text.
@(private = "file")
write_address :: proc "contextless" (w: ^Writer, address: u64) {
	if i64(address) < 0 {
		write(w, "-")
		write_number(w, -address)
	} else {
		write_number(w, address)
	}
}

@(private = "file")
direct :: proc "contextless" (address: u8) -> Place {
	return {base = "_idata," if address < 0x80 else "_sfr,", offset = u16(address)}
}

@(private = "file")
register :: proc "contextless" (index: u8) -> Place {
	return {prefix = "r", offset = u16(index)}
}

@(private = "file")
indirect :: proc "contextless" (index: u8) -> Place {
	return {base = "_idata,", prefix = "r", offset = u16(index)}
}

@(private = "file")
external :: proc "contextless" (index: u8) -> Place {
	return {base = "8,0xff,_pdata,&,<<,_xdata,+,", prefix = "r", offset = u16(index)}
}

// The operand that the lower half of the first byte selects. Only from 5 on.
@(private = "file")
selected :: proc "contextless" (code: []u8) -> Place {
	switch code[0] & 0xf {
	case 0x5:
		return direct(code[1])
	case 0x6, 0x7:
		return indirect(code[0] & 1)
	}
	return register(code[0] & 7)
}

@(private = "file")
write_place :: proc "contextless" (w: ^Writer, place: Place) {
	write(w, place.base)
	if place.register != "" {
		write(w, place.register, ",")
	} else {
		write(w, place.prefix)
		write_number(w, u64(place.offset))
	}
	if place.base != "" {
		write(w, "+,")
	}
}

@(private = "file")
read :: proc "contextless" (w: ^Writer, place: Place) {
	write_place(w, place)
	if place.base != "" {
		write(w, "[1],")
	}
}

// Assign the value on the stack, or combine it with the operator.
@(private = "file")
assign :: proc "contextless" (w: ^Writer, place: Place, operator := "") {
	write_place(w, place)
	write(w, operator, "=[1]," if place.base != "" else "=,")
}

// Like selected(), but with the immediate number at 4.
@(private = "file")
read_source :: proc "contextless" (w: ^Writer, code: []u8) {
	if code[0] & 0xf == 0x4 {
		write_number(w, u64(code[1]))
	} else {
		read(w, selected(code))
	}
}

@(private = "file")
bit_byte :: proc "contextless" (code: []u8) -> Place {
	return direct(i8051_bit_byte(code[1]))
}

@(private = "file")
read_bit :: proc "contextless" (w: ^Writer, code: []u8) {
	write_number(w, u64(code[1] & 7))
	read(w, bit_byte(code))
	write(w, ">>,1,&,")
}

@(private = "file")
write_bit_mask :: proc "contextless" (w: ^Writer, code: []u8, inverted: bool) {
	write_number(w, u64(code[1] & 7))
	write(w, "1,<<,", "255,^," if inverted else "")
}

@(private = "file")
jump :: proc "contextless" (w: ^Writer, target: u64) {
	write_address(w, target)
	write(w, "pc,=")
}

@(private = "file")
branch :: proc "contextless" (w: ^Writer, target: u64) {
	write(w, "?{,")
	jump(w, target)
	write(w, ",}")
}

// Combine the operand with a logical operator.
@(private = "file")
logic :: proc "contextless" (w: ^Writer, code: []u8, operator: string) {
	switch code[0] & 0xf {
	case 0x2:
		read(w, ACCUMULATOR)
		assign(w, direct(code[1]), operator)
	case 0x3:
		write_number(w, u64(code[2]))
		assign(w, direct(code[1]), operator)
	case:
		read_source(w, code)
		assign(w, ACCUMULATOR, operator)
		write(w, PARITY)
	}
}

@(private = "file")
exchange :: proc "contextless" (w: ^Writer, place: Place) {
	read(w, ACCUMULATOR)
	write(w, "0,+,")
	read(w, place)
	assign(w, ACCUMULATOR)
	assign(w, place)
	write(w, PARITY)
}

@(private = "file")
exchange_digits :: proc "contextless" (w: ^Writer, place: Place) {
	read(w, ACCUMULATOR)
	write(w, "0xf0,&,")
	read(w, place)
	write(w, "0x0f,&,|,")
	read(w, place)
	write(w, "0xf0,&,")
	read(w, ACCUMULATOR)
	write(w, "0x0f,&,|,")
	assign(w, place)
	assign(w, ACCUMULATOR)
	write(w, PARITY)
}

@(private = "file")
compare :: proc "contextless" (w: ^Writer, code: []u8, target: u64) {
	if code[0] == 0xb5 {
		read(w, direct(code[1]))
	} else {
		write_number(w, u64(code[1]))
	}
	read(w, ACCUMULATOR if code[0] <= 0xb5 else selected(code))
	write(w, "==,$z,!,8,$b,c,:=,")
	branch(w, target)
}

@(private = "file")
load :: proc "contextless" (w: ^Writer, place: Place) {
	read(w, place)
	assign(w, ACCUMULATOR)
	write(w, PARITY)
}

@(private = "file")
store :: proc "contextless" (w: ^Writer, place: Place) {
	read(w, ACCUMULATOR)
	assign(w, place)
}

// Needs the jump targets and the value of the analysis. The code has to be complete.
i8051_esil :: proc "contextless" (op: ^Analysis_Op, code: []u8) {
	writer: Writer = ---
	writer.length = 0
	w := &writer
	switch code[0] {
	case 0x00:
		write(w, ",")
	case 0x10: // jbc bit, target
		read_bit(w, code)
		write(w, "?{,")
		write_bit_mask(w, code, true)
		assign(w, bit_byte(code), "&")
		jump(w, op.jump)
		write(w, ",}")
	case 0x20: // jb bit, target
		read_bit(w, code)
		branch(w, op.jump)
	case 0x30: // jnb bit, target
		read_bit(w, code)
		write(w, "!,")
		branch(w, op.jump)
	case 0x40: // jc target
		write(w, "c,1,&,")
		branch(w, op.jump)
	case 0x50: // jnc target
		write(w, "c,1,&,!,")
		branch(w, op.jump)
	case 0x60: // jz target
		write(w, "a,0,==,$z,")
		branch(w, op.jump)
	case 0x70: // jnz target
		write(w, "a,0,==,$z,!,")
		branch(w, op.jump)
	case 0x11, 0x31, 0x51, 0x71, 0x91, 0xb1, 0xd1, 0xf1, 0x12: // acall, lcall
		write_address(w, op.fail)
		write(w, "1,sp,+=,_idata,sp,+,=[2],1,sp,+=,")
		jump(w, op.jump)
	case 0x01, 0x21, 0x41, 0x61, 0x81, 0xa1, 0xc1, 0xe1, 0x02, 0x80: // ajmp, ljmp, sjmp
		jump(w, op.jump)
	case 0x22, 0x32: // ret, reti
		write(w, "1,sp,-=,_idata,sp,+,[2],1,sp,-=,pc,=")
	case 0x03: // rr a
		write(w, "1,a,0x101,*,>>,a,=,", PARITY)
	case 0x04: // inc a
		assign(w, ACCUMULATOR, "++")
		write(w, PARITY)
	case 0x05 ..= 0x0f: // inc
		assign(w, selected(code), "++")
	case 0x13: // rrc a
		write(w, "7,c,<<,1,a,&,c,=,0x7f,1,a,>>,&,+,a,=,", PARITY)
	case 0x14: // dec a
		assign(w, ACCUMULATOR, "--")
		write(w, PARITY)
	case 0x15: // dec direct
		assign(w, selected(code), "--")
		write(w, PARITY)
	case 0x16 ..= 0x1f: // dec
		assign(w, selected(code), "--")
	case 0x23: // rl a
		write(w, "7,a,0x101,*,>>,a,=,", PARITY)
	case 0x24 ..= 0x2f: // add a, source
		read_source(w, code)
		assign(w, ACCUMULATOR, "+")
		write(w, ADD_FLAGS)
	case 0x33: // rlc a
		write(w, "c,1,&,a,a,+=,7,$c,c,:=,a,+=,", PARITY)
	case 0x34 ..= 0x3f: // addc a, source
		read_source(w, code)
		write(w, ADD_WITH_CARRY)
	case 0x42 ..= 0x4f:
		logic(w, code, "|")
	case 0x52 ..= 0x5f:
		logic(w, code, "&")
	case 0x62 ..= 0x6f:
		logic(w, code, "^")
	case 0x72: // orl c, bit
		read_bit(w, code)
		assign(w, CARRY, "|")
	case 0x73: // jmp @a+dptr
		write(w, "dptr,a,+,pc,=")
	case 0x74: // mov a, immediate
		write_number(w, u64(code[1]))
		assign(w, ACCUMULATOR)
		write(w, PARITY)
	case 0x75: // mov direct, immediate
		write_number(w, u64(code[2]))
		assign(w, direct(code[1]))
	case 0x76 ..= 0x7f: // mov destination, immediate
		write_number(w, u64(code[1]))
		assign(w, selected(code))
	case 0x82: // anl c, bit
		read_bit(w, code)
		assign(w, CARRY, "&")
	case 0x83: // movc a, @a+pc
		write(w, "0xffff,a,pc,+,&,[1],a,=,", PARITY)
	case 0x84: // div ab, a and b are undefined after a division by zero
		write(w, "b,0,==,$z,ov,:=,0,c,=,b,?{,b,a,%,b,a,/=,b,=,},", PARITY)
	case I8051_MOV_DIRECT_DIRECT:
		read(w, direct(code[1]))
		assign(w, direct(code[2]))
	case 0x86 ..= 0x8f: // mov direct, source
		read(w, selected(code))
		assign(w, direct(code[1]))
	case 0x90: // mov dptr, immediate
		write_number(w, op.val)
		write(w, "dptr,=,")
	case 0x92: // mov bit, c
		write_number(w, u64(code[1] & 7))
		write(w, "c,<<,")
		write_bit_mask(w, code, true)
		read(w, bit_byte(code))
		write(w, "&,|,")
		assign(w, bit_byte(code))
	case 0x93: // movc a, @a+dptr
		write(w, "0xffff,a,dptr,+,&,[1],a,=,", PARITY)
	case 0x94 ..= 0x9f: // subb a, source
		read_source(w, code)
		write(w, SUBTRACT_WITH_BORROW)
	case 0xa0: // orl c, /bit
		read_bit(w, code)
		write(w, "!,")
		assign(w, CARRY, "|")
	case 0xa2: // mov c, bit
		read_bit(w, code)
		assign(w, CARRY)
	case 0xa3: // inc dptr
		write(w, "dptr,++=,")
	case 0xa4: // mul ab
		write(w, "8,a,b,*,DUP,a,=,>>,DUP,b,=,0,==,$z,!,ov,:=,0,c,=,", PARITY)
	case 0xa5: // unused
		write(w, "0,trap")
	case 0xa6 ..= 0xaf: // mov destination, direct
		read(w, direct(code[1]))
		assign(w, selected(code))
	case 0xb0: // anl c, /bit
		read_bit(w, code)
		write(w, "!,")
		assign(w, CARRY, "&")
	case 0xb2: // cpl bit
		write_bit_mask(w, code, false)
		assign(w, bit_byte(code), "^")
	case 0xb3: // cpl c
		write(w, "1,c,^=,")
	case 0xb4 ..= 0xbf:
		compare(w, code, op.jump)
	case 0xc0: // push direct
		read(w, direct(code[1]))
		write(w, "1,sp,+=,_idata,sp,+,=[1],")
	case 0xc2: // clr bit
		write_bit_mask(w, code, true)
		assign(w, bit_byte(code), "&")
	case 0xc3: // clr c
		write(w, "0,c,=,")
	case 0xc4: // swap a
		write(w, "0xff,4,a,0x101,*,>>,&,a,=,", PARITY)
	case 0xc5 ..= 0xcf:
		exchange(w, selected(code))
	case 0xd0: // pop direct
		write(w, "_idata,sp,+,[1],1,sp,-=,")
		assign(w, direct(code[1]))
	case 0xd2: // setb bit
		write_bit_mask(w, code, false)
		assign(w, bit_byte(code), "|")
	case 0xd3: // setb c
		write(w, "1,c,=,")
	case 0xd4: // da a
		write(w, DECIMAL_ADJUST)
	case 0xd6, 0xd7:
		exchange_digits(w, selected(code))
	case 0xd5, 0xd8 ..= 0xdf: // djnz
		assign(w, selected(code), "--")
		read(w, selected(code))
		write(w, "0,==,$z,!,")
		branch(w, op.jump)
	case 0xe0: // movx a, @dptr
		load(w, EXTERNAL_DPTR)
	case 0xe2, 0xe3: // movx a, @ri
		load(w, external(code[0] & 1))
	case 0xe4: // clr a
		write(w, "0,a,=,", PARITY)
	case 0xe5 ..= 0xef: // mov a, source
		load(w, selected(code))
	case 0xf0: // movx @dptr, a
		store(w, EXTERNAL_DPTR)
	case 0xf2, 0xf3: // movx @ri, a
		store(w, external(code[0] & 1))
	case 0xf4: // cpl a
		write(w, "255,a,^=,", PARITY)
	case 0xf5 ..= 0xff: // mov destination, a
		store(w, selected(code))
	}
	util.rz_strbuf_init(&op.esil)
	w.text[w.length] = 0
	util.rz_strbuf_set(&op.esil, cstring(&w.text[0]))
}
