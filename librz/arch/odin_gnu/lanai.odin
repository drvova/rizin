// SPDX-FileCopyrightText: 1994-1995 Myricom, Inc.
// SPDX-FileCopyrightText: 1989-1993 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: GPL-2.0-only

// The plugin for the Google Lanai, from the disassembler of Myricom.
package rz_arch_gnu

import "core:c"
import "core:encoding/endian"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(private = "file")
INSTRUCTION_SIZE :: 4

@(private = "file")
Instruction :: struct {
	set:      u32, // bits which are 1
	clear:    u32, // bits which are 0
	name:     cstring,
	// One character for each part of the operands, see write_part()
	operands: string,
}

// The first instruction that fits is used, so special forms are in front of the
// general ones.
@(private = "file", rodata)
instructions := [?]Instruction {
	{0xf0035fff, 0x0000a000, "uld.b", "[--1],d"},
	{0xf0036fff, 0x00009000, "st.b", "d,[--1]"},
	{0xf0034fff, 0x0000b000, "ld.b", "[--1],d"},
	{0xf00357ff, 0x0000a800, "uld.b", "[1--],d"},
	{0xf00367ff, 0x00009800, "st.b", "d,[1--]"},
	{0xf00347ff, 0x0000b800, "ld.b", "[1--],d"},
	{0xf003ff47, 0x00000000, "punt", ""},
	{0xfe0bc003, 0x00743f04, "ble.r", "3"},
	{0xf60bc003, 0x08743f04, "beq.r", "3"},
	{0xfa0bc003, 0x04743f04, "bmi.r", "3"},
	{0xf20bc003, 0x0c743f04, "bls.r", "3"},
	{0xfc0bc003, 0x02743f04, "blt.r", "3"},
	{0xf40bc003, 0x0a743f04, "bcs.r", "3"},
	{0xf80bc003, 0x06743f04, "bvs.r", "3"},
	{0xf00bc003, 0x0e743f04, "bf.r", "3"},
	{0xa0030003, 0x40000004, "uld", "2[*1],d"},
	{0xa0010003, 0x40020004, "uld", "2[1*],d"},
	{0xa0020003, 0x40010004, "uld", "2[1],d"},
	{0xc0020003, 0x300007f8, "popc.f", "1,d"},
	{0xee000003, 0x11000000, "sle", "1"},
	{0xee000003, 0x10000000, "ble.r", "b"},
	{0xe6000003, 0x19000000, "seq", "1"},
	{0xe6000003, 0x18000000, "beq.r", "b"},
	{0xea000003, 0x15000000, "smi", "1"},
	{0xea000003, 0x14000000, "bmi.r", "b"},
	{0xe2000003, 0x1d000000, "sule", "1"},
	{0xe2000003, 0x1c000000, "bls.r", "b"},
	{0xec000003, 0x13000000, "slt", "1"},
	{0xec000003, 0x12000000, "blt.r", "b"},
	{0xe4000003, 0x1b000000, "suge", "1"},
	{0xe4000003, 0x1a000000, "bcs.r", "b"},
	{0xe8000003, 0x17000000, "svs", "1"},
	{0xe8000003, 0x16000000, "bvs.r", "b"},
	{0xe0000003, 0x1e000000, "bf.r", "b"},
	{0xc0000003, 0x300207f8, "popc", "1,d"},
	{0xa0030005, 0x40000002, "uld.b", "2[*1],d"},
	{0xa0010005, 0x40020002, "uld.b", "2[1*],d"},
	{0xa0020005, 0x40010002, "uld.b", "2[1],d"},
	{0xf0035c01, 0x0000a3fe, "uld.b", "[++1],d"},
	{0xf0036c01, 0x000093fe, "st.b", "d,[++1]"},
	{0xf0034c01, 0x0000b3fe, "ld.b", "[++1],d"},
	{0xf0035401, 0x0000abfe, "uld.b", "[1++],d"},
	{0xf0036401, 0x00009bfe, "st.b", "d,[1++]"},
	{0xf0034401, 0x0000bbfe, "ld.b", "[1++],d"},
	{0xfe03c001, 0x00003806, "ble", "1"},
	{0xf603c001, 0x08003806, "beq", "1"},
	{0xfa03c001, 0x04003806, "bmi", "1"},
	{0xf203c001, 0x0c003806, "bls", "1"},
	{0xfc03c001, 0x02003806, "blt", "1"},
	{0xf403c001, 0x0a003806, "bcs", "1"},
	{0xf803c001, 0x06003806, "bvs", "1"},
	{0xf003c001, 0x0e003806, "bf", "1"},
	{0xa0030001, 0x40000006, "uld.h", "2[*1],d"},
	{0xa0010001, 0x40020006, "uld.h", "2[1*],d"},
	{0xa0020001, 0x40010006, "uld.h", "2[1],d"},
	{0xee000001, 0x10000002, "ble", "B"},
	{0xe6000001, 0x18000002, "beq", "B"},
	{0xea000001, 0x14000002, "bmi", "B"},
	{0xe2000001, 0x1c000002, "bls", "B"},
	{0xec000001, 0x12000002, "blt", "B"},
	{0xe4000001, 0x1a000002, "bcs", "B"},
	{0xe8000001, 0x16000002, "bvs", "B"},
	{0xe0000001, 0x1e000002, "bf", "B"},
	{0x00000001, 0xfffffffe, "nop", ""},
	{0xf0031ffe, 0x0000e001, "uld.h", "[--1],d"},
	{0xf0032ffe, 0x0000d001, "st.h", "d,[--1]"},
	{0xf0030ffe, 0x0000f001, "ld.h", "[--1],d"},
	{0xf00317fe, 0x0000e801, "uld.h", "[1--],d"},
	{0xf00327fe, 0x0000d801, "st.h", "d,[1--]"},
	{0xf00307fe, 0x0000f801, "ld.h", "[1--],d"},
	{0xf0031c02, 0x0000e3fd, "uld.h", "[++1],d"},
	{0xf0032c02, 0x0000d3fd, "st.h", "d,[++1]"},
	{0xf0030c02, 0x0000f3fd, "ld.h", "[++1],d"},
	{0xf0031402, 0x0000ebfd, "uld.h", "[1++],d"},
	{0xf0032402, 0x0000dbfd, "st.h", "d,[1++]"},
	{0xf0030402, 0x0000fbfd, "ld.h", "[1++],d"},
	{0xfe0bc002, 0x00743f05, "bgt.r", "3"},
	{0xf60bc002, 0x08743f05, "bne.r", "3"},
	{0xfa0bc002, 0x04743f05, "bpl.r", "3"},
	{0xf20bc002, 0x0c743f05, "bhi.r", "3"},
	{0xfc0bc002, 0x02743f05, "bge.r", "3"},
	{0xf40bc002, 0x0a743f05, "bcc.r", "3"},
	{0xf80bc002, 0x06743f05, "bvc.r", "3"},
	{0xf00bc002, 0x0e743f05, "bt.r", "3"},
	{0xb0030002, 0x40000005, "st", "d,2[*1]"},
	{0xa0030002, 0x40000005, "ld", "2[*1],d"},
	{0xb0010002, 0x40020005, "st", "d,2[1*]"},
	{0xa0010002, 0x40020005, "ld", "2[1*],d"},
	{0xb0020002, 0x40010005, "st", "d,2[1]"},
	{0xa0020002, 0x40010005, "ld", "2[1],d"},
	{0xc0020002, 0x300007f9, "leadz.f", "1,d"},
	{0xee000002, 0x11000001, "sgt", "1"},
	{0xee000002, 0x10000001, "bgt.r", "b"},
	{0xe6000002, 0x19000001, "sne", "1"},
	{0xe6000002, 0x18000001, "bne.r", "b"},
	{0xea000002, 0x15000001, "spl", "1"},
	{0xea000002, 0x14000001, "bpl.r", "b"},
	{0xe2000002, 0x1d000001, "sugt", "1"},
	{0xe2000002, 0x1c000001, "bhi.r", "b"},
	{0xec000002, 0x13000001, "sge", "1"},
	{0xec000002, 0x12000001, "bge.r", "b"},
	{0xe4000002, 0x1b000001, "sult", "1"},
	{0xe4000002, 0x1a000001, "bcc.r", "b"},
	{0xe8000002, 0x17000001, "svc", "1"},
	{0xe8000002, 0x16000001, "bvc.r", "b"},
	{0xe0000002, 0x1e000001, "bt.r", "b"},
	{0xc0000002, 0x300207f9, "leadz", "1,d"},
	{0x9003fffc, 0x60000003, "st", "d,[--1]"},
	{0x8003fffc, 0x70000003, "ld", "[--1],d"},
	{0x9001fffc, 0x60020003, "st", "d,[1--]"},
	{0x8001fffc, 0x70020003, "ld", "[1--],d"},
	{0xb0030004, 0x40000003, "st.b", "d,2[*1]"},
	{0x90030004, 0x6000fffb, "st", "d,[++1]"},
	{0xa0030004, 0x40000003, "ld.b", "2[*1],d"},
	{0x80030004, 0x7000fffb, "ld", "[++1],d"},
	{0xb0010004, 0x40020003, "st.b", "d,2[1*]"},
	{0x90010004, 0x6002fffb, "st", "d,[1++]"},
	{0xa0010004, 0x40020003, "ld.b", "2[1*],d"},
	{0x80010004, 0x7002fffb, "ld", "[1++],d"},
	{0xb0020004, 0x40010003, "st.b", "d,2[1]"},
	{0xa0020004, 0x40010003, "ld.b", "2[1],d"},
	{0xc00207c0, 0x3000003b, "sha.f", "1,2,d"},
	{0xc00007c0, 0x3002003b, "sha", "1,2,d"},
	{0xc0020780, 0x3000007b, "sh.f", "1,2,d"},
	{0xc0000780, 0x3002007b, "sh", "1,2,d"},
	{0xc0020300, 0x300004fb, "subb.f", "1,2,d"},
	{0xc0000300, 0x300204fb, "subb", "1,2,d"},
	{0xc0020500, 0x300002fb, "or.f", "1,2,d"},
	{0xc0000500, 0x300202fb, "or", "1,2,d"},
	{0xc0020100, 0x300006fb, "addc.f", "1,2,d"},
	{0xc0000100, 0x300206fb, "addc", "1,2,d"},
	{0xc0020600, 0x300001fb, "xor.f", "1,2,d"},
	{0xc0000600, 0x300201fb, "xor", "1,2,d"},
	{0xc0020200, 0x300005fb, "sub.f", "1,2,d"},
	{0xc0000200, 0x300205fb, "sub", "1,2,d"},
	{0xf0035c00, 0x0000a000, "uld.b", "i[*1],d"},
	{0xf0031c00, 0x0000e000, "uld.h", "i[*1],d"},
	{0xf0036c00, 0x00009000, "st.b", "d,i[*1]"},
	{0xf0032c00, 0x0000d000, "st.h", "d,i[*1]"},
	{0xf0034c00, 0x0000b000, "ld.b", "i[*1],d"},
	{0xf0030c00, 0x0000f000, "ld.h", "i[*1],d"},
	{0xf0035400, 0x0000a800, "uld.b", "i[1*],d"},
	{0xf0031400, 0x0000e800, "uld.h", "i[1*],d"},
	{0xf0036400, 0x00009800, "st.b", "d,i[1*]"},
	{0xf0032400, 0x0000d800, "st.h", "d,i[1*]"},
	{0xf0034400, 0x0000b800, "ld.b", "i[1*],d"},
	{0xf0030400, 0x0000f800, "ld.h", "i[1*],d"},
	{0xc0020400, 0x300003fb, "and.f", "1,2,d"},
	{0xc0000400, 0x300203fb, "and", "1,2,d"},
	{0xf0035800, 0x007ca400, "uld.b", "[i],d"},
	{0xf0035800, 0x0000a400, "uld.b", "i[1],d"},
	{0xf0031800, 0x007ce400, "uld.h", "[i],d"},
	{0xf0031800, 0x0000e400, "uld.h", "i[1],d"},
	{0xf0036800, 0x007c9400, "st.b", "d,[i]"},
	{0xf0036800, 0x00009400, "st.b", "d,i[1]"},
	{0xf0032800, 0x007cd400, "st.h", "d,[i]"},
	{0xf0032800, 0x0000d400, "st.h", "d,i[1]"},
	{0xf0034800, 0x007cb400, "ld.b", "[i],d"},
	{0xf0034800, 0x0000b400, "ld.b", "i[1],d"},
	{0xf0030800, 0x007cf400, "ld.h", "[i],d"},
	{0xf0030800, 0x0000f400, "ld.h", "i[1],d"},
	{0xfe03c000, 0x00003807, "bgt", "1"},
	{0xf603c000, 0x08003807, "bne", "1"},
	{0xfa03c000, 0x04003807, "bpl", "1"},
	{0xf203c000, 0x0c003807, "bhi", "1"},
	{0xf203c000, 0x0c003800, "nop(SBR)", ""},
	{0xfc03c000, 0x02003807, "bge", "1"},
	{0xf403c000, 0x0a003807, "bcc", "1"},
	{0xf803c000, 0x06003807, "bvc", "1"},
	{0xf003c000, 0x0e003807, "bt", "1"},
	{0xf0030000, 0x0f808000, "nop(SPLS)", ""},
	{0x70030000, 0x80000000, "sha.f", "1,s,d"},
	{0xb0030000, 0x40000007, "st.h", "d,2[*1]"},
	{0x30030000, 0xc0000000, "subb.f", "1,J,d"},
	{0x50030000, 0xa0000000, "or.f", "1,J,d"},
	{0x90030000, 0x60000000, "st", "d,o[*1]"},
	{0x10030000, 0xe0000000, "addc.f", "1,J,d"},
	{0x60030000, 0x90000000, "xor.f", "1,J,d"},
	{0xa0030000, 0x40000007, "ld.h", "2[*1],d"},
	{0x20030000, 0xd0000000, "sub.f", "1,J,d"},
	{0x40030000, 0xb0000000, "and.f", "1,L,d"},
	{0x80030000, 0x70000000, "ld", "o[*1],d"},
	{0x00030000, 0xf0000000, "add.f", "1,J,d"},
	{0x40050000, 0xb07a0000, "mov", "L,d"},
	{0xf0010000, 0x00020000, "st", "d,[Y]"},
	{0x70010000, 0x80020000, "sha", "1,s,d"},
	{0xb0010000, 0x40020007, "st.h", "d,2[1*]"},
	{0x30010000, 0xc0020000, "subb", "1,J,d"},
	{0x50010000, 0xa07e0000, "mov", "J,d"},
	{0x50010000, 0xa0020000, "or", "1,J,d"},
	{0x90010000, 0x60020000, "st", "d,o[1*]"},
	{0x10010000, 0xe0020000, "addc", "1,J,d"},
	{0x60010000, 0x90020000, "xor", "1,J,d"},
	{0xa0010000, 0x40020007, "ld.h", "2[1*],d"},
	{0x20010000, 0xd0020000, "sub", "1,J,d"},
	{0x40010000, 0xb0020000, "and", "1,L,d"},
	{0x80010000, 0x70020000, "ld", "o[1*],d"},
	{0x00010000, 0xf07e0000, "mov", "J,d"},
	{0x00010000, 0xf0020000, "add", "1,J,d"},
	{0xf0020000, 0x0f810000, "nop(SLI)", ""},
	{0xf0020000, 0x00010000, "mov", "I,d"},
	{0x70020000, 0x80010000, "sh.f", "1,s,d"},
	{0xb0020000, 0x40010007, "st.h", "d,2[1]"},
	{0x30020000, 0xc0010000, "subb.f", "1,j,d"},
	{0x50020000, 0xa0010000, "or.f", "1,j,d"},
	{0x90020000, 0x607d0000, "st", "d,[o]"},
	{0x90020000, 0x60010000, "st", "d,o[1]"},
	{0x10020000, 0xe0010000, "addc.f", "1,j,d"},
	{0x60020000, 0x90010000, "xor.f", "1,j,d"},
	{0xa0020000, 0x40010007, "ld.h", "2[1],d"},
	{0x20020000, 0xd0010000, "sub.f", "1,j,d"},
	{0xc0020000, 0x300007fb, "add.f", "1,2,d"},
	{0x40020000, 0xb0010000, "and.f", "1,l,d"},
	{0x80020000, 0x707d0000, "ld", "[o],d"},
	{0x80020000, 0x70010000, "ld", "o[1],d"},
	{0x00020000, 0xf0010000, "add.f", "1,j,d"},
	{0x40040000, 0xb07b0000, "mov", "l,d"},
	{0xee000000, 0x10000003, "bgt", "B"},
	{0xe6000000, 0x18000003, "bne", "B"},
	{0xea000000, 0x14000003, "bpl", "B"},
	{0xe2000000, 0x1c000003, "bhi", "B"},
	{0xe2000000, 0x1c000000, "nop(BR)", ""},
	{0xec000000, 0x12000003, "bge", "B"},
	{0xe4000000, 0x1a000003, "bcc", "B"},
	{0xe8000000, 0x16000003, "bvc", "B"},
	{0xf0000000, 0x00030000, "ld", "[Y],d"},
	{0x70000000, 0x80030000, "sh", "1,s,d"},
	{0x30000000, 0xc0030000, "subb", "1,j,d"},
	{0xd0000000, 0x2f820000, "nop(RRR)", ""},
	{0xd0000000, 0x20000000, "put", "15(243),d"},
	{0x50000000, 0xa07f0000, "mov", "j,d"},
	{0x50000000, 0xa0030000, "or", "1,j,d"},
	{0x10000000, 0xe0030000, "addc", "1,j,d"},
	{0xe0000000, 0x1e000003, "bt", "B"},
	{0x60000000, 0x90030000, "xor", "1,j,d"},
	{0x20000000, 0xd0030000, "sub", "1,j,d"},
	{0xc0000000, 0x307e07fb, "mov", "1,d"},
	{0xc0000000, 0x300207fb, "add", "1,2,d"},
	{0xc0000000, 0x3f820000, "nop(RR)", ""},
	{0x40000000, 0xb0030000, "and", "1,l,d"},
	{0x00000000, 0xf07f0000, "mov", "j,d"},
	{0x00000000, 0xf0030000, "add", "1,j,d"},
	{0x00000000, 0x8f820000, "nop(RI)", ""},
}

@(private = "file", rodata)
register_names := [32]cstring {
	"r0", "r1", "pc", "ps", "sp", "fp", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
	"r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31",
}

@(private = "file", rodata)
operator_names := [8]cstring{"add", "addc", "sub", "subb", "and", "or", "xor", "sh"}

@(private = "file")
sign_extend :: proc "contextless" (value: u32, bits: uint) -> u32 {
	return u32(i32(value << (32 - bits)) >> (32 - bits))
}

@(private = "file")
write_address :: proc "contextless" (text: ^util.String_Buffer, address: u32) {
	util.rz_strbuf_appendf(text, "0x%08x", address)
}

@(private = "file")
write_immediate :: proc "contextless" (text: ^util.String_Buffer, value: u32) {
	util.rz_strbuf_appendf(text, "0x%x", value)
}

@(private = "file")
write_part :: proc "contextless" (text: ^util.String_Buffer, part: u8, word: u32) {
	constant := word & 0xffff
	base := word >> 18 & 0x1f
	switch part {
	case '1':
		util.rz_strbuf_append(text, register_names[base])
	case '2':
		util.rz_strbuf_append(text, register_names[word >> 11 & 0x1f])
	case '3':
		util.rz_strbuf_append(text, register_names[word >> 3 & 0x1f])
	case 'd':
		util.rz_strbuf_append(text, register_names[word >> 23 & 0x1f])
	case '4':
		util.rz_strbuf_append(text, operator_names[word & 7])
	case '5', '6':
		util.rz_strbuf_append(text, operator_names[word >> 8 & 7])
		if part == '5' && word & 0x00020000 != 0 {
			util.rz_strbuf_append(text, ".f")
		}
	case 'J':
		write_immediate(text, constant << 16)
	case 'j':
		write_immediate(text, constant)
	case 'L':
		write_immediate(text, constant << 16 | 0xffff)
	case 'l':
		write_immediate(text, constant | 0xffff0000)
	case 's':
		write_immediate(text, sign_extend(constant, 16))
	case 'o', 'i':
		// Relative to r0, which is always 0, it is an address.
		offset := sign_extend(constant, 16) if part == 'o' else sign_extend(word & 0x3ff, 10)
		if base == 0 {
			write_address(text, offset)
		} else {
			write_immediate(text, offset)
		}
	case 'I', 'Y':
		write_address(text, constant | word & 0x7c0000 >> 2)
	case 'B':
		write_address(text, word & 0x1fffffc)
	case 'b':
		write_address(text, sign_extend(word & 0x1fffffc, 25))
	case 'P':
		util.rz_strbuf_append(text, "%pc")
	case 'p':
		util.rz_strbuf_append(text, "%ps")
	case:
		part := part
		util.rz_strbuf_append_n(text, &part, 1)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^arch.Asm, op: ^arch.Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < INSTRUCTION_SIZE {
		return -1
	}
	op.size = INSTRUCTION_SIZE
	word := endian.unchecked_get_u32be(data[:INSTRUCTION_SIZE])
	text := &op.buf_asm
	for &instruction in instructions {
		if word & instruction.set != instruction.set || word & instruction.clear != 0 {
			continue
		}
		util.rz_strbuf_append(text, instruction.name)
		for i in 0 ..< len(instruction.operands) {
			util.rz_strbuf_append(text, " ")
			write_part(text, instruction.operands[i], word)
		}
		return op.size
	}
	util.rz_strbuf_appendf(text, "%#8x", word)
	return op.size
}

@(export)
rz_asm_plugin_lanai_gnu: arch.Asm_Plugin = {
	name        = "lanai",
	arch        = "lanai",
	license     = "GPL3",
	bits        = 32,
	endian      = arch.SYSTEM_ENDIAN_BIG,
	desc        = "Google LANAI disassembler",
	disassemble = disassemble,
}
