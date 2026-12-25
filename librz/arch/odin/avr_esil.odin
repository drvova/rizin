// SPDX-FileCopyrightText: 2011-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2011-2019 Roc Valles <vallesroc@gmail.com>
// SPDX-FileCopyrightText: 2011-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2011-2019 killabyte <killabytenow@gmail.com>
// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the 8-bit AVR, and the operations which it needs.
//
// references:
// - http://www.atmel.com/images/atmel-0856-avr-instruction-set-manual.pdf
// - https://en.wikipedia.org/wiki/Atmel_AVR_instruction_set
package rz_arch

import "core:c"
import crypto "rz:crypto/odin"
import util "rz:util/odin"

// Mirrors RZ_BUILD_DEBUG: other builds have no debug messages.
@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// Mirrors RZ_ANALYSIS_ESIL_OP_TYPE_CUSTOM.
@(private = "file")
CUSTOM_OPERATION :: 0x40

// The index registers, and the names of their extensions behind "ramp". RAMPD extends
// a direct address.
@(rodata, private = "file")
POINTERS := [Avr_Pointer]cstring {
	.None = "d",
	.X    = "x",
	.Y    = "y",
	.Z    = "z",
}

@(rodata, private = "file")
SPECIAL_REGISTERS := #partial #sparse [Io_Port]cstring {
	.Spmcsr = "spmcsr",
	.Spl    = "spl",
	.Sph    = "sph",
	.Sreg   = "sreg",
}

@(private = "file")
Io_Port :: enum u8 {
	Spmcsr = 0x37,
	Spl    = 0x3d,
	Sph    = 0x3e,
	Sreg   = 0x3f,
}

@(private = "file")
Emitter :: struct {
	out:         ^util.String_Buffer,
	instruction: ^Avr_Instruction,
	cpu:         cstring,
	// Of the jump, if it is taken
	target:      i64,
}

// A register or an immediate. The text is the prefix and the number.
@(private = "file")
Operand :: struct {
	prefix: cstring,
	number: c.uint,
}

@(private = "file")
register_operand :: proc "contextless" (register: u8) -> Operand {
	return {"r", c.uint(register)}
}

@(private = "file")
immediate_operand :: proc "contextless" (immediate: u8) -> Operand {
	return {"", c.uint(immediate)}
}

// Rd += source or Rd += source + C, with all the flags.
//
// The carries out of bit 3 and bit 6 are calculated from the operands: the flag
// operations of ESIL compare the result with the old value, which are the same when
// the source and the carry add up to a multiple of the size.
@(private = "file")
append_addition :: proc "contextless" (emitter: ^Emitter, source: u8, with_carry: bool) {
	d := c.uint(emitter.instruction.destination)
	r := c.uint(source)
	carry: cstring = "cf,+," if with_carry else ""
	util.rz_strbuf_appendf(emitter.out, "4,15,r%u,&,15,r%u,&,+,%s>>,hf,:=,", r, d, carry)
	util.rz_strbuf_appendf(emitter.out, "7,127,r%u,&,127,r%u,&,+,%s>>,vf,:=,", r, d, carry)
	util.rz_strbuf_appendf(emitter.out, "8,r%u,r%u,+,%sDUP,r%u,=,>>,cf,:=,", r, d, carry, d)
	// V = carry from bit 6 ^ carry from bit 7
	util.rz_strbuf_appendf(emitter.out, "cf,vf,^,vf,:=,r%u,!,zf,:=,0x80,r%u,&,!,!,nf,:=,vf,nf,^,sf,:=,", d, d)
}

// Rd - source or Rd - source - C, with all the flags. The result is stored in Rd
// unless it is a comparison.
@(private = "file")
append_subtraction :: proc "contextless" (emitter: ^Emitter, source: Operand, with_carry, stores: bool) {
	out := emitter.out
	d := c.uint(emitter.instruction.destination)
	s, n := source.prefix, source.number
	carry: cstring = "cf,+," if with_carry else ""
	util.rz_strbuf_appendf(out, "1,4,15,%s%u,&,%s15,r%u,&,-,>>,&,hf,:=,", s, n, carry, d)
	util.rz_strbuf_appendf(out, "1,7,127,%s%u,&,%s127,r%u,&,-,>>,&,vf,:=,", s, n, carry, d)
	util.rz_strbuf_appendf(out, "0x80,%s%u,%sr%u,-,&,!,!,nf,:=,", s, n, carry, d)
	util.rz_strbuf_appendf(out, "0xff,%s%u,%sr%u,-,&,!,", s, n, carry, d)
	util.rz_strbuf_append(out, "zf,&,zf,:=," if with_carry else "zf,:=,")
	util.rz_strbuf_appendf(out, "1,8,%s%u,%sr%u,-,", s, n, carry, d)
	if stores {
		util.rz_strbuf_appendf(out, "DUP,r%u,=,", d)
	}
	// V = borrow of bit 7 ^ borrow of bit 8
	util.rz_strbuf_append(out, ">>,&,cf,:=,cf,vf,^,vf,:=,vf,nf,^,sf,:=,")
}

@(private = "file")
append_logic :: proc "contextless" (emitter: ^Emitter, source: Operand, operation: cstring) {
	d := c.uint(emitter.instruction.destination)
	util.rz_strbuf_appendf(
		emitter.out,
		"%s%u,r%u,%s=,$z,zf,:=,r%u,0x80,&,!,!,nf,:=,0,vf,:=,nf,sf,:=,",
		source.prefix,
		source.number,
		d,
		operation,
		d,
	)
}

@(private = "file")
append_exclusive_or :: proc "contextless" (emitter: ^Emitter, source: u8) {
	d := c.uint(emitter.instruction.destination)
	util.rz_strbuf_appendf(
		emitter.out,
		"r%u,r%u,^=,$z,zf,:=,0,vf,:=,r%u,0x80,&,!,!,nf,:=,nf,sf,:=",
		c.uint(source),
		d,
		d,
	)
}

@(private = "file")
append_pair_addition :: proc "contextless" (emitter: ^Emitter, is_subtraction: bool) {
	low := c.uint(emitter.instruction.destination)
	high := low + 1
	util.rz_strbuf_appendf(
		emitter.out,
		// The previous highest bit stays on the stack.
		"7,r%u,>>,8,%u,8,r%u,<<,r%u,|,%s,DUP,r%u,=,>>,r%u,=,",
		high,
		c.uint(emitter.instruction.immediate),
		high,
		low,
		cstring("-") if is_subtraction else cstring("+"),
		low,
		high,
	)
	if is_subtraction {
		util.rz_strbuf_appendf(
			emitter.out,
			"8,r%u,<<,r%u,|,!,zf,:=,DUP,!,7,r%u,>>,&,cf,:=,r%u,0x80,&,!,!,nf,:=,7,r%u,>>,!,&,vf,:=,vf,nf,^,sf,:=",
			high,
			low,
			high,
			high,
			high,
		)
	} else {
		util.rz_strbuf_appendf(
			emitter.out,
			"DUP,!,7,r%u,>>,&,vf,:=,r%u,0x80,&,!,!,nf,:=,8,r%u,<<,r%u,|,!,zf,:=,7,r%u,>>,!,&,cf,:=,vf,nf,^,sf,:=",
			high,
			high,
			high,
			low,
			high,
		)
	}
}

// Reads a byte, or writes the one on the stack.
@(private = "file")
append_access :: proc "contextless" (
	emitter: ^Emitter,
	memory: cstring,
	is_store: bool,
	uses_extension := false,
) {
	out, instruction := emitter.out, emitter.instruction
	pointer := POINTERS[instruction.pointer]
	if instruction.pointer == .None {
		util.rz_strbuf_appendf(out, "%u,", c.uint(instruction.address))
	} else {
		if instruction.update == .Decrement {
			util.rz_strbuf_appendf(out, "1,%s,-,%s,=,", pointer, pointer)
		}
		util.rz_strbuf_appendf(out, "%s,", pointer)
		if instruction.offset != 0 {
			util.rz_strbuf_appendf(out, "%u,+,", c.uint(instruction.offset))
		}
	}
	if uses_extension {
		util.rz_strbuf_appendf(out, "16,ramp%s,<<,+,", pointer)
	}
	util.rz_strbuf_appendf(out, "_%s,+,%s[1],", memory, cstring("=") if is_store else cstring(""))
	if instruction.update == .Increment {
		util.rz_strbuf_appendf(out, "1,%s,+,%s,=,", pointer, pointer)
	}
}

// Exchanges the memory at RAMPZ:Z and the register, where operation combines the
// value of the memory with the register first.
@(private = "file")
append_exchange :: proc "contextless" (emitter: ^Emitter, operation: cstring) {
	d := c.uint(emitter.instruction.destination)
	append_access(emitter, "ram", false, true)
	util.rz_strbuf_appendf(emitter.out, "DUP,r%u,%s,", d, operation)
	append_access(emitter, "ram", true, true)
	util.rz_strbuf_appendf(emitter.out, "r%u,=,", d)
}

@(private = "file")
append_push :: proc "contextless" (out: ^util.String_Buffer, size: c.int) {
	util.rz_strbuf_append(out, "sp,_ram,+,")
	if size > 1 {
		util.rz_strbuf_appendf(out, "-%d,+,", size - 1)
	}
	util.rz_strbuf_appendf(out, "=[%d],-%d,sp,+=,", size, size)
}

// Pushes the return address, which is counted in words on the stack.
@(private = "file")
append_push_pc :: proc "contextless" (emitter: ^Emitter) {
	// ESIL is already pointing to the next instruction.
	util.rz_strbuf_append(emitter.out, "1,pc,>>,")
	append_push(emitter.out, avr_model(emitter.cpu).return_size)
}

@(private = "file")
append_return :: proc "contextless" (emitter: ^Emitter) {
	size := avr_model(emitter.cpu).return_size
	util.rz_strbuf_appendf(emitter.out, "1,1,sp,+,_ram,+,[%d],%d,sp,+=,<<,pc,=,", size, size)
}

@(private = "file")
append_jump :: proc "contextless" (emitter: ^Emitter) {
	util.rz_strbuf_appendf(emitter.out, "%lld,pc,=,", c.longlong(emitter.target))
}

// The condition is on the stack.
@(private = "file")
append_branch :: proc "contextless" (emitter: ^Emitter, is_taken_if_set: bool) {
	util.rz_strbuf_append(emitter.out, "!,!,?{," if is_taken_if_set else "!,?{,")
	append_jump(emitter)
	util.rz_strbuf_append(emitter.out, "},")
}

@(private = "file")
append_port :: proc "contextless" (emitter: ^Emitter, is_write: bool) {
	port := emitter.instruction.port
	switch Io_Port(port) {
	case .Spmcsr, .Spl, .Sph, .Sreg:
		util.rz_strbuf_append(emitter.out, SPECIAL_REGISTERS[Io_Port(port)])
		util.rz_strbuf_append(emitter.out, ",=," if is_write else ",")
	case:
		util.rz_strbuf_appendf(
			emitter.out,
			"_io,%u,+,%s[1],",
			c.uint(avr_io_address(emitter.cpu, u16(port))),
			cstring("=") if is_write else cstring(""),
		)
	}
}

// The stack holds the number of bits of a byte.
@(private = "file")
append_factor :: proc "contextless" (out: ^util.String_Buffer, register: u8, is_signed: bool) {
	util.rz_strbuf_appendf(out, "r%u,", c.uint(register))
	if is_signed {
		util.rz_strbuf_append(out, "DUP,0x80,&,?{,0xff00,|,},")
	}
}

@(private = "file")
append_product :: proc "contextless" (emitter: ^Emitter, signed_destination, signed_source: bool) {
	out, instruction := emitter.out, emitter.instruction
	util.rz_strbuf_append(out, "8,")
	if instruction.opcode == .Mul {
		append_factor(out, instruction.source, false)
		append_factor(out, instruction.destination, false)
	} else {
		append_factor(out, instruction.destination, signed_destination)
		append_factor(out, instruction.source, signed_source)
	}
	util.rz_strbuf_append(
		out,
		"*,DUP,r0,=,>>,r1,=,8,r1,<<,r0,|,DUP,0x8000,&,!,!,cf,:=,!,zf,:=",
	)
}

// C is the highest bit before the shift.
@(private = "file")
append_fractional_product :: proc "contextless" (emitter: ^Emitter, signed_destination, signed_source: bool) {
	out, instruction := emitter.out, emitter.instruction
	util.rz_strbuf_append(out, "8,1,")
	append_factor(out, instruction.destination, signed_destination)
	append_factor(out, instruction.source, signed_source)
	util.rz_strbuf_append(
		out,
		"*,DUP,0x8000,&,!,!,cf,:=,<<,DUP,r0,=,>>,r1,=,8,r1,<<,r0,|,!,zf,:=",
	)
}

// The page operation is chosen by the value which SPMCSR has now.
@(private = "file")
append_store_program :: proc "contextless" (emitter: ^Emitter, esil: ^Esil) {
	control: u64
	if esil != nil {
		rz_analysis_esil_reg_read(esil, "spmcsr", &control, nil)
	}
	util.rz_strbuf_append(emitter.out, "0x7c,spmcsr,&=,")
	switch control & 0x7f {
	case 0x03:
		util.rz_strbuf_append(emitter.out, "16,rampz,<<,z,+,SPM_PAGE_ERASE,")
	case 0x01:
		util.rz_strbuf_append(emitter.out, "r1,r0,z,SPM_PAGE_FILL,")
	case 0x05:
		util.rz_strbuf_append(emitter.out, "16,rampz,<<,z,+,SPM_PAGE_WRITE,")
	case:
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"SPM: I dont know what to do with SPMCSR %02llx.\n",
				c.ulonglong(control),
			)
		}
	}
}

@(private = "file")
append_instruction :: proc "contextless" (emitter: ^Emitter, analysis: ^Analysis) {
	out, instruction := emitter.out, emitter.instruction
	d := c.uint(instruction.destination)
	r := c.uint(instruction.source)
	bit := c.uint(instruction.bit)
	immediate := c.uint(instruction.immediate)

	#partial switch instruction.format {
	case .Flag:
		format: cstring = "%u,1,<<,sreg,|=," if instruction.is_set else "0xff,%u,1,<<,^,sreg,&=,"
		util.rz_strbuf_appendf(out, format, c.uint(instruction.flag))
		return
	case .Branch:
		util.rz_strbuf_appendf(out, "%u,1,<<,sreg,&,", c.uint(instruction.flag))
		append_branch(emitter, instruction.is_set)
		return
	}

	#partial switch instruction.opcode {
	case .Adc, .Rol, .Add, .Lsl:
		append_addition(emitter, instruction.source, instruction.opcode == .Adc || instruction.opcode == .Rol)
	case .Adiw, .Sbiw:
		append_pair_addition(emitter, instruction.opcode == .Sbiw)
	case .Sub, .Sbc:
		append_subtraction(emitter, register_operand(instruction.source), instruction.opcode == .Sbc, true)
	case .Subi, .Sbci:
		append_subtraction(emitter, immediate_operand(instruction.immediate), instruction.opcode == .Sbci, true)
	case .Cp, .Cpc:
		append_subtraction(emitter, register_operand(instruction.source), instruction.opcode == .Cpc, false)
	case .Cpi:
		append_subtraction(emitter, immediate_operand(instruction.immediate), false, false)
	case .And, .Tst:
		append_logic(emitter, register_operand(instruction.source), "&")
	case .Andi:
		append_logic(emitter, immediate_operand(instruction.immediate), "&")
	case .Or:
		append_logic(emitter, register_operand(instruction.source), "|")
	case .Ori:
		append_logic(emitter, immediate_operand(instruction.immediate), "|")
	case .Eor, .Clr:
		append_exclusive_or(emitter, instruction.source)
	case .Asr:
		util.rz_strbuf_appendf(
			out,
			"r%u,0x1,&,cf,:=,0x1,r%u,>>,r%u,0x80,&,|,r%u,=,$z,zf,:=,r%u,0x80,&,!,!,nf,:=,nf,cf,^,vf,:=,nf,vf,^,sf,:=,",
			d,
			d,
			d,
			d,
			d,
		)
	case .Lsr:
		util.rz_strbuf_appendf(
			out,
			"r%u,0x1,&,cf,:=,1,r%u,>>=,$z,zf,:=,0,nf,:=,cf,vf,:=,cf,sf,:=,",
			d,
			d,
		)
	case .Ror:
		util.rz_strbuf_appendf(
			out,
			"cf,nf,:=,r%u,0x1,&,1,r%u,>>,7,cf,<<,|,r%u,=,cf,:=,$z,zf,:=,nf,cf,^,vf,:=,vf,nf,^,sf,:=",
			d,
			d,
			d,
		)
	case .Com:
		util.rz_strbuf_appendf(
			out,
			"r%u,0xff,-,r%u,=,$z,zf,:=,1,cf,:=,0,vf,:=,r%u,0x80,&,!,!,nf,:=,vf,nf,^,sf,:=",
			d,
			d,
			d,
		)
	case .Neg:
		util.rz_strbuf_appendf(
			out,
			"r%u,0x00,-,0xff,&,DUP,r%u,|,0x08,&,!,!,hf,=,DUP,0x80,-,!,vf,=,DUP,0x80,&,!,!,nf,=,DUP,!,zf,=,DUP,!,!,cf,=,vf,nf,^,sf,=,r%u,=,",
			d,
			d,
			d,
		)
	case .Inc, .Dec:
		format: cstring =
			"1,r%u,+=,7,$o,vf,:=,r%u,0x80,&,!,!,nf,:=,$z,zf,:=,vf,nf,^,sf,:=," if instruction.opcode == .Inc else "0x1,r%u,-=,7,$o,vf,:=,r%u,0x80,&,!,!,nf,:=,$z,zf,:=,vf,nf,^,sf,:=,"
		util.rz_strbuf_appendf(out, format, d, d)
	case .Swap:
		util.rz_strbuf_appendf(out, "4,r%u,>>,0x0f,&,4,r%u,<<,0xf0,&,|,r%u,=,", d, d, d)
	case .Mul, .Muls, .Mulsu:
		append_product(emitter, true, instruction.opcode == .Muls)
	case .Fmul:
		append_fractional_product(emitter, false, false)
	case .Fmuls:
		append_fractional_product(emitter, true, true)
	case .Fmulsu:
		append_fractional_product(emitter, true, false)
	case .Mov:
		util.rz_strbuf_appendf(out, "r%u,r%u,=,", r, d)
	case .Movw:
		util.rz_strbuf_appendf(out, "r%u,r%u,=,r%u,r%u,=,", r, d, r + 1, d + 1)
	case .Ldi, .Ser:
		value := immediate if instruction.opcode == .Ldi else 0xff
		util.rz_strbuf_appendf(out, "0x%x,r%u,=,", value, d)
	case .Bld:
		util.rz_strbuf_appendf(out, "r%u,%u,1,<<,0xff,^,&,%u,tf,<<,|,r%u,=,", d, bit, bit, d)
	case .Bst:
		util.rz_strbuf_appendf(out, "r%u,%u,1,<<,&,!,!,tf,=,", d, bit)
	case .Ld, .Ldd, .Lds:
		append_access(emitter, "ram", false, instruction.opcode == .Lds)
		util.rz_strbuf_appendf(out, "r%u,=,", d)
	case .St, .Std, .Sts:
		util.rz_strbuf_appendf(out, "r%u,", d)
		append_access(emitter, "ram", true, instruction.opcode == .Sts)
	case .Lac:
		append_exchange(emitter, "0xff,^,&")
	case .Las:
		append_exchange(emitter, "|")
	case .Lat:
		append_exchange(emitter, "^")
	case .Lpm:
		util.rz_strbuf_append(out, "z,_prog,+,[1],")
		if instruction.update == .Increment {
			util.rz_strbuf_append(out, "1,z,+,z,=,")
		}
		util.rz_strbuf_appendf(out, "r%u,=,", d)
	case .Elpm:
		util.rz_strbuf_appendf(out, "16,rampz,<<,z,+,_prog,+,[1],r%u,=,", d)
		if instruction.update == .Increment {
			util.rz_strbuf_append(out, "16,1,z,+,DUP,z,=,>>,1,&,rampz,+=,")
		}
	case .Push:
		util.rz_strbuf_appendf(out, "r%u,", d)
		append_push(out, 1)
	case .Pop:
		util.rz_strbuf_appendf(out, "1,sp,+=,sp,_ram,+,[1],r%u,=,", d)
	case .In:
		append_port(emitter, false)
		util.rz_strbuf_appendf(out, "r%u,=,", d)
	case .Out:
		util.rz_strbuf_appendf(out, "r%u,", d)
		append_port(emitter, true)
	case .Cbi:
		util.rz_strbuf_appendf(out, "0xff,%u,1,<<,^,", bit)
		append_port(emitter, false)
		util.rz_strbuf_append(out, "&,")
		append_port(emitter, true)
	case .Sbi:
		util.rz_strbuf_appendf(out, "%u,1,<<,", bit)
		append_port(emitter, false)
		util.rz_strbuf_append(out, "|,")
		append_port(emitter, true)
	case .Sbic, .Sbis:
		util.rz_strbuf_appendf(out, "%u,1,<<,", bit)
		append_port(emitter, false)
		util.rz_strbuf_append(out, "&,")
		append_branch(emitter, instruction.opcode == .Sbis)
	case .Sbrc, .Sbrs:
		util.rz_strbuf_appendf(out, "%u,1,<<,r%u,&,", bit, d)
		append_branch(emitter, instruction.opcode == .Sbrs)
	case .Cpse:
		util.rz_strbuf_appendf(out, "r%u,r%u,^,", r, d)
		append_branch(emitter, false)
	case .Jmp, .Rjmp:
		append_jump(emitter)
	case .Call, .Rcall:
		append_push_pc(emitter)
		append_jump(emitter)
	case .Ijmp:
		util.rz_strbuf_append(out, "1,z,<<,pc,=,")
	case .Icall:
		append_push_pc(emitter)
		util.rz_strbuf_append(out, "1,z,<<,pc,=,")
	case .Eijmp:
		util.rz_strbuf_append(out, "1,z,16,eind,<<,+,<<,pc,=,")
	case .Eicall:
		append_push_pc(emitter)
		util.rz_strbuf_append(out, "1,z,16,eind,<<,+,<<,pc,=,")
	case .Ret:
		append_return(emitter)
	case .Reti:
		append_return(emitter)
		util.rz_strbuf_append(out, "1,if,=,")
	case .Des:
		util.rz_strbuf_appendf(out, "%u,des", immediate)
	case .Break, .Sleep:
		util.rz_strbuf_append(out, "BREAK")
	case .Nop:
		util.rz_strbuf_append(out, ",,")
	case .Spm:
		append_store_program(emitter, rz_analysis_get_esil(analysis))
	}
}

// The properties of op are set already. Replaces the ESIL of op.
avr_append_esil :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^Avr_Instruction, next_pc: u64) {
	if instruction.opcode == .Wdr || instruction.opcode == .Xch || instruction.format == .Store_Program {
		// There is no ESIL for them.
		util.rz_strbuf_set(&op.esil, "1,$")
		return
	}
	util.rz_strbuf_set(&op.esil, "")
	// ESIL pre-advances the PC before evaluating the instruction.
	if next_pc != op.addr + u64(op.size) && (op.fail == next_pc || !rz_analysis_op_nonlinear(c.int(op.type))) {
		util.rz_strbuf_appendf(&op.esil, "%llu,pc,=,", c.ulonglong(next_pc))
	}
	emitter := Emitter{&op.esil, instruction, rz_analysis_get_cpu(analysis), i64(op.jump)}
	append_instruction(&emitter, analysis)

	length := util.rz_strbuf_length(&op.esil)
	if length > 1 && util.rz_strbuf_get(&op.esil)[length - 1] == ',' {
		util.rz_strbuf_slice(&op.esil, 0, length - 1)
	}
}

@(private = "file")
pop_number :: proc "contextless" (esil: ^Esil) -> (number: u64, ok: bool) {
	text := rz_analysis_esil_pop(esil)
	defer util.free(rawptr(text))
	ok = text != nil && rz_analysis_esil_get_parm(esil, text, &number) != 0
	return
}

@(private = "file")
read_register :: proc "contextless" (esil: ^Esil, name: cstring) -> u64 {
	value: u64
	rz_analysis_esil_reg_read(esil, name, &value, nil)
	return value
}

@(rodata, private = "file")
DES_REGISTERS := [16]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
}

// ESIL operation des, one round of DES
//
// Atmel's "AVR Instruction Set Manual" unfortunately is very ambiguous
// regarding the details of this instruction and leaves the most interesting
// questions open, especially what intermediate results are stored and how.
// The below implementation has been developed based on observing the exact
// results in the Simulator in Atmel/Microchip Studio emulating ATxmega128A1.
// Things may seem very strange (especially hi/lo swapping), but it is all
// intended to get the right behavior!
@(private = "file")
run_des_round :: proc "c" (esil: ^Esil) -> c.bool {
	if esil == nil {
		return false
	}
	number, ok := pop_number(esil)
	round := c.int(number)
	if !ok || round < 0 || round > 15 {
		return false
	}
	is_decryption := read_register(esil, "hf") != 0
	if is_decryption {
		round = 15 - round
	}

	// The block and the key
	state: [4]u32le
	bytes := transmute([16]u8)state
	for &byte, index in bytes {
		byte = u8(read_register(esil, DES_REGISTERS[index]))
	}
	state = transmute([4]u32le)bytes
	block_high, block_low := u32(state[0]), u32(state[1])
	key_high, key_low := u32(state[2]), u32(state[3])

	crypto.rz_des_permute_key(&key_low, &key_high)
	if !is_decryption {
		crypto.rz_des_shift_key(round, false, &key_low, &key_high)
	}
	round_key_low, round_key_high: u32
	crypto.rz_des_pc2(&round_key_low, &round_key_high, key_low, key_high)
	if is_decryption {
		crypto.rz_des_shift_key(round, true, &key_low, &key_high)
	}
	crypto.rz_des_permute_block0(&block_low, &block_high)
	crypto.rz_des_round(&block_low, &block_high, &round_key_low, &round_key_high)
	if number < 15 {
		crypto.rz_des_permute_block1(&block_low, &block_high)
	} else {
		crypto.rz_des_permute_block1(&block_high, &block_low)
		block_low, block_high = block_high, block_low
	}
	// The next round permutes the key again. The permutation loses the parity bits.
	crypto.rz_des_permute_key_inv(&key_low, &key_high)
	PARITY_BITS :: 0x01010101
	key_low |= u32(state[2]) & PARITY_BITS
	key_high |= u32(state[3]) & PARITY_BITS

	state = {u32le(block_high), u32le(block_low), u32le(key_low), u32le(key_high)}
	bytes = transmute([16]u8)state
	for byte, index in bytes {
		rz_analysis_esil_reg_write(esil, DES_REGISTERS[index], u64(byte))
	}
	return true
}

@(private = "file")
MAX_PAGE_SIZE :: 0x100

@(private = "file")
Page :: struct {
	// Of the page in the flash
	address:     u64,
	size:        u64,
	// The offset which was asked for
	offset:      u64,
	// Of the buffer where the program prepares a page
	temporary:   u64,
}

// Pops a byte address and finds its flash page.
@(private = "file")
pop_page :: proc "contextless" (esil: ^Esil) -> (page: Page, ok: bool) {
	if esil == nil || esil.panalysis == nil {
		return
	}
	address := pop_number(esil) or_return
	model := avr_model(rz_analysis_get_cpu((^Analysis)(esil.panalysis)))
	page.size = 2 << model.page_bits
	page.offset = address & (page.size - 1)
	page.address = read_register(esil, "_prog") + (address & ((u64(1) << model.flash_bits) - 1) - page.offset)
	page.temporary = read_register(esil, "_page")
	return page, true
}

// ESIL operation SPM_PAGE_ERASE
@(private = "file")
erase_page :: proc "c" (esil: ^Esil) -> c.bool {
	page, ok := pop_page(esil)
	if !ok {
		return false
	}
	erased: u8 = 0xff
	for index in 0 ..< page.size {
		rz_analysis_esil_mem_write(esil, page.address + index, &erased, 1)
	}
	return true
}

// ESIL operation SPM_PAGE_FILL, which writes a word to the temporary page
@(private = "file")
fill_page :: proc "c" (esil: ^Esil) -> c.bool {
	page, ok := pop_page(esil)
	if !ok {
		return false
	}
	low, has_low := pop_number(esil)
	if !has_low {
		return false
	}
	high, has_high := pop_number(esil)
	if !has_high {
		return false
	}
	word := [2]u8{u8(low), u8(high)}
	rz_analysis_esil_mem_write(esil, page.temporary + (page.offset &~ 1), raw_data(&word), len(word))
	return true
}

// ESIL operation SPM_PAGE_WRITE, which copies the temporary page to the flash
@(private = "file")
write_page :: proc "c" (esil: ^Esil) -> c.bool {
	page, ok := pop_page(esil)
	if !ok {
		return false
	}
	data: [MAX_PAGE_SIZE]u8
	rz_analysis_esil_mem_read(esil, page.temporary, raw_data(&data), c.int(page.size))
	rz_analysis_esil_mem_write(esil, page.address, raw_data(&data), c.int(page.size))
	return true
}

// Keeps the program counter inside of the flash.
@(private = "file")
hook_register_write :: proc "c" (esil: ^Esil, name: cstring, value: ^u64) -> c.int {
	if esil == nil || esil.panalysis == nil || !util.rz_str_startswith(name, "pc") {
		return 0
	}
	mask := avr_pc_mask(rz_analysis_get_cpu((^Analysis)(esil.panalysis)))
	switch name {
	case "pc":
		value^ &= mask
	case "pcl":
		value^ &= mask & 0xffff
	case "pch":
		value^ &= mask >> 16 & 0xffff
	}
	return 0
}

avr_init_esil :: proc "c" (data: rawptr) -> c.bool {
	esil := (^Esil)(data)
	if esil == nil {
		return false
	}
	rz_analysis_esil_set_op(esil, "des", run_des_round, 0, 0, CUSTOM_OPERATION)
	rz_analysis_esil_set_op(esil, "SPM_PAGE_ERASE", erase_page, 0, 0, CUSTOM_OPERATION)
	rz_analysis_esil_set_op(esil, "SPM_PAGE_FILL", fill_page, 0, 0, CUSTOM_OPERATION)
	rz_analysis_esil_set_op(esil, "SPM_PAGE_WRITE", write_page, 0, 0, CUSTOM_OPERATION)
	esil.cb.hook_reg_write = hook_register_write
	return true
}
