// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2013-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the CPU of the Game Boy.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// What the emulation keeps about the cartridge, from its header
@(private = "file")
Cartridge :: struct {
	// The memory bank controller
	controller: u8,
	rom_size:   u8,
	ram_size:   u8,
}

// Mirror RZ_ANALYSIS_ESIL_OP_TYPE_*.
@(private = "file")
OP_MATH :: 0x20
@(private = "file")
OP_CUSTOM :: 0x40

@(private = "file")
CARTRIDGE_HEADER :: 0x147

@(private = "file")
Z :: "$z,Z,:=,"
@(private = "file")
LOGIC_END :: Z + "0,N,:=,0,H,:=,0,C,:="
@(private = "file")
ADD_FLAGS :: "3,$c,H,:=,7,$c,C,:=,0,N,:="
@(private = "file")
SUB_FLAGS :: "4,$b,H,:=,8,$b,C,:=,1,N,:="
@(private = "file")
ROTATE_END :: ",0,H,:=,0,N,:="

// A # is the value of the operand and an @ stores it. H holds the new carry of
// rl and rr as long as the old one is needed.
//
// adc and sbc add or subtract the operand and then the carry: each step can set
// the flags.
@(rodata, private = "file")
TEMPLATES := #partial [Gb_Operation]cstring {
	.Stop = "TODO,stop",
	.Di   = "0,ime,=",
	.Ei   = "1,ime,=",
	.Inc  = "1,#,+,@,3,$c,H,:=," + Z + "0,N,:=",
	.Dec  = "1,#,-,@,4,$b,H,:=," + Z + "1,N,:=",
	.Add  = "#,a,+=," + Z + ADD_FLAGS,
	.Adc  = "#,a,+=,C,NUM,7,$c,C,:=,3,$c,H,:=,a,+=,7,$c,C,|,C,:=,3,$c,H,|,H,:=,a,a,=," + Z + "0,N,:=",
	.Sub  = "#,a,-=," + Z + SUB_FLAGS,
	.Sbc  = "#,a,-=,C,NUM,8,$b,C,:=,4,$b,H,:=,a,-=,8,$b,C,|,C,:=,4,$b,H,|,H,:=,a,a,=," + Z + "1,N,:=",
	.And  = "#,a,&=," + Z + "0,N,:=,1,H,:=,0,C,:=",
	.Xor  = "#,a,^=," + LOGIC_END,
	.Or   = "#,a,|=," + LOGIC_END,
	.Cp   = "#,a,==," + Z + SUB_FLAGS,
	.Add_HL = "#,hl,+=,11,$c,H,:=,15,$c,C,:=,0,N,:=",
	.Rlca = "1,a,<<=,7,$c,C,:=,C,a,|=,0,Z,:=" + ROTATE_END,
	.Rrca = "1,a,&,C,:=,1,a,>>,7,C,<<,|,a,=,0,Z,:=" + ROTATE_END,
	.Rla  = "7,a,>>,H,:=,1,a,<<,C,|,a,=,0,Z,:=,H,C,:=" + ROTATE_END,
	.Rra  = "1,a,&,H,:=,1,a,>>,7,C,<<,|,a,=,0,Z,:=,H,C,:=" + ROTATE_END,
	.Daa  = "a,daa,a,=," + Z + "0,H,:=",
	.Cpl  = "0xff,a,^=,1,N,:=,1,H,:=",
	.Scf  = "1,C,:=,0,N,:=,0,H,:=",
	.Ccf  = "C,!=,0,N,:=,0,H,:=",
	.Rlc  = "7,#,>>,1,&,C,:=,1,#,<<,C,|,@,$z,Z,:=" + ROTATE_END,
	.Rrc  = "1,#,&,C,:=,1,#,>>,7,C,<<,|,@,$z,Z,:=" + ROTATE_END,
	.Rl   = "7,#,>>,H,:=,1,#,<<,C,|,@,$z,Z,:=,H,C,:=" + ROTATE_END,
	.Rr   = "1,#,&,H,:=,1,#,>>,7,C,<<,|,@,$z,Z,:=,H,C,:=" + ROTATE_END,
	.Sla  = "1,#,<<,@,7,$c,C,:=,#,@,$z,Z,:=" + ROTATE_END,
	.Sra  = "1,#,&,C,:=,0x80,#,&,1,#,>>,|,@," + Z + "0,N,:=,0,H,:=",
	.Swap = "4,#,>>,4,#,<<,|,@," + LOGIC_END,
	.Srl  = "1,#,&,C,:=,1,#,>>,@," + Z + "0,N,:=,0,H,:=",
}

// The operand of these is a register, which # is the name of.
@(rodata, private = "file")
REGISTER_TEMPLATES := #partial [Gb_Operation]cstring {
	.Inc = "1,#,+=,3,$c,H,:=," + Z + "0,N,:=",
	.Dec = "1,#,-=,4,$b,H,:=," + Z + "1,N,:=",
	.Rlc = "1,#,<<=,7,$c,C,:=,C,#,|=,$z,Z,:=" + ROTATE_END,
	.Sla = "1,#,<<=,7,$c,C,:=,$z,Z,:=" + ROTATE_END,
	.Srl = "1,#,&,C,:=,1,#,>>=," + Z + "0,N,:=,0,H,:=",
}

// The operand of these is immediate.
@(rodata, private = "file")
IMMEDIATE_TEMPLATES := #partial [Gb_Operation]cstring {
	.Add = "#,a,+=," + ADD_FLAGS + ",a,a,=,$z,Z,:=",
	.Sub = "#,a,-=," + SUB_FLAGS + ",a,a,=,$z,Z,:=",
}

@(private = "file")
append_address :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Gb_Instruction, operand: Gb_Operand) {
	#partial switch operand {
	case .At_C:
		util.rz_strbuf_append(output, "0xff00,c,+")
	case .High_Page:
		util.rz_strbuf_appendf(output, "0x%04x", 0xff00 + c.uint(instruction.number))
	case .At_Word:
		util.rz_strbuf_appendf(output, "0x%04x", c.uint(instruction.number))
	case:
		util.rz_strbuf_append(output, GB_REGISTER_NAMES[operand])
	}
}

@(private = "file")
append_value :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Gb_Instruction, operand: Gb_Operand) {
	switch {
	case operand == .Byte:
		util.rz_strbuf_appendf(output, "0x%02x", c.uint(instruction.number))
	case operand == .Word:
		util.rz_strbuf_appendf(output, "0x%04x", c.uint(instruction.number))
	case gb_is_memory(operand):
		append_address(output, instruction, operand)
		util.rz_strbuf_append(output, ",[1]")
	case:
		util.rz_strbuf_append(output, GB_REGISTER_NAMES[operand])
	}
}

@(private = "file")
append_load :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Gb_Instruction) {
	destination, source := instruction.destination, instruction.source
	append_value(output, instruction, source)
	util.rz_strbuf_append(output, ",")
	append_address(output, instruction, destination)
	switch {
	case !gb_is_memory(destination):
		util.rz_strbuf_append(output, ",=")
	case source == .SP:
		util.rz_strbuf_append(output, ",=[2]")
	case:
		util.rz_strbuf_append(output, ",=[1]")
	}
	switch {
	case destination == .At_HL_Inc || source == .At_HL_Inc:
		util.rz_strbuf_append(output, ",1,hl,+=")
	case destination == .At_HL_Dec || source == .At_HL_Dec:
		util.rz_strbuf_append(output, ",1,hl,-=")
	}
}

@(private = "file")
append_bit :: proc "contextless" (output: ^util.String_Buffer, operation: Gb_Operation, bit: u16, in_memory: bool, value, store: cstring) {
	mask := c.uint(1) << bit
	template: cstring
	#partial switch operation {
	case .Bit:
		util.rz_strbuf_appendf(output, "%u", mask)
		template = ",#,&,0,==," + Z + "0,N,:=,1,H,:="
	case .Res:
		util.rz_strbuf_appendf(output, "0x%02x", 0xff &~ mask)
		template = ",#,&,@" if in_memory else ",#,&="
	case:
		util.rz_strbuf_appendf(output, "0x%02x", mask)
		template = ",#,|,@" if in_memory else ",#,|="
	}
	esil_append_template(output, template, value, store)
}

// The operations with templates
@(private = "file")
append_operation :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Gb_Instruction) {
	operation := instruction.operation
	operand := instruction.source if instruction.source != .None else instruction.destination
	if operand == .Byte {
		// Room for 0xff or 255
		value: [5]u8
		format: cstring = "%d" if operation == .Cp else "0x%02x"
		util.snprintf(raw_data(&value), len(value), format, c.uint(instruction.number))
		template := IMMEDIATE_TEMPLATES[operation]
		if template == nil {
			template = TEMPLATES[operation]
		}
		esil_append_template(output, template, cstring(raw_data(&value)), "")
		return
	}
	in_memory := operand == .At_HL
	name: cstring = "hl,[1]" if in_memory else GB_REGISTER_NAMES[operand]
	store: cstring = "hl,=[1]" if in_memory else REGISTER_STORES[operand]
	if operation >= .Bit {
		append_bit(output, operation, instruction.number, in_memory, name, store)
		return
	}
	template := TEMPLATES[operation]
	if !in_memory && REGISTER_TEMPLATES[operation] != nil {
		template = REGISTER_TEMPLATES[operation]
	}
	#partial switch operand {
	case .BC, .DE, .HL, .SP:
		// No flags change
		#partial switch operation {
		case .Inc:
			template = "1,#,+="
		case .Dec:
			template = "1,#,-="
		}
	}
	esil_append_template(output, template, name, store)
}

@(rodata, private = "file")
REGISTER_STORES := #partial [Gb_Operand]cstring {
	.A = "a,=",
	.B = "b,=",
	.C = "c,=",
	.D = "d,=",
	.E = "e,=",
	.H = "h,=",
	.L = "l,=",
}

// Select the bank 0 after a jump out of 0x4000-0x7fff, like flat_address() of the IL.
// The register m is the upper half of the program counter.
@(private = "file")
append_bank :: proc "contextless" (output: ^util.String_Buffer, address: u64, jump: Maybe(u64)) {
	if address >> 16 == 0 {
		return
	}
	target, is_direct := jump.?
	if !is_direct {
		util.rz_strbuf_append(output, ",0x4000,0xc000,pc,&,^,?{,0,m,:=,}")
	} else if target >> 16 == 0 {
		util.rz_strbuf_append(output, ",0,m,:=")
	}
}

// The jump is the target of a direct jump or call in the flat file.
gb_append_esil :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Gb_Instruction, address, jump: u64) {
	switch instruction.condition {
	case .Always:
	case .Z:
		util.rz_strbuf_append(output, "Z,?{,")
	case .NZ:
		util.rz_strbuf_append(output, "Z,!,?{,")
	case .C:
		util.rz_strbuf_append(output, "C,?{,")
	case .NC:
		util.rz_strbuf_append(output, "C,!,?{,")
	}
	#partial switch instruction.operation {
	case .Invalid, .Prefix, .Nop, .Halt:
	case .Ld:
		append_load(output, instruction)
	case .Ld_HL_SP:
		addend := c.uint(u16(i8(instruction.number)))
		util.rz_strbuf_appendf(output, "sp,hl,=,0x%04x,hl,+=,3,$c,H,:=,7,$c,C,:=,0,Z,:=,0,N,:=", addend)
	case .Add_SP:
		// H and C are the carries of the low byte, whatever the sign is
		addend := c.uint(u16(i8(instruction.number)))
		util.rz_strbuf_appendf(output, "0x%04x,sp,+=,3,$c,H,:=,7,$c,C,:=,0,Z,:=,0,N,:=", addend)
	case .Push:
		util.rz_strbuf_appendf(output, "2,sp,-=,%s,sp,=[2]", GB_REGISTER_NAMES[instruction.source])
	case .Pop:
		if instruction.destination == .AF {
			// The lower half of f does not exist
			util.rz_strbuf_append(output, "0xfff0,sp,[2],&,af,=,2,sp,+=")
		} else {
			util.rz_strbuf_appendf(output, "sp,[2],%s,=,2,sp,+=", GB_REGISTER_NAMES[instruction.destination])
		}
	case .Jp, .Jr:
		if instruction.source == .HL {
			util.rz_strbuf_append(output, "hl,pc,:=")
			append_bank(output, address, nil)
		} else {
			util.rz_strbuf_appendf(output, "0x%x,pc,:=", c.uint(jump & 0xffff))
			append_bank(output, address, jump)
		}
	case .Call, .Rst:
		util.rz_strbuf_appendf(output, "2,sp,-=,pc,sp,=[2],%u,pc,:=", c.uint(jump & 0xffff))
		append_bank(output, address, jump)
	case .Ret, .Reti:
		if instruction.operation == .Reti {
			util.rz_strbuf_append(output, "1,ime,=,")
		}
		util.rz_strbuf_append(output, "sp,[2],pc,:=,2,sp,+=")
		append_bank(output, address, nil)
	case:
		append_operation(output, instruction)
	}
	if instruction.condition != .Always {
		util.rz_strbuf_append(output, ",}")
	}
}

// Replaces the result of an addition or subtraction by the one in decimal.
@(private = "file")
adjust_decimal :: proc "c" (esil: ^Esil) -> c.bool {
	if esil == nil {
		return false
	}
	text := rz_analysis_esil_pop(esil)
	number: u64
	is_valid := text != nil && rz_analysis_esil_get_parm(esil, text, &number) != 0
	util.free(rawptr(text))
	if !is_valid {
		return false
	}
	half_carry, carry, negative: u64
	rz_analysis_esil_reg_read(esil, "H", &half_carry, nil)
	rz_analysis_esil_reg_read(esil, "C", &carry, nil)
	rz_analysis_esil_reg_read(esil, "N", &negative, nil)
	value := u8(number)
	if negative != 0 {
		if carry != 0 {
			value -= 0x60
		}
		if half_carry != 0 {
			value -= 0x06
		}
	} else {
		if carry != 0 || value > 0x99 {
			value += 0x60
			rz_analysis_esil_reg_write(esil, "C", 1)
		}
		if half_carry != 0 || value & 0x0f > 0x09 {
			value += 0x06
		}
	}
	return rz_analysis_esil_pushnum(esil, u64(value))
}

@(private = "file")
Initial_Value :: struct {
	name:  cstring,
	value: u64,
}

// What the boot ROM leaves in the registers
@(rodata, private = "file")
INITIAL_VALUES := [?]Initial_Value {
	{"mpc", 0x100},
	{"sp", 0xfffe},
	{"af", 0x01b0},
	{"bc", 0x0013},
	{"de", 0x00d8},
	{"hl", 0x014d},
	{"ime", 1},
}

gb_esil_init :: proc "c" (user: rawptr) -> c.bool {
	esil := (^Esil)(user)
	rz_analysis_esil_set_op(esil, "daa", adjust_decimal, 1, 1, OP_MATH | OP_CUSTOM)
	cartridge := (^Cartridge)(util.calloc(1, size_of(Cartridge)))
	if cartridge == nil {
		return true
	}
	esil.cb.user = cartridge
	analysis := (^Analysis)(esil.panalysis)
	if analysis == nil {
		return true
	}
	if analysis.iob.read_at != nil {
		analysis.iob.read_at(analysis.iob.io, CARTRIDGE_HEADER, &cartridge.controller, 1)
		analysis.iob.read_at(analysis.iob.io, CARTRIDGE_HEADER + 1, &cartridge.rom_size, 1)
		analysis.iob.read_at(analysis.iob.io, CARTRIDGE_HEADER + 2, &cartridge.ram_size, 1)
	}
	if analysis.reg != nil {
		for initial in INITIAL_VALUES {
			item := regs.rz_reg_get(analysis.reg, initial.name, c.int(regs.Register_Type.Any))
			regs.rz_reg_set_value(analysis.reg, item, initial.value)
		}
	}
	return true
}

gb_esil_fini :: proc "c" (user: rawptr) -> c.bool {
	esil := (^Esil)(user)
	util.free(esil.cb.user)
	esil.cb.user = nil
	return true
}
