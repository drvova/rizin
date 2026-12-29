// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// ESIL of the instructions of x86. Most ones which work with floating point
// values or vectors have none.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

// An instruction whose ESIL is written. The texts of its operands are kept in
// turns, so only the last ones are valid.
@(private = "file")
Writer :: struct {
	using instruction: ^X86_Instruction,
	analysis:          ^Analysis,
	op:                ^Analysis_Op,
	output:            ^util.String_Buffer,
	texts:             [4][64]u8,
	text_count:        uint,
	pc, sp, bp:        cstring,
	// Bytes which the instruction pushes, pops or jumps to
	width:             c.int,
	bits:              c.int,
}

@(private = "file")
Access :: enum {
	Load,
	Store,
	// The address of a memory operand
	Address,
}

@(private = "file")
next_text :: proc "contextless" (writer: ^Writer) -> []u8 {
	text := writer.texts[writer.text_count % len(writer.texts)][:]
	writer.text_count += 1
	text[0] = 0
	return text
}

// Append to a text of an operand, which always fits.
@(private = "file")
Text :: struct {
	bytes:  []u8,
	length: int,
}

@(private = "file")
append_register :: proc "contextless" (text: ^Text, register: zydis.ZydisRegister) {
	name := zydis.ZydisRegisterGetString(register)
	text.length += int(util.snprintf(raw_data(text.bytes[text.length:]), c.size_t(len(text.bytes[text.length:])), "%s,", name))
}

@(private = "file")
append_number :: proc "contextless" (text: ^Text, format: cstring, number: u64) {
	output := text.bytes[text.length:]
	text.length += int(util.snprintf(raw_data(output), c.size_t(len(output)), format, number))
}

@(private = "file")
memory_operand :: proc "contextless" (
	writer: ^Writer,
	operand: ^zydis.ZydisDecodedOperand,
	access: Access,
	operation: cstring,
) -> cstring {
	text := Text {
		bytes = next_text(writer),
	}
	memory := &operand.mem
	base := memory.base
	if base == zydis.ZYDIS_REGISTER_EIP && writer.bits == 64 {
		// There is no eip in the register profile of 64 bits.
		base = zydis.ZYDIS_REGISTER_RIP
	}
	displacement := memory.disp.value
	terms := 0
	if x86_is_absolute(operand) {
		// It is sign extended in 64 bit mode.
		address := u64(displacement) & x86_mask(u32(writer.address_width))
		append_number(&text, "0x%llx," if address != 0 else "%llx,", address)
		terms += 1
	} else if displacement != 0 {
		append_number(&text, "0x%llx,", u64(abs(displacement)))
		terms += 1
	}
	if memory.index != zydis.ZYDIS_REGISTER_NONE {
		append_register(&text, memory.index)
		if memory.scale > 1 {
			append_number(&text, "%llu,*,", u64(memory.scale))
		}
		terms += 1
	}
	if base != zydis.ZYDIS_REGISTER_NONE {
		append_register(&text, base)
		terms += 1
	}
	SUM_OF_THREE :: "+,"
	if terms > 2 {
		text.length += copy(text.bytes[text.length:], SUM_OF_THREE)
	}
	if terms > 1 {
		text.bytes[text.length] = '-' if displacement < 0 else '+'
		text.length += 1
	} else {
		// Without the comma
		text.length -= 1
	}
	text.bytes[text.length] = 0
	if (terms > 1 || memory.base == zydis.ZYDIS_REGISTER_EIP) && c.int(writer.address_width) < writer.bits {
		append_number(&text, ",0x%llx,&", x86_mask(u32(writer.address_width)))
	}
	// The values of the x87 have 10 bytes.
	size := c.uint(8 if operand.size == 10 else operand.size)
	output := raw_data(text.bytes[text.length:])
	space := c.size_t(len(text.bytes[text.length:]))
	switch access {
	case .Load:
		util.snprintf(output, space, ",[%u]", size)
	case .Store:
		util.snprintf(output, space, ",%s=[%u]", operation, size)
	case .Address:
	}
	return cstring(raw_data(text.bytes))
}

// The text of an operand, or nil if there is no visible one with this index. A
// value is stored with operation before the =.
@(private = "file")
operand_text :: proc "contextless" (
	writer: ^Writer,
	index: int,
	access := Access.Load,
	operation: cstring = "",
) -> cstring {
	if index >= int(writer.operand_count_visible) {
		return nil
	}
	operand := &writer.operands[index]
	switch operand.type {
	case zydis.ZYDIS_OPERAND_TYPE_REGISTER:
		name := zydis.ZydisRegisterGetString(operand.reg.value)
		if access != .Store {
			return name
		}
		text := next_text(writer)
		util.snprintf(raw_data(text), len(text), "%s,%s=", name, operation)
		return cstring(raw_data(text))
	case zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE:
		value := x86_immediate(writer.instruction, operand)
		if operand.imm.is_signed != 0 && operand.imm.is_relative == 0 {
			// Short immediates are extended to the size of the operation.
			bits := u32(writer.operands[0].size) * 8 if index != 0 else u32(writer.operand_width)
			value = operand.imm.value.u & x86_mask(bits)
		}
		text := next_text(writer)
		util.snprintf(raw_data(text), len(text), "%llu", value)
		return cstring(raw_data(text))
	case zydis.ZYDIS_OPERAND_TYPE_MEMORY:
		return memory_operand(writer, operand, access, operation)
	}
	return nil
}

@(private = "file")
operand_bits :: proc "contextless" (writer: ^Writer) -> c.uint {
	return c.uint(writer.operands[0].size) * 8
}

@(private = "file")
is_vector_register :: proc "contextless" (operand: ^zydis.ZydisDecodedOperand) -> bool {
	return x86_is_register(operand) && zydis.ZydisRegisterGetClass(operand.reg.value) == zydis.ZYDIS_REGCLASS_XMM
}

// The 64 bit register which contains the 32 bit one with this name, or nil. A
// profile of 32 bits has other 64 bit registers at the same offsets.
@(private = "file")
whole_register :: proc "contextless" (writer: ^Writer, name: cstring) -> cstring {
	return regs.rz_reg_32_to_64(writer.analysis.reg, name) if writer.bits == 64 else nil
}

// The condition of a jump
@(private = "file")
jump_condition :: proc "contextless" (mnemonic: zydis.ZydisMnemonic) -> cstring {
	switch mnemonic {
	case zydis.ZYDIS_MNEMONIC_JB:
		return "cf"
	case zydis.ZYDIS_MNEMONIC_JBE:
		return "zf,cf,|"
	case zydis.ZYDIS_MNEMONIC_JCXZ:
		return "cx,!"
	case zydis.ZYDIS_MNEMONIC_JECXZ:
		return "ecx,!"
	case zydis.ZYDIS_MNEMONIC_JL:
		return "of,sf,^"
	case zydis.ZYDIS_MNEMONIC_JLE:
		return "of,sf,^,zf,|"
	case zydis.ZYDIS_MNEMONIC_JNB:
		return "cf,!"
	case zydis.ZYDIS_MNEMONIC_JNBE:
		return "cf,zf,|,!"
	case zydis.ZYDIS_MNEMONIC_JNL:
		return "of,!,sf,^"
	case zydis.ZYDIS_MNEMONIC_JNLE:
		return "sf,of,!,^,zf,!,&"
	case zydis.ZYDIS_MNEMONIC_JNO:
		return "of,!"
	case zydis.ZYDIS_MNEMONIC_JNP:
		return "pf,!"
	case zydis.ZYDIS_MNEMONIC_JNS:
		return "sf,!"
	case zydis.ZYDIS_MNEMONIC_JNZ:
		return "zf,!"
	case zydis.ZYDIS_MNEMONIC_JO:
		return "of"
	case zydis.ZYDIS_MNEMONIC_JP:
		return "pf"
	case zydis.ZYDIS_MNEMONIC_JRCXZ:
		return "rcx,!"
	case zydis.ZYDIS_MNEMONIC_JS:
		return "sf"
	case zydis.ZYDIS_MNEMONIC_JZ:
		return "zf"
	}
	return nil
}

// The condition of an instruction which moves or stores a byte
@(private = "file")
move_condition :: proc "contextless" (mnemonic: zydis.ZydisMnemonic) -> cstring {
	switch mnemonic {
	case zydis.ZYDIS_MNEMONIC_SETB, zydis.ZYDIS_MNEMONIC_CMOVB:
		return "cf"
	case zydis.ZYDIS_MNEMONIC_SETBE, zydis.ZYDIS_MNEMONIC_CMOVBE:
		return "cf,zf,|"
	case zydis.ZYDIS_MNEMONIC_SETL, zydis.ZYDIS_MNEMONIC_CMOVL:
		return "sf,of,^"
	case zydis.ZYDIS_MNEMONIC_SETLE, zydis.ZYDIS_MNEMONIC_CMOVLE:
		return "zf,sf,of,^,|"
	case zydis.ZYDIS_MNEMONIC_SETNB, zydis.ZYDIS_MNEMONIC_CMOVNB:
		return "cf,!"
	case zydis.ZYDIS_MNEMONIC_SETNBE, zydis.ZYDIS_MNEMONIC_CMOVNBE:
		return "cf,zf,|,!"
	case zydis.ZYDIS_MNEMONIC_SETNL, zydis.ZYDIS_MNEMONIC_CMOVNL:
		return "sf,of,^,!"
	case zydis.ZYDIS_MNEMONIC_SETNLE, zydis.ZYDIS_MNEMONIC_CMOVNLE:
		return "zf,!,sf,of,^,!,&"
	case zydis.ZYDIS_MNEMONIC_SETNO, zydis.ZYDIS_MNEMONIC_CMOVNO:
		return "of,!"
	case zydis.ZYDIS_MNEMONIC_SETNP, zydis.ZYDIS_MNEMONIC_CMOVNP:
		return "pf,!"
	case zydis.ZYDIS_MNEMONIC_SETNS, zydis.ZYDIS_MNEMONIC_CMOVNS:
		return "sf,!"
	case zydis.ZYDIS_MNEMONIC_SETNZ, zydis.ZYDIS_MNEMONIC_CMOVNZ:
		return "zf,!"
	case zydis.ZYDIS_MNEMONIC_SETO, zydis.ZYDIS_MNEMONIC_CMOVO:
		return "of"
	case zydis.ZYDIS_MNEMONIC_SETP, zydis.ZYDIS_MNEMONIC_CMOVP:
		return "pf"
	case zydis.ZYDIS_MNEMONIC_SETS, zydis.ZYDIS_MNEMONIC_CMOVS:
		return "sf"
	case zydis.ZYDIS_MNEMONIC_SETZ, zydis.ZYDIS_MNEMONIC_CMOVZ:
		return "zf"
	}
	return nil
}

// Set zf, pf and sf by a value.
@(private = "file")
write_result_flags :: proc "contextless" (writer: ^Writer, value: cstring, bits: c.uint) {
	util.rz_strbuf_appendf(writer.output, ",0,%s,==,$z,zf,:=,$p,pf,:=,%u,$s,sf,:=", value, bits - 1)
}

// Push the carry (or the borrow) out of the lowest bits of the last operation,
// whose second operand was source + cf. $c and $b do not see the carry if the
// lowest bits of that sum have wrapped to 0.
@(private = "file")
write_carry_with_carry :: proc "contextless" (writer: ^Writer, source: cstring, bits: c.uint, is_borrow: bool) {
	mask := x86_mask(bits)
	util.rz_strbuf_appendf(
		writer.output,
		",%u,%s,cf,0x%llx,%s,&,0x%llx,^,!,&,|",
		bits if is_borrow else bits - 1,
		cstring("$b") if is_borrow else cstring("$c"),
		mask,
		source,
		mask,
	)
}

// destination + source + cf or destination - (source + cf). The flags are set
// before the result is stored, because the destination may be a part of the
// source.
@(private = "file")
write_sum_with_carry :: proc "contextless" (writer: ^Writer) {
	is_borrow := writer.mnemonic == zydis.ZYDIS_MNEMONIC_SBB
	bits := operand_bits(writer)
	source := operand_text(writer, 1)
	destination := operand_text(writer, 0)
	store := operand_text(writer, 0, .Store)
	util.rz_strbuf_setf(
		writer.output,
		"cf,%s,+,%s,%s,cf,%s,+,%s%s,==",
		source,
		destination,
		cstring("-") if is_borrow else cstring("+"),
		source,
		cstring("") if is_borrow else cstring("0,-,"),
		destination,
	)
	write_carry_with_carry(writer, source, bits, is_borrow)
	write_carry_with_carry(writer, source, 4, is_borrow)
	util.rz_strbuf_append(writer.output, ",af,:=,DUP")
	write_carry_with_carry(writer, source, bits - 1, is_borrow)
	util.rz_strbuf_appendf(writer.output, ",^,of,:=,cf,:=,%s", store)
	write_result_flags(writer, destination, bits)
}

// Set of to whether the two highest bits of a value differ.
@(private = "file")
write_overflow_of_highest_bits :: proc "contextless" (writer: ^Writer, value: cstring, bits: c.uint) {
	util.rz_strbuf_appendf(writer.output, ",1,%u,%s,>>,%u,%s,>>,^,&,of,:=", bits - 1, value, bits - 2, value)
}

@(private = "file")
Shift_Count :: struct {
	number, rotation: [32]u8,
}

// The masked count of a shift, and the count of a rotation without whole turns.
// Returns false if a constant count is 0.
@(private = "file")
shift_count :: proc "contextless" (
	writer: ^Writer,
	operand: ^zydis.ZydisDecodedOperand,
	bits: c.uint,
) -> (
	count: Shift_Count,
	is_shifted: bool,
) {
	number, rotation := raw_data(count.number[:]), raw_data(count.rotation[:])
	mask: c.uint = 63 if bits == 64 else 31
	// The rotation through the carry has one more bit. The result of longer
	// double shifts is undefined.
	is_modular := false
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_RCL,
	     zydis.ZYDIS_MNEMONIC_RCR,
	     zydis.ZYDIS_MNEMONIC_SHLD,
	     zydis.ZYDIS_MNEMONIC_SHRD:
		is_modular = true
	}
	if x86_is_immediate(operand) {
		value := c.uint(operand.imm.value.u) & mask
		if is_modular {
			value %= bits + 1
		}
		util.snprintf(number, len(count.number), "%u", value)
		util.snprintf(rotation, len(count.rotation), "%u", value % bits)
		return count, value != 0
	}
	if bits < 32 {
		if is_modular {
			util.snprintf(number, len(count.number), "%u,%u,cl,&,%%", bits + 1, mask)
		} else {
			util.snprintf(number, len(count.number), "%u,cl,&", mask)
		}
		util.snprintf(rotation, len(count.rotation), "%u,%s,%%", bits, number)
	} else {
		util.snprintf(number, len(count.number), "%u,cl,&", mask)
		count.rotation = count.number
	}
	return count, true
}

// The flags do not change if the count is 0. of is only defined for a count of
// 1, but is set for all of them.
@(private = "file")
write_shift :: proc "contextless" (writer: ^Writer) {
	mnemonic := writer.mnemonic
	is_double := mnemonic == zydis.ZYDIS_MNEMONIC_SHLD || mnemonic == zydis.ZYDIS_MNEMONIC_SHRD
	source := operand_text(writer, 1) if is_double else nil
	value := operand_text(writer, 0)
	store := operand_text(writer, 0, .Store)
	count_operand := &writer.operands[2 if is_double else 1]
	bits := operand_bits(writer)
	sign := bits - 1
	output := writer.output

	count, is_shifted := shift_count(writer, count_operand, bits)
	if !is_shifted {
		util.rz_strbuf_set(output, ",")
		return
	}
	number, rotation := raw_data(count.number[:]), raw_data(count.rotation[:])
	is_constant := x86_is_immediate(count_operand)
	util.rz_strbuf_set(output, "")
	if !is_constant {
		util.rz_strbuf_appendf(output, "%s,?{,", number)
	}
	switch mnemonic {
	case zydis.ZYDIS_MNEMONIC_SHL:
		// cf is the last bit which is shifted out.
		util.rz_strbuf_appendf(
			output,
			"0x%llx,1,%s,-,%s,<<,&,!,!,cf,:=,%s,%s,<<,%s",
			u64(1) << sign,
			number,
			value,
			number,
			value,
			store,
		)
		write_result_flags(writer, value, bits)
		util.rz_strbuf_appendf(output, ",%u,$s,cf,^,of,:=", sign)
	case zydis.ZYDIS_MNEMONIC_SHR:
		util.rz_strbuf_appendf(
			output,
			"1,1,%s,-,%s,>>,&,cf,:=,%u,%s,>>,of,:=,%s,%s,>>,%s",
			number,
			value,
			sign,
			value,
			number,
			value,
			store,
		)
		write_result_flags(writer, value, bits)
	case zydis.ZYDIS_MNEMONIC_SAR:
		// The copies of the sign, which are made of 64 bits, suffice for
		// smaller values. >>>> does not shift by more than the bits of the
		// registers.
		shift: cstring = ">>>>" if bits == 64 else ">>"
		util.rz_strbuf_appendf(
			output,
			"1,1,%s,-,%u,%s,~,%s,&,cf,:=,0,of,:=,%s,%u,%s,~,%s,%s",
			number,
			bits,
			value,
			shift,
			number,
			bits,
			value,
			shift,
			store,
		)
		write_result_flags(writer, value, bits)
	case zydis.ZYDIS_MNEMONIC_SHLD:
		util.rz_strbuf_appendf(
			output,
			"1,%s,%u,-,%s,>>,&,cf,:=,%s,%u,-,%s,>>,%s,%s,<<,|,%s",
			number,
			bits,
			value,
			number,
			bits,
			source,
			number,
			value,
			store,
		)
		write_result_flags(writer, value, bits)
		util.rz_strbuf_appendf(output, ",%u,$s,cf,^,of,:=", sign)
	case zydis.ZYDIS_MNEMONIC_SHRD:
		util.rz_strbuf_appendf(
			output,
			"1,1,%s,-,%s,>>,&,cf,:=,%s,%u,-,%s,<<,%s,%s,>>,|,%s",
			number,
			value,
			number,
			bits,
			source,
			number,
			value,
			store,
		)
		write_result_flags(writer, value, bits)
		write_overflow_of_highest_bits(writer, value, bits)
	case zydis.ZYDIS_MNEMONIC_ROL:
		util.rz_strbuf_appendf(
			output,
			"%s,%u,-,%s,>>,%s,%s,<<,|,%s,1,%s,&,cf,:=,%u,%s,>>,cf,^,of,:=",
			rotation,
			bits,
			value,
			rotation,
			value,
			store,
			value,
			sign,
			value,
		)
	case zydis.ZYDIS_MNEMONIC_ROR:
		util.rz_strbuf_appendf(
			output,
			"%s,%u,-,%s,<<,%s,%s,>>,|,%s,%u,%s,>>,cf,:=",
			rotation,
			bits,
			value,
			rotation,
			value,
			store,
			sign,
			value,
		)
		write_overflow_of_highest_bits(writer, value, bits)
	case zydis.ZYDIS_MNEMONIC_RCL:
		// The lowest bits of the value follow the carry, which follows the
		// highest ones.
		util.rz_strbuf_appendf(
			output,
			"1,%s,%u,-,%s,>>,&,1,%s,%u,-,%s,>>,>>,1,%s,-,cf,<<,|,%s,%s,<<,|,%s,cf,:=,%u,%s,>>,cf,^,of,:=",
			number,
			bits,
			value,
			number,
			bits,
			value,
			number,
			number,
			value,
			store,
			sign,
			value,
		)
	case zydis.ZYDIS_MNEMONIC_RCR:
		util.rz_strbuf_appendf(
			output,
			"1,1,%s,-,%s,>>,&,1,%s,%u,-,%s,<<,<<,%s,%u,-,cf,<<,|,%s,%s,>>,|,%s,cf,:=",
			number,
			value,
			number,
			bits,
			value,
			number,
			bits,
			number,
			value,
			store,
		)
		write_overflow_of_highest_bits(writer, value, bits)
	}
	if !is_constant {
		util.rz_strbuf_append(output, ",}")
	}
}

// Shifts which do not change the flags
@(private = "file")
write_plain_shift :: proc "contextless" (writer: ^Writer) {
	bits := operand_bits(writer)
	store := operand_text(writer, 0, .Store)
	value := operand_text(writer, 1)
	count := operand_text(writer, 2)
	if writer.mnemonic == zydis.ZYDIS_MNEMONIC_SARX {
		shift: cstring = ">>>>" if bits == 64 else ">>"
		util.rz_strbuf_setf(writer.output, "%u,%s,&,%u,%s,~,%s,%s", bits - 1, count, bits, value, shift, store)
	} else {
		shift: cstring = "<<" if writer.mnemonic == zydis.ZYDIS_MNEMONIC_SHLX else ">>"
		util.rz_strbuf_setf(writer.output, "%u,%s,&,%s,%s,%s", bits - 1, count, value, shift, store)
	}
}

// Push the upper 64 bits of the product of two 64 bit values.
@(private = "file")
write_upper_product :: proc "contextless" (writer: ^Writer, x, y: cstring, is_signed: bool) {
	LOW :: "0xffffffff"
	output := writer.output
	util.rz_strbuf_appendf(
		output,
		"32," + LOW + ",%s,&," + LOW + ",%s,&,*,>>,32,%s,>>," + LOW + ",%s,&,*,+",
		x,
		y,
		x,
		y,
	)
	util.rz_strbuf_appendf(
		output,
		",DUP," + LOW + ",&," + LOW + ",%s,&,32,%s,>>,*,+,32,SWAP,>>,SWAP,32,SWAP,>>,+",
		x,
		y,
	)
	util.rz_strbuf_appendf(output, ",32,%s,>>,32,%s,>>,*,+", x, y)
	if is_signed {
		util.rz_strbuf_appendf(output, ",%s,63,%s,>>,*,SWAP,-,%s,63,%s,>>,*,SWAP,-", x, y, y, x)
	}
}

// The registers with the lower and the upper half of a product or a dividend. A
// byte uses ax.
@(private = "file")
accumulators :: proc "contextless" (bits: c.uint) -> (low, high: cstring) {
	switch bits {
	case 8:
		return "al", "ah"
	case 16:
		return "ax", "dx"
	case 32:
		return "eax", "edx"
	}
	return "rax", "rdx"
}

@(private = "file")
write_product :: proc "contextless" (writer: ^Writer) {
	SET_CARRY_AND_OVERFLOW :: ",DUP,cf,:=,of,:="
	is_signed := writer.mnemonic == zydis.ZYDIS_MNEMONIC_IMUL
	writer.op.sign = c.bool(is_signed)
	bits := operand_bits(writer)
	output := writer.output
	destination := operand_text(writer, 0)
	if source := operand_text(writer, 1); source != nil {
		// The flags say that the product is not the sign extended destination.
		x, y := destination, source
		if third := operand_text(writer, 2); third != nil {
			x, y = source, third
		}
		if bits == 64 {
			write_upper_product(writer, x, y, true)
			util.rz_strbuf_appendf(output, ",%s,%s,*,%s,=,63,%s,>>>>,^", x, y, destination, destination)
		} else {
			util.rz_strbuf_setf(
				output,
				"%u,%s,~,%u,%s,~,*,DUP,%s,=,%u,%s,~,^",
				bits,
				x,
				bits,
				y,
				destination,
				bits,
				destination,
			)
		}
		util.rz_strbuf_append(output, ",!,!" + SET_CARRY_AND_OVERFLOW)
		return
	}
	low, high := accumulators(bits)
	if bits == 64 {
		write_upper_product(writer, destination, low, is_signed)
		util.rz_strbuf_appendf(output, ",%s,%s,*=,%s,=", destination, low, high)
	} else {
		if is_signed {
			util.rz_strbuf_setf(output, "%u,%s,~,%u,%s,~,*,", bits, destination, bits, low)
		} else {
			util.rz_strbuf_setf(output, "%s,%s,*,", destination, low)
		}
		if bits == 8 {
			util.rz_strbuf_append(output, "ax,=")
		} else {
			util.rz_strbuf_appendf(output, "DUP,%s,=,%u,SWAP,>>,%s,=", low, bits, high)
		}
	}
	if is_signed {
		// The upper half of the product has more than copies of the sign.
		util.rz_strbuf_appendf(
			output,
			",%u,%s,>>,0,-,%s,^,0x%llx,&,!,!",
			bits - 1,
			low,
			high,
			x86_mask(bits),
		)
	} else {
		util.rz_strbuf_appendf(output, ",%s,!,!", high)
	}
	util.rz_strbuf_append(output, SET_CARRY_AND_OVERFLOW)
}

// The upper half of a dividend of 128 bits is ignored.
@(private = "file")
write_quotient :: proc "contextless" (writer: ^Writer) {
	is_signed := writer.mnemonic == zydis.ZYDIS_MNEMONIC_IDIV
	bits := operand_bits(writer)
	low, high := accumulators(bits)
	divisor := operand_text(writer, 0)
	dividend_text: [32]u8
	dividend := raw_data(dividend_text[:])
	if bits == 8 {
		util.snprintf(dividend, len(dividend_text), "16,ax,~" if is_signed else "ax")
	} else if is_signed {
		util.snprintf(
			dividend,
			len(dividend_text),
			"%u,%u,%s,<<,%s,+,~",
			min(bits * 2, 64),
			bits,
			high,
			low,
		)
	} else {
		util.snprintf(dividend, len(dividend_text), "%u,%s,<<,%s,+", bits, high, low)
	}
	if is_signed {
		writer.op.sign = true
		util.rz_strbuf_setf(
			writer.output,
			"%u,%s,~,%s,~%%,%u,%s,~,%s,~/,%s,=,%s,=",
			bits,
			divisor,
			dividend,
			bits,
			divisor,
			dividend,
			low,
			high,
		)
	} else {
		util.rz_strbuf_setf(
			writer.output,
			"%s,%s,%%,%s,%s,/,%s,=,%s,=",
			divisor,
			dividend,
			divisor,
			dividend,
			low,
			high,
		)
	}
}

// The upper half is stored last. The flags are not changed.
@(private = "file")
write_plain_product :: proc "contextless" (writer: ^Writer) {
	bits := operand_bits(writer)
	high, low := operand_text(writer, 0), operand_text(writer, 1)
	source := operand_text(writer, 2)
	if bits == 64 {
		write_upper_product(writer, source, "rdx", false)
		util.rz_strbuf_appendf(writer.output, ",%s,rdx,*,%s,=,%s,=", source, low, high)
	} else {
		util.rz_strbuf_setf(writer.output, "%s,edx,*,DUP,%s,=,%u,SWAP,>>,%s,=", source, low, bits, high)
	}
}

@(private = "file")
write_move :: proc "contextless" (writer: ^Writer) {
	destination, source := &writer.operands[0], &writer.operands[1]
	is_vector := is_vector_register(destination) || is_vector_register(source)
	if x86_is_memory(destination) {
		if is_vector {
			write_vector_move(writer)
			return
		}
		value := operand_text(writer, 1)
		util.rz_strbuf_setf(writer.output, "%s,%s", value, operand_text(writer, 0, .Store))
		return
	}
	if x86_is_memory(source) {
		op := writer.op
		op.ireg = zydis.ZydisRegisterGetString(source.mem.index)
		op.disp = u64(source.mem.disp.value)
		op.scale = u64(source.mem.scale)
	}
	if is_vector {
		write_vector_move(writer)
		return
	}
	value := operand_text(writer, 1)
	name := operand_text(writer, 0)
	// The upper half of the whole register is cleared.
	whole := whole_register(writer, name)
	if writer.mnemonic == zydis.ZYDIS_MNEMONIC_MOVSX || writer.mnemonic == zydis.ZYDIS_MNEMONIC_MOVSXD {
		format: cstring = "%u,%s,~,%s,=" if whole == nil else "%u,%s,~,0xffffffff,&,%s,="
		util.rz_strbuf_setf(writer.output, format, c.uint(source.size) * 8, value, whole if whole != nil else name)
	} else {
		util.rz_strbuf_setf(writer.output, "%s,%s,=", value, whole if whole != nil else name)
	}
}

// Move with a xmm register as the source or the destination. Only moves of 128 bits
// use the name of the whole register, all others say what happens to its halves.
@(private = "file")
write_vector_move :: proc "contextless" (writer: ^Writer) {
	output := writer.output
	is_destination := is_vector_register(&writer.operands[0])
	is_source := is_vector_register(&writer.operands[1])
	is_store := x86_is_memory(&writer.operands[0])
	value := operand_text(writer, 1)
	name := operand_text(writer, 0, .Store if is_store else .Load)
	assign: cstring = "" if is_store else ",="
	source_low: cstring = "l" if is_source else ""
	half: cstring = "l"
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_MOVSS, zydis.ZYDIS_MNEMONIC_MOVSD:
		if is_destination && is_source {
			// The other bits of the destination stay.
			if writer.mnemonic == zydis.ZYDIS_MNEMONIC_MOVSD {
				util.rz_strbuf_setf(output, "%sl,%sl,=", value, name)
			} else {
				util.rz_strbuf_setf(
					output,
					"0xffffffff,%sl,&,0xffffffff00000000,%sl,&,|,%sl,=",
					value,
					name,
					name,
				)
			}
			return
		}
		fallthrough
	case zydis.ZYDIS_MNEMONIC_MOVD, zydis.ZYDIS_MNEMONIC_MOVQ:
		if is_destination {
			util.rz_strbuf_setf(output, "%s%s,%sl,=,0,%sh,=", value, source_low, name, name)
		} else {
			util.rz_strbuf_setf(output, "%sl,%s%s", value, name, assign)
		}
		return
	case zydis.ZYDIS_MNEMONIC_MOVHPD, zydis.ZYDIS_MNEMONIC_MOVHPS:
		half = "h"
	case zydis.ZYDIS_MNEMONIC_MOVLPD, zydis.ZYDIS_MNEMONIC_MOVLPS:
	case:
		half = ""
	}
	util.rz_strbuf_setf(
		output,
		"%s%s,%s%s%s",
		value,
		half if is_source else cstring(""),
		name,
		half if is_destination else cstring(""),
		assign,
	)
}

// Store the bytes of the source in reverse order.
@(private = "file")
write_swapping_move :: proc "contextless" (writer: ^Writer) {
	value := operand_text(writer, 1)
	store := operand_text(writer, 0, .Store)
	size := c.uint(writer.operands[0].size)
	for i in 0 ..< size {
		util.rz_strbuf_appendf(
			writer.output,
			"%u,0xff,%u,%s,>>,&,<<%s",
			8 * (size - 1 - i),
			8 * i,
			value,
			cstring(",|,") if i != 0 else cstring(","),
		)
	}
	util.rz_strbuf_append(writer.output, store)
}

@(private = "file")
write_byte_swap :: proc "contextless" (writer: ^Writer) {
	name := operand_text(writer, 0)
	if writer.operands[0].size == 4 {
		util.rz_strbuf_setf(
			writer.output,
			"0xff000000,24,%s,NUM,<<,&,24,%s,NUM,>>,|," +
			"8,0x00ff0000,%s,NUM,&,>>,|," +
			"8,0x0000ff00,%s,NUM,&,<<,|," +
			"%s,=",
			name,
			name,
			name,
			name,
			name,
		)
		return
	}
	util.rz_strbuf_setf(
		writer.output,
		"0xff00000000000000,56,%s,NUM,<<,&," +
		"56,%s,NUM,>>,|,40,0xff000000000000,%s,NUM,&,>>,|," +
		"40,0xff00,%s,NUM,&,<<,|,24,0xff0000000000,%s,NUM,&,>>,|," +
		"24,0xff0000,%s,NUM,&,<<,|,8,0xff00000000,%s,NUM,&,>>,|," +
		"8,0xff000000,%s,NUM,&,<<,|," +
		"%s,=",
		name,
		name,
		name,
		name,
		name,
		name,
		name,
		name,
		name,
	)
}

@(private = "file")
write_string_move :: proc "contextless" (writer: ^Writer) {
	size := c.uint(writer.operands[0].size)
	source := zydis.ZydisRegisterGetString(writer.operands[1].mem.base)
	destination := zydis.ZydisRegisterGetString(writer.operands[0].mem.base)
	util.rz_strbuf_setf(
		writer.output,
		"%s,[%u],%s,=[%u],df,?{,%u,%s,-=,%u,%s,-=,},df,!,?{,%u,%s,+=,%u,%s,+=,}",
		source,
		size,
		destination,
		size,
		size,
		source,
		size,
		destination,
		size,
		source,
		size,
		destination,
	)
}

// Write an access of a string instruction to the memory at one register, and
// the change of this register.
@(private = "file")
write_string_access :: proc "contextless" (writer: ^Writer, access: Access) {
	pointer, other := &writer.operands[0], &writer.operands[1]
	if access == .Load {
		pointer, other = other, pointer
	}
	size := c.uint(writer.operands[0].size)
	address := zydis.ZydisRegisterGetString(pointer.mem.base)
	value := zydis.ZydisRegisterGetString(other.reg.value)
	if access == .Load {
		util.rz_strbuf_setf(writer.output, "%s,[%u],%s,=", address, size, value)
	} else {
		util.rz_strbuf_setf(writer.output, "%s,%s,=[%u]", value, address, size)
	}
	util.rz_strbuf_appendf(
		writer.output,
		",df,?{,%u,%s,-=,},df,!,?{,%u,%s,+=,}",
		size,
		address,
		size,
		address,
	)
}

@(private = "file")
write_comparison :: proc "contextless" (writer: ^Writer) {
	is_string := writer.mnemonic != zydis.ZYDIS_MNEMONIC_CMP
	if is_string && !x86_is_memory(&writer.operands[0]) {
		// The comparison of floating point values
		return
	}
	size := c.uint(writer.operands[0].size)
	bits := size * 8
	source, destination, source_address, destination_address: cstring
	if is_string {
		// The operands are hidden.
		source_address = zydis.ZydisRegisterGetString(writer.operands[1].mem.base)
		destination_address = zydis.ZydisRegisterGetString(writer.operands[0].mem.base)
		text := next_text(writer)
		util.snprintf(raw_data(text), len(text), "%s,[%u]", source_address, size)
		source = cstring(raw_data(text))
		text = next_text(writer)
		util.snprintf(raw_data(text), len(text), "%s,[%u]", destination_address, size)
		destination = cstring(raw_data(text))
	} else {
		source = operand_text(writer, 1)
		destination = operand_text(writer, 0)
	}
	util.rz_strbuf_setf(
		writer.output,
		"%s,%s,==,$z,zf,:=,%u,$b,cf,:=,$p,pf,:=,%u,$s,sf,:=,%s,0x%llx,-,!,%u,$o,^,of,:=,4,$b,af,:=",
		source,
		destination,
		bits,
		bits - 1,
		source,
		u64(1) << (bits - 1),
		bits - 1,
	)
	if is_string {
		util.rz_strbuf_appendf(
			writer.output,
			",df,?{,%u,%s,-=,%u,%s,-=,}{,%u,%s,+=,%u,%s,+=,}",
			size,
			source_address,
			size,
			destination_address,
			size,
			source_address,
			size,
			destination_address,
		)
	}
}

// Bitwise operation with a xmm register as the destination, which does not change the
// flags.
@(private = "file")
write_vector_bitwise :: proc "contextless" (writer: ^Writer, operation: cstring) {
	source := operand_text(writer, 1)
	name := operand_text(writer, 0)
	if is_vector_register(&writer.operands[1]) {
		util.rz_strbuf_setf(
			writer.output,
			"%sl,%sl,%s=,%sh,%sh,%s=",
			source,
			name,
			operation,
			source,
			name,
			operation,
		)
	} else {
		// The upper half is on the top of the stack.
		util.rz_strbuf_setf(writer.output, "%s,%sh,%s=,%sl,%s=", source, name, operation, name, operation)
	}
}

// andnps and andnpd: AND of the source and the inverted destination, which does not change
// the flags.
@(private = "file")
write_vector_and_not :: proc "contextless" (writer: ^Writer) {
	source := operand_text(writer, 1)
	name := operand_text(writer, 0)
	if is_vector_register(&writer.operands[1]) {
		util.rz_strbuf_setf(
			writer.output,
			"%sl,-1,%sl,^,&,%sl,=,%sh,-1,%sh,^,&,%sh,=",
			source,
			name,
			name,
			source,
			name,
			name,
		)
	} else {
		// The upper half is on the top of the stack.
		util.rz_strbuf_setf(
			writer.output,
			"%s,-1,%sh,^,&,%sh,=,-1,%sl,^,&,%sl,=",
			source,
			name,
			name,
			name,
			name,
		)
	}
}

// and, xor and the ones for vectors
@(private = "file")
write_bitwise :: proc "contextless" (writer: ^Writer, operation: cstring) {
	FLAGS :: "$z,zf,:=,$p,pf,:=,%u,$s,sf,:=,0,cf,:=,0,of,:="
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_PXOR,
	     zydis.ZYDIS_MNEMONIC_XORPS,
	     zydis.ZYDIS_MNEMONIC_ANDPD,
	     zydis.ZYDIS_MNEMONIC_ANDPS:
		if is_vector_register(&writer.operands[0]) {
			write_vector_bitwise(writer, operation)
			return
		}
	case zydis.ZYDIS_MNEMONIC_ANDNPD, zydis.ZYDIS_MNEMONIC_ANDNPS:
		write_vector_and_not(writer)
		return
	}
	sign := operand_bits(writer) - 1
	source := operand_text(writer, 1)
	whole := whole_register(writer, operand_text(writer, 0))
	if whole != nil {
		util.rz_strbuf_setf(
			writer.output,
			"%s,%s,%s,0xffffffff,&,%s,=," + FLAGS,
			source,
			whole,
			operation,
			whole,
			sign,
		)
	} else {
		store := operand_text(writer, 0, .Store, operation)
		util.rz_strbuf_setf(writer.output, "%s,%s," + FLAGS, source, store, sign)
	}
}

// Find the first or the last bit which is set. zf says that there is none.
@(private = "file")
write_bit_scan :: proc "contextless" (writer: ^Writer) {
	// The loop starts after this many commas and the ones of the source.
	LOOP_START :: 12
	source := operand_text(writer, 1)
	destination := operand_text(writer, 0)
	if whole := whole_register(writer, destination); whole != nil {
		destination = whole
	}
	bits := operand_bits(writer)
	// The counter goes from the number of bits to 1.
	bit: [16]u8
	if writer.mnemonic == zydis.ZYDIS_MNEMONIC_BSF {
		util.snprintf(raw_data(bit[:]), len(bit), "%u,-", bits)
	} else {
		util.snprintf(raw_data(bit[:]), len(bit), "1,SWAP,-")
	}
	loop := LOOP_START + util.rz_str_char_count(source, ',')
	util.rz_strbuf_setf(
		writer.output,
		"%s,!,?{,1,zf,:=,BREAK,},0,zf,:=,%u,DUP,%s,1,<<,%s,&,?{,%s,%s,=,BREAK,},%d,REPEAT",
		source,
		bits,
		raw_data(bit[:]),
		source,
		raw_data(bit[:]),
		destination,
		c.int(loop),
	)
}

// Copy a bit to cf, and change it in the operand. A register is the signed
// offset of the bit from an address.
@(private = "file")
write_bit_test :: proc "contextless" (writer: ^Writer) {
	size := c.uint(writer.operands[0].size)
	bits := size * 8
	output := writer.output
	source := operand_text(writer, 1)
	load, store: [160]u8
	if x86_is_memory(&writer.operands[0]) && x86_is_register(&writer.operands[1]) {
		wrap: cstring = ""
		if c.int(writer.address_width) != writer.bits {
			wrap = ",0xffff,&" if writer.address_width == 16 else ",0xffffffff,&"
		}
		address: [128]u8
		util.snprintf(
			raw_data(address[:]),
			len(address),
			"%u,%u,%u,%s,~,>>>>,*,%s,+%s",
			size,
			c.uint(4 if size == 2 else 5 if size == 4 else 6),
			bits,
			source,
			operand_text(writer, 0, .Address),
			wrap,
		)
		util.snprintf(raw_data(load[:]), len(load), "%s,[%u]", raw_data(address[:]), size)
		util.snprintf(raw_data(store[:]), len(store), "%s,%%s=[%u]", raw_data(address[:]), size)
	} else {
		util.snprintf(raw_data(load[:]), len(load), "%s", operand_text(writer, 0))
		util.snprintf(raw_data(store[:]), len(store), "%s", operand_text(writer, 0, .Store, "%s"))
	}
	util.rz_strbuf_setf(
		output,
		"0,cf,:=,%u,%s,%%,1,<<,%s,&,?{,1,cf,:=,}",
		bits,
		source,
		raw_data(load[:]),
	)
	operation: cstring
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_BTS:
		operation = "|"
	case zydis.ZYDIS_MNEMONIC_BTC:
		operation = "^"
	case zydis.ZYDIS_MNEMONIC_BTR:
		operation = "&"
	case:
		return
	}
	util.rz_strbuf_appendf(
		output,
		",%u,%s,%%,1,<<,%s",
		bits,
		source,
		cstring("-1,^,") if writer.mnemonic == zydis.ZYDIS_MNEMONIC_BTR else cstring(""),
	)
	util.rz_strbuf_appendf(output, cstring(raw_data(store[:])), operation)
}

@(rodata, private = "file")
pushed_registers := [?]cstring{"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}

// Only esp needs another text: the value before the first push, which stays at
// the bottom of the stack.
@(private = "file")
write_push_all :: proc "contextless" (writer: ^Writer) {
	size, sp := writer.bits / 8, writer.sp
	util.rz_strbuf_setf(writer.output, "0,%s,+", sp)
	for name in pushed_registers {
		if name == "esp" {
			util.rz_strbuf_appendf(writer.output, ",%d,%s,-=,%s,=[%d]", size, sp, name, size)
		} else {
			util.rz_strbuf_appendf(writer.output, ",%d,%s,-=,%s,%s,=[%d]", size, sp, name, sp, size)
		}
	}
}

@(private = "file")
write_pop_all :: proc "contextless" (writer: ^Writer) {
	size, sp := writer.bits / 8, writer.sp
	#reverse for name, i in pushed_registers {
		if name == "esp" {
			// Its value is ignored.
			util.rz_strbuf_appendf(writer.output, "%d,%s,+=", size, sp)
		} else {
			util.rz_strbuf_appendf(writer.output, "%s,[%d],%d,%s,+=,%s,=", sp, size, size, sp, name)
		}
		if i != 0 {
			util.rz_strbuf_append(writer.output, ",")
		}
	}
}

// The register with the frame pointer which is pushed or popped
@(private = "file")
frame_register :: proc "contextless" (writer: ^Writer) -> cstring {
	BP :: 5
	class: zydis.ZydisRegisterClass = zydis.ZYDIS_REGCLASS_GPR64
	switch writer.width {
	case 2:
		class = zydis.ZYDIS_REGCLASS_GPR16
	case 4:
		class = zydis.ZYDIS_REGCLASS_GPR32
	}
	return zydis.ZydisRegisterGetString(zydis.ZydisRegisterEncode(class, BP))
}

@(private = "file")
write_enter :: proc "contextless" (writer: ^Writer) {
	output, width, sp, bp := writer.output, writer.width, writer.sp, writer.bp
	size := c.uint(writer.operands[0].imm.value.u & 0xffff)
	level := c.int(writer.operands[1].imm.value.u & 31)
	util.rz_strbuf_setf(output, "%s,%d,%s,-,=[%d],%d,%s,-=", frame_register(writer), width, sp, width, width, sp)
	// The frame pointers of the enclosing procedures, followed by the new one
	for _ in 1 ..< level {
		util.rz_strbuf_appendf(
			output,
			",%d,%s,-=,%s,[%d],%d,%s,-=,%s,=[%d]",
			width,
			bp,
			bp,
			width,
			width,
			sp,
			sp,
			width,
		)
	}
	if level != 0 {
		util.rz_strbuf_appendf(output, ",%d,%s,+,%d,%s,-=,%s,=[%d]", width * (level - 1), sp, width, sp, sp, width)
	}
	util.rz_strbuf_appendf(output, ",%d,%s,+,%s,=,%u,%s,-=", width * level, sp, bp, size, sp)
}

@(private = "file")
write_return :: proc "contextless" (writer: ^Writer) {
	width, sp, pc := writer.width, writer.sp, writer.pc
	cleanup: c.int
	if writer.operand_count_visible > 0 {
		cleanup = c.int(x86_immediate(writer.instruction, &writer.operands[0]))
	}
	is_far := writer.meta.branch_type == zydis.ZYDIS_BRANCH_TYPE_FAR
	if is_far && writer.mnemonic == zydis.ZYDIS_MNEMONIC_RET {
		util.rz_strbuf_setf(
			writer.output,
			"%s,[%d],%s,=,%d,%s,+,[2],cs,=,%d,%s,+=",
			sp,
			width,
			pc,
			width,
			sp,
			2 * width + cleanup,
			sp,
		)
	} else {
		util.rz_strbuf_setf(writer.output, "%s,[%d],%s,=,%d,%s,+=", sp, width, pc, width + cleanup, sp)
	}
}

// Append the assignments of cs and the program counter.
@(private = "file")
write_far_target :: proc "contextless" (writer: ^Writer) {
	target := &writer.operands[0]
	if target.type == zydis.ZYDIS_OPERAND_TYPE_POINTER {
		util.rz_strbuf_appendf(
			writer.output,
			"0x%x,cs,=,0x%x,%s,=",
			c.uint(target.ptr.segment),
			c.uint(target.ptr.offset),
			writer.pc,
		)
	} else if x86_is_memory(target) {
		// The offset is followed by the segment.
		address := operand_text(writer, 0, .Address)
		util.rz_strbuf_appendf(
			writer.output,
			"%d,%s,+,[2],%s,[%d],%s,=,cs,=",
			writer.width,
			address,
			address,
			writer.width,
			writer.pc,
		)
	}
}

// The register which a function of position independent code sets to its return
// address: mov reg, [esp]; ret
@(private = "file")
thunk_register :: proc "contextless" (analysis: ^Analysis, address: u64) -> cstring {
	@(static, rodata)
	names := [8]cstring{"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}
	code: [4]u8
	if analysis.cb.read_at == nil || !analysis.cb.read_at(analysis, address, raw_data(code[:]), len(code)) {
		return nil
	}
	is_load := code[0] == 0x8b && code[1] & 0xc7 == 4 // 00rrr100
	is_from_stack := code[2] & 0x3f == 0x24 // --100100, the scale is ignored
	if !is_load || !is_from_stack || code[3] != 0xc3 {
		return nil
	}
	return names[code[1] >> 3 & 7]
}

@(private = "file")
write_call :: proc "contextless" (writer: ^Writer) {
	output, width, sp, pc := writer.output, writer.width, writer.sp, writer.pc
	if writer.meta.branch_type == zydis.ZYDIS_BRANCH_TYPE_FAR {
		util.rz_strbuf_setf(
			output,
			"%d,%s,-=,cs,%s,=[%d],%d,%s,-=,%s,%s,=[%d],",
			width,
			sp,
			sp,
			width,
			width,
			sp,
			pc,
			sp,
			width,
		)
		write_far_target(writer)
		return
	}
	operand := &writer.operands[0]
	if x86_is_immediate(operand) && writer.bits != 16 {
		name := thunk_register(writer.analysis, x86_immediate(writer.instruction, operand))
		if name != nil {
			util.rz_strbuf_setf(output, "0x%llx,%s,=", writer.address + u64(writer.length), name)
			return
		}
	}
	target := operand_text(writer, 0)
	// The target is read before the return address is pushed.
	is_stack_pointer :=
		x86_is_register(operand) &&
		zydis.ZydisRegisterGetId(operand.reg.value) == zydis.ZydisRegisterGetId(zydis.ZYDIS_REGISTER_RSP)
	util.rz_strbuf_setf(
		output,
		"%s%s,%s,%d,%s,-=,%s,=[%d],%s,=",
		target,
		cstring(",NUM") if is_stack_pointer else cstring(""),
		pc,
		width,
		sp,
		sp,
		width,
		pc,
	)
}

@(private = "file")
write_jump :: proc "contextless" (writer: ^Writer) {
	if writer.meta.branch_type == zydis.ZYDIS_BRANCH_TYPE_FAR {
		write_far_target(writer)
		return
	}
	operand := &writer.operands[0]
	if x86_is_immediate(operand) {
		target := x86_immediate(writer.instruction, operand)
		if writer.bits == 16 {
			target += writer.address & 0xf0000
		}
		util.rz_strbuf_setf(writer.output, "0x%llx,%s,=", target, writer.pc)
		return
	}
	if x86_is_absolute(operand) && writer.bits == 16 {
		// The segment is a part of the address.
		util.rz_strbuf_setf(
			writer.output,
			"4,%s,<<,0x%llx,+,[%d],%s,=",
			zydis.ZydisRegisterGetString(operand.mem.segment),
			u64(operand.mem.disp.value) & x86_mask(u32(writer.address_width)),
			writer.width,
			writer.pc,
		)
		return
	}
	target := operand_text(writer, 0)
	util.rz_strbuf_setf(writer.output, "%s,%s,=", target, writer.pc)
	if x86_is_register(operand) {
		value := rz_analysis_value_new()
		value.reg = regs.rz_reg_get(writer.analysis.reg, target, c.int(regs.Register_Type.Gpr))
		writer.op.src[0] = value
	}
}

@(private = "file")
write_exchange_and_add :: proc "contextless" (writer: ^Writer) {
	first, second := &writer.operands[0], &writer.operands[1]
	sign := operand_bits(writer) - 1
	source := operand_text(writer, 1)
	is_same := x86_is_register(first) && first.reg.value == second.reg.value
	if !is_same {
		util.rz_strbuf_setf(writer.output, "%s,NUM,", operand_text(writer, 0))
	}
	util.rz_strbuf_appendf(
		writer.output,
		"%s,%s,%u,$o,of,:=,%u,$s,sf,:=,$z,zf,:=,%u,$c,cf,:=,$p,pf,:=,3,$c,af,:=",
		source,
		operand_text(writer, 0, .Store, "+"),
		sign,
		sign,
		sign,
	)
	if !is_same {
		util.rz_strbuf_appendf(writer.output, ",%s,=", source)
	}
}

@(private = "file")
write_arithmetic :: proc "contextless" (writer: ^Writer) {
	bits := operand_bits(writer)
	sign := bits - 1
	output := writer.output
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_ADD:
		source := operand_text(writer, 1)
		util.rz_strbuf_setf(
			output,
			"%s,%s,%u,$o,of,:=,%u,$s,sf,:=,$z,zf,:=,%u,$c,cf,:=,$p,pf,:=,3,$c,af,:=",
			source,
			operand_text(writer, 0, .Store, "+"),
			sign,
			sign,
			sign,
		)
	case zydis.ZYDIS_MNEMONIC_SUB:
		// The source may depend on the destination, so it is read before that
		// is written.
		source := operand_text(writer, 1)
		util.rz_strbuf_setf(
			output,
			"%s,0x%llx,-,!,%s,%s,%u,$o,^,of,:=,%u,$s,sf,:=,$z,zf,:=,$p,pf,:=,%u,$b,cf,:=,4,$b,af,:=",
			source,
			u64(1) << sign,
			source,
			operand_text(writer, 0, .Store, "-"),
			sign,
			sign,
			bits,
		)
	case zydis.ZYDIS_MNEMONIC_INC, zydis.ZYDIS_MNEMONIC_DEC:
		// cf is not changed.
		is_increment := writer.mnemonic == zydis.ZYDIS_MNEMONIC_INC
		util.rz_strbuf_setf(
			output,
			"%s,%u,$o,of,:=,%u,$s,sf,:=,$z,zf,:=,$p,pf,:=,%s,af,:=",
			operand_text(writer, 0, .Store, "++" if is_increment else "--"),
			sign,
			sign,
			cstring("3,$c") if is_increment else cstring("4,$b"),
		)
	case zydis.ZYDIS_MNEMONIC_NEG:
		value := operand_text(writer, 0)
		util.rz_strbuf_setf(
			output,
			"%s,!,!,cf,:=,15,%s,&,!,!,af,:=,%s,0,-,%s",
			value,
			value,
			value,
			operand_text(writer, 0, .Store),
		)
		write_result_flags(writer, value, bits)
		util.rz_strbuf_appendf(output, ",0x%llx,%s,-,!,of,:=", u64(1) << sign, value)
	case zydis.ZYDIS_MNEMONIC_OR:
		source := operand_text(writer, 1)
		util.rz_strbuf_setf(
			output,
			"%s,%s,%u,$s,sf,:=,$z,zf,:=,$p,pf,:=,0,of,:=,0,cf,:=",
			source,
			operand_text(writer, 0, .Store, "|"),
			sign,
		)
	case zydis.ZYDIS_MNEMONIC_TEST:
		source := operand_text(writer, 1)
		util.rz_strbuf_setf(
			output,
			"0,%s,%s,&,==,$z,zf,:=,$p,pf,:=,%u,$s,sf,:=,0,cf,:=,0,of,:=",
			source,
			operand_text(writer, 0),
			sign,
		)
	case zydis.ZYDIS_MNEMONIC_ANDN:
		util.rz_strbuf_setf(
			output,
			"-1,%s,^,%s,&,%s,=,$z,zf,:=,%u,$s,sf,:=,0,cf,:=,0,of,:=",
			operand_text(writer, 1),
			operand_text(writer, 2),
			operand_text(writer, 0),
			sign,
		)
	}
}

// aad and aam, whose base usually is 10
@(private = "file")
write_decimal_adjustment :: proc "contextless" (writer: ^Writer) {
	base := c.uint(u8(writer.operands[0].imm.value.u))
	if writer.mnemonic == zydis.ZYDIS_MNEMONIC_AAD {
		util.rz_strbuf_setf(writer.output, "%u,ah,*,al,+,0xff,&,ax,=", base)
	} else {
		util.rz_strbuf_setf(writer.output, "%u,al,/,ah,=,%u,al,%%,al,=", base, base)
	}
	write_result_flags(writer, "al", 8)
}

@(private = "file")
write_push_of_flags :: proc "contextless" (writer: ^Writer) {
	flags: cstring = "flags" if writer.bits == 16 else "eflags"
	width, sp := writer.width, writer.sp
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_PUSHF, zydis.ZYDIS_MNEMONIC_PUSHFD, zydis.ZYDIS_MNEMONIC_PUSHFQ:
		util.rz_strbuf_setf(writer.output, "%d,%s,-=,%s,%s,=[%d]", width, sp, flags, sp, width)
	case:
		if width == 2 && writer.bits != 16 {
			util.rz_strbuf_setf(
				writer.output,
				"0xffff0000,%s,&=,%s,[2],%s,|=,2,%s,+=",
				flags,
				sp,
				flags,
				sp,
			)
		} else {
			util.rz_strbuf_setf(writer.output, "%s,[%d],%s,=,%d,%s,+=", sp, width, flags, width, sp)
		}
	}
}

// source,destination with an operation before the =
@(private = "file")
write_assignment :: proc "contextless" (writer: ^Writer, operation: cstring = "", access := Access.Load) {
	source := operand_text(writer, 1, access)
	util.rz_strbuf_setf(writer.output, "%s,%s", source, operand_text(writer, 0, .Store, operation))
}

// The vector register is read as one of its halves of 64 bits.
@(private = "file")
write_byte_extraction :: proc "contextless" (writer: ^Writer) {
	// The bits above the lowest 4 of the index are ignored.
	index := u32(writer.operands[2].imm.value.u & 15)
	util.rz_strbuf_setf(
		writer.output,
		"%u,%s%s,>>,0xff,&,%s",
		index % 8 * 8,
		zydis.ZydisRegisterGetString(writer.operands[1].reg.value),
		cstring("l") if index < 8 else cstring("h"),
		operand_text(writer, 0, .Store),
	)
}

// The ESIL of the instructions without operands
@(private = "file")
fixed_text :: proc "contextless" (mnemonic: zydis.ZydisMnemonic) -> cstring {
	switch mnemonic {
	case zydis.ZYDIS_MNEMONIC_AAA:
		return "15,al,&,9,<,af,|,?{,0x106,ax,+=,1,af,:=,1,cf,:=,}{,0,af,:=,0,cf,:=,},15,al,&="
	case zydis.ZYDIS_MNEMONIC_CBW:
		return "al,ax,=,7,ax,>>,?{,0xff00,ax,|=,}"
	case zydis.ZYDIS_MNEMONIC_CDQ:
		return "0,edx,=,31,eax,>>,?{,0xffffffff,edx,=,}"
	case zydis.ZYDIS_MNEMONIC_CDQE:
		return "eax,rax,=,31,rax,>>,?{,0xffffffff00000000,rax,|=,}"
	case zydis.ZYDIS_MNEMONIC_CLC:
		return "0,cf,:="
	case zydis.ZYDIS_MNEMONIC_CLD:
		return "0,df,:="
	case zydis.ZYDIS_MNEMONIC_CLI:
		return "0,if,:="
	case zydis.ZYDIS_MNEMONIC_CMC:
		return "cf,!,cf,="
	case zydis.ZYDIS_MNEMONIC_CPUID:
		// GenuineIntel
		return "0xa,eax,=,0x756E6547,ebx,=,0x6C65746E,ecx,=,0x49656E69,edx,="
	case zydis.ZYDIS_MNEMONIC_CWDE:
		return "ax,eax,=,15,eax,>>,?{,0xffff0000,eax,|=,}"
	case zydis.ZYDIS_MNEMONIC_FNOP, zydis.ZYDIS_MNEMONIC_NOP, zydis.ZYDIS_MNEMONIC_PAUSE:
		return ","
	case zydis.ZYDIS_MNEMONIC_INT1:
		return "1,$"
	case zydis.ZYDIS_MNEMONIC_INT3:
		return "3,$"
	case zydis.ZYDIS_MNEMONIC_INTO:
		return "of,?{,4,$,}"
	case zydis.ZYDIS_MNEMONIC_SALC:
		return "cf,0,-,al,="
	case zydis.ZYDIS_MNEMONIC_STC:
		return "1,cf,:="
	case zydis.ZYDIS_MNEMONIC_STD:
		return "1,df,:="
	case zydis.ZYDIS_MNEMONIC_STI:
		return "1,if,:="
	case zydis.ZYDIS_MNEMONIC_VMCALL, zydis.ZYDIS_MNEMONIC_VMMCALL:
		return "0,$"
	}
	return nil
}

@(private = "file")
write_instruction :: proc "contextless" (writer: ^Writer, counter: cstring) {
	output, width, sp, pc := writer.output, writer.width, writer.sp, writer.pc
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_STOSB,
	     zydis.ZYDIS_MNEMONIC_STOSW,
	     zydis.ZYDIS_MNEMONIC_STOSD,
	     zydis.ZYDIS_MNEMONIC_STOSQ:
		write_string_access(writer, .Store)
	case zydis.ZYDIS_MNEMONIC_LODSB,
	     zydis.ZYDIS_MNEMONIC_LODSW,
	     zydis.ZYDIS_MNEMONIC_LODSD,
	     zydis.ZYDIS_MNEMONIC_LODSQ:
		write_string_access(writer, .Load)
	case zydis.ZYDIS_MNEMONIC_MOVSD:
		// This is also the name of a move of a floating point value.
		if is_vector_register(&writer.operands[0]) || is_vector_register(&writer.operands[1]) {
			write_vector_move(writer)
		} else {
			write_string_move(writer)
		}
	case zydis.ZYDIS_MNEMONIC_MOVSB, zydis.ZYDIS_MNEMONIC_MOVSW, zydis.ZYDIS_MNEMONIC_MOVSQ:
		write_string_move(writer)
	case zydis.ZYDIS_MNEMONIC_COMISS,
	     zydis.ZYDIS_MNEMONIC_UCOMISS,
	     zydis.ZYDIS_MNEMONIC_VCOMISS,
	     zydis.ZYDIS_MNEMONIC_VUCOMISS:
		writer.op.type = OP_TYPE_SIMD | OP_TYPE_CMP
	case zydis.ZYDIS_MNEMONIC_LDDQU,
	     zydis.ZYDIS_MNEMONIC_MOV,
	     zydis.ZYDIS_MNEMONIC_MOVAPD,
	     zydis.ZYDIS_MNEMONIC_MOVAPS,
	     zydis.ZYDIS_MNEMONIC_MOVDQ2Q,
	     zydis.ZYDIS_MNEMONIC_MOVDQA,
	     zydis.ZYDIS_MNEMONIC_MOVDQU,
	     zydis.ZYDIS_MNEMONIC_MOVHPD,
	     zydis.ZYDIS_MNEMONIC_MOVHPS,
	     zydis.ZYDIS_MNEMONIC_MOVLPD,
	     zydis.ZYDIS_MNEMONIC_MOVLPS,
	     zydis.ZYDIS_MNEMONIC_MOVNTDQ,
	     zydis.ZYDIS_MNEMONIC_MOVNTDQA,
	     zydis.ZYDIS_MNEMONIC_MOVNTPD,
	     zydis.ZYDIS_MNEMONIC_MOVNTPS,
	     zydis.ZYDIS_MNEMONIC_MOVQ,
	     zydis.ZYDIS_MNEMONIC_MOVSS,
	     zydis.ZYDIS_MNEMONIC_MOVSX,
	     zydis.ZYDIS_MNEMONIC_MOVSXD,
	     zydis.ZYDIS_MNEMONIC_MOVUPD,
	     zydis.ZYDIS_MNEMONIC_MOVUPS,
	     zydis.ZYDIS_MNEMONIC_MOVZX:
		write_move(writer)
	case zydis.ZYDIS_MNEMONIC_MOVD:
		if is_vector_register(&writer.operands[0]) || is_vector_register(&writer.operands[1]) {
			write_vector_move(writer)
		}
	case zydis.ZYDIS_MNEMONIC_PEXTRB:
		write_byte_extraction(writer)
	case zydis.ZYDIS_MNEMONIC_MOVBE:
		write_swapping_move(writer)
	case zydis.ZYDIS_MNEMONIC_ROL,
	     zydis.ZYDIS_MNEMONIC_ROR,
	     zydis.ZYDIS_MNEMONIC_RCL,
	     zydis.ZYDIS_MNEMONIC_RCR,
	     zydis.ZYDIS_MNEMONIC_SHL,
	     zydis.ZYDIS_MNEMONIC_SHR,
	     zydis.ZYDIS_MNEMONIC_SAR,
	     zydis.ZYDIS_MNEMONIC_SHLD,
	     zydis.ZYDIS_MNEMONIC_SHRD:
		write_shift(writer)
	case zydis.ZYDIS_MNEMONIC_SHLX, zydis.ZYDIS_MNEMONIC_SHRX, zydis.ZYDIS_MNEMONIC_SARX:
		write_plain_shift(writer)
	case zydis.ZYDIS_MNEMONIC_AAD, zydis.ZYDIS_MNEMONIC_AAM:
		write_decimal_adjustment(writer)
	case zydis.ZYDIS_MNEMONIC_ADD,
	     zydis.ZYDIS_MNEMONIC_ANDN,
	     zydis.ZYDIS_MNEMONIC_DEC,
	     zydis.ZYDIS_MNEMONIC_INC,
	     zydis.ZYDIS_MNEMONIC_NEG,
	     zydis.ZYDIS_MNEMONIC_OR,
	     zydis.ZYDIS_MNEMONIC_SUB,
	     zydis.ZYDIS_MNEMONIC_TEST:
		write_arithmetic(writer)
	case zydis.ZYDIS_MNEMONIC_ADC, zydis.ZYDIS_MNEMONIC_SBB:
		write_sum_with_carry(writer)
	case zydis.ZYDIS_MNEMONIC_CMP,
	     zydis.ZYDIS_MNEMONIC_CMPSB,
	     zydis.ZYDIS_MNEMONIC_CMPSD,
	     zydis.ZYDIS_MNEMONIC_CMPSQ,
	     zydis.ZYDIS_MNEMONIC_CMPSW:
		write_comparison(writer)
	case zydis.ZYDIS_MNEMONIC_LEA:
		write_assignment(writer, access = .Address)
	case zydis.ZYDIS_MNEMONIC_PUSHAD:
		write_push_all(writer)
	case zydis.ZYDIS_MNEMONIC_POPAD:
		write_pop_all(writer)
	case zydis.ZYDIS_MNEMONIC_ENTER:
		write_enter(writer)
	case zydis.ZYDIS_MNEMONIC_LEAVE:
		util.rz_strbuf_setf(
			output,
			"%s,%s,=,%s,[%d],%s,=,%d,%s,+=",
			writer.bp,
			sp,
			sp,
			width,
			frame_register(writer),
			width,
			sp,
		)
	case zydis.ZYDIS_MNEMONIC_PUSH:
		value := operand_text(writer, 0)
		util.rz_strbuf_setf(output, "%s,%d,%s,-,=[%d],%d,%s,-=", value, width, sp, width, width, sp)
	case zydis.ZYDIS_MNEMONIC_POP:
		store := operand_text(writer, 0, .Store)
		util.rz_strbuf_setf(output, "%s,[%d],%d,%s,+=,%s", sp, width, width, sp, store)
	case zydis.ZYDIS_MNEMONIC_PUSHF,
	     zydis.ZYDIS_MNEMONIC_PUSHFD,
	     zydis.ZYDIS_MNEMONIC_PUSHFQ,
	     zydis.ZYDIS_MNEMONIC_POPF,
	     zydis.ZYDIS_MNEMONIC_POPFD,
	     zydis.ZYDIS_MNEMONIC_POPFQ:
		write_push_of_flags(writer)
	case zydis.ZYDIS_MNEMONIC_RET,
	     zydis.ZYDIS_MNEMONIC_IRET,
	     zydis.ZYDIS_MNEMONIC_IRETD,
	     zydis.ZYDIS_MNEMONIC_IRETQ:
		write_return(writer)
	case zydis.ZYDIS_MNEMONIC_SYSRET:
		util.rz_strbuf_setf(output, "%s,%s,=", cstring("rcx") if writer.bits == 64 else cstring("ecx"), pc)
	case zydis.ZYDIS_MNEMONIC_INT:
		util.rz_strbuf_setf(output, "%d,$", c.int(x86_immediate(writer.instruction, &writer.operands[0])))
	case zydis.ZYDIS_MNEMONIC_LOOP:
		target := operand_text(writer, 0)
		util.rz_strbuf_setf(output, "1,%s,-=,%s,?{,%s,%s,=,}", counter, counter, target, pc)
	case zydis.ZYDIS_MNEMONIC_LOOPE, zydis.ZYDIS_MNEMONIC_LOOPNE:
		target := operand_text(writer, 0)
		zero: cstring = "zf" if writer.mnemonic == zydis.ZYDIS_MNEMONIC_LOOPE else "zf,!"
		util.rz_strbuf_setf(output, "1,%s,-=,%s,?{,%s,?{,%s,%s,=,},}", counter, counter, zero, target, pc)
	case zydis.ZYDIS_MNEMONIC_CALL:
		write_call(writer)
	case zydis.ZYDIS_MNEMONIC_JMP:
		write_jump(writer)
	case zydis.ZYDIS_MNEMONIC_IN,
	     zydis.ZYDIS_MNEMONIC_INSB,
	     zydis.ZYDIS_MNEMONIC_INSD,
	     zydis.ZYDIS_MNEMONIC_INSW:
		if x86_is_immediate(&writer.operands[1]) {
			writer.op.val = x86_immediate(writer.instruction, &writer.operands[1])
		}
	case zydis.ZYDIS_MNEMONIC_OUT,
	     zydis.ZYDIS_MNEMONIC_OUTSB,
	     zydis.ZYDIS_MNEMONIC_OUTSD,
	     zydis.ZYDIS_MNEMONIC_OUTSW:
		if x86_is_immediate(&writer.operands[0]) {
			writer.op.val = x86_immediate(writer.instruction, &writer.operands[0])
		}
	case zydis.ZYDIS_MNEMONIC_KXORW,
	     zydis.ZYDIS_MNEMONIC_PXOR,
	     zydis.ZYDIS_MNEMONIC_VPXOR,
	     zydis.ZYDIS_MNEMONIC_VPXORD,
	     zydis.ZYDIS_MNEMONIC_VPXORQ,
	     zydis.ZYDIS_MNEMONIC_VXORPD,
	     zydis.ZYDIS_MNEMONIC_VXORPS,
	     zydis.ZYDIS_MNEMONIC_XOR,
	     zydis.ZYDIS_MNEMONIC_XORPS:
		write_bitwise(writer, "^")
	case zydis.ZYDIS_MNEMONIC_AND,
	     zydis.ZYDIS_MNEMONIC_ANDNPD,
	     zydis.ZYDIS_MNEMONIC_ANDNPS,
	     zydis.ZYDIS_MNEMONIC_ANDPD,
	     zydis.ZYDIS_MNEMONIC_ANDPS:
		write_bitwise(writer, "&")
	case zydis.ZYDIS_MNEMONIC_NOT:
		util.rz_strbuf_setf(output, "-1,%s", operand_text(writer, 0, .Store, "^"))
	case zydis.ZYDIS_MNEMONIC_BSF, zydis.ZYDIS_MNEMONIC_BSR:
		write_bit_scan(writer)
	case zydis.ZYDIS_MNEMONIC_BSWAP:
		write_byte_swap(writer)
	case zydis.ZYDIS_MNEMONIC_PSUBB,
	     zydis.ZYDIS_MNEMONIC_PSUBD,
	     zydis.ZYDIS_MNEMONIC_PSUBQ,
	     zydis.ZYDIS_MNEMONIC_PSUBSB,
	     zydis.ZYDIS_MNEMONIC_PSUBSW,
	     zydis.ZYDIS_MNEMONIC_PSUBUSB,
	     zydis.ZYDIS_MNEMONIC_PSUBUSW,
	     zydis.ZYDIS_MNEMONIC_PSUBW:
		write_assignment(writer, "-")
	case zydis.ZYDIS_MNEMONIC_MULPD,
	     zydis.ZYDIS_MNEMONIC_MULPS,
	     zydis.ZYDIS_MNEMONIC_MULSD,
	     zydis.ZYDIS_MNEMONIC_MULSS:
		write_assignment(writer, "*")
	case zydis.ZYDIS_MNEMONIC_ADDPD,
	     zydis.ZYDIS_MNEMONIC_ADDPS,
	     zydis.ZYDIS_MNEMONIC_ADDSD,
	     zydis.ZYDIS_MNEMONIC_ADDSS,
	     zydis.ZYDIS_MNEMONIC_ADDSUBPD,
	     zydis.ZYDIS_MNEMONIC_ADDSUBPS:
		write_assignment(writer, "+")
	case zydis.ZYDIS_MNEMONIC_DIV, zydis.ZYDIS_MNEMONIC_IDIV:
		write_quotient(writer)
	case zydis.ZYDIS_MNEMONIC_MUL, zydis.ZYDIS_MNEMONIC_IMUL:
		write_product(writer)
	case zydis.ZYDIS_MNEMONIC_MULX:
		write_plain_product(writer)
	case zydis.ZYDIS_MNEMONIC_XCHG:
		first, second := operand_text(writer, 0), operand_text(writer, 1)
		util.rz_strbuf_setf(
			output,
			"%s,NUM,%s,NUM,%s,%s,=",
			first,
			second,
			operand_text(writer, 0, .Store),
			second,
		)
	case zydis.ZYDIS_MNEMONIC_XADD:
		write_exchange_and_add(writer)
	case zydis.ZYDIS_MNEMONIC_BT,
	     zydis.ZYDIS_MNEMONIC_BTC,
	     zydis.ZYDIS_MNEMONIC_BTR,
	     zydis.ZYDIS_MNEMONIC_BTS:
		write_bit_test(writer)
	case:
		if text := fixed_text(writer.mnemonic); text != nil {
			util.rz_strbuf_set(output, text)
		} else if condition := jump_condition(writer.mnemonic); condition != nil {
			target := operand_text(writer, 0)
			util.rz_strbuf_setf(output, "%s,?{,%s,%s,=,}", condition, target, pc)
		} else if move := move_condition(writer.mnemonic); move != nil {
			store := operand_text(writer, 0, .Store)
			if writer.operand_count_visible == 1 {
				util.rz_strbuf_setf(output, "%s,%s", move, store)
			} else {
				source := operand_text(writer, 1)
				util.rz_strbuf_setf(output, "%s,?{,%s,%s,}", move, source, store)
			}
		}
	}
}

// Clear the upper half of the 64 bit registers whose lower half was written.
@(private = "file")
write_zero_extension :: proc "contextless" (writer: ^Writer) {
	for &operand in writer.operands[:writer.operand_count] {
		register: zydis.ZydisRegister = zydis.ZYDIS_REGISTER_NONE
		if x86_is_register(&operand) && operand.actions & zydis.ZYDIS_OPERAND_ACTION_MASK_WRITE != 0 {
			register = operand.reg.value
		} else if x86_is_memory(&operand) && writer.meta.category == zydis.ZYDIS_CATEGORY_STRINGOP {
			register = operand.mem.base
		}
		if zydis.ZydisRegisterGetClass(register) != zydis.ZYDIS_REGCLASS_GPR32 {
			continue
		}
		whole := whole_register(writer, zydis.ZydisRegisterGetString(register))
		if whole == nil {
			continue
		}
		if cstring(util.rz_strbuf_get(writer.output)) == "," {
			// Nothing else happens.
			util.rz_strbuf_setf(writer.output, "0xffffffff,%s,&=", whole)
		} else {
			util.rz_strbuf_appendf(writer.output, ",0xffffffff,%s,&=", whole)
		}
	}
}

// Repeat the ESIL of a string instruction as its prefix says.
@(private = "file")
write_repetition :: proc "contextless" (writer: ^Writer, counter: cstring) {
	condition: cstring = ""
	switch writer.mnemonic {
	case zydis.ZYDIS_MNEMONIC_CMPSB,
	     zydis.ZYDIS_MNEMONIC_CMPSD,
	     zydis.ZYDIS_MNEMONIC_CMPSQ,
	     zydis.ZYDIS_MNEMONIC_CMPSW:
		is_until_equal := writer.attributes & zydis.ZYDIS_ATTRIB_HAS_REPNE != 0
		condition = "!,!,zf,!,&," if is_until_equal else "!,!,zf,&,"
	}
	prologue: [32]u8
	util.snprintf(raw_data(prologue[:]), len(prologue), "%s,!,?{,BREAK,},", counter)
	util.rz_strbuf_prepend(writer.output, cstring(raw_data(prologue[:])))
	util.rz_strbuf_appendf(writer.output, ",%s,--=,%s,%s?{,5,GOTO,}", counter, counter, condition)
}

x86_write_esil :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^X86_Instruction) {
	writer := Writer {
		instruction = instruction,
		analysis    = analysis,
		op          = op,
		output      = &op.esil,
		width       = c.int(instruction.operand_width) / 8,
		bits        = analysis.bits,
	}
	switch analysis.bits {
	case 16:
		writer.pc, writer.sp, writer.bp = "ip", "sp", "bp"
	case 32:
		writer.pc, writer.sp, writer.bp = "eip", "esp", "ebp"
	case:
		writer.pc, writer.sp, writer.bp = "rip", "rsp", "rbp"
	}
	// The counter of string instructions and loops
	counter: cstring = "rcx"
	switch instruction.address_width {
	case 16:
		counter = "cx"
	case 32:
		counter = "ecx"
	}
	write_instruction(&writer, counter)
	if util.rz_strbuf_is_empty(writer.output) {
		return
	}
	switch instruction.mnemonic {
	case zydis.ZYDIS_MNEMONIC_AND,
	     zydis.ZYDIS_MNEMONIC_BSF,
	     zydis.ZYDIS_MNEMONIC_BSR,
	     zydis.ZYDIS_MNEMONIC_CPUID,
	     zydis.ZYDIS_MNEMONIC_MOV,
	     zydis.ZYDIS_MNEMONIC_MOVSX,
	     zydis.ZYDIS_MNEMONIC_MOVSXD,
	     zydis.ZYDIS_MNEMONIC_MOVZX,
	     zydis.ZYDIS_MNEMONIC_XOR:
		// These write the whole register.
	case:
		if analysis.bits == 64 {
			write_zero_extension(&writer)
		}
	}
	REPETITIONS :: zydis.ZYDIS_ATTRIB_HAS_REP | zydis.ZYDIS_ATTRIB_HAS_REPE | zydis.ZYDIS_ATTRIB_HAS_REPNE
	if instruction.attributes & REPETITIONS != 0 {
		write_repetition(&writer, counter)
	}
}
