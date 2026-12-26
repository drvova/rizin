// SPDX-FileCopyrightText: 2008-2020 pancake
// SPDX-FileCopyrightText: 2008-2020 unlogic
// SPDX-FileCopyrightText: 2008-2020 emvivre
// SPDX-License-Identifier: LGPL-3.0-only

// The x86 assembler: how the operands select an encoding.
package rz_arch

import util "rz:util/odin"

X86NZ_MAX_OPERANDS :: 3

@(private = "file")
Distance :: enum {
	Default,
	Short,
	Far,
}

@(private = "file")
Line :: struct {
	has_bnd:  bool,
	distance: Distance,
	// The ones which are missing are nil.
	operands: [X86NZ_MAX_OPERANDS]X86nz_Operand,
	count:    int,
}

@(private = "file")
is_memory :: proc "contextless" (operand: X86nz_Operand) -> bool {
	_, ok := operand.(X86nz_Memory)
	return ok
}

@(private = "file")
is_rm :: proc "contextless" (operand: X86nz_Operand) -> bool {
	#partial switch o in operand {
	case X86nz_Memory:
		return true
	case X86nz_Register:
		return o.class == .General
	}
	return false
}

@(private = "file")
general_register :: proc "contextless" (operand: X86nz_Operand) -> (register: X86nz_Register, ok: bool) {
	register = operand.(X86nz_Register) or_return
	return register, register.class == .General
}

@(private = "file")
is_accumulator :: proc "contextless" (operand: X86nz_Operand) -> bool {
	register, ok := general_register(operand)
	return ok && register.number == X86NZ_ACC
}

@(private = "file")
is_register :: proc "contextless" (operand: X86nz_Operand, number, size: int) -> bool {
	register, ok := general_register(operand)
	return ok && register.number == number && register.size == size
}

// The size which a register or a keyword gives, or 0
@(private = "file")
explicit_size :: proc "contextless" (operand: X86nz_Operand) -> int {
	switch o in operand {
	case X86nz_Immediate:
		return o.size
	case X86nz_Memory:
		return o.size
	case X86nz_Register:
		return o.size
	}
	return 0
}

// Memory of an unknown size has the one of the registers in the address.
@(private = "file")
size_of_operand :: proc "contextless" (operand: X86nz_Operand) -> int {
	if m, ok := operand.(X86nz_Memory); ok && m.size == 0 {
		return m.address_size
	}
	return explicit_size(operand)
}

// The size of an operation with one operand in a register or in memory. Its
// opcode has two variants, for one byte and for more.
@(private = "file")
operation_size :: proc "contextless" (operand: X86nz_Operand) -> (size: int, is_wide: u32, ok: bool) {
	size = size_of_operand(operand)
	return size, u32(size > 1), is_rm(operand) && size > 0 && size <= 8
}

// The size which two registers or memory operands have in common
@(private = "file")
common_size :: proc "contextless" (a, b: X86nz_Operand) -> (size: int, is_wide: u32, ok: bool) {
	if !is_rm(a) || !is_rm(b) || (is_memory(a) && is_memory(b)) {
		return
	}
	first, second := explicit_size(a), explicit_size(b)
	if first != 0 && second != 0 && first != second {
		return
	}
	size = max(first, second)
	return size, u32(size > 1), true
}

@(private = "file")
report :: proc "contextless" (definition: ^X86nz_Definition, message: cstring, location := #caller_location) {
	procedure, file := location.procedure, location.file_path
	util.rz_log(
		cstring(raw_data(procedure)),
		cstring(raw_data(file)),
		u32(location.line),
		.Error,
		nil,
		"assembler: x86.nz: %s: %s\n",
		definition.mnemonic,
		message,
	)
}

@(private = "file")
encode_string :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	selected := int(definition.size)
	if line.count == 0 {
		return x86nz_put_head(e, definition.opcode, selected)
	}
	if line.count != len(definition.operands) {
		return false
	}
	size := selected if selected != 0 else 2 if e.bits == 16 else 4
	address := X86NZ_ABSOLUTE
	for role, i in definition.operands {
		operand := line.operands[i]
		switch role {
		case .None:
			return false
		case .Accumulator:
			if !is_register(operand, X86NZ_ACC, size) {
				return false
			}
		case .Port:
			if !is_register(operand, X86NZ_DX, 2) {
				return false
			}
		case .Source, .Destination:
			m, ok := operand.(X86nz_Memory)
			if !ok || (m.size != 0 && m.size != size) || m.index != X86NZ_NO_REGISTER || m.displacement != 0 {
				return false
			}
			base, segment := X86NZ_SI, X86NZ_DS
			if role == .Destination {
				base, segment = X86NZ_DI, X86NZ_ES
			}
			if m.base != base || (address.address_size != 0 && address.address_size != m.address_size) {
				return false
			}
			address.address_size = m.address_size
			if m.segment != X86NZ_NO_REGISTER && m.segment != segment {
				if role == .Destination {
					return false
				}
				address.segment = m.segment
			}
		}
	}
	return x86nz_put_head(e, definition.opcode, selected, {}, address)
}

@(private = "file")
encode_arithmetic_immediate :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	destination: X86nz_Operand,
	immediate: X86nz_Immediate,
) -> (
	ok: bool,
) {
	size, is_wide := operation_size(destination) or_return
	is_short := size > 1 && immediate.magnitude < 128
	if size == 1 && !x86nz_immediate_fits(immediate, 1) {
		report(definition, "the immediate value exceeds bounds (imm > 255)")
		return false
	}
	if is_accumulator(destination) && !is_short {
		opcode := u32(definition.extension) << 3 | 4 | is_wide
		return x86nz_put_head(e, opcode, size) && x86nz_put_immediate(e, immediate, size)
	}
	opcode := 0x83 if is_short else 0x80 | is_wide
	return(
		x86nz_put_extended(e, opcode, size, definition.extension, destination) &&
		x86nz_put_immediate(e, immediate, 1 if is_short else size) \
	)
}

@(private = "file")
encode_arithmetic :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	destination, source := line.operands[0], line.operands[1]
	if line.count != 2 {
		return false
	}
	if immediate, ok := source.(X86nz_Immediate); ok {
		return encode_arithmetic_immediate(e, definition, destination, immediate)
	}
	if !is_rm(destination) || !is_rm(source) {
		return false
	}
	size, is_wide, ok := common_size(destination, source)
	if !ok {
		report(definition, "mismatched operand sizes")
		return false
	}
	opcode := u32(definition.extension) << 3 | is_wide
	if is_memory(source) {
		return x86nz_put_reg_rm(e, opcode | 2, size, destination.(X86nz_Register), source)
	}
	return x86nz_put_reg_rm(e, opcode, size, source.(X86nz_Register), destination)
}

@(private = "file")
encode_test :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	a, b := line.operands[0], line.operands[1]
	if line.count != 2 {
		report(definition, "invalid operands")
		return false
	}
	if immediate, is_immediate := b.(X86nz_Immediate); is_immediate {
		size, is_wide := operation_size(a) or_return
		return x86nz_put_extended(e, 0xf6 | is_wide, size, 0, a) && x86nz_put_immediate(e, immediate, size)
	}
	size, is_wide := common_size(a, b) or_return
	if is_memory(b) {
		a, b = b, a
	}
	return x86nz_put_reg_rm(e, 0x84 | is_wide, size, b.(X86nz_Register), a)
}

@(private = "file")
encode_unary :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	size, is_wide := operation_size(line.operands[0]) or_return
	return line.count == 1 && x86nz_put_extended(e, 0xf6 | is_wide, size, definition.extension, line.operands[0])
}

@(private = "file")
encode_imul :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	if line.count < 2 {
		return encode_unary(e, definition, line)
	}
	destination := general_register(line.operands[0]) or_return
	source, factor := line.operands[1], line.operands[2]
	size := destination.size
	if size < 2 {
		return false
	}
	if line.count == 2 {
		immediate, is_immediate := source.(X86nz_Immediate)
		if !is_immediate {
			common_size(destination, source) or_return
			return x86nz_put_reg_rm(e, 0x0faf, size, destination, source)
		}
		if immediate.magnitude == max(u64) {
			report(definition, "immediate operand exceeds max value (imm == -1)")
			return false
		}
		source, factor = destination, immediate
	}
	immediate := factor.(X86nz_Immediate) or_return
	common_size(destination, source) or_return
	value := i64(x86nz_immediate_bits(immediate))
	is_short := value >= i64(min(i8)) && value <= i64(max(i8))
	return(
		x86nz_put_reg_rm(e, 0x6b if is_short else 0x69, size, destination, source) &&
		x86nz_put_immediate(e, immediate, 1 if is_short else size) \
	)
}

@(private = "file")
encode_shift :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination, count := line.operands[0], line.operands[1]
	if line.count == 1 {
		// "rcl mem [reg]" is an alias for "rcl mem [reg], 1"
		count = X86nz_Immediate {
			magnitude = 1,
		}
	}
	size, is_wide := operation_size(destination) or_return
	if line.count > 2 {
		return false
	}
	immediate, is_immediate := count.(X86nz_Immediate)
	if !is_immediate {
		return(
			is_register(count, X86NZ_CX, 1) &&
			x86nz_put_extended(e, 0xd2 | is_wide, size, definition.extension, destination) \
		)
	}
	if !x86nz_is_byte(immediate) {
		report(definition, "the immediate value exceeds bounds (imm > 255 or imm < -128)")
		return false
	}
	if x86nz_immediate_bits(immediate) == 1 {
		return x86nz_put_extended(e, 0xd0 | is_wide, size, definition.extension, destination)
	}
	return(
		x86nz_put_extended(e, 0xc0 | is_wide, size, definition.extension, destination) &&
		x86nz_put_immediate(e, immediate, 1) \
	)
}

@(private = "file")
encode_step :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	if line.count != 1 {
		report(definition, "invalid operands")
		return false
	}
	operand := line.operands[0]
	size, is_wide := operation_size(operand) or_return
	if register, in_register := operand.(X86nz_Register); in_register && size > 1 && e.bits != 64 {
		return x86nz_put_in_opcode(e, 0x40 | u32(definition.extension) << 3, size, register)
	}
	return x86nz_put_extended(e, 0xfe | is_wide, size, definition.extension, operand)
}

@(private = "file")
encode_bit_scan :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination := general_register(line.operands[0]) or_return
	source := line.operands[1]
	size, _ := common_size(destination, source) or_return
	return line.count == 2 && size > 1 && x86nz_put_reg_rm(e, definition.opcode, size, destination, source)
}

@(private = "file")
encode_bswap :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	register := general_register(line.operands[0]) or_return
	return(
		line.count == 1 &&
		register.size > 2 &&
		x86nz_put_in_opcode(e, definition.opcode, register.size, register) \
	)
}

@(private = "file")
encode_xadd :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	source := general_register(line.operands[1]) or_return
	size, is_wide := common_size(line.operands[0], source) or_return
	return line.count == 2 && x86nz_put_reg_rm(e, definition.opcode | is_wide, size, source, line.operands[0])
}

@(private = "file")
encode_xchg :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	a, b := line.operands[0], line.operands[1]
	size, is_wide := common_size(a, b) or_return
	if line.count != 2 {
		return false
	}
	if is_memory(b) {
		a, b = b, a
	}
	source := b.(X86nz_Register)
	destination, in_register := a.(X86nz_Register)
	if in_register && size > 1 {
		// In 64-bit mode 0x90 is nop, which does not clear the upper half of
		// rax like "xchg eax, eax"
		is_nop := is_accumulator(a) && is_accumulator(b) && size == 4 && e.bits == 64
		if is_accumulator(a) && !is_nop {
			return x86nz_put_in_opcode(e, 0x90, size, source)
		}
		if is_accumulator(b) && !is_nop {
			return x86nz_put_in_opcode(e, 0x90, size, destination)
		}
	}
	return x86nz_put_reg_rm(e, definition.opcode | is_wide, size, source, a)
}

@(private = "file")
encode_cmov :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination := general_register(line.operands[0]) or_return
	source := line.operands[1]
	size, _ := common_size(destination, source) or_return
	if line.count != 2 || size < 2 {
		return false
	}
	if m, is_m := source.(X86nz_Memory);
	   is_m && m.base == X86NZ_NO_REGISTER && m.index != X86NZ_NO_REGISTER && m.scale == 2 {
		// [eax*2] is shorter as [eax+eax]
		m.base, m.scale = m.index, 1
		source = m
	}
	return x86nz_put_reg_rm(e, definition.opcode, size, destination, source)
}

@(private = "file")
encode_set :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	operand := line.operands[0]
	size := explicit_size(operand)
	return(
		line.count == 1 &&
		is_rm(operand) &&
		(size == 1 || size == 0) &&
		x86nz_put_extended(e, definition.opcode, 0, 0, operand) \
	)
}

@(private = "file")
encode_mov_extended :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination := general_register(line.operands[0]) or_return
	source := line.operands[1].(X86nz_Memory) or_return
	size := max(source.size, 1)
	return(
		line.count == 2 &&
		size <= 2 &&
		size < destination.size &&
		x86nz_put_reg_rm(e, definition.opcode | u32(size == 2), destination.size, destination, source) \
	)
}

@(private = "file")
encode_mov_immediate :: proc "contextless" (
	e: ^X86nz_Encoder,
	destination: X86nz_Operand,
	immediate: X86nz_Immediate,
) -> (
	ok: bool,
) {
	size, is_wide := operation_size(destination) or_return
	register, in_register := destination.(X86nz_Register)
	if in_register && size < 8 {
		return(
			x86nz_put_in_opcode(e, 0xb0 | is_wide << 3, size, register) &&
			x86nz_put_immediate(e, immediate, size) \
		)
	}
	if in_register && !x86nz_immediate_extends(immediate, 4, 8) {
		x86nz_put_in_opcode(e, 0xb8, size, register) or_return
		x86nz_put(e, x86nz_immediate_bits(immediate), 8)
		return true
	}
	return x86nz_put_extended(e, 0xc6 | is_wide, size, 0, destination) && x86nz_put_immediate(e, immediate, size)
}

// To or from a control or debug register, which always have the native size
@(private = "file")
encode_mov_system :: proc "contextless" (
	e: ^X86nz_Encoder,
	system: X86nz_Register,
	other: X86nz_Operand,
	to_system: bool,
) -> (
	ok: bool,
) {
	register := general_register(other) or_return
	if register.size != (8 if e.bits == 64 else 4) {
		return false
	}
	opcode: u32 = 0x0f22 if to_system else 0x0f20
	if system.class == .Debug {
		opcode |= 1
	} else {
		switch system.number {
		case 0, 2, 3, 4:
		case:
			return false
		}
	}
	return x86nz_put_reg_rm(e, opcode, 0, system, register)
}

@(private = "file")
encode_mov_segment :: proc "contextless" (
	e: ^X86nz_Encoder,
	segment: X86nz_Register,
	rm: X86nz_Operand,
	to_segment: bool,
) -> bool {
	size := explicit_size(rm)
	if !is_rm(rm) || (size != 0 && size != 2) || (to_segment && segment.number == X86NZ_CS) {
		return false
	}
	if to_segment {
		return x86nz_put_reg_rm(e, 0x8e, 0, segment, rm)
	}
	// Memory has always 16 bits, only a register is extended
	return x86nz_put_reg_rm(e, 0x8c, 0 if is_memory(rm) else 2, segment, rm)
}

// The accumulator from an absolute address, which has the size of the mode
@(private = "file")
encode_mov_offset :: proc "contextless" (
	e: ^X86nz_Encoder,
	size: int,
	is_wide: u32,
	source: X86nz_Memory,
) -> (
	ok: bool,
) {
	switch e.bits {
	case 16:
		if source.displacement < i64(min(i16)) || source.displacement > i64(max(u16)) {
			return false
		}
	case 32:
		if source.displacement < i64(min(i32)) || source.displacement > i64(max(u32)) {
			return false
		}
	}
	x86nz_put_head(e, 0xa0 | is_wide, size, {}, source) or_return
	x86nz_put(e, u64(source.displacement), e.bits / 8)
	return true
}

@(private = "file")
encode_mov :: proc "contextless" (e: ^X86nz_Encoder, line: ^Line) -> (ok: bool) {
	destination, source := line.operands[0], line.operands[1]
	if line.count != 2 {
		return false
	}
	if immediate, is_immediate := source.(X86nz_Immediate); is_immediate {
		return encode_mov_immediate(e, destination, immediate)
	}
	to, _ := destination.(X86nz_Register)
	from, _ := source.(X86nz_Register)
	switch {
	case to.class == .Control, to.class == .Debug:
		return encode_mov_system(e, to, source, true)
	case from.class == .Control, from.class == .Debug:
		return encode_mov_system(e, from, destination, false)
	case to.class == .Segment:
		return encode_mov_segment(e, to, source, true)
	case from.class == .Segment:
		return encode_mov_segment(e, from, destination, false)
	}
	size, is_wide := common_size(destination, source) or_return
	if m, is_load := source.(X86nz_Memory); is_load {
		if is_accumulator(destination) && m.address_size == 0 {
			return encode_mov_offset(e, size, is_wide, m)
		}
		return x86nz_put_reg_rm(e, 0x8a | is_wide, size, to, source)
	}
	if m, is_store := destination.(X86nz_Memory); is_store {
		is_frame := m.address_size > 2 && m.base == X86NZ_BP && m.index == X86NZ_NO_REGISTER
		return(
			x86nz_put_head(e, 0x88 | is_wide, size, from, destination) &&
			x86nz_put_address(e, from.number, m, is_wide = is_frame) \
		)
	}
	return x86nz_put_reg_rm(e, 0x88 | is_wide, size, from, destination)
}

@(private = "file")
encode_movabs :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination := general_register(line.operands[0]) or_return
	immediate := line.operands[1].(X86nz_Immediate) or_return
	if line.count != 2 || destination.size != 8 {
		return false
	}
	x86nz_put_in_opcode(e, definition.opcode, 8, destination) or_return
	x86nz_put(e, x86nz_immediate_bits(immediate), 8)
	return true
}

// The address relative to the next instruction, if 4 bytes are enough. An
// absolute one would be the same, but not after the code has been moved.
@(private = "file")
relative_address :: proc "contextless" (
	e: ^X86nz_Encoder,
	destination: X86nz_Register,
	m: X86nz_Memory,
) -> X86nz_Memory {
	prefixes := int(destination.size != 4 || destination.number >= 8) + int(m.segment != X86NZ_NO_REGISTER)
	// opcode, ModRM and displacement have 6 bytes
	next := e.pc + u64(e.length + prefixes + 6)
	distance := i64(u64(m.displacement) - next)
	if distance < i64(min(i32)) || distance > i64(max(i32)) {
		return m
	}
	relative := m
	relative.base, relative.address_size, relative.displacement = X86NZ_IP, 8, distance
	return relative
}

@(private = "file")
encode_lea :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination := general_register(line.operands[0]) or_return
	if line.count != 2 || destination.size < 2 {
		return false
	}
	source: X86nz_Memory
	#partial switch operand in line.operands[1] {
	case X86nz_Immediate:
		source = X86NZ_ABSOLUTE
		source.displacement = i64(x86nz_immediate_bits(operand))
	case X86nz_Memory:
		source = operand
	case:
		return false
	}
	if e.bits == 64 && source.address_size == 0 {
		source = relative_address(e, destination, source)
	}
	return x86nz_put_reg_rm(e, definition.opcode, destination.size, destination, source)
}

@(private = "file")
encode_les :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination := general_register(line.operands[0]) or_return
	return(
		line.count == 2 &&
		destination.size > 1 &&
		is_memory(line.operands[1]) &&
		x86nz_put_reg_rm(e, definition.opcode, destination.size, destination, line.operands[1]) \
	)
}

// The operand size of push, pop and indirect branches: 0 if it is the one of the
// mode, 2 or 4 if a prefix has to select it.
@(private = "file")
stack_size :: proc "contextless" (e: ^X86nz_Encoder, size: int) -> (selected: int, ok: bool) {
	if size == 0 || size * 8 == e.bits {
		return 0, true
	}
	return size, size == 2 || (size == 4 && e.bits == 16)
}

@(private = "file")
encode_stack_segment :: proc "contextless" (e: ^X86nz_Encoder, segment: int, is_pop: bool) -> bool {
	opcode := u32(is_pop)
	switch segment {
	case X86NZ_FS:
		return x86nz_put_head(e, 0x0fa0 | opcode)
	case X86NZ_GS:
		return x86nz_put_head(e, 0x0fa8 | opcode)
	}
	if e.bits == 64 || (is_pop && segment == X86NZ_CS) {
		return false
	}
	return x86nz_put_head(e, 6 | u32(segment) << 3 | opcode)
}

@(private = "file")
encode_push_immediate :: proc "contextless" (e: ^X86nz_Encoder, immediate: X86nz_Immediate) -> (ok: bool) {
	native := e.bits / 8
	size := native
	// 64-bit mode extends 4 bytes
	if immediate.size != 1 && !(immediate.size == 4 && e.bits == 64) {
		selected := stack_size(e, immediate.size) or_return
		size = selected if selected != 0 else native
	}
	is_short := x86nz_immediate_extends(immediate, 1, size)
	if immediate.size == 1 && !is_short {
		return false
	}
	x86nz_put_head(e, 0x6a if is_short else 0x68, 0 if size == 8 else size) or_return
	if is_short {
		x86nz_put(e, x86nz_immediate_bits(immediate), 1)
		return true
	}
	return x86nz_put_immediate(e, immediate, size)
}

@(private = "file")
encode_push_pop :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	is_pop := definition.form == .Pop
	if line.count == 0 && !is_pop {
		// "push" has always been accepted for "push 0"
		return encode_push_immediate(e, {})
	}
	if line.count != 1 {
		return false
	}
	operand := line.operands[0]
	register, in_register := operand.(X86nz_Register)
	if in_register && register.class == .Segment {
		return encode_stack_segment(e, register.number, is_pop)
	}
	if immediate, is_immediate := operand.(X86nz_Immediate); is_immediate && !is_pop {
		return encode_push_immediate(e, immediate)
	}
	if !is_rm(operand) {
		return false
	}
	size := stack_size(e, explicit_size(operand)) or_return
	if in_register {
		return x86nz_put_in_opcode(e, definition.opcode, size, register)
	}
	if is_pop {
		return x86nz_put_extended(e, 0x8f, size, 0, operand)
	}
	return x86nz_put_extended(e, 0xff, size, 6, operand)
}

@(private = "file")
encode_in_out :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	data, port := line.operands[0], line.operands[1]
	if definition.form == .Out {
		data, port = port, data
	}
	size := explicit_size(data)
	if line.count != 2 || !is_accumulator(data) || size > 4 {
		return false
	}
	opcode := definition.opcode | u32(size > 1)
	if is_register(port, X86NZ_DX, 2) {
		return x86nz_put_head(e, opcode | 8, size)
	}
	immediate := port.(X86nz_Immediate) or_return
	return(
		x86nz_is_byte(immediate) &&
		x86nz_put_head(e, opcode, size) &&
		x86nz_put_immediate(e, immediate, 1) \
	)
}

@(private = "file")
encode_int :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	immediate := line.operands[0].(X86nz_Immediate) or_return
	return(
		line.count == 1 &&
		x86nz_is_byte(immediate) &&
		x86nz_put_head(e, definition.opcode) &&
		x86nz_put_immediate(e, immediate, 1) \
	)
}

@(private = "file")
encode_ascii_adjust :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	if line.count != 0 {
		return encode_int(e, definition, line)
	}
	DEFAULT_BASE :: 10
	x86nz_put_opcode(e, definition.opcode)
	x86nz_put(e, DEFAULT_BASE, 1)
	return true
}

@(private = "file")
encode_ret :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	opcode := definition.opcode
	if line.distance == .Far {
		opcode |= 8
	}
	if line.count == 0 {
		return x86nz_put_head(e, opcode | 1)
	}
	immediate := line.operands[0].(X86nz_Immediate) or_return
	return line.count == 1 && x86nz_put_head(e, opcode) && x86nz_put_immediate(e, immediate, 2)
}

// The distance to the target from the end of an instruction with this many
// further bytes, if 4 bytes are enough for it. The addresses of 16-bit and
// 32-bit code wrap around.
@(private = "file")
branch_distance :: proc "contextless" (
	e: ^X86nz_Encoder,
	target: X86nz_Immediate,
	size: int,
) -> (
	distance: i64,
	ok: bool,
) {
	next := e.pc + u64(e.length + size)
	address := x86nz_immediate_bits(target)
	if e.bits != 64 && x86nz_immediate_fits(target, 4) {
		address = u64(u32(address))
	}
	distance = i64(address - next)
	if distance >= i64(min(i32)) && distance <= i64(max(i32)) {
		return distance, true
	}
	if e.bits == 64 || address > u64(max(u32)) || next > u64(max(u32)) {
		return
	}
	return i64(i32(distance)), true
}

@(private = "file")
put_short_branch :: proc "contextless" (e: ^X86nz_Encoder, opcode: u32, target: X86nz_Immediate) -> (ok: bool) {
	distance := branch_distance(e, target, 2) or_return
	if distance < i64(min(i8)) || distance > i64(max(i8)) {
		return false
	}
	x86nz_put_opcode(e, opcode)
	x86nz_put(e, u64(distance), 1)
	return true
}

// To an address. 16-bit code only needs a prefix for another 64 KB.
@(private = "file")
put_near_branch :: proc "contextless" (e: ^X86nz_Encoder, opcode: u32, target: X86nz_Immediate) -> (ok: bool) {
	SEGMENT :: u64(max(u16))
	if e.bits == 16 {
		SIZE :: 3
		next := e.pc + u64(e.length + SIZE)
		is_same_segment :=
			x86nz_immediate_bits(target) ~ next <= SEGMENT || (target.negative && next <= SEGMENT)
		if distance, is_near := branch_distance(e, target, SIZE);
		   is_near && (is_same_segment || (distance >= i64(min(i16)) && distance <= i64(max(i16)))) {
			x86nz_put_opcode(e, opcode)
			x86nz_put(e, u64(distance), 2)
			return true
		}
		x86nz_put(e, 0x66, 1)
	}
	distance := branch_distance(e, target, 5) or_return
	x86nz_put_opcode(e, opcode)
	x86nz_put(e, u64(distance), 4)
	return true
}

// Through a register or memory
@(private = "file")
put_indirect_branch :: proc "contextless" (
	e: ^X86nz_Encoder,
	extension: u8,
	operand: X86nz_Operand,
) -> (
	ok: bool,
) {
	if !is_rm(operand) {
		return false
	}
	size := explicit_size(operand)
	if size == 4 && e.bits == 64 && !is_memory(operand) {
		// "call eax" has always been accepted for "call rax"
		size = 0
	}
	selected := stack_size(e, size) or_return
	// The 16-bit forms do not exist on all processors in 64-bit mode
	return !(selected != 0 && e.bits == 64) && x86nz_put_extended(e, 0xff, selected, extension, operand)
}

@(private = "file")
encode_call :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	if line.count != 1 {
		return false
	}
	if target, ok := line.operands[0].(X86nz_Immediate); ok {
		return put_near_branch(e, definition.opcode, target)
	}
	return put_indirect_branch(e, 2, line.operands[0])
}

@(private = "file")
encode_jmp :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	if line.count != 1 {
		return false
	}
	target, ok := line.operands[0].(X86nz_Immediate)
	if !ok {
		return line.distance == .Default && put_indirect_branch(e, 4, line.operands[0])
	}
	// The short form has no variant with bnd
	if !line.has_bnd && put_short_branch(e, 0xeb, target) {
		return true
	}
	return line.distance == .Default && put_near_branch(e, definition.opcode, target)
}

@(private = "file")
encode_jcc :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	target := line.operands[0].(X86nz_Immediate) or_return
	if line.count != 1 {
		return false
	}
	if put_short_branch(e, 0x70 | definition.opcode & 0xf, target) {
		return true
	}
	if line.distance != .Default {
		return false
	}
	if e.bits == 16 {
		x86nz_put(e, 0x66, 1)
	}
	distance := branch_distance(e, target, 6) or_return
	x86nz_put_opcode(e, definition.opcode)
	x86nz_put(e, u64(distance), 4)
	return true
}

@(private = "file")
encode_loop :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	target := line.operands[0].(X86nz_Immediate) or_return
	if line.count != 1 {
		return false
	}
	next := e.pc + u64(e.length + 2)
	address := x86nz_immediate_bits(target)
	if e.bits == 16 && address ~ next <= u64(max(u16)) {
		// The addresses of a segment wrap around
		target = {
			magnitude = next + u64(i64(i16(address - next))),
		}
	}
	return put_short_branch(e, definition.opcode, target)
}

@(private = "file")
encode_memory :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> (ok: bool) {
	m := line.operands[0].(X86nz_Memory) or_return
	size := int(definition.size)
	return(
		line.count == 1 &&
		(size == 0 || m.size == 0 || m.size == size) &&
		x86nz_put_extended(e, definition.opcode, 0, definition.extension, m, definition.flags) \
	)
}

@(private = "file")
encode_load_word :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	operand := line.operands[0]
	size := explicit_size(operand)
	return(
		line.count == 1 &&
		is_rm(operand) &&
		(size == 0 || size == 2) &&
		x86nz_put_extended(e, definition.opcode, 0, definition.extension, operand) \
	)
}

@(private = "file")
encode_store_word :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	operand := line.operands[0]
	size := explicit_size(operand)
	if line.count != 1 || !is_rm(operand) {
		return false
	}
	if is_memory(operand) {
		if size != 0 && size != 2 {
			return false
		}
		size = 0
	} else if size < 2 {
		return false
	}
	return x86nz_put_extended(e, definition.opcode, size, definition.extension, operand)
}

@(private = "file")
fpu_register :: proc "contextless" (operand: X86nz_Operand) -> (number: u32, ok: bool) {
	register := operand.(X86nz_Register) or_return
	return u32(register.number), register.class == .Fpu
}

// st(i) as the destination swaps the reversed forms.
@(private = "file")
encode_fpu_arithmetic :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	extension := definition.extension
	if m, is_m := line.operands[0].(X86nz_Memory); is_m && line.count == 1 {
		switch size_of_operand(m) {
		case 4:
			return x86nz_put_extended(e, 0xd8, 0, extension, m)
		case 8:
			return x86nz_put_extended(e, 0xdc, 0, extension, m)
		}
		return false
	}
	destination := fpu_register(line.operands[0]) or_return
	source := fpu_register(line.operands[1]) or_return
	if line.count != 2 || (destination != 0 && source != 0) {
		return false
	}
	if destination == 0 {
		x86nz_put_opcode(e, 0xd8c0 | u32(extension) << 3 | source)
		return true
	}
	if extension >= 4 {
		extension ~= 1
	}
	x86nz_put_opcode(e, 0xdcc0 | u32(extension) << 3 | destination)
	return true
}

@(private = "file")
encode_fpu_pop :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination: u32 = 1
	if line.count != 0 {
		destination = fpu_register(line.operands[0]) or_return
		source := fpu_register(line.operands[1]) or_return
		if line.count != 2 || source != 0 {
			return false
		}
	}
	x86nz_put_opcode(e, definition.opcode | destination)
	return true
}

@(private = "file")
encode_fpu_register :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	number: u32 = 1
	if line.count != 0 || definition.extension == 0 {
		number = fpu_register(line.operands[0]) or_return
	}
	if line.count > 1 {
		return false
	}
	x86nz_put_opcode(e, definition.opcode | number)
	return true
}

@(private = "file")
encode_fpu_cmov :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	destination := fpu_register(line.operands[0]) or_return
	source := fpu_register(line.operands[1]) or_return
	if line.count != 2 || destination != 0 {
		return false
	}
	x86nz_put_opcode(e, definition.opcode | source)
	return true
}

// Memory with an integer of 2, 4 or 8 bytes
@(private = "file")
encode_fpu_integer :: proc "contextless" (
	e: ^X86nz_Encoder,
	definition: ^X86nz_Definition,
	line: ^Line,
) -> (
	ok: bool,
) {
	m := line.operands[0].(X86nz_Memory) or_return
	if line.count != 1 {
		return false
	}
	is_convert := definition.form == .Fpu_Convert
	switch size_of_operand(m) {
	case 2:
		return x86nz_put_extended(e, 0xdf if is_convert else 0xde, 0, definition.extension, m)
	case 4:
		return x86nz_put_extended(e, 0xdb if is_convert else 0xda, 0, definition.extension, m)
	case 8:
		return definition.opcode != 0 && x86nz_put_extended(e, definition.opcode, 0, definition.size, m)
	}
	return false
}

@(private = "file")
encode_fpu_status :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	if line.count == 1 && is_register(line.operands[0], X86NZ_ACC, 2) {
		return x86nz_put_head(e, 0xdfe0, flags = definition.flags)
	}
	return encode_memory(e, definition, line)
}

@(private = "file")
encode :: proc "contextless" (e: ^X86nz_Encoder, definition: ^X86nz_Definition, line: ^Line) -> bool {
	switch definition.form {
	case .Arithmetic:
		return encode_arithmetic(e, definition, line)
	case .Ascii_Adjust:
		return encode_ascii_adjust(e, definition, line)
	case .Bit_Scan:
		return encode_bit_scan(e, definition, line)
	case .Bswap:
		return encode_bswap(e, definition, line)
	case .Call:
		return encode_call(e, definition, line)
	case .Cdqe:
		size := 8 if e.bits == 64 else 0
		return line.count == 0 && e.bits != 16 && x86nz_put_head(e, definition.opcode, size)
	case .Cmov:
		return encode_cmov(e, definition, line)
	case .Fixed:
		return(
			line.count == 0 &&
			x86nz_put_head(e, definition.opcode, int(definition.size), flags = definition.flags) \
		)
	case .Fpu_Arithmetic:
		return encode_fpu_arithmetic(e, definition, line)
	case .Fpu_Cmov:
		return encode_fpu_cmov(e, definition, line)
	case .Fpu_Convert, .Fpu_Integer:
		return encode_fpu_integer(e, definition, line)
	case .Fpu_Pop:
		return encode_fpu_pop(e, definition, line)
	case .Fpu_Register:
		return encode_fpu_register(e, definition, line)
	case .Fpu_Status:
		return encode_fpu_status(e, definition, line)
	case .Imul:
		return encode_imul(e, definition, line)
	case .In, .Out:
		return encode_in_out(e, definition, line)
	case .Int:
		return encode_int(e, definition, line)
	case .Jcc:
		return encode_jcc(e, definition, line)
	case .Jmp:
		return encode_jmp(e, definition, line)
	case .Lea:
		return encode_lea(e, definition, line)
	case .Les:
		return encode_les(e, definition, line)
	case .Load_Word:
		return encode_load_word(e, definition, line)
	case .Loop:
		return encode_loop(e, definition, line)
	case .Memory:
		return encode_memory(e, definition, line)
	case .Mov:
		return encode_mov(e, line)
	case .Mov_Extended:
		return encode_mov_extended(e, definition, line)
	case .Movabs:
		return encode_movabs(e, definition, line)
	case .Pop, .Push:
		return encode_push_pop(e, definition, line)
	case .Ret:
		return encode_ret(e, definition, line)
	case .Set:
		return encode_set(e, definition, line)
	case .Shift:
		return encode_shift(e, definition, line)
	case .Step:
		return encode_step(e, definition, line)
	case .Store_Word:
		return encode_store_word(e, definition, line)
	case .String:
		return encode_string(e, definition, line)
	case .Test:
		return encode_test(e, definition, line)
	case .Unary:
		return encode_unary(e, definition, line)
	case .Xadd:
		return encode_xadd(e, definition, line)
	case .Xchg:
		return encode_xchg(e, definition, line)
	}
	return false
}

@(private = "file")
read_mnemonic :: proc "contextless" (text: ^string) -> string {
	x86nz_skip_space(text)
	size := 0
	for size < len(text) && !x86nz_is_space(text[size]) {
		size += 1
	}
	mnemonic := text[:size]
	text^ = text[size:]
	return mnemonic
}

// The byte of a prefix which is written in front of the mnemonic
@(private = "file")
mnemonic_prefix :: proc "contextless" (word: string) -> (prefix: u8, is_bnd: bool) {
	for name in ([?]cstring{"rep", "repe", "repz"}) {
		if x86nz_word_is(word, name) {
			return 0xf3, false
		}
	}
	for name in ([?]cstring{"repne", "repnz"}) {
		if x86nz_word_is(word, name) {
			return 0xf2, false
		}
	}
	if x86nz_word_is(word, "bnd") {
		return 0xf2, true
	}
	return
}

@(private = "file")
parse_operands :: proc "contextless" (text: string, line: ^Line, is_branch: bool) -> (ok: bool) {
	rest := text
	for !x86nz_at_end(&rest) {
		if line.count == X86NZ_MAX_OPERANDS {
			return false
		}
		part, has_comma := x86nz_read_until(&rest, ',')
		line.operands[line.count] = x86nz_parse_operand(part, is_branch) or_return
		line.count += 1
		if has_comma && x86nz_at_end(&rest) {
			return false
		}
	}
	return true
}

x86nz_encode_line :: proc "contextless" (e: ^X86nz_Encoder, text: string) -> (ok: bool) {
	rest := text
	line: Line
	mnemonic := read_mnemonic(&rest)
	prefix: u8
	prefix, line.has_bnd = mnemonic_prefix(mnemonic)
	if prefix != 0 {
		x86nz_put(e, u64(prefix), 1)
		mnemonic = read_mnemonic(&rest)
	}
	definition: ^X86nz_Definition
	for &candidate in x86nz_definitions {
		if x86nz_word_is(mnemonic, candidate.mnemonic) {
			definition = &candidate
			break
		}
	}
	if definition == nil ||
	   (line.has_bnd && .Bnd not_in definition.flags) ||
	   (e.bits == 64 && .Not_64 in definition.flags) {
		return false
	}
	is_branch := false
	#partial switch definition.form {
	case .Jcc, .Jmp:
		is_branch = true
		if x86nz_accept_word(&rest, "short") {
			line.distance = .Short
		}
	case .Call, .Loop:
		is_branch = true
	case .Ret:
		if x86nz_accept_word(&rest, "far") {
			line.distance = .Far
		}
	}
	parse_operands(rest, &line, is_branch) or_return
	return encode(e, definition, &line)
}
