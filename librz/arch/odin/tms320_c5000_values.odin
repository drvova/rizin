// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers, the memory and the conditions of the C5000 families as RzIL.
package rz_arch

import il "rz:il/odin"

// The data memory has 24 bits of byte addresses.
@(private = "file")
ADDRESS_WIDTH :: 24

// The bits of ST0_55.
C55_TC1 :: 13
C55_TC2 :: 12
C55_CARRY :: 11

// A register of the RzIL.
C55_Variable :: struct {
	name:  cstring,
	width: u32,
}

C55_Binary :: enum {
	Add,
	Sub,
	And,
	Or,
	Xor,
}

c55_register_info :: proc "contextless" (family: ^C55_Family, register: C55_Register) -> ^C55_Register_Info {
	return family.reg_info(register.cls, register.num, register.sub) if family.reg_info != nil else nil
}

// The register without the selection of a part.
c55_whole_info :: proc "contextless" (family: ^C55_Family, register: C55_Register) -> ^C55_Register_Info {
	return c55_register_info(family, {cls = register.cls, num = register.num})
}

// The variable of the whole register, if it has one.
c55_variable :: proc "contextless" (family: ^C55_Family, register: C55_Register) -> (variable: C55_Variable, ok: bool) {
	info := c55_whole_info(family, register)
	if info == nil || info.il_var == nil {
		return
	}
	return {info.il_var, u32(info.width)}, true
}

c55_get :: proc "contextless" (variable: C55_Variable) -> ^il.Pure {
	return il_varg(variable.name)
}

c55_set :: proc "contextless" (variable: C55_Variable, value: ^il.Pure) -> ^il.Effect {
	return il_setg(variable.name, value)
}

// Whether the register is the high or low word of an accumulator.
c55_is_half :: proc "contextless" (register: C55_Register) -> bool {
	return register.sub == .Hi || register.sub == .Lo
}

c55_is_bitwise :: proc "contextless" (operation: C55_Binary) -> bool {
	return operation == .And || operation == .Or || operation == .Xor
}

c55_combine :: proc "contextless" (operation: C55_Binary, a, b: ^il.Pure) -> ^il.Pure {
	switch operation {
	case .Add:
		return il_add(a, b)
	case .Sub:
		return il_sub(a, b)
	case .And:
		return il_logand(a, b)
	case .Or:
		return il_logor(a, b)
	case .Xor:
		return il_logxor(a, b)
	}
	return nil
}

@(private = "file")
truncate :: proc "contextless" (width: u32, value: ^il.Pure) -> ^il.Pure {
	return il_cast(width, il_false(), value)
}

// Widen the value with its sign or with zeros, or cut it.
c55_extend :: proc "contextless" (width: u32, value: ^il.Pure, is_unsigned: bool) -> ^il.Pure {
	return il_unsigned(width, value) if is_unsigned else il_signed(width, value)
}

// Convert the value from the first number of bits to the second one. Only
// widening depends on the sign.
c55_resize :: proc "contextless" (value: ^il.Pure, from, to: u32, is_unsigned: bool) -> ^il.Pure {
	return value if from == to else c55_extend(to, value, is_unsigned || from > to)
}

// The number of bits of a register or its part, zero without a variable.
c55_register_width :: proc "contextless" (family: ^C55_Family, register: C55_Register) -> u32 {
	variable, ok := c55_variable(family, register)
	if !ok {
		return 0
	}
	switch register.sub {
	case .Lo, .Hi:
		return 16
	case .Guard:
		return 8
	case .None:
	}
	return variable.width
}

@(private = "file")
read_register :: proc "contextless" (family: ^C55_Family, register: C55_Register) -> ^il.Pure {
	variable, ok := c55_variable(family, register)
	if !ok {
		return nil
	}
	value := c55_get(variable)
	switch register.sub {
	case .Lo:
		return truncate(16, value)
	case .Hi:
		return truncate(16, il_shiftr0(value, il_u8(16)))
	case .Guard:
		return truncate(8, il_shiftr0(value, il_u8(32)))
	case .None:
	}
	return value
}

// The value of a register or its part with the given number of bits. nil if it
// has no variable.
c55_register_value :: proc "contextless" (family: ^C55_Family, register: C55_Register, width: u32, is_unsigned: bool) -> ^il.Pure {
	present := c55_register_width(family, register)
	if present == 0 {
		return nil
	}
	return c55_resize(read_register(family, register), present, width, is_unsigned)
}

// The operand as 16 bits: the word of an accumulator or the lower bits of a
// register. nil if it has no variable.
c55_read_word :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure {
	value := c55_read(family, operand)
	if value == nil || c55_is_half(operand.reg) {
		return value
	}
	info := c55_whole_info(family, operand.reg)
	return truncate(16, value) if info != nil && info.width > 16 else value
}

// The multiplier takes 17 signed bits from an accumulator, ACx(32-16).
c55_multiplicand :: proc "contextless" (accumulator: C55_Variable) -> ^il.Pure {
	return il_signed(40, truncate(17, il_shiftr0(c55_get(accumulator), il_u8(16))))
}

// Round a value of 40 bits to its high word.
c55_rounded :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_logand(il_add(value, il_un(40, 0x8000)), il_un(40, 0xffffff0000))
}

// The memory operand with the extended address register: ARn is the lower half
// of XARn, which has the address.
c55_with_extended_pointer :: proc "contextless" (operand: C55_Operand) -> C55_Operand {
	result := operand
	if operand.kind == .Mem && operand.reg.cls == .Ar {
		result.reg.cls = .Xar
	}
	return result
}

// The number of bits which the memory operand reads or writes.
c55_access_width :: proc "contextless" (operand: ^C55_Operand) -> u32 {
	return u32(operand.access) if operand.access != 0 else 16
}

// The addressing modes for which most instructions are lifted.
c55_is_common_mode :: proc "contextless" (mode: C55_Address_Mode) -> bool {
	#partial switch mode {
	case .Indirect, .Postinc, .Postdec, .Idxreg, .Postadd, .Postsub, .Indexed, .Absolute, .Const_Idx, .Const_Idx_Pre, .Abs16:
		return true
	}
	return false
}

// Whether the memory operand is a word without a shift, a rounding or a
// selected byte.
c55_is_plain_memory :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Mem && operand.byte_sel == 0 && operand.shamt == 0 && !operand.sh_mem_reg_set && !operand.mem_round
}

c55_is_unshifted :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.shamt == 0 && !operand.sh_left && !operand.sh_by_reg
}

@(private = "file")
is_generic_mode :: proc "contextless" (family: ^C55_Family, mode: C55_Address_Mode) -> bool {
	if mode >= .Indirect && mode <= .Abs16 {
		return true
	}
	return family.arch == .C54x && (mode == .Direct || mode == .Bitrev || mode == .Bitrev_Sub || mode == .Mmr)
}

// The words by which the modes with an increment or decrement change the address
// register: a long operand has two.
@(private = "file")
pointer_step :: proc "contextless" (operand: ^C55_Operand) -> u64 {
	return 2 if operand.access == 32 else 1
}

@(private = "file")
index_value :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand, width: u32) -> ^il.Pure {
	index, ok := c55_variable(family, operand.index)
	return il_signed(width, c55_get(index)) if ok else nil
}

// The byte address for the modes that all families share. The modes which
// increment or decrement the register before the access have the new value of
// it, c55_post_effect() stores it. nil if the register has no variable.
@(export)
c55_generic_ea :: proc "c" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure {
	if family == nil || operand == nil {
		return nil
	}
	is_c54x := family.arch == .C54x
	unit := family.mem.addr_unit_log2
	address: ^il.Pure
	#partial switch operand.amode {
	case .Absolute:
		// *(#k23) of the C55x is a word address like the contents of the address
		// registers. *(#k24) of the C55x+ is a byte address.
		return il_un(ADDRESS_WIDTH, (operand.abs_addr & 0x7fffff) << unit if family.arch == .C55x else operand.abs_addr)
	case .Abs16:
		// The page register is above the unsigned constant.
		offset := il_un(ADDRESS_WIDTH, u64(u16(operand.disp)))
		if family.mem.page_reg != nil {
			page := il_unsigned(ADDRESS_WIDTH, il_varg(family.mem.page_reg))
			address = il_logor(il_shiftl0(page, il_u8(16)), offset)
		} else {
			address = offset
		}
	case .Direct, .Mmr:
		if !is_c54x {
			address = register_address(family, operand)
		} else if operand.amode == .Mmr {
			address = il_un(ADDRESS_WIDTH, operand.abs_addr)
		} else {
			// The offset is relative to the page DP, or to SP in the compiler mode.
			offset := u64(operand.disp & 0x7f)
			page := il_logand(il_unsigned(ADDRESS_WIDTH, il_varg("dp")), il_un(ADDRESS_WIDTH, 0x1ff))
			address = il_ite(
				il_non_zero(il_logand(il_varg("st1"), il_u16(0x4000))),
				il_add(il_unsigned(ADDRESS_WIDTH, il_varg("sp")), il_un(ADDRESS_WIDTH, offset)),
				il_logor(il_shiftl0(page, il_u8(7)), il_un(ADDRESS_WIDTH, offset)),
			)
		}
	case:
		address = register_address(family, operand)
	}
	if address != nil && unit != 0 {
		address = il_mul(address, il_un(ADDRESS_WIDTH, 1 << unit))
	}
	return address
}

@(private = "file")
register_address :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure {
	pointer, ok := c55_variable(family, operand.reg)
	if !ok {
		return nil
	}
	base := il_unsigned(ADDRESS_WIDTH, c55_get(pointer))
	#partial switch operand.amode {
	case .Indexed, .Const_Idx, .Const_Idx_Pre:
		return il_add(base, il_sn(ADDRESS_WIDTH, i64(operand.disp)))
	case .Idxreg:
		index := index_value(family, operand, ADDRESS_WIDTH)
		return il_add(base, index) if index != nil else base
	case .Idxscale:
		index := index_value(family, operand, ADDRESS_WIDTH)
		return il_add(base, il_shiftl0(index, il_u8(1))) if index != nil else base
	case .Preinc:
		return il_add(base, il_un(ADDRESS_WIDTH, pointer_step(operand)))
	case .Predec:
		return il_sub(base, il_un(ADDRESS_WIDTH, pointer_step(operand)))
	}
	return base
}

// The byte address of any memory operand, nil if it is not modelled.
c55_address :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure {
	if is_generic_mode(family, operand.amode) {
		return c55_generic_ea(family, operand)
	}
	return family.ea(family, operand) if family.ea != nil else nil
}

// The value of a constant, a register or the memory. nil if it is not modelled.
@(export)
c55_read :: proc "c" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure {
	if family == nil || operand == nil {
		return nil
	}
	#partial switch operand.kind {
	case .Imm:
		return il_un(u32(operand.width) if operand.width != 0 else 16, operand.imm)
	case .Reg:
		return read_register(family, operand.reg)
	case .Mem:
		address := c55_address(family, operand)
		return il_loadw(c55_access_width(operand), address) if address != nil else nil
	}
	return nil
}

// Replace a part of an accumulator, which is `position` bits above the lowest.
@(private = "file")
insert_part :: proc "contextless" (variable: C55_Variable, kept: u64, part: ^il.Pure, position: u64) -> ^il.Effect {
	shifted := il_shiftl0(part, il_u8(position)) if position != 0 else part
	return c55_set(variable, il_logor(il_logand(c55_get(variable), il_un(variable.width, kept)), shifted))
}

// Write a register, its part or the memory. This takes the value, also if it
// returns nil because the destination is not modelled.
@(export)
c55_write :: proc "c" (family: ^C55_Family, destination: ^C55_Operand, value: ^il.Pure) -> ^il.Effect {
	if family == nil || destination == nil || value == nil {
		il.rz_il_op_pure_free(value)
		return nil
	}
	#partial switch destination.kind {
	case .Reg:
		variable, ok := c55_variable(family, destination.reg)
		if !ok {
			break
		}
		if destination.reg.sub == .None {
			return c55_set(variable, value)
		}
		wide := il_unsigned(variable.width, value)
		#partial switch destination.reg.sub {
		case .Lo:
			return insert_part(variable, 0xffffff0000, wide, 0)
		case .Hi:
			return insert_part(variable, 0xff0000ffff, wide, 16)
		case .Guard:
			return insert_part(variable, 0x00ffffffff, il_logand(wide, il_un(variable.width, 0xff)), 32)
		}
		return c55_set(variable, wide)
	case .Mem:
		address := c55_address(family, destination)
		if address != nil {
			return il_storew(address, value)
		}
	}
	il.rz_il_op_pure_free(value)
	return nil
}

// Write the 16 bits of an arithmetic result to the word of an accumulator. The
// high word of the C55x+ extends the sign to the guard bits, which a move does
// not do.
c55_write_arithmetic_half :: proc "contextless" (family: ^C55_Family, destination: ^C55_Operand, value: ^il.Pure) -> ^il.Effect {
	variable, ok := c55_variable(family, destination.reg)
	if !ok || variable.width < 40 {
		il.rz_il_op_pure_free(value)
		return nil
	}
	if destination.reg.sub == .Hi {
		return insert_part(variable, 0xffff, il_signed(variable.width, value), 16)
	}
	return insert_part(variable, 0xffffff0000, il_unsigned(variable.width, value), 0)
}

// The value of the address register after the access, nil if it stays the same.
@(private = "file")
modified_pointer :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand, pointer: C55_Variable) -> ^il.Pure {
	width := u32(family.mem.ptr_width) if family.mem.ptr_width != 0 else 23
	#partial switch operand.amode {
	case .Preinc, .Postinc:
		return il_add(c55_get(pointer), il_un(width, pointer_step(operand)))
	case .Predec, .Postdec:
		return il_sub(c55_get(pointer), il_un(width, pointer_step(operand)))
	case .Postadd:
		index := index_value(family, operand, width)
		return il_add(c55_get(pointer), index) if index != nil else nil
	case .Postsub:
		index := index_value(family, operand, width)
		return il_sub(c55_get(pointer), index) if index != nil else nil
	case .Const_Idx_Pre:
		return il_add(c55_get(pointer), il_sn(width, i64(operand.disp)))
	}
	return nil
}

// The update of the address register after the access, nil if there is none.
@(export)
c55_post_effect :: proc "c" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Effect {
	if family == nil || operand == nil {
		return nil
	}
	pointer, ok := c55_variable(family, operand.reg)
	if !ok {
		return nil
	}
	value := modified_pointer(family, operand, pointer)
	return c55_set(pointer, value) if value != nil else nil
}

// The effect and then the updates of the address registers of the memory
// operands, in this order.
c55_with_updates :: proc "contextless" (family: ^C55_Family, effect: ^il.Effect, operands: ..^C55_Operand) -> ^il.Effect {
	result := effect
	for operand in operands {
		update := c55_post_effect(family, operand) if operand.kind == .Mem else nil
		if update != nil {
			result = il_seq(result, update)
		}
	}
	return result
}

// Like c55_with_updates() for an effect that writes a register, which can be
// the index of the update: mov *(ar0 + t0), t0.
c55_with_update_after :: proc "contextless" (family: ^C55_Family, effect: ^il.Effect, operand: ^C55_Operand, written: C55_Register) -> ^il.Effect {
	is_index := operand.index.cls == written.cls && operand.index.num == written.num
	if operand.kind != .Mem || (operand.amode != .Postadd && operand.amode != .Postsub) || !is_index {
		return c55_with_updates(family, effect, operand)
	}
	pointer, ok := c55_variable(family, operand.reg)
	value := modified_pointer(family, operand, pointer) if ok else nil
	if value == nil {
		return effect
	}
	return il_seq(il_setl("pointer", value), effect, c55_set(pointer, il_varl("pointer")))
}

// The bit of ST0_55 for the operand TC1 or TC2.
c55_test_flag :: proc "contextless" (operand: ^C55_Operand) -> (bit: u32, ok: bool) {
	if operand.kind == .Cond && operand.cond_is_flag && (operand.cond_flag == 4 || operand.cond_flag == 5) {
		return C55_TC1 if operand.cond_flag == 4 else C55_TC2, true
	}
	if operand.kind == .Reg && operand.reg.cls == .Tc && operand.reg.num < 2 {
		return C55_TC1 if operand.reg.num == 0 else C55_TC2, true
	}
	return
}

// Set the bit of ST0_55 if the condition is true, else clear it.
c55_set_flag :: proc "contextless" (bit: u32, condition: ^il.Pure) -> ^il.Effect {
	mask := u16(1) << bit
	set := il_logor(il_varg("st0_55"), il_u16(u64(mask)))
	cleared := il_logand(il_varg("st0_55"), il_u16(u64(~mask)))
	return il_setg("st0_55", il_ite(condition, set, cleared))
}

@(private = "file")
less_or_equal :: proc "contextless" (a, b: ^il.Pure, is_unsigned: bool) -> ^il.Pure {
	return il_ule(a, b) if is_unsigned else il_sle(a, b)
}

// Whether a is less than b. This duplicates both.
c55_less :: proc "contextless" (a, b: ^il.Pure, is_unsigned: bool) -> ^il.Pure {
	return il_and(less_or_equal(a, b, is_unsigned), il_inv(il_eq(il_dup(a), il_dup(b))))
}

// Compare two registers. An accumulator takes part with the lower 16 bits if the
// other one is an auxiliary or temporary register. nil if one of them has no
// variable, or if the relation is not modelled.
c55_compare_registers :: proc "contextless" (family: ^C55_Family, condition: ^C55_Operand, is_unsigned: bool) -> ^il.Pure {
	width := min(c55_register_width(family, condition.reg), c55_register_width(family, condition.index))
	if width == 0 || condition.relop == .Le || condition.relop == .Gt {
		return nil
	}
	left := c55_register_value(family, condition.reg, width, is_unsigned)
	right := c55_register_value(family, condition.index, width, is_unsigned)
	#partial switch condition.relop {
	case .Eq:
		return il_eq(left, right)
	case .Ne:
		return il_inv(il_eq(left, right))
	}
	less := c55_less(left, right, is_unsigned)
	return less if condition.relop == .Lt else il_inv(less)
}

// The condition of a branch or of a conditional execution. nil for the overflow
// flags and the combinations of flags, which are not modelled.
c55_condition :: proc "contextless" (family: ^C55_Family, condition: ^C55_Operand, is_unsigned: bool) -> ^il.Pure {
	if condition.cond_is_flag {
		// The numbers from 20 on are the negated flags.
		flag := condition.cond_flag
		is_negated := flag >= 20
		bit: u64
		switch flag - 16 if is_negated else flag {
		case 4:
			bit = C55_TC1
		case 5:
			bit = C55_TC2
		case 6:
			bit = C55_CARRY
		case:
			return nil
		}
		is_set := il_lsb(il_shiftr0(il_varg("st0_55"), il_un(4, bit)))
		return il_inv(is_set) if is_negated else is_set
	}
	if condition.cmp_to_reg {
		return c55_compare_registers(family, condition, is_unsigned)
	}
	width := c55_register_width(family, condition.reg)
	if width == 0 {
		return nil
	}
	value := c55_register_value(family, condition.reg, width, is_unsigned)
	constant := condition.imm
	if condition.cmp_imm && !is_unsigned {
		constant = u64(i64(i8(constant)))
	}
	limit := il_un(width, constant)
	switch condition.relop {
	case .Eq:
		return il_eq(value, limit)
	case .Ne:
		return il_inv(il_eq(value, limit))
	case .Le:
		return less_or_equal(value, limit, is_unsigned)
	case .Gt:
		return il_inv(less_or_equal(value, limit, is_unsigned))
	case .Lt, .Ge:
		less := c55_less(value, limit, is_unsigned)
		return less if condition.relop == .Lt else il_inv(less)
	}
	il.rz_il_op_pure_free(value)
	il.rz_il_op_pure_free(limit)
	return nil
}

// Shift by the signed count in the lower 16 bits of a register, to the right if
// it is negative. A count out of -32 to 31 is saturated. nil if it has no variable: then the value and the fill bit are
// freed.
c55_shift_by_register :: proc "contextless" (family: ^C55_Family, value, fill: ^il.Pure, count: C55_Register) -> ^il.Pure {
	if c55_register_width(family, count) == 0 {
		il.rz_il_op_pure_free(value)
		il.rz_il_op_pure_free(fill)
		return nil
	}
	distance := c55_register_value(family, count, 16, false)
	limited := il_ite(il_sle(il_u16(31), distance), il_u16(31), il_dup(distance))
	saturated := il_ite(il_sle(il_dup(distance), il_sn(16, -32)), il_sn(16, -32), limited)
	right := il_shiftr(fill, value, il_neg(il_varlp("distance")))
	left := il_shiftl0(il_dup(value), il_varlp("distance"))
	return il_let("distance", saturated, il_ite(il_msb(il_varlp("distance")), right, left))
}

// Shift by a constant, to the right if it is negative. The fill bit is the one
// for the right.
c55_shift_by_constant :: proc "contextless" (value: ^il.Pure, count: i64, count_width: u32, is_arithmetic: bool) -> ^il.Pure {
	if count >= 0 {
		return il_shiftl0(value, il_un(count_width, u64(count)))
	}
	fill := il_msb(il_dup(value)) if is_arithmetic else il_false()
	return il_shiftr(fill, value, il_un(count_width, u64(-count)))
}
