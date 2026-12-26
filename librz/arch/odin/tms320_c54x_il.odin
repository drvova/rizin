// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL lifter of the TMS320C54x. SPRU131 describes the addressing (chapter 5) and
// SPRU172 the instructions.
//
// All memory is one space of bytes with program and data, so an address of a word is
// multiplied by two where it is used. The flags and modes are bits of ST0 and ST1. The
// carry and the overflow flags are only read: no arithmetic instruction sets them, and
// SXM and OVM have no effect. Repetitions and delay slots are not modelled, and a call
// is a jump.
//
// An operand which is not printed because it repeats the one in front of it is still
// an operand here, but an absent one (a shift count of zero) is not.
package rz_arch

import il "rz:il/odin"

@(private = "file")
WORD_BYTES :: 2
@(private = "file")
ADDRESS_BITS :: 24

// The bits of ST0 and ST1 which the instructions use.
@(private = "file")
Flag :: struct {
	register: cstring,
	bit:      u8,
}

@(private = "file")
OVB :: Flag{"st0", 9}
@(private = "file")
OVA :: Flag{"st0", 10}
@(private = "file")
CARRY :: Flag{"st0", 11}
@(private = "file")
TC :: Flag{"st0", 12}
@(private = "file")
FRCT :: Flag{"st1", 6}
@(private = "file")
C16 :: Flag{"st1", 7}
@(private = "file")
INTM :: Flag{"st1", 11}
@(private = "file")
CPL :: Flag{"st1", 14}
@(private = "file")
BRAF :: Flag{"st1", 15}

@(private = "file")
word :: proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(16, value & 0xffff)
}

@(private = "file")
accumulator_value :: proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(40, value)
}

// The operands without the absent ones.
@(private = "file")
Operands :: struct {
	items: [C55_MAX_OPERANDS]^C55_Operand,
	count: int,
}

@(private = "file")
present_operands :: proc "contextless" (instruction: ^C55_Instruction) -> (result: Operands) {
	for &operand in instruction.ops[:instruction.n_ops] {
		if operand.kind != .None {
			result.items[result.count] = &operand
			result.count += 1
		}
	}
	return
}

// The variable of a register. The parts of the accumulators have none, see
// c54x_lift().
@(private = "file")
variable :: proc "contextless" (operand: ^C55_Operand) -> cstring {
	info := C54X_FAMILY.reg_info(operand.reg.cls, operand.reg.num, .None)
	return info.il_var if info != nil else nil
}

@(private = "file")
is_accumulator :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Reg && operand.reg.cls == .Ac
}

@(private = "file")
is_accumulator_part :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Reg && operand.reg.cls == .Special && variable(operand) == nil
}

@(private = "file")
is_keyword :: proc "contextless" (operand: ^C55_Operand, keyword: C54x_Keyword) -> bool {
	return operand.kind == .Imm && operand.raw != nil && operand.raw == C54X_KEYWORDS[keyword]
}

// Addressing

// Reverse the order of the bits of a word.
@(private = "file")
reverse :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	swap :: proc "contextless" (name: cstring, distance, mask: u64) -> ^il.Pure {
		right := il_logand(il_shiftr0(il_varlp(name), il_un(4, distance)), word(mask))
		left := il_shiftl0(il_logand(il_varlp(name), word(mask)), il_un(4, distance))
		return il_logor(right, left)
	}
	result := il_let("r8", swap("r4", 4, 0x0f0f), swap("r8", 8, 0x00ff))
	result = il_let("r4", swap("r2", 2, 0x3333), result)
	result = il_let("r2", swap("r1", 1, 0x5555), result)
	return il_let("r1", value, result)
}

// The sum of the register and the step in a circular buffer, which has BK words and
// starts at a multiple of the first power of two above BK (SPRU131, 5.5.3.4). The step
// is signed and not larger than BK. There is no buffer if BK is zero.
@(private = "file")
add_circular :: proc "contextless" (register: cstring, step: ^il.Pure) -> ^il.Pure {
	// The value with its bits copied `distance` places down, which sets all bits below
	// the highest one after four steps
	smear :: proc "contextless" (x, y: ^il.Pure, distance: u64) -> ^il.Pure {
		return il_logor(x, il_shiftr0(y, il_un(4, distance)))
	}
	size :: proc "contextless" () -> ^il.Pure {
		return il_unsigned(32, il_varg("bk"))
	}
	in_buffer := il_unsigned(32, il_logand(il_varg(register), il_varlp("m8")))
	index := il_add(in_buffer, il_signed(32, il_varlp("step")))
	wrapped := il_ite(il_sge(il_varlp("index"), size()), il_sub(il_varlp("index"), size()), il_varlp("index"))
	wrapped = il_ite(il_slt(il_varlp("index"), il_un(32, 0)), il_add(il_varlp("index"), size()), wrapped)
	base := il_logand(il_varg(register), il_lognot(il_varlp("m8")))
	result := il_logor(base, il_logand(il_unsigned(16, wrapped), il_varlp("m8")))
	result = il_let("index", index, result)
	result = il_let("m8", smear(il_varlp("m4"), il_varlp("m4"), 8), result)
	result = il_let("m4", smear(il_varlp("m2"), il_varlp("m2"), 4), result)
	result = il_let("m2", smear(il_varlp("m1"), il_varlp("m1"), 2), result)
	result = il_let("m1", smear(il_varg("bk"), il_varg("bk"), 1), result)
	linear := il_add(il_varg(register), il_varlp("step"))
	return il_let("step", step, il_ite(il_is_zero(il_varg("bk")), linear, result))
}

// The value of the auxiliary register after the modification by a memory operand of
// the given number of words, or nil if there is none.
@(private = "file")
modified_register :: proc "contextless" (operand: ^C55_Operand, words: int) -> ^il.Pure {
	if operand.kind != .Mem {
		return nil
	}
	register := variable(operand)
	if register == nil {
		return nil
	}
	#partial switch operand.amode {
	case .Preinc, .Postinc:
		step := word(u64(words))
		return add_circular(register, step) if operand.circular else il_add(il_varg(register), step)
	case .Postdec:
		if operand.circular {
			return add_circular(register, il_sn(16, i64(-words)))
		}
		return il_sub(il_varg(register), word(u64(words)))
	case .Postadd:
		index := il_varg("ar0")
		return add_circular(register, index) if operand.circular else il_add(il_varg(register), index)
	case .Postsub:
		if operand.circular {
			return add_circular(register, il_neg(il_varg("ar0")))
		}
		return il_sub(il_varg(register), il_varg("ar0"))
	case .Bitrev:
		return reverse(il_add(reverse(il_varg(register)), reverse(il_varg("ar0"))))
	case .Bitrev_Sub:
		return reverse(il_sub(reverse(il_varg(register)), reverse(il_varg("ar0"))))
	case .Const_Idx_Pre:
		step := il_sn(16, i64(operand.disp))
		return add_circular(register, step) if operand.circular else il_add(il_varg(register), step)
	}
	return nil
}

@(private = "file")
modify_register :: proc "contextless" (operand: ^C55_Operand, words := 1) -> ^il.Effect {
	value := modified_register(operand, words)
	return il_setg(variable(operand), value) if value != nil else nil
}

// Modify the registers of the memory operands after `effect`, which can be nil.
@(private = "file")
then_modify :: proc "contextless" (effect: ^il.Effect, first: ^C55_Operand, second: ^C55_Operand = nil, words := 1) -> ^il.Effect {
	if effect == nil {
		return nil
	}
	modify := modify_register(first, words)
	modify_second := modify_register(second, words) if second != nil else nil
	switch {
	case modify != nil && modify_second != nil:
		return il_seq(effect, modify, modify_second)
	case modify != nil:
		return il_seq(effect, modify)
	case modify_second != nil:
		return il_seq(effect, modify_second)
	}
	return effect
}

// The word address of a memory operand
@(private = "file")
memory_address :: proc "contextless" (operand: ^C55_Operand, words := 1) -> ^il.Pure {
	#partial switch operand.amode {
	case .Abs16:
		return word(u64(operand.disp))
	case .Mmr:
		return word(operand.abs_addr)
	case .Direct:
		// Relative to SP in the compiler mode, else in the page DP
		offset := word(u64(operand.disp))
		page := il_shiftl0(il_logand(il_varg("dp"), word(0x1ff)), il_un(8, 7))
		return il_ite(flag(CPL), il_add(il_varg("sp"), offset), il_logor(page, il_dup(offset)))
	case .Preinc, .Const_Idx_Pre:
		return modified_register(operand, words)
	case .Const_Idx:
		return il_add(il_varg(variable(operand)), il_sn(16, i64(operand.disp)))
	}
	return il_varg(variable(operand))
}

@(private = "file")
to_byte_address :: proc "contextless" (address: ^il.Pure) -> ^il.Pure {
	return il_mul(il_unsigned(ADDRESS_BITS, address), il_un(ADDRESS_BITS, WORD_BYTES))
}

@(private = "file")
load_word :: proc "contextless" (address: ^il.Pure) -> ^il.Pure {
	return il_loadw(16, to_byte_address(address))
}

@(private = "file")
store_word :: proc "contextless" (address, value: ^il.Pure) -> ^il.Effect {
	return il_storew(to_byte_address(address), value)
}

// The byte address of one half of an operand with 32 bits. The upper half is at the
// given address, the other one above an even and below an odd address (SPRU131, 5.8).
@(private = "file")
long_address :: proc "contextless" (operand: ^C55_Operand, is_high: bool) -> ^il.Pure {
	address := memory_address(operand, 2)
	return to_byte_address(address if is_high else il_logxor(address, word(1)))
}

@(private = "file")
read_long :: proc "contextless" (operand: ^C55_Operand) -> ^il.Pure {
	high := il_unsigned(32, il_loadw(16, long_address(operand, true)))
	low := il_unsigned(32, il_loadw(16, long_address(operand, false)))
	return il_logor(il_shiftl0(high, il_un(8, 16)), low)
}

@(private = "file")
read :: proc "contextless" (operand: ^C55_Operand) -> ^il.Pure {
	return load_word(memory_address(operand)) if operand.kind == .Mem else c55_read(&C54X_FAMILY, operand)
}

@(private = "file")
write :: proc "contextless" (operand: ^C55_Operand, value: ^il.Pure) -> ^il.Effect {
	if value == nil {
		return nil
	}
	if operand.kind == .Mem {
		return store_word(memory_address(operand), value)
	}
	return c55_write(&C54X_FAMILY, operand, value)
}

// The operand with the size of an accumulator, or nil if it has no value.
@(private = "file")
read_extended :: proc "contextless" (operand: ^C55_Operand, is_signed: bool) -> ^il.Pure {
	value := read(operand)
	if value == nil || is_accumulator(operand) {
		return value
	}
	return il_signed(40, value) if is_signed else il_unsigned(40, value)
}

@(private = "file")
low_word :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_cast(16, il_false(), value)
}

@(private = "file")
high_word :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return low_word(il_shiftr0(value, il_un(8, 16)))
}

// Flags

@(private = "file")
flag :: proc "contextless" (which: Flag) -> ^il.Pure {
	return il_non_zero(il_logand(il_varg(which.register), word(1 << which.bit)))
}

@(private = "file")
set_flag :: proc "contextless" (which: Flag) -> ^il.Effect {
	return il_setg(which.register, il_logor(il_varg(which.register), word(1 << which.bit)))
}

@(private = "file")
clear_flag :: proc "contextless" (which: Flag) -> ^il.Effect {
	return il_setg(which.register, il_logand(il_varg(which.register), word(~u64(1 << which.bit))))
}

@(private = "file")
assign_flag :: proc "contextless" (which: Flag, condition: ^il.Pure) -> ^il.Effect {
	others := il_logand(il_varg(which.register), word(~u64(1 << which.bit)))
	return il_setg(which.register, il_logor(others, il_ite(condition, word(1 << which.bit), word(0))))
}

// Assign the lower bits of `value` to the bits of the register from `low` on.
@(private = "file")
assign_field :: proc "contextless" (register: cstring, low, width: u8, value: ^il.Pure) -> ^il.Effect {
	mask := u64(1 << width - 1) << low
	others := il_logand(il_varg(register), word(~mask))
	return il_setg(register, il_logor(others, il_logand(il_shiftl0(low_word(value), il_un(8, u64(low))), word(mask))))
}

// The flag of ST0 or ST1 with the given name, for SSBX and RSBX
@(private = "file")
named_flag :: proc "contextless" (name: cstring) -> (result: Flag, ok: bool) {
	switch name {
	case "ovb":
		return OVB, true
	case "ova":
		return OVA, true
	case "c":
		return CARRY, true
	case "tc":
		return TC, true
	case "cmpt":
		return {"st1", 5}, true
	case "frct":
		return FRCT, true
	case "c16":
		return C16, true
	case "sxm":
		return {"st1", 8}, true
	case "ovm":
		return {"st1", 9}, true
	case "intm":
		return INTM, true
	case "hm":
		return {"st1", 12}, true
	case "xf":
		return {"st1", 13}, true
	case "cpl":
		return CPL, true
	case "braf":
		return BRAF, true
	}
	return {}, false
}

// Conditions

// The comparison of an accumulator with zero, or nil for an unknown code.
@(private = "file")
accumulator_condition :: proc "contextless" (code: u64) -> ^il.Pure {
	name: cstring = "b" if code & 8 != 0 else "a"
	switch code & 7 {
	case 2:
		return il_sge(il_varg(name), accumulator_value(0))
	case 3:
		return il_slt(il_varg(name), accumulator_value(0))
	case 4:
		return il_inv(il_is_zero(il_varg(name)))
	case 5:
		return il_is_zero(il_varg(name))
	case 6:
		return il_sgt(il_varg(name), accumulator_value(0))
	case 7:
		return il_sle(il_varg(name), accumulator_value(0))
	}
	return nil
}

// The condition of a branch, a call or a return, or nil if it is not modelled: those
// of the pin BIO and the combinations of accumulator conditions.
@(private = "file")
branch_condition :: proc "contextless" (code: u64) -> ^il.Pure {
	switch code {
	case 0x00:
		return il_true()
	case 0x40 ..= 0x4f:
		return accumulator_condition(code & 0xf)
	case 0x60:
		return il_inv(flag(OVA))
	case 0x68:
		return il_inv(flag(OVB))
	case 0x70:
		return flag(OVA)
	case 0x78:
		return flag(OVB)
	}
	if code & 0x43 != 0 {
		return nil
	}
	// Two means that the flag is clear, three that it is set.
	test: ^il.Pure
	switch code >> 4 & 3 {
	case 2:
		test = il_inv(flag(TC))
	case 3:
		test = flag(TC)
	}
	carry: ^il.Pure
	switch code >> 2 & 3 {
	case 2:
		carry = il_inv(flag(CARRY))
	case 3:
		carry = flag(CARRY)
	}
	if test != nil && carry != nil {
		return il_and(test, carry)
	}
	return test if test != nil else carry
}

// Shifts

// Shift by a constant. A right shift is arithmetic for a signed value.
@(private = "file")
shift_constant :: proc "contextless" (value: ^il.Pure, shift: ^C55_Operand, is_signed: bool) -> ^il.Pure {
	if value == nil || shift == nil || shift.shamt == 0 {
		return value
	}
	count := il_un(8, u64(shift.shamt))
	if shift.sh_left {
		return il_shiftl0(value, count)
	}
	return il_shiftra(value, count) if is_signed else il_shiftr0(value, count)
}

// The signed number in the lower bits of a register: 6 bits of T, or ASM, the lower 5
// bits of ST1
@(private = "file")
shift_count :: proc "contextless" (keyword: C54x_Keyword) -> ^il.Pure {
	register: cstring = "t" if keyword == .Ts else "st1"
	sign: u64 = 0x20 if keyword == .Ts else 0x10
	return il_sub(il_logxor(il_logand(il_varg(register), word(sign * 2 - 1)), word(sign)), word(sign))
}

// Shift a signed value to the left, or to the right if the count is negative.
@(private = "file")
shift_by_register :: proc "contextless" (value: ^il.Pure, keyword: C54x_Keyword) -> ^il.Pure {
	right := il_shiftra(il_varlp("v"), il_neg(il_varlp("sh")))
	shifted := il_ite(il_sge(il_varlp("sh"), word(0)), il_shiftl0(il_varlp("v"), il_varlp("sh")), right)
	return il_let("v", value, il_let("sh", shift_count(keyword), shifted))
}

// TS or ASM if the operand is one of them
@(private = "file")
shift_keyword :: proc "contextless" (operand: ^C55_Operand) -> (keyword: C54x_Keyword, ok: bool) {
	switch {
	case is_keyword(operand, .Ts):
		return .Ts, true
	case is_keyword(operand, .Asm):
		return .Asm, true
	}
	return
}

// The stack and control flow

@(private = "file")
pop :: proc "contextless" (name: cstring) -> ^il.Effect {
	return il_seq(il_setl(name, load_word(il_varg("sp"))), il_setg("sp", il_add(il_varg("sp"), word(1))))
}

@(private = "file")
near_return :: proc "contextless" () -> ^il.Effect {
	return il_seq(pop("ret"), il_jmp(to_byte_address(il_varl("ret"))))
}

// A far return also pops XPC, the page of 64K words.
@(private = "file")
far_return :: proc "contextless" () -> ^il.Effect {
	page := il_shiftl0(il_unsigned(24, il_varg("xpc")), il_un(8, 16))
	target := il_logor(page, il_unsigned(24, il_varl("ret")))
	return il_seq(
		pop("page"),
		il_setg("xpc", il_logand(il_varl("page"), word(0x7f))),
		pop("ret"),
		il_jmp(il_mul(target, il_un(24, WORD_BYTES))),
	)
}

@(private = "file")
jump_to_constant :: proc "contextless" (operand: ^C55_Operand) -> ^il.Effect {
	return il_jmp(il_un(ADDRESS_BITS, operand.imm * WORD_BYTES & 0xffffff))
}

@(private = "file")
branch_if_register_not_zero :: proc "contextless" (ops: Operands) -> ^il.Effect {
	if ops.count != 2 || ops.items[1].kind != .Mem {
		return nil
	}
	register := variable(ops.items[1])
	if register == nil {
		return nil
	}
	// The branch tests the register before it is modified.
	test := il_setl("take", il_bool_to_bv(il_inv(il_is_zero(il_varg(register))), 1))
	branch := il_branch(il_non_zero(il_varl("take")), jump_to_constant(ops.items[0]), il_nop())
	modify := modify_register(ops.items[1])
	return il_seq(test, modify, branch) if modify != nil else il_seq(test, branch)
}

// Loads and arithmetic

// The operands of a load or an operation of the accumulators:
//   value, [shift,] destination          the destination is also the other source
//   value, [shift,] source, destination
@(private = "file")
Accumulator_Operands :: struct {
	value, shift, source, destination: ^C55_Operand,
}

@(private = "file")
accumulator_operands :: proc "contextless" (ops: Operands) -> (result: Accumulator_Operands, ok: bool) {
	if ops.count < 2 {
		return
	}
	last := ops.count - 1
	source := last - 1 if ops.items[last].elide_if_eq_prev else last
	if source < 1 || source > 2 || source == 2 && !ops.items[1].is_shift {
		return
	}
	result = {
		value       = ops.items[0],
		shift       = ops.items[1] if source == 2 else nil,
		source      = ops.items[source],
		destination = ops.items[last],
	}
	return result, true
}

@(private = "file")
load :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	first := ops.items[0]
	if ops.count == 3 && is_accumulator(ops.items[2]) {
		if keyword, ok := shift_keyword(ops.items[1]); ok {
			value := shift_by_register(read_extended(first, true), keyword)
			return then_modify(il_setg(variable(ops.items[2]), value), first)
		}
	}
	if ops.count == 2 {
		switch {
		case is_keyword(ops.items[1], .Dp):
			value := il_logand(low_word(read(first)), word(0x1ff))
			return then_modify(il_setg("dp", value), first)
		case is_keyword(ops.items[1], .Asm):
			return then_modify(assign_field("st1", 0, 5, read(first)), first)
		case is_keyword(ops.items[1], .Arp):
			return then_modify(assign_field("st0", 13, 3, read(first)), first)
		}
	}
	operands, ok := accumulator_operands(ops)
	if !ok {
		return nil
	}
	destination := operands.destination
	if !is_accumulator(destination) {
		return then_modify(write(destination, read(operands.value)), operands.value)
	}
	// LDU and LDM clear the upper bits.
	is_signed := id == .Ld || id == .Ldr
	value := shift_constant(read_extended(operands.value, is_signed), operands.shift, is_signed)
	if value == nil {
		return nil
	}
	if id == .Ldr {
		value = il_add(il_shiftl0(value, il_un(8, 16)), accumulator_value(0x8000))
	}
	return then_modify(il_setg(variable(destination), value), operands.value)
}

// ADD, SUB, AND, OR and XOR
@(private = "file")
calculate :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	is_arithmetic := id == .Add || id == .Sub
	if is_arithmetic && ops.count == 3 && is_accumulator(ops.items[2]) {
		first, second := ops.items[0], ops.items[1]
		name := variable(ops.items[2])
		if first.kind == .Mem && second.kind == .Mem {
			x := il_shiftl0(il_signed(40, read(first)), il_un(8, 16))
			y := il_shiftl0(il_signed(40, read(second)), il_un(8, 16))
			return then_modify(il_setg(name, il_add(x, y) if id == .Add else il_sub(x, y)), first, second)
		}
		if keyword, ok := shift_keyword(second); ok {
			value := shift_by_register(read_extended(first, true), keyword)
			result := il_add(il_varg(name), value) if id == .Add else il_sub(il_varg(name), value)
			return then_modify(il_setg(name, result), first)
		}
	}
	operands, ok := accumulator_operands(ops)
	if !ok || !is_accumulator(operands.destination) || !is_accumulator(operands.source) {
		return nil
	}
	// The logical operations extend their operand with zeros.
	value := shift_constant(read_extended(operands.value, is_arithmetic), operands.shift, is_arithmetic)
	if value == nil {
		return nil
	}
	source := il_varg(variable(operands.source))
	result: ^il.Pure
	#partial switch id {
	case .Add:
		result = il_add(source, value)
	case .Sub:
		result = il_sub(source, value)
	case .And:
		result = il_logand(source, value)
	case .Or:
		result = il_logor(source, value)
	case:
		result = il_logxor(source, value)
	}
	return then_modify(il_setg(variable(operands.destination), result), operands.value)
}

// ADDC, SUBB, ADDS and SUBS, whose operand is unsigned
@(private = "file")
calculate_unsigned :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count != 2 || !is_accumulator(ops.items[1]) {
		return nil
	}
	name := variable(ops.items[1])
	value := il_unsigned(40, read(ops.items[0]))
	result: ^il.Pure
	#partial switch id {
	case .Addc:
		result = il_add(il_add(il_varg(name), value), il_bool_to_bv(flag(CARRY), 40))
	case .Subb:
		result = il_sub(il_sub(il_varg(name), value), il_bool_to_bv(il_inv(flag(CARRY)), 40))
	case .Adds:
		result = il_add(il_varg(name), value)
	case:
		result = il_sub(il_varg(name), value)
	}
	return then_modify(il_setg(name, result), ops.items[0])
}

// ADDM, ANDM, ORM and XORM: a constant and a memory operand
@(private = "file")
calculate_in_memory :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count != 2 {
		return nil
	}
	x, y := read(ops.items[1]), read(ops.items[0])
	result: ^il.Pure
	#partial switch id {
	case .Addm:
		result = il_add(x, y)
	case .Andm:
		result = il_logand(x, y)
	case .Orm:
		result = il_logor(x, y)
	case:
		result = il_logxor(x, y)
	}
	return then_modify(write(ops.items[1], result), ops.items[1])
}

// SUBC, one step of a division
@(private = "file")
divide_step :: proc "contextless" (ops: Operands) -> ^il.Effect {
	if ops.count != 2 || !is_accumulator(ops.items[1]) {
		return nil
	}
	name := variable(ops.items[1])
	divisor := il_shiftl0(il_unsigned(40, read(ops.items[0])), il_un(8, 15))
	quotient := il_logor(il_shiftl0(il_varl("diff"), il_un(8, 1)), accumulator_value(1))
	fits := il_sge(il_varl("diff"), accumulator_value(0))
	result := il_ite(fits, quotient, il_shiftl0(il_varg(name), il_un(8, 1)))
	step := il_seq(il_setl("diff", il_sub(il_varg(name), divisor)), il_setg(name, result))
	return then_modify(step, ops.items[0])
}

// DADD and DSUB: an operand with 32 bits
@(private = "file")
calculate_long :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count < 2 || !is_accumulator(ops.items[1]) {
		return nil
	}
	value := il_signed(40, read_long(ops.items[0]))
	source := il_varg(variable(ops.items[1]))
	result := il_add(source, value) if id == .Dadd else il_sub(source, value)
	return then_modify(il_setg(variable(ops.items[ops.count - 1]), result), ops.items[0], words = 2)
}

// DADST: add T to both halves of the operand, or in the dual mode add it to the upper
// half and subtract it from the lower one.
@(private = "file")
add_long_t :: proc "contextless" (ops: Operands) -> ^il.Effect {
	if ops.count != 2 || !is_accumulator(ops.items[1]) {
		return nil
	}
	twice := il_add(il_signed(40, il_varl("l")), il_signed(40, il_append(il_varg("t"), il_varg("t"))))
	upper := il_unsigned(16, il_shiftr0(il_varl("l"), il_un(8, 16)))
	high := il_add(il_signed(24, upper), il_signed(24, il_varg("t")))
	dual := il_append(high, il_sub(il_unsigned(16, il_varl("l")), il_varg("t")))
	effect := il_seq(
		il_setl("l", read_long(ops.items[0])),
		il_setg(variable(ops.items[1]), il_ite(flag(C16), dual, twice)),
	)
	return then_modify(effect, ops.items[0], words = 2)
}

// NEG, ABS, CMPL, RND and NORM: a source and a destination, which can be the same
@(private = "file")
calculate_unary :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count < 1 || !is_accumulator(ops.items[0]) || !is_accumulator(ops.items[ops.count - 1]) {
		return nil
	}
	source := variable(ops.items[0])
	result: ^il.Pure
	#partial switch id {
	case .Neg:
		result = il_neg(il_varg(source))
	case .Cmpl:
		result = il_lognot(il_varg(source))
	case .Rnd:
		result = il_add(il_varg(source), accumulator_value(0x8000))
	case .Norm:
		result = shift_by_register(il_varg(source), .Ts)
	case:
		is_negative := il_slt(il_varg(source), accumulator_value(0))
		result = il_ite(is_negative, il_neg(il_varg(source)), il_varg(source))
	}
	return il_setg(variable(ops.items[ops.count - 1]), result)
}

// SFTA and SFTL. The latter shifts 32 bits and clears the upper ones.
@(private = "file")
shift_accumulator :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count < 2 || !ops.items[1].is_shift || !is_accumulator(ops.items[0]) {
		return nil
	}
	destination := ops.items[2] if ops.count >= 3 else ops.items[0]
	if !is_accumulator(destination) {
		return nil
	}
	source := il_varg(variable(ops.items[0]))
	if id == .Sfta {
		return il_setg(variable(destination), shift_constant(source, ops.items[1], true))
	}
	shifted := shift_constant(il_unsigned(32, source), ops.items[1], false)
	return il_setg(variable(destination), il_unsigned(40, shifted))
}

// The instructions with one accumulator which use flags: rotations of the lower 32
// bits, which clear the upper ones, saturation to 32 bits, and SFTC, which shifts out
// one redundant sign bit.
@(private = "file")
adjust_accumulator :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count != 1 || !is_accumulator(ops.items[0]) {
		return nil
	}
	name := variable(ops.items[0])
	#partial switch id {
	case .Ror:
		top := il_shiftl0(il_bool_to_bv(flag(CARRY), 32), il_un(8, 31))
		value := il_logor(il_shiftr0(il_varl("v"), il_un(8, 1)), top)
		return il_seq(
			il_setl("v", il_cast(32, il_false(), il_varg(name))),
			il_setg(name, il_unsigned(40, value)),
			assign_flag(CARRY, il_lsb(il_varl("v"))),
		)
	case .Rol, .Roltc:
		bottom := il_bool_to_bv(flag(TC if id == .Roltc else CARRY), 32)
		value := il_logor(il_shiftl0(il_varl("v"), il_un(8, 1)), bottom)
		return il_seq(
			il_setl("v", il_cast(32, il_false(), il_varg(name))),
			il_setg(name, il_unsigned(40, value)),
			assign_flag(CARRY, il_msb(il_varl("v"))),
		)
	case .Sat:
		LOWEST :: 0xff80000000
		is_low := il_slt(il_varl("v"), accumulator_value(LOWEST))
		limited := il_ite(is_low, accumulator_value(LOWEST), il_varl("v"))
		is_high := il_sgt(il_varl("v"), accumulator_value(0x7fffffff))
		limited = il_ite(is_high, accumulator_value(0x7fffffff), limited)
		return il_seq(il_setl("v", il_varg(name)), il_setg(name, limited))
	case .Sftc:
		bit :: proc "contextless" (position: u64) -> ^il.Pure {
			return il_lsb(il_shiftr0(il_varl("v"), il_un(8, position)))
		}
		is_normal := il_or(il_is_zero(il_varl("v")), il_xor(bit(31), bit(30)))
		shifted := il_shiftl0(il_varl("v"), il_un(8, 1))
		return il_seq(
			il_setl("v", il_varg(name)),
			il_setl("normal", is_normal),
			il_setg(name, il_ite(il_varl("normal"), il_varl("v"), shifted)),
			assign_flag(TC, il_varl("normal")),
		)
	}
	// MAX and MIN of the two accumulators
	is_a := il_sge(il_varg("a"), il_varg("b")) if id == .Max else il_sle(il_varg("a"), il_varg("b"))
	return il_setg(name, il_ite(is_a, il_varg("a"), il_varg("b")))
}

// Multiplications

// The product, which the fractional mode shifts to the left by one bit
@(private = "file")
product_of :: proc "contextless" (x, y: ^il.Pure) -> ^il.Pure {
	return il_shiftl0(il_mul(x, y), il_ite(flag(FRCT), il_un(8, 1), il_un(8, 0)))
}

// The part of A that the multiplier takes: the bits 16 to 32
@(private = "file")
upper_a :: proc "contextless" () -> ^il.Pure {
	return il_signed(40, il_unsigned(17, il_shiftr0(il_varg("a"), il_un(8, 16))))
}

// Round to a multiple of 2^16.
@(private = "file")
round :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_logand(il_add(value, accumulator_value(0x8000)), accumulator_value(0xffffff0000))
}

// Multiply a memory operand by T, or by itself in the instructions that also load T.
@(private = "file")
multiply_memory :: proc "contextless" (id: C54x_Id, instruction: ^C55_Instruction) -> ^il.Effect {
	memory, accumulator := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops != 2 || memory.kind != .Mem || !is_accumulator(accumulator) {
		return nil
	}
	name := variable(accumulator)
	is_square := id == .Squr || id == .Squra || id == .Squrs
	product: ^il.Pure
	if id == .Mpyu {
		product = product_of(il_unsigned(40, il_varg("t")), il_unsigned(40, il_varl("m")))
	} else {
		factor := il_varl("m") if is_square else il_varg("t")
		product = product_of(il_signed(40, factor), il_signed(40, il_varl("m")))
	}
	#partial switch id {
	case .Mac, .Macr, .Squra:
		product = il_add(il_varg(name), product)
	case .Mas, .Masr, .Squrs:
		product = il_sub(il_varg(name), product)
	}
	if id == .Mpyr || id == .Macr || id == .Masr {
		product = round(product)
	}
	effect := il_seq(il_setl("m", read(memory)), il_setg(name, product))
	if is_square {
		effect = il_seq(effect, il_setg("t", il_varl("m")))
	}
	return then_modify(effect, memory)
}

// Multiply the upper part of A by T, or by itself.
@(private = "file")
multiply_upper_a :: proc "contextless" (id: C54x_Id, instruction: ^C55_Instruction) -> ^il.Effect {
	factor := upper_a() if id == .Squr else il_signed(40, il_varg("t"))
	result := product_of(factor, upper_a())
	#partial switch id {
	case .Maca, .Macar:
		result = il_add(il_varg(variable(&instruction.ops[1])), result)
	case .Masa, .Masar:
		result = il_sub(il_varg(variable(&instruction.ops[1])), result)
	}
	if id == .Macar || id == .Masar {
		result = round(result)
	}
	return il_setg(variable(&instruction.ops[instruction.n_ops - 1]), result)
}

// Moves and stores

// A move between a register or memory operand and an absolute data address
@(private = "file")
move_absolute :: proc "contextless" (ops: Operands) -> ^il.Effect {
	is_address :: proc "contextless" (operand: ^C55_Operand) -> bool {
		return operand.kind == .Imm && operand.addr
	}
	if ops.count != 2 {
		return nil
	}
	source, destination := ops.items[0], ops.items[1]
	switch {
	case is_address(destination):
		return then_modify(store_word(word(destination.imm), read(source)), source)
	case is_address(source):
		return then_modify(write(destination, load_word(word(source.imm))), destination)
	}
	return nil
}

// Copy a memory operand to the next word, and to T in LTD.
@(private = "file")
delay :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count != 1 {
		return nil
	}
	operand := ops.items[0]
	effect := store_word(il_add(memory_address(operand), word(1)), read(operand))
	if id == .Ltd {
		effect = il_seq(il_setg("t", read(operand)), effect)
	}
	return then_modify(effect, operand)
}

// ST: store T, TRN or a constant, or the upper half of an accumulator in parallel with
// an operation on an operand which is read before that
@(private = "file")
store :: proc "contextless" (ops: Operands) -> ^il.Effect {
	if ops.count == 2 {
		if is_accumulator(ops.items[0]) {
			return nil
		}
		return then_modify(write(ops.items[1], read(ops.items[0])), ops.items[1])
	}
	if ops.count != 5 || ops.items[2].kind != .Imm {
		return nil
	}
	is_operation :: proc "contextless" (operand: ^C55_Operand, operation: C54x_Parallel) -> bool {
		return operand.raw != nil && operand.raw == C54X_PARALLELS[operation]
	}
	operation, destination := ops.items[2], ops.items[4]
	is_add, is_sub := is_operation(operation, .Add), is_operation(operation, .Sub)
	if !is_add && !is_sub && !is_operation(operation, .Ld) {
		return nil
	}
	second: ^il.Effect
	if !is_accumulator(destination) {
		second = il_setg("t", il_varl("x"))
	} else {
		value := il_shiftl0(il_signed(40, il_varl("x")), il_un(8, 16))
		// The other accumulator is the source.
		source: cstring = "a" if destination.reg.num != 0 else "b"
		if is_add {
			value = il_add(il_varg(source), value)
		} else if is_sub {
			value = il_sub(value, il_varg(source))
		}
		second = il_setg(variable(destination), value)
	}
	stored := high_word(shift_by_register(il_varg(variable(ops.items[0])), .Asm))
	effect := il_seq(il_setl("x", read(ops.items[3])), write(ops.items[1], stored), second)
	return then_modify(effect, ops.items[1], ops.items[3])
}

// STL, STLM and STH: store one half of a shifted accumulator.
@(private = "file")
store_accumulator :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count < 2 || ops.count > 3 || !is_accumulator(ops.items[0]) {
		return nil
	}
	value := il_varg(variable(ops.items[0]))
	if ops.count == 3 {
		switch {
		case ops.items[1].is_shift:
			value = shift_constant(value, ops.items[1], true)
		case is_keyword(ops.items[1], .Asm):
			value = shift_by_register(value, .Asm)
		case:
			il.rz_il_op_pure_free(value)
			return nil
		}
	}
	memory := ops.items[ops.count - 1]
	return then_modify(write(memory, high_word(value) if id == .Sth else low_word(value)), memory)
}

// SACCD, SRCCD and STRCD: store an accumulator, BRC or T if a condition holds.
@(private = "file")
store_conditionally :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count != (3 if id == .Saccd else 2) {
		return nil
	}
	condition := accumulator_condition(ops.items[ops.count - 1].imm)
	if condition == nil {
		return nil
	}
	memory := ops.items[ops.count - 2]
	value: ^il.Pure
	#partial switch id {
	case .Saccd:
		value = high_word(shift_by_register(il_varg(variable(ops.items[0])), .Asm))
	case .Srccd:
		value = il_varg("brc")
	case:
		value = il_varg("t")
	}
	return then_modify(il_branch(condition, write(memory, value), il_nop()), memory)
}

// Tests, which set TC

@(private = "file")
test :: proc "contextless" (id: C54x_Id, ops: Operands) -> ^il.Effect {
	if ops.count != (1 if id == .Bitt else 2) {
		return nil
	}
	first := ops.items[0]
	result: ^il.Pure
	#partial switch id {
	case .Cmpm:
		result = il_eq(read(first), read(ops.items[1]))
	case .Bitf:
		result = il_non_zero(il_logand(read(first), read(ops.items[1])))
	case .Bit:
		position := word(15 - ops.items[1].imm & 0xf)
		result = il_non_zero(il_logand(il_shiftr0(read(first), position), word(1)))
	case .Bitt:
		position := il_sub(word(15), il_logand(il_varg("t"), word(0xf)))
		result = il_non_zero(il_logand(il_shiftr0(read(first), position), word(1)))
	case .Cmpr:
		x, y := read(ops.items[1]), il_varg("ar0")
		switch first.imm & 3 {
		case 0:
			result = il_eq(x, y)
		case 1:
			result = il_ult(x, y)
		case 2:
			result = il_ugt(x, y)
		case 3:
			result = il_inv(il_eq(x, y))
		}
	}
	return then_modify(assign_flag(TC, result), first)
}

// Lift an instruction. The lifter of the C55x does not know the registers of the C54x,
// so that none is left to it. An instruction with a part of an accumulator as a
// register has no IL.
c54x_lift :: proc "c" (instruction: ^C55_Instruction, address: u64) -> ^il.Effect {
	index := mapped_operand(instruction)
	if index < 0 {
		return lift(instruction)
	}
	// Only the lower seven bits of the auxiliary register are the address, and the
	// other ones are zero after the operation (SPRU131, 5.6).
	mapped := instruction^
	operand := &mapped.ops[index]
	register := variable(operand)
	start := il_varg(register)
	if operand.amode == .Preinc {
		start = il_add(start, word(1))
		operand.amode = .Indirect
	}
	effect := lift(&mapped)
	if effect == nil {
		il.rz_il_op_pure_free(start)
		return nil
	}
	effect = il_seq(il_setg(register, il_logand(start, word(0x7f))), effect)
	if operand.amode == .Indirect {
		return effect
	}
	return il_seq(effect, il_setg(register, il_logand(il_varg(register), word(0x7f))))
}

// The index of the operand which addresses a memory-mapped register through an
// auxiliary register, or -1 if there is none.
@(private = "file")
mapped_operand :: proc "contextless" (instruction: ^C55_Instruction) -> int {
	index: int
	#partial switch C54x_Id(instruction.id) {
	case .Ldm, .Mvmd, .Pshm, .Popm:
		index = 0
	case .Mvdm, .Stlm, .Stm:
		index = 1
	case:
		return -1
	}
	operand := &instruction.ops[index]
	return index if operand.kind == .Mem && operand.amode != .Mmr else -1
}

@(private = "file")
lift :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	for &operand in instruction.ops[:instruction.n_ops] {
		if is_accumulator_part(&operand) {
			return nil
		}
	}
	ops := present_operands(instruction)
	first := &instruction.ops[0]
	switch id := C54x_Id(instruction.id); id {
	case .Nop, .Idle:
		return il_nop()
	case .Mar, .Rpt:
		modify := modify_register(first)
		return modify if modify != nil else il_nop()

	case .Ld, .Ldu, .Ldr, .Ldm:
		return load(id, ops)
	case .Add, .Sub, .And, .Or, .Xor:
		return calculate(id, ops)
	case .Addc, .Subb, .Adds, .Subs:
		return calculate_unsigned(id, ops)
	case .Addm, .Andm, .Orm, .Xorm:
		return calculate_in_memory(id, ops)
	case .Subc:
		return divide_step(ops)
	case .Dadd, .Dsub:
		return calculate_long(id, ops)
	case .Dadst:
		return add_long_t(ops)
	case .Neg, .Abs, .Cmpl, .Rnd, .Norm:
		return calculate_unary(id, ops)
	case .Sftl, .Sfta:
		return shift_accumulator(id, ops)
	case .Max, .Min, .Rol, .Ror, .Roltc, .Sat, .Sftc:
		return adjust_accumulator(id, ops)
	case .Mpy, .Mpyr, .Mpyu, .Mac, .Macr, .Mas, .Masr, .Squra, .Squrs:
		return multiply_memory(id, instruction)
	case .Squr:
		return multiply_upper_a(id, instruction) if first.kind == .Reg else multiply_memory(id, instruction)
	case .Mpya, .Maca, .Macar, .Masa, .Masar:
		return multiply_upper_a(id, instruction) if first.kind == .Reg else nil
	case .Cmpm, .Bitf, .Cmpr, .Bit, .Bitt:
		return test(id, ops)

	case .Dld:
		if ops.count != 2 || !is_accumulator(ops.items[1]) {
			return nil
		}
		return then_modify(il_setg(variable(ops.items[1]), il_signed(40, read_long(first))), first, words = 2)
	case .Dst:
		if ops.count != 2 || !is_accumulator(ops.items[0]) {
			return nil
		}
		name, memory := variable(ops.items[0]), ops.items[1]
		effect := il_seq(
			il_storew(long_address(memory, true), high_word(il_varg(name))),
			il_storew(long_address(memory, false), low_word(il_varg(name))),
		)
		return then_modify(effect, memory, words = 2)
	case .St:
		return store(ops)
	case .Stl, .Sth, .Stlm:
		return store_accumulator(id, ops)
	case .Saccd, .Srccd, .Strcd:
		return store_conditionally(id, ops)
	case .Stm:
		return then_modify(write(ops.items[1], read(ops.items[0])), ops.items[1]) if ops.count == 2 else nil
	case .Mvdd, .Mvmm:
		if ops.count != 2 {
			return nil
		}
		return then_modify(write(ops.items[1], read(ops.items[0])), ops.items[0], ops.items[1])
	case .Mvdk, .Mvkd, .Mvmd, .Mvdm, .Mvpd, .Mvdp:
		return move_absolute(ops)
	case .Reada:
		if ops.count != 1 {
			return nil
		}
		return then_modify(write(first, load_word(low_word(il_varg("a")))), first)
	case .Writa:
		if ops.count != 1 {
			return nil
		}
		return then_modify(store_word(low_word(il_varg("a")), read(first)), first)
	case .Ltd, .Delay:
		return delay(id, ops)
	case .Pshm, .Pshd:
		if ops.count != 1 {
			return nil
		}
		move := il_setg("sp", il_sub(il_varg("sp"), word(1)))
		if first.kind != .Mem {
			return il_seq(move, store_word(il_varg("sp"), read(first)))
		}
		// The address can be relative to SP, which is the old one then.
		effect := il_seq(il_setl("m", read(first)), move, store_word(il_varg("sp"), il_varl("m")))
		return then_modify(effect, first)
	case .Popm, .Popd:
		if ops.count != 1 {
			return nil
		}
		effect := write(first, load_word(il_varg("sp")))
		if effect == nil {
			return nil
		}
		move := il_setg("sp", il_add(il_varg("sp"), word(1)))
		modify := modify_register(first)
		return il_seq(effect, move, modify) if modify != nil else il_seq(effect, move)
	case .Frame:
		return il_setg("sp", il_add(il_varg("sp"), word(first.imm)))

	case .Ssbx, .Rsbx:
		if ops.count != 1 {
			return nil
		}
		which, ok := named_flag(first.raw)
		if !ok {
			return nil
		}
		return set_flag(which) if id == .Ssbx else clear_flag(which)

	case .B, .Bd, .Call, .Calld:
		return jump_to_constant(first)
	case .Fb, .Fbd, .Fcall, .Fcalld:
		return il_seq(il_setg("xpc", word(first.imm >> 16 & 0x7f)), jump_to_constant(first))
	case .Bacc, .Baccd, .Cala, .Calad:
		return il_jmp(to_byte_address(low_word(il_varg(variable(first)))))
	case .Fbacc, .Fbaccd, .Fcala, .Fcalad:
		target := il_varg(variable(first))
		page := il_logand(high_word(il_dup(target)), word(0x7f))
		return il_seq(il_setg("xpc", page), il_jmp(to_byte_address(target)))
	case .Bc, .Bcd, .Cc, .Ccd:
		if ops.count != 2 {
			return nil
		}
		condition := branch_condition(ops.items[1].imm)
		return il_branch(condition, jump_to_constant(first), il_nop()) if condition != nil else nil
	case .Banz, .Banzd:
		return branch_if_register_not_zero(ops)
	case .Rc, .Rcd:
		if ops.count != 1 {
			return nil
		}
		condition := branch_condition(first.imm)
		return il_branch(condition, near_return(), il_nop()) if condition != nil else nil
	case .Ret, .Retd:
		return near_return()
	case .Rete, .Reted, .Retf, .Retfd:
		return il_seq(clear_flag(INTM), near_return())
	case .Fret, .Fretd:
		return far_return()
	case .Frete, .Freted:
		return il_seq(clear_flag(INTM), far_return())
	case .Rptz:
		if ops.count < 1 || !is_accumulator(first) {
			return nil
		}
		return il_setg(variable(first), accumulator_value(0))
	case .Rptb, .Rptbd:
		return il_seq(il_setg("rea", word(first.imm)), set_flag(BRAF)) if ops.count >= 1 else nil
	// Not modelled
	case .Reset, .Trap, .Intr, .Xc, .Portr, .Portw:
	case .Macd, .Macp, .Macsu, .Firs, .Lms, .Poly, .Sqdst, .Abdst, .Exp, .Cmps:
	case .Dsubt, .Drsub, .Dsadt:
	case .Invalid:
	}
	return nil
}

// The last element is nil and ends the list.
@(rodata, private = "file")
REGISTERS := [26]cstring {
	0  = "a",
	1  = "b",
	2  = "ar0",
	3  = "ar1",
	4  = "ar2",
	5  = "ar3",
	6  = "ar4",
	7  = "ar5",
	8  = "ar6",
	9  = "ar7",
	10 = "t",
	11 = "trn",
	12 = "sp",
	13 = "dp",
	14 = "bk",
	15 = "st0",
	16 = "st1",
	17 = "pmst",
	18 = "brc",
	19 = "rsa",
	20 = "rea",
	21 = "imr",
	22 = "ifr",
	23 = "xpc",
	24 = "pc",
}

tms320_c54x_il_config :: proc "contextless" () -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(24, false, ADDRESS_BITS)
	if config != nil {
		config.reg_bindings = raw_data(REGISTERS[:])
	}
	return config
}
