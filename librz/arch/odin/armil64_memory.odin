// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the loads, stores and atomic operations of AArch64. The memory
// order, privileges and pointer authentication are ignored, and an exclusive
// store always succeeds.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
Access_Kind :: enum {
	None,
	Load,
	Store,
	// Loads a value and stores its combination with a register
	Atomic,
	Swap,
	Compare_And_Swap,
	Compare_And_Swap_Pair,
}

@(private = "file")
Atomic_Operation :: enum {
	Add,
	Clear,
	Xor,
	Set,
	Signed_Max,
	Signed_Min,
	Unsigned_Max,
	Unsigned_Min,
}

@(private = "file")
Access_Flag :: enum {
	// The loaded value is sign extended
	Signed,
	// Accesses two registers and values
	Pair,
	// Operand 0 is the register for the result of an exclusive store
	Status,
}

@(private = "file")
Access :: struct {
	kind:      Access_Kind,
	// 0 if it is the size of the register
	bits:      u32,
	flags:     bit_set[Access_Flag],
	operation: Atomic_Operation,
}

@(private = "file")
load_or_store_access :: proc "contextless" (id: u32) -> Access {
	switch id {
	case cs.AARCH64_INS_LDR,
	     cs.AARCH64_INS_LDUR,
	     cs.AARCH64_INS_LDAR,
	     cs.AARCH64_INS_LDAXR,
	     cs.AARCH64_INS_LDTR,
	     cs.AARCH64_INS_LDXR,
	     cs.AARCH64_INS_LDAPR,
	     cs.AARCH64_INS_LDAPUR,
	     cs.AARCH64_INS_LDLAR,
	     cs.AARCH64_INS_LDRAA,
	     cs.AARCH64_INS_LDRAB:
		return {kind = .Load}
	case cs.AARCH64_INS_LDP, cs.AARCH64_INS_LDNP, cs.AARCH64_INS_LDXP, cs.AARCH64_INS_LDAXP, cs.AARCH64_INS_LDIAPP:
		return {kind = .Load, flags = {.Pair}}
	case cs.AARCH64_INS_LDPSW:
		return {kind = .Load, bits = 32, flags = {.Signed, .Pair}}
	case cs.AARCH64_INS_LDRSW, cs.AARCH64_INS_LDURSW, cs.AARCH64_INS_LDTRSW, cs.AARCH64_INS_LDAPURSW:
		return {kind = .Load, bits = 32, flags = {.Signed}}
	case cs.AARCH64_INS_LDRSH, cs.AARCH64_INS_LDURSH, cs.AARCH64_INS_LDTRSH, cs.AARCH64_INS_LDAPURSH:
		return {kind = .Load, bits = 16, flags = {.Signed}}
	case cs.AARCH64_INS_LDRSB, cs.AARCH64_INS_LDURSB, cs.AARCH64_INS_LDTRSB, cs.AARCH64_INS_LDAPURSB:
		return {kind = .Load, bits = 8, flags = {.Signed}}
	case cs.AARCH64_INS_LDRH,
	     cs.AARCH64_INS_LDURH,
	     cs.AARCH64_INS_LDARH,
	     cs.AARCH64_INS_LDAXRH,
	     cs.AARCH64_INS_LDTRH,
	     cs.AARCH64_INS_LDXRH,
	     cs.AARCH64_INS_LDAPRH,
	     cs.AARCH64_INS_LDAPURH,
	     cs.AARCH64_INS_LDLARH:
		return {kind = .Load, bits = 16}
	case cs.AARCH64_INS_LDRB,
	     cs.AARCH64_INS_LDURB,
	     cs.AARCH64_INS_LDARB,
	     cs.AARCH64_INS_LDAXRB,
	     cs.AARCH64_INS_LDTRB,
	     cs.AARCH64_INS_LDXRB,
	     cs.AARCH64_INS_LDAPRB,
	     cs.AARCH64_INS_LDAPURB,
	     cs.AARCH64_INS_LDLARB:
		return {kind = .Load, bits = 8}
	case cs.AARCH64_INS_STR,
	     cs.AARCH64_INS_STUR,
	     cs.AARCH64_INS_STLR,
	     cs.AARCH64_INS_STTR,
	     cs.AARCH64_INS_STLLR,
	     cs.AARCH64_INS_STLUR:
		return {kind = .Store}
	case cs.AARCH64_INS_STP, cs.AARCH64_INS_STNP, cs.AARCH64_INS_STILP:
		return {kind = .Store, flags = {.Pair}}
	case cs.AARCH64_INS_STRH,
	     cs.AARCH64_INS_STURH,
	     cs.AARCH64_INS_STLRH,
	     cs.AARCH64_INS_STTRH,
	     cs.AARCH64_INS_STLLRH,
	     cs.AARCH64_INS_STLURH:
		return {kind = .Store, bits = 16}
	case cs.AARCH64_INS_STRB,
	     cs.AARCH64_INS_STURB,
	     cs.AARCH64_INS_STLRB,
	     cs.AARCH64_INS_STTRB,
	     cs.AARCH64_INS_STLLRB,
	     cs.AARCH64_INS_STLURB:
		return {kind = .Store, bits = 8}
	case cs.AARCH64_INS_STXR, cs.AARCH64_INS_STLXR:
		return {kind = .Store, flags = {.Status}}
	case cs.AARCH64_INS_STXP, cs.AARCH64_INS_STLXP:
		return {kind = .Store, flags = {.Status, .Pair}}
	case cs.AARCH64_INS_STXRH, cs.AARCH64_INS_STLXRH:
		return {kind = .Store, bits = 16, flags = {.Status}}
	case cs.AARCH64_INS_STXRB, cs.AARCH64_INS_STLXRB:
		return {kind = .Store, bits = 8, flags = {.Status}}
	}
	return {}
}

@(private = "file")
swap_access :: proc "contextless" (id: u32) -> Access {
	switch id {
	case cs.AARCH64_INS_SWP, cs.AARCH64_INS_SWPA, cs.AARCH64_INS_SWPAL, cs.AARCH64_INS_SWPL:
		return {kind = .Swap}
	case cs.AARCH64_INS_SWPH, cs.AARCH64_INS_SWPAH, cs.AARCH64_INS_SWPALH, cs.AARCH64_INS_SWPLH:
		return {kind = .Swap, bits = 16}
	case cs.AARCH64_INS_SWPB, cs.AARCH64_INS_SWPAB, cs.AARCH64_INS_SWPALB, cs.AARCH64_INS_SWPLB:
		return {kind = .Swap, bits = 8}
	case cs.AARCH64_INS_CAS, cs.AARCH64_INS_CASA, cs.AARCH64_INS_CASAL, cs.AARCH64_INS_CASL:
		return {kind = .Compare_And_Swap}
	case cs.AARCH64_INS_CASH, cs.AARCH64_INS_CASAH, cs.AARCH64_INS_CASALH, cs.AARCH64_INS_CASLH:
		return {kind = .Compare_And_Swap, bits = 16}
	case cs.AARCH64_INS_CASB, cs.AARCH64_INS_CASAB, cs.AARCH64_INS_CASALB, cs.AARCH64_INS_CASLB:
		return {kind = .Compare_And_Swap, bits = 8}
	case cs.AARCH64_INS_CASP, cs.AARCH64_INS_CASPA, cs.AARCH64_INS_CASPAL, cs.AARCH64_INS_CASPL:
		return {kind = .Compare_And_Swap_Pair}
	}
	return {}
}

// The stores without a result, for example STADD, are aliases of these.
@(private = "file")
atomic_access :: proc "contextless" (id: u32) -> Access {
	switch id {
	case cs.AARCH64_INS_LDADD, cs.AARCH64_INS_LDADDA, cs.AARCH64_INS_LDADDAL, cs.AARCH64_INS_LDADDL:
		return {kind = .Atomic, operation = .Add}
	case cs.AARCH64_INS_LDADDH, cs.AARCH64_INS_LDADDAH, cs.AARCH64_INS_LDADDALH, cs.AARCH64_INS_LDADDLH:
		return {kind = .Atomic, operation = .Add, bits = 16}
	case cs.AARCH64_INS_LDADDB, cs.AARCH64_INS_LDADDAB, cs.AARCH64_INS_LDADDALB, cs.AARCH64_INS_LDADDLB:
		return {kind = .Atomic, operation = .Add, bits = 8}
	case cs.AARCH64_INS_LDCLR, cs.AARCH64_INS_LDCLRA, cs.AARCH64_INS_LDCLRAL, cs.AARCH64_INS_LDCLRL:
		return {kind = .Atomic, operation = .Clear}
	case cs.AARCH64_INS_LDCLRH, cs.AARCH64_INS_LDCLRAH, cs.AARCH64_INS_LDCLRALH, cs.AARCH64_INS_LDCLRLH:
		return {kind = .Atomic, operation = .Clear, bits = 16}
	case cs.AARCH64_INS_LDCLRB, cs.AARCH64_INS_LDCLRAB, cs.AARCH64_INS_LDCLRALB, cs.AARCH64_INS_LDCLRLB:
		return {kind = .Atomic, operation = .Clear, bits = 8}
	case cs.AARCH64_INS_LDEOR, cs.AARCH64_INS_LDEORA, cs.AARCH64_INS_LDEORAL, cs.AARCH64_INS_LDEORL:
		return {kind = .Atomic, operation = .Xor}
	case cs.AARCH64_INS_LDEORH, cs.AARCH64_INS_LDEORAH, cs.AARCH64_INS_LDEORALH, cs.AARCH64_INS_LDEORLH:
		return {kind = .Atomic, operation = .Xor, bits = 16}
	case cs.AARCH64_INS_LDEORB, cs.AARCH64_INS_LDEORAB, cs.AARCH64_INS_LDEORALB, cs.AARCH64_INS_LDEORLB:
		return {kind = .Atomic, operation = .Xor, bits = 8}
	case cs.AARCH64_INS_LDSET, cs.AARCH64_INS_LDSETA, cs.AARCH64_INS_LDSETAL, cs.AARCH64_INS_LDSETL:
		return {kind = .Atomic, operation = .Set}
	case cs.AARCH64_INS_LDSETH, cs.AARCH64_INS_LDSETAH, cs.AARCH64_INS_LDSETALH, cs.AARCH64_INS_LDSETLH:
		return {kind = .Atomic, operation = .Set, bits = 16}
	case cs.AARCH64_INS_LDSETB, cs.AARCH64_INS_LDSETAB, cs.AARCH64_INS_LDSETALB, cs.AARCH64_INS_LDSETLB:
		return {kind = .Atomic, operation = .Set, bits = 8}
	case cs.AARCH64_INS_LDSMAX, cs.AARCH64_INS_LDSMAXA, cs.AARCH64_INS_LDSMAXAL, cs.AARCH64_INS_LDSMAXL:
		return {kind = .Atomic, operation = .Signed_Max}
	case cs.AARCH64_INS_LDSMAXH,
	     cs.AARCH64_INS_LDSMAXAH,
	     cs.AARCH64_INS_LDSMAXALH,
	     cs.AARCH64_INS_LDSMAXLH:
		return {kind = .Atomic, operation = .Signed_Max, bits = 16}
	case cs.AARCH64_INS_LDSMAXB,
	     cs.AARCH64_INS_LDSMAXAB,
	     cs.AARCH64_INS_LDSMAXALB,
	     cs.AARCH64_INS_LDSMAXLB:
		return {kind = .Atomic, operation = .Signed_Max, bits = 8}
	case cs.AARCH64_INS_LDSMIN, cs.AARCH64_INS_LDSMINA, cs.AARCH64_INS_LDSMINAL, cs.AARCH64_INS_LDSMINL:
		return {kind = .Atomic, operation = .Signed_Min}
	case cs.AARCH64_INS_LDSMINH,
	     cs.AARCH64_INS_LDSMINAH,
	     cs.AARCH64_INS_LDSMINALH,
	     cs.AARCH64_INS_LDSMINLH:
		return {kind = .Atomic, operation = .Signed_Min, bits = 16}
	case cs.AARCH64_INS_LDSMINB,
	     cs.AARCH64_INS_LDSMINAB,
	     cs.AARCH64_INS_LDSMINALB,
	     cs.AARCH64_INS_LDSMINLB:
		return {kind = .Atomic, operation = .Signed_Min, bits = 8}
	case cs.AARCH64_INS_LDUMAX, cs.AARCH64_INS_LDUMAXA, cs.AARCH64_INS_LDUMAXAL, cs.AARCH64_INS_LDUMAXL:
		return {kind = .Atomic, operation = .Unsigned_Max}
	case cs.AARCH64_INS_LDUMAXH,
	     cs.AARCH64_INS_LDUMAXAH,
	     cs.AARCH64_INS_LDUMAXALH,
	     cs.AARCH64_INS_LDUMAXLH:
		return {kind = .Atomic, operation = .Unsigned_Max, bits = 16}
	case cs.AARCH64_INS_LDUMAXB,
	     cs.AARCH64_INS_LDUMAXAB,
	     cs.AARCH64_INS_LDUMAXALB,
	     cs.AARCH64_INS_LDUMAXLB:
		return {kind = .Atomic, operation = .Unsigned_Max, bits = 8}
	case cs.AARCH64_INS_LDUMIN, cs.AARCH64_INS_LDUMINA, cs.AARCH64_INS_LDUMINAL, cs.AARCH64_INS_LDUMINL:
		return {kind = .Atomic, operation = .Unsigned_Min}
	case cs.AARCH64_INS_LDUMINH,
	     cs.AARCH64_INS_LDUMINAH,
	     cs.AARCH64_INS_LDUMINALH,
	     cs.AARCH64_INS_LDUMINLH:
		return {kind = .Atomic, operation = .Unsigned_Min, bits = 16}
	case cs.AARCH64_INS_LDUMINB,
	     cs.AARCH64_INS_LDUMINAB,
	     cs.AARCH64_INS_LDUMINALB,
	     cs.AARCH64_INS_LDUMINLB:
		return {kind = .Atomic, operation = .Unsigned_Min, bits = 8}
	}
	return {}
}

@(private = "file")
load :: proc "contextless" (bits: u32, address: ^il.Pure) -> ^il.Pure {
	return il_load(address) if bits == 8 else il_loadw(bits, address)
}

@(private = "file")
store :: proc "contextless" (bits: u32, address, value: ^il.Pure) -> ^il.Effect {
	return il_store(address, value) if bits == 8 else il_storew(address, value)
}

// Extends a value to the size of a register and sets it. The value for the zero
// register is set to a local variable, as the memory is accessed nevertheless.
// Returns nil if the register is unknown.
@(private = "file")
write_loaded :: proc "contextless" (
	register: Armil64_Register,
	bits: u32,
	is_signed: bool,
	value: ^il.Pure,
) -> ^il.Effect {
	extended := value
	switch {
	case bits == 64:
	case is_signed && register.bits == 32:
		extended = il_unsigned(64, il_signed(32, value))
	case is_signed:
		extended = il_signed(64, value)
	case:
		extended = il_unsigned(64, value)
	}
	if armil64_is_zero_register(register) {
		return il_setl("discarded", extended)
	}
	return armil64_write(armil64_full_register(register), extended)
}

// Returns the update of the base register, or nil if there is none.
@(private = "file")
write_back :: proc "contextless" (instruction: ^cs.cs_insn, index: int, address: ^il.Pure) -> ^il.Effect {
	memory := armil64_operand(instruction, index).mem
	base := armil64_register_of(memory.base)
	if !instruction.detail.writeback || base.bits != 64 {
		return nil
	}
	updated := il_dup(address)
	if armil64_is_post_index(instruction) {
		updated = armil64_displace(updated, memory.disp)
	}
	return armil64_write(base, updated)
}

@(private = "file")
lift_load :: proc "contextless" (instruction: ^cs.cs_insn, access: Access) -> ^il.Effect {
	is_signed := .Signed in access.flags
	register := armil64_register(instruction, 0)
	bits := access.bits if access.bits != 0 else register.bits
	if bits == 0 {
		return nil
	}
	if .Pair not_in access.flags {
		address := armil64_value(instruction, 1, 64)
		if address == nil {
			return nil
		}
		effect := write_loaded(register, bits, is_signed, load(bits, address))
		if effect == nil {
			return nil
		}
		update := write_back(instruction, 1, address)
		return effect if update == nil else il_seq(effect, update)
	}

	second := armil64_register(instruction, 1)
	if second.bits == 0 {
		return nil
	}
	address := armil64_value(instruction, 2, 64)
	if address == nil {
		return nil
	}
	// The first register can be the base
	effect := il_seq(
		il_setl("addr", address),
		write_loaded(register, bits, is_signed, load(bits, il_varl("addr"))),
	)
	saved_address := il_varl("addr")
	second_address := il_add(saved_address, il_u64(u64(bits / 8)))
	effect = il_seq(effect, write_loaded(second, bits, is_signed, load(bits, second_address)))
	update := write_back(instruction, 2, saved_address)
	return effect if update == nil else il_seq(effect, update)
}

@(private = "file")
lift_store :: proc "contextless" (instruction: ^cs.cs_insn, access: Access) -> ^il.Effect {
	source := 1 if .Status in access.flags else 0
	target := source + (2 if .Pair in access.flags else 1)
	bits := access.bits if access.bits != 0 else armil64_register(instruction, source).bits
	status := armil64_register(instruction, 0)
	if bits == 0 || status.bits == 0 || (.Status in access.flags && status.name == nil) {
		return nil
	}
	address, value := armil64_value(instruction, target, 64), armil64_value(instruction, source, bits)
	second: ^il.Pure
	if .Pair in access.flags {
		second = armil64_value(instruction, source + 1, bits)
	}
	if address == nil || value == nil || (second == nil && .Pair in access.flags) {
		il.rz_il_op_pure_free(address)
		il.rz_il_op_pure_free(value)
		il.rz_il_op_pure_free(second)
		return nil
	}
	effect := store(bits, address, value)
	if second != nil {
		effect = il_seq(effect, store(bits, il_add(il_dup(address), il_u64(u64(bits / 8))), second))
	}
	if update := write_back(instruction, target, address); update != nil {
		effect = il_seq(effect, update)
	}
	if .Status in access.flags {
		effect = il_seq(effect, armil64_write(status, il_un(status.bits, 0)))
	}
	return effect
}

// Returns what an atomic operation stores for the local variable old.
@(private = "file")
combine :: proc "contextless" (operation: Atomic_Operation, value: ^il.Pure) -> ^il.Pure {
	select :: proc "contextless" (value, is_old_less: ^il.Pure, is_max: bool) -> ^il.Pure {
		if is_max {
			return il_let("r", value, il_ite(is_old_less, il_varlp("r"), il_varl("old")))
		}
		return il_let("r", value, il_ite(is_old_less, il_varl("old"), il_varlp("r")))
	}
	switch operation {
	case .Add:
		return il_add(il_varl("old"), value)
	case .Clear:
		return il_logand(il_varl("old"), il_lognot(value))
	case .Xor:
		return il_logxor(il_varl("old"), value)
	case .Set:
		return il_logor(il_varl("old"), value)
	case .Signed_Max, .Signed_Min:
		return select(value, il_sle(il_varl("old"), il_varlp("r")), operation == .Signed_Max)
	case .Unsigned_Max, .Unsigned_Min:
		return select(value, il_ule(il_varl("old"), il_varlp("r")), operation == .Unsigned_Max)
	}
	return nil
}

@(private = "file")
lift_atomic :: proc "contextless" (instruction: ^cs.cs_insn, access: Access) -> ^il.Effect {
	operand_register, result := armil64_register(instruction, 0), armil64_register(instruction, 1)
	bits := access.bits if access.bits != 0 else operand_register.bits
	if bits == 0 || result.bits == 0 || armil64_operand(instruction, 2).type != cs.AARCH64_OP_MEM {
		return nil
	}
	address := armil64_value(instruction, 2, 64)
	if address == nil {
		return nil
	}
	value := armil64_read(armil64_full_register(operand_register))
	if bits != 64 {
		value = il_unsigned(bits, value)
	}
	effect := il_seq(
		il_setl("old", load(bits, address)),
		store(bits, il_dup(address), combine(access.operation, value)),
	)
	if armil64_is_zero_register(result) {
		return effect
	}
	return il_seq(effect, write_loaded(result, bits, false, il_varl("old")))
}

@(private = "file")
lift_swap :: proc "contextless" (instruction: ^cs.cs_insn, access: Access) -> ^il.Effect {
	result := armil64_register(instruction, 1)
	bits := access.bits if access.bits != 0 else armil64_register(instruction, 0).bits
	if bits == 0 || result.bits == 0 {
		return nil
	}
	address := armil64_value(instruction, 2, 64)
	if address == nil {
		return nil
	}
	value := armil64_value(instruction, 0, bits)
	if value == nil {
		il.rz_il_op_pure_free(address)
		return nil
	}
	effect := store(bits, address, value)
	if armil64_is_zero_register(result) {
		return effect
	}
	return il_seq(
		il_setl("ret", load(bits, il_dup(address))),
		effect,
		write_loaded(result, bits, false, il_varl("ret")),
	)
}

@(private = "file")
lift_compare_and_swap :: proc "contextless" (instruction: ^cs.cs_insn, access: Access) -> ^il.Effect {
	register := armil64_register(instruction, 0)
	if register.name == nil || armil64_operand(instruction, 2).type != cs.AARCH64_OP_MEM {
		return nil
	}
	bits := access.bits if access.bits != 0 else register.bits
	expected, value := armil64_values(instruction, 0, 1, bits)
	if expected == nil {
		return nil
	}
	address := armil64_value(instruction, 2)
	return il_seq(
		il_setl("old", load(bits, address)),
		il_branch(il_eq(il_varl("old"), expected), store(bits, il_dup(address), value), nil),
		armil64_write(register, il_varl("old")),
	)
}

@(private = "file")
lift_compare_and_swap_pair :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	low, high := armil64_register(instruction, 0), armil64_register(instruction, 1)
	if low.name == nil || high.name == nil || armil64_operand(instruction, 4).type != cs.AARCH64_OP_MEM {
		return nil
	}
	bits := low.bits
	expected_low, expected_high := armil64_values(instruction, 0, 1, bits)
	value_low, value_high := armil64_values(instruction, 2, 3, bits)
	if expected_low == nil || value_low == nil {
		il.rz_il_op_pure_free(expected_low)
		il.rz_il_op_pure_free(expected_high)
		il.rz_il_op_pure_free(value_low)
		il.rz_il_op_pure_free(value_high)
		return nil
	}
	address := armil64_value(instruction, 4)
	second_address :: proc "contextless" (address: ^il.Pure, bits: u32) -> ^il.Pure {
		return il_add(il_dup(address), il_u64(u64(bits / 8)))
	}
	is_equal := il_and(il_eq(il_varl("old0"), expected_low), il_eq(il_varl("old1"), expected_high))
	return il_seq(
		il_setl("old0", il_loadw(bits, address)),
		il_setl("old1", il_loadw(bits, second_address(address, bits))),
		il_branch(
			is_equal,
			il_seq(
				il_storew(il_dup(address), value_low),
				il_storew(second_address(address, bits), value_high),
			),
			nil,
		),
		armil64_write(low, il_varl("old0")),
		armil64_write(high, il_varl("old1")),
	)
}

// Lifts an instruction which accesses the memory. Returns nil for others.
armil64_lift_memory_access :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	access := load_or_store_access(instruction.id)
	if access.kind == .None {
		access = swap_access(instruction.id)
	}
	if access.kind == .None {
		access = atomic_access(instruction.id)
	}
	switch access.kind {
	case .None:
		return nil
	case .Load:
		return lift_load(instruction, access)
	case .Store:
		return lift_store(instruction, access)
	case .Atomic:
		return lift_atomic(instruction, access)
	case .Swap:
		return lift_swap(instruction, access)
	case .Compare_And_Swap:
		return lift_compare_and_swap(instruction, access)
	case .Compare_And_Swap_Pair:
		return lift_compare_and_swap_pair(instruction)
	}
	return nil
}
