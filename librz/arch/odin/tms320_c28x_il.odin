// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the TMS320C28x: its registers and locations, and the choice of the
// procedure which lifts an instruction.
//
// The evidence is SPRU430F for the core and SPRUHS1C for the extensions. The core
// computes addresses of words and the IL VM addresses bytes, so an address is
// scaled on its way into a load or store, and into a jump. There are no execute
// packets: every instruction is lifted on its own and writes registers directly.
// The IL VM drops the locals after each instruction.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// The local with the address of the location which an instruction accesses, in words.
C28X_ADDRESS :: "_ea"

// The local with the value of the location which an instruction reads.
C28X_VALUE :: "_val"

// The core puts 22 bits of an address on the bus.
C28X_PROGRAM_MASK :: 0x3fffff

@(rodata)
C28X_XAR_NAMES := [8]cstring{"xar0", "xar1", "xar2", "xar3", "xar4", "xar5", "xar6", "xar7"}

// A 16-bit register which is a half of a 32-bit one. The IL VM would keep both as
// separate variables, so only the whole register is ever read and written.
C28x_Half :: struct {
	whole: cstring,
	shift: u8,
}

// The address of a byte for the address of a word.
c28x_byte :: proc "contextless" (word_address: ^il.Pure) -> ^il.Pure {
	return il_mul(il_unsigned(32, word_address), il_un(32, C28X_WORD_BYTES))
}

// The address of a byte for an access of some bits at the address of a word. The
// interface of the memory aligns every access of 32 bits by ignoring the bit 0 of that
// address; the pointers keep their values (SPRU430F section 5.11).
c28x_access_address :: proc "contextless" (bits: u32, word_address: ^il.Pure) -> ^il.Pure {
	if bits != 32 {
		return c28x_byte(word_address)
	}
	return c28x_byte(il_logand(il_unsigned(32, word_address), il_un(32, 0xfffffffe)))
}

c28x_bool :: proc "contextless" (value: bool) -> ^il.Pure {
	return il_true() if value else il_false()
}

// The bits 31 to 16 of a value.
c28x_high_half :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(16, il_shiftr0(value, il_un(6, 16)))
}

c28x_is_register :: proc "contextless" (operand: ^C28x_Operand, register: C28x_Register) -> bool {
	return operand.kind == .Reg && operand.reg == register
}

// AL or AH, as an operand of its own or as a location.
c28x_is_ax :: proc "contextless" (operand: ^C28x_Operand) -> bool {
	return operand.reg == .Al || operand.reg == .Ah
}

// A location in the memory, not a register which is written like one.
c28x_is_memory :: proc "contextless" (operand: ^C28x_Operand) -> bool {
	return operand.kind == .Mem && operand.mode != .Reg
}

// A code address which the decoder resolved.
c28x_is_target :: proc "contextless" (operand: ^C28x_Operand) -> bool {
	return operand.kind == .Pma || operand.kind == .Pcrel
}

// How far a pointer moves for one access of the operand.
@(private = "file")
pointer_step :: proc "contextless" (operand: ^C28x_Operand) -> u64 {
	return 2 if operand.wide else 1
}

// The auxiliary register which ARP selects.
c28x_arp_register :: proc "contextless" () -> ^il.Pure {
	value := il_varg(C28X_XAR_NAMES[7])
	#reverse for name, n in C28X_XAR_NAMES[:7] {
		value = il_ite(il_eq(il_varg("arp"), il_un(3, u64(n))), il_varg(name), value)
	}
	return value
}

@(private = "file")
set_arp_register :: proc "contextless" (local: cstring) -> ^il.Effect {
	result := il_setg(C28X_XAR_NAMES[7], il_varl(local))
	#reverse for name, n in C28X_XAR_NAMES[:7] {
		result = il_branch(il_eq(il_varg("arp"), il_un(3, u64(n))), il_setg(name, il_varl(local)), result)
	}
	return result
}

c28x_set_arp :: proc "contextless" (n: u64) -> ^il.Effect {
	return il_setg("arp", il_un(3, n & 7))
}

// The bits of a 16-bit local in reverse order.
c28x_reverse16 :: proc "contextless" (local: cstring) -> ^il.Pure {
	result := il_shiftl0(il_logand(il_varl(local), il_un(16, 1)), il_un(4, 15))
	for i in u64(1) ..< 16 {
		bit := il_logand(il_varl(local), il_un(16, 1 << i))
		moved := il_shiftl0(bit, il_un(4, 15 - 2 * i)) if i < 8 else il_shiftr0(bit, il_un(4, 2 * i - 15))
		result = il_logor(result, moved)
	}
	return result
}

// The new value of the pointer in the local "ao" for the modes of the C2xLP, in
// the local "an". *BR0++ and *BR0-- let the carry run to the lower bits, but only
// in the low half of the pointer: that walks through the buffer of an FFT (SPRU430F
// section 5.6).
@(private = "file")
step_arp_pointer :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	#partial switch operand.mode {
	case .Arp_Postinc:
		return il_setl("an", il_add(il_varl("ao"), il_un(32, pointer_step(operand))))
	case .Arp_Postdec:
		return il_setl("an", il_sub(il_varl("ao"), il_un(32, pointer_step(operand))))
	case .Arp_Idx_Inc:
		return il_setl("an", il_add(il_varl("ao"), c28x_index_register(.Xar_Ar0)))
	case .Arp_Idx_Dec:
		return il_setl("an", il_sub(il_varl("ao"), c28x_index_register(.Xar_Ar0)))
	case .Arp_Br_Inc, .Arp_Br_Dec:
		pointer, index := c28x_reverse16("rva"), c28x_reverse16("rv0")
		return il_seq(
			il_setl("rva", il_unsigned(16, il_varl("ao"))),
			il_setl("rv0", il_unsigned(16, il_varg("xar0"))),
			il_setl("rvs", il_add(pointer, index) if operand.mode == .Arp_Br_Inc else il_sub(pointer, index)),
			il_setl("rvn", c28x_reverse16("rvs")),
			il_setl("an", il_logor(il_logand(il_varl("ao"), il_un(32, 0xffff0000)), il_unsigned(32, il_varl("rvn")))),
		)
	}
	return nil
}

// What an access with a mode of the C2xLP does to its pointer, or nil for nothing.
c28x_update_arp_pointer :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	step := step_arp_pointer(operand)
	if step == nil {
		return nil
	}
	return il_seq(il_setl("ao", c28x_arp_register()), step, set_arp_register("an"))
}

// *AR6%++: the buffer ends where the low bytes of XAR6 and XAR1 are equal. XAR6
// then returns to its start, a multiple of 256 words (SPRU430F section 5.6).
@(private = "file")
update_circular_pointer :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	low := il_unsigned(32, il_add(il_unsigned(16, il_varg("xar6")), il_un(16, pointer_step(operand))))
	return il_seq(
		il_branch(
			il_eq(il_unsigned(8, il_varg("xar6")), il_unsigned(8, il_varg("xar1"))),
			il_setg("xar6", il_logand(il_varg("xar6"), il_un(32, 0xffffff00))),
			il_setg("xar6", il_logor(il_logand(il_varg("xar6"), il_un(32, 0xffff0000)), low)),
		),
		c28x_set_arp(6),
	)
}

// AR0 or AR1 as the index of *+XARn[AR0] or *+XARn[AR1].
c28x_index_register :: proc "contextless" (mode: C28x_Address_Mode) -> ^il.Pure {
	return il_unsigned(32, il_unsigned(16, il_varg("xar1" if mode == .Xar_Ar1 else "xar0")))
}

// Moves the pointer if that happens before the access, and sets the local
// C28X_ADDRESS. It is nil for an operand which is no location in the memory.
c28x_begin_access :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	xar := C28X_XAR_NAMES[operand.arn & 7]
	address: ^il.Pure
	move: ^il.Effect
	switch operand.mode {
	case .Dp:
		page := il_shiftl0(il_unsigned(32, il_varg("dp")), il_un(32, 6))
		address = il_logor(page, il_un(32, u64(operand.off & 0x3f)))
	case .Sp:
		address = il_unsigned(32, il_sub(il_varg("sp"), il_un(16, u64(operand.off & 0x3f))))
	case .Sp_Postinc:
		address = il_unsigned(32, il_varg("sp"))
	case .Sp_Predec:
		move = il_setg("sp", il_sub(il_varg("sp"), il_un(16, pointer_step(operand))))
		address = il_unsigned(32, il_varg("sp"))
	case .Xar_None, .Xar_Postinc:
		address = il_varg(xar)
	case .Xar_Predec:
		move = il_setg(xar, il_sub(il_varg(xar), il_un(32, pointer_step(operand))))
		address = il_varg(xar)
	case .Xar_Ar0, .Xar_Ar1:
		address = il_add(il_varg(xar), c28x_index_register(operand.mode))
	case .Xar_Imm:
		address = il_add(il_varg(xar), il_un(32, u64(operand.off & 7)))
	case .Arp, .Arp_Postinc, .Arp_Postdec, .Arp_Idx_Inc, .Arp_Idx_Dec, .Arp_Br_Inc, .Arp_Br_Dec, .Arp_Set:
		address = c28x_arp_register()
	case .Circ:
		address = il_varg("xar6")
	case .None, .Reg, .Xar_Postdec, .Xar_Mod_Inc, .Xar_Mod_Dec:
		return nil
	}
	set := il_setl(C28X_ADDRESS, address)
	return set if move == nil else il_seq(move, set)
}

// Moves the pointer if that happens after the access, and selects it in ARP: the
// access itself still used the old ARP. nil if there is nothing to do.
c28x_end_access :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	#partial switch operand.mode {
	case .Sp_Postinc:
		return il_setg("sp", il_add(il_varg("sp"), il_un(16, pointer_step(operand))))
	case .Xar_Postinc:
		xar := C28X_XAR_NAMES[operand.arn & 7]
		return il_seq(il_setg(xar, il_add(il_varg(xar), il_un(32, pointer_step(operand)))), c28x_set_arp(u64(operand.arn)))
	case .Xar_Predec, .Xar_Ar0, .Xar_Ar1, .Xar_Imm, .Arp_Set:
		return c28x_set_arp(u64(operand.arn))
	case .Circ:
		return update_circular_pointer(operand)
	}
	return c28x_update_arp_pointer(operand)
}

// Reads the location whose address c28x_begin_access() has set.
c28x_load :: proc "contextless" (bits: u32) -> ^il.Pure {
	return il_loadw(bits, c28x_access_address(bits, il_varl(C28X_ADDRESS)))
}

c28x_store :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Effect {
	return il_storew(c28x_access_address(bits, il_varl(C28X_ADDRESS)), value)
}

// Runs the body between both halves of the access. Without a body or a location
// in the memory it is nil and the body is freed.
c28x_access :: proc "contextless" (operand: ^C28x_Operand, body: ^il.Effect) -> ^il.Effect {
	if body == nil {
		return nil
	}
	begin := c28x_begin_access(operand)
	if begin == nil {
		il.rz_il_op_effect_free(body)
		return nil
	}
	end := c28x_end_access(operand)
	return il_seq(begin, body) if end == nil else il_seq(begin, body, end)
}

// Like c28x_access() with 32 or 16 bits: some rows print mem16 and mem32 like
// dis2000, which is not always the width which they access.
c28x_access_as :: proc "contextless" (operand: ^C28x_Operand, wide: bool, body: ^il.Effect) -> ^il.Effect {
	location := operand^
	location.wide = wide
	return c28x_access(&location, body)
}

// AR0 to AR7 are the low halves of XAR0 to XAR7.
@(private = "file")
find_half :: proc "contextless" (register: C28x_Register) -> (half: C28x_Half, ok: bool) {
	#partial switch register {
	case .Al:
		return {"acc", 0}, true
	case .Ah:
		return {"acc", 16}, true
	case .Pl:
		return {"p", 0}, true
	case .Ph:
		return {"p", 16}, true
	case .Tl:
		return {"xt", 0}, true
	case .T:
		return {"xt", 16}, true
	case .Ar0 ..= .Ar7:
		return {C28X_XAR_NAMES[int(register) - int(C28x_Register.Ar0)], 0}, true
	}
	return
}

// The 16-bit registers which are no halves.
@(private = "file")
find_whole16 :: proc "contextless" (register: C28x_Register) -> (name: cstring, ok: bool) {
	#partial switch register {
	case .Sp:
		return "sp", true
	case .Dp:
		return "dp", true
	}
	return
}

// Whether c28x_read16() and c28x_write16() know the register of the operand.
c28x_has_register16 :: proc "contextless" (operand: ^C28x_Operand) -> bool {
	_, is_half := find_half(operand.reg)
	_, is_whole := find_whole16(operand.reg)
	return is_half || is_whole
}

// The value of a 16-bit register, or nil if the operand names no such register.
c28x_read16 :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Pure {
	if name, ok := find_whole16(operand.reg); ok {
		return il_varg(name)
	}
	half, ok := find_half(operand.reg)
	if !ok {
		return nil
	}
	value := il_varg(half.whole)
	return il_unsigned(16, value if half.shift == 0 else il_shiftr0(value, il_un(6, u64(half.shift))))
}

// Sets a 16-bit register and keeps the other half of the whole one, unless
// clear_high tells to clear it, as MOVZ does with the high half. For another
// operand it is nil and the value is freed.
c28x_write16 :: proc "contextless" (operand: ^C28x_Operand, value: ^il.Pure, clear_high := false) -> ^il.Effect {
	if name, ok := find_whole16(operand.reg); ok {
		return il_setg(name, value)
	}
	half, ok := find_half(operand.reg)
	if !ok {
		il.rz_il_op_pure_free(value)
		return nil
	}
	placed := il_unsigned(32, value)
	if half.shift != 0 {
		placed = il_shiftl0(placed, il_un(6, u64(half.shift)))
	} else if clear_high {
		return il_setg(half.whole, placed)
	}
	kept := il_logand(il_varg(half.whole), il_un(32, 0xffff0000 if half.shift == 0 else 0x0000ffff))
	return il_setg(half.whole, il_logor(kept, placed))
}

// The name of a 32-bit register of the core, or nil.
c28x_register32 :: proc "contextless" (operand: ^C28x_Operand) -> cstring {
	#partial switch operand.reg {
	case .Acc:
		return "acc"
	case .P:
		return "p"
	case .Xt:
		return "xt"
	case .Xar0 ..= .Xar7:
		return C28X_XAR_NAMES[int(operand.reg) - int(C28x_Register.Xar0)]
	}
	return nil
}

// Reads the location or register into the local C28X_VALUE and runs the body,
// which can then use the value more than once. Without a body or for another
// operand it is nil and the body is freed.
c28x_with_source :: proc "contextless" (operand: ^C28x_Operand, bits: u32, body: ^il.Effect) -> ^il.Effect {
	if body == nil {
		return nil
	}
	if c28x_is_memory(operand) {
		return c28x_access(operand, il_seq(il_setl(C28X_VALUE, c28x_load(bits)), body))
	}
	value: ^il.Pure
	if bits != 32 {
		value = c28x_read16(operand)
	} else if name := c28x_register32(operand); name != nil {
		value = il_varg(name)
	}
	if value == nil {
		il.rz_il_op_effect_free(body)
		return nil
	}
	return il_seq(il_setl(C28X_VALUE, value), body)
}

// Runs the body, which sets the local "res" from the old value in C28X_VALUE, and
// writes it back to the 16-bit location or register.
c28x_modify16 :: proc "contextless" (operand: ^C28x_Operand, body: ^il.Effect) -> ^il.Effect {
	if c28x_is_memory(operand) {
		load := il_setl(C28X_VALUE, c28x_load(16))
		return c28x_access(operand, il_seq(load, body, c28x_store(16, il_varl("res"))))
	}
	if !c28x_has_register16(operand) {
		il.rz_il_op_effect_free(body)
		return nil
	}
	return il_seq(il_setl(C28X_VALUE, c28x_read16(operand)), body, c28x_write16(operand, il_varl("res")))
}

// N and Z of a local.
c28x_set_nz :: proc "contextless" (local: cstring) -> ^il.Effect {
	return il_seq(il_setg("n", il_msb(il_varl(local))), il_setg("z", il_is_zero(il_varl(local))))
}

// N and Z of a 32-bit register.
c28x_set_nz_of :: proc "contextless" (register: cstring) -> ^il.Effect {
	return il_seq(il_setg("n", il_msb(il_varg(register))), il_setg("z", il_is_zero(il_varg(register))))
}

// N and Z of a 16-bit register, which c28x_has_register16() knows.
c28x_set_nz16 :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	return il_seq(il_setg("n", il_msb(c28x_read16(operand))), il_setg("z", il_is_zero(c28x_read16(operand))))
}

// A condition (SPRU430F, "B 16bitOffset,COND"). The input pin which NBIO tests is
// not modelled and gives nil.
c28x_condition :: proc "contextless" (code: u8) -> ^il.Pure {
	switch code {
	case 0:
		return il_inv(il_varg("z"))
	case 1:
		return il_varg("z")
	case 2:
		return il_and(il_inv(il_varg("z")), il_inv(il_varg("n")))
	case 3:
		return il_inv(il_varg("n"))
	case 4:
		return il_varg("n")
	case 5:
		return il_or(il_varg("z"), il_varg("n"))
	case 6:
		return il_and(il_varg("c"), il_inv(il_varg("z")))
	case 7:
		return il_varg("c")
	case 8:
		return il_inv(il_varg("c"))
	case 9:
		return il_or(il_inv(il_varg("c")), il_varg("z"))
	case C28X_CONDITION_NOV:
		return il_inv(il_varg("v"))
	case C28X_CONDITION_OV:
		return il_varg("v")
	case 12:
		return il_inv(il_varg("tc"))
	case 13:
		return il_varg("tc")
	case C28X_CONDITION_UNC:
		return il_true()
	}
	return nil
}

C28X_CONDITION_NEQ :: 0
C28X_CONDITION_EQ :: 1
C28X_CONDITION_NOV :: 10
C28X_CONDITION_OV :: 11

// A condition which tests V also clears it.
c28x_clear_tested_v :: proc "contextless" (code: u8) -> ^il.Effect {
	if code == C28X_CONDITION_OV || code == C28X_CONDITION_NOV {
		return il_setg("v", il_false())
	}
	return il_nop()
}

@(private = "file")
lift_core :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	#partial switch instruction.id {
	case .Nop:
		return c28x_lift_nop(instruction)
	case .Iack, .Estop0, .Estop1:
		// IACK drives its constant onto the data bus for hardware outside, and the
		// break points do nothing without a debugger.
		return il_nop()
	case .Mov, .Movz:
		return c28x_lift_mov(instruction, pc)
	case .Movl:
		return c28x_lift_movl(instruction)
	case .Movb:
		return c28x_lift_movb(instruction)
	case .Movw:
		return c28x_lift_movw(instruction)
	case .Movh:
		return c28x_lift_movh(instruction)
	case .Movu:
		return c28x_lift_movu(instruction)
	case .Movx:
		return c28x_lift_movx(instruction)
	case .Movdl:
		return c28x_lift_movdl(instruction)
	case .Dmov:
		return c28x_lift_dmov(instruction)
	case .Zalr:
		return c28x_lift_zalr(instruction)
	case .Pread, .Pwrite:
		return c28x_lift_program_move(instruction)
	case .Xpread, .Xpwrite:
		return c28x_lift_xprogram_move(instruction)
	case .Push:
		return c28x_lift_push(instruction)
	case .Pop:
		return c28x_lift_pop(instruction)
	case .Mova, .Movs, .Movp, .Movad:
		return c28x_lift_accumulate_load_t(instruction)
	case .Addb, .Subb:
		return c28x_lift_addb_subb(instruction)
	case .Add, .Addl, .Sub, .Subl:
		return c28x_lift_add_sub(instruction)
	case .Addu, .Subu, .Addcu, .Sbbu, .Addcl, .Subbl:
		return c28x_lift_add_sub_unsigned(instruction)
	case .Addul, .Subul:
		return c28x_lift_addul_subul(instruction)
	case .Subr, .Subrl:
		return c28x_lift_reverse_sub(instruction)
	case .Subcu, .Subcul:
		return c28x_lift_divide_step(instruction)
	case .Inc, .Dec:
		return c28x_lift_inc_dec(instruction)
	case .And, .Or, .Xor:
		return c28x_lift_logic(instruction)
	case .Andb, .Orb, .Xorb:
		return c28x_lift_logic_byte(instruction)
	case .Not:
		return c28x_lift_not(instruction)
	case .Neg, .Negtc:
		return c28x_lift_neg(instruction)
	case .Neg64:
		return c28x_lift_neg64()
	case .Abs, .Abstc:
		return c28x_lift_abs(instruction)
	case .Sat, .Sat64:
		return c28x_lift_sat(instruction)
	case .Sxtb:
		return c28x_lift_sxtb(instruction)
	case .Flip:
		return c28x_lift_flip(instruction)
	case .Csb:
		return c28x_lift_csb()
	case .Norm:
		return c28x_lift_norm(instruction)
	case .Cmp, .Cmpl:
		return c28x_lift_cmp(instruction)
	case .Cmpb:
		return c28x_lift_cmpb(instruction)
	case .Cmp64:
		return c28x_lift_cmp64()
	case .Cmpr:
		return c28x_lift_cmpr(instruction)
	case .Test:
		return c28x_set_nz_of("acc")
	case .Tbit:
		return c28x_lift_tbit(instruction)
	case .Tset, .Tclr:
		return c28x_lift_tset_tclr(instruction)
	case .Max, .Min, .Maxl, .Minl:
		return c28x_lift_max_min(instruction)
	case .Maxcul, .Mincul:
		return c28x_lift_maxcul_mincul(instruction)
	case .Lsl, .Lsr, .Asr:
		return c28x_lift_shift(instruction)
	case .Lsll, .Lsrl, .Asrl, .Sfr:
		return c28x_lift_shift_acc(instruction)
	case .Lsl64, .Lsr64, .Asr64:
		return c28x_lift_shift64(instruction)
	case .Rol, .Ror:
		return c28x_lift_rotate(instruction)
	case .Mpy, .Mpyu, .Mpyxu, .Mpya, .Mpys:
		return c28x_lift_mpy(instruction)
	case .Mpyb:
		return c28x_lift_mpyb(instruction)
	case .Sqra, .Sqrs:
		return c28x_lift_sqr(instruction)
	case .Impyl, .Impyxul, .Qmpyl, .Qmpyul, .Qmpyxul, .Impyal, .Impysl, .Qmpyal, .Qmpysl:
		return c28x_lift_mpy32(instruction)
	case .Setc, .Clrc:
		return c28x_lift_setc_clrc(instruction)
	case .Dint, .Eint:
		return il_setg("intm", c28x_bool(instruction.id == .Dint))
	case .Eallow, .Edis:
		return il_setg("eallow", c28x_bool(instruction.id == .Eallow))
	case .Lpaddr:
		return il_setg("amode", il_true())
	case .Spm:
		return il_setg("pm", il_un(3, u64(instruction.word >> 16 & 7)))
	case .Zap:
		return il_setg("ovc", il_un(6, 0))
	case .Zapa:
		return c28x_lift_zapa()
	case .Asp, .Nasp:
		return c28x_lift_align_sp(instruction)
	case .Adrk, .Sbrk:
		return c28x_lift_adjust_arp(instruction)
	case .B, .Sb, .Lb, .Sbf, .Bf:
		return c28x_lift_branch(instruction)
	case .Banz:
		return c28x_lift_banz(instruction)
	case .Bar:
		return c28x_lift_bar(instruction)
	case .Loopz, .Loopnz:
		return c28x_lift_loop(instruction, pc)
	case .Lc:
		return c28x_lift_lc(instruction, pc)
	case .Lcr:
		return c28x_lift_lcr(instruction, pc)
	case .Ffc:
		return c28x_lift_ffc(instruction, pc)
	case .Lret, .Lrete:
		return c28x_lift_lret(instruction)
	case .Lretr:
		return c28x_lift_lretr(instruction)
	case .Xb, .Xcall:
		return c28x_lift_xbranch(instruction, pc)
	case .Xretc, .Xret:
		return c28x_lift_xret(instruction)
	case .Xbanz:
		return c28x_lift_xbanz(instruction)
	case .Trap:
		return c28x_lift_trap(instruction, pc)
	case .Intr:
		return c28x_lift_intr(instruction, pc)
	case .Iret:
		return c28x_lift_iret()
	}
	return nil
}

// The effect of an instruction, or nil if it or its form has none yet. The caller
// owns it.
@(export)
c28x_lift :: proc "c" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	if !util.precondition(instruction != nil) {
		return nil
	}
	effect := lift_core(instruction, pc)
	// The extensions also have forms of instructions of the core, such as PUSH RB.
	if effect == nil {
		effect = c28x_lift_vcu(instruction)
	}
	return effect if effect != nil else c28x_lift_fpu(instruction)
}

@(export)
c28x_il_config :: proc "c" () -> ^Analysis_IL_Config {
	return rz_analysis_il_config_new(32, false, 32)
}
