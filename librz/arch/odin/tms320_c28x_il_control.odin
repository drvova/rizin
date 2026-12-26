// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the branches, calls, interrupts and status registers of the TMS320C28x.
package rz_arch

import il "rz:il/odin"

// Moves the stack pointer upwards by some words.
c28x_move_sp :: proc "contextless" (words: int) -> ^il.Effect {
	move := il_add if words >= 0 else il_sub
	return il_setg("sp", move(il_varg("sp"), il_un(16, u64(abs(words)))))
}

c28x_push_value :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_storew(c28x_access_address(bits, il_varg("sp")), value), c28x_move_sp(int(bits / 16)))
}

// Reads the value to which SP already points again.
c28x_popped_value :: proc "contextless" (bits: u32) -> ^il.Pure {
	return il_loadw(bits, c28x_access_address(bits, il_varg("sp")))
}

// The bits of ST0 from 0 on. PM is at the bits 9 to 7 and OVC at 15 to 10.
@(rodata, private = "file")
ST0_BITS := [?]cstring{"sxm", "ovm", "tc", "c", "z", "n", "v"}

// The bits of ST1 from 0 on, of which 10 is reserved. ARP is at the bits 15 to 13.
@(rodata, private = "file")
ST1_BITS := [?]cstring {
	"intm",
	"dbgm",
	"page0",
	"vmap",
	"spa",
	"loop",
	"eallow",
	"idlestat",
	"amode",
	"objmode",
	"",
	"m0m1map",
	"xf",
}

// LOOP, IDLESTAT and M0M1MAP: a load of ST1 does not change these bits (SPRU430F
// "IRET", "POP ST1" and section 2.4).
@(private = "file")
ST1_KEPT :: 1 << 5 | 1 << 7 | 1 << 11

@(rodata, private = "file")
MODE_BITS := [8]cstring{"sxm", "ovm", "tc", "c", "intm", "dbgm", "page0", "vmap"}

@(private = "file")
Status :: enum {
	St0,
	St1,
}

@(private = "file")
status_bits :: proc "contextless" (status: Status) -> []cstring {
	return ST1_BITS[:] if status == .St1 else ST0_BITS[:]
}

// The IL keeps the bits and fields of the status registers in variables of their
// own. This is the word which they make.
@(private = "file")
read_status :: proc "contextless" (status: Status) -> ^il.Pure {
	value: ^il.Pure
	if status == .St1 {
		value = il_shiftl0(il_unsigned(16, il_varg("arp")), il_un(4, 13))
	} else {
		overflows := il_shiftl0(il_unsigned(16, il_varg("ovc")), il_un(4, 10))
		value = il_logor(overflows, il_shiftl0(il_unsigned(16, il_varg("pm")), il_un(4, 7)))
	}
	for name, bit in status_bits(status) {
		if name != "" {
			value = il_logor(value, il_ite(il_varg(name), il_un(16, 1 << uint(bit)), il_un(16, 0)))
		}
	}
	return value
}

@(private = "file")
write_status :: proc "contextless" (status: Status, local: cstring) -> ^il.Effect {
	effect: ^il.Effect
	if status == .St1 {
		effect = il_setg("arp", il_unsigned(3, il_shiftr0(il_varl(local), il_un(4, 13))))
	} else {
		effect = il_seq(
			il_setg("ovc", il_unsigned(6, il_shiftr0(il_varl(local), il_un(4, 10)))),
			il_setg("pm", il_unsigned(3, il_shiftr0(il_varl(local), il_un(4, 7)))),
		)
	}
	kept := ST1_KEPT if status == .St1 else 0
	for name, bit in status_bits(status) {
		if name != "" && kept & (1 << uint(bit)) == 0 {
			is_set := il_inv(il_is_zero(il_logand(il_varl(local), il_un(16, 1 << uint(bit)))))
			effect = il_seq(effect, il_setg(name, is_set))
		}
	}
	return effect
}

// Two 16-bit values as one word of 32 bits, the low one at the lower address.
@(private = "file")
join_halves :: proc "contextless" (low, high: ^il.Pure) -> ^il.Pure {
	return il_logor(il_shiftl0(il_unsigned(32, high), il_un(6, 16)), il_unsigned(32, low))
}

// PUSH of ST0, ST1 or DP:ST1, or nil for another register.
c28x_push_status :: proc "contextless" (source: ^C28x_Operand) -> ^il.Effect {
	if source.kind != .Reg {
		return nil
	}
	#partial switch source.reg {
	case .St0:
		return c28x_push_value(16, read_status(.St0))
	case .St1:
		return c28x_push_value(16, read_status(.St1))
	case .Dp_St1:
		return c28x_push_value(32, join_halves(read_status(.St1), il_varg("dp")))
	}
	return nil
}

c28x_pop_status :: proc "contextless" (target: ^C28x_Operand) -> ^il.Effect {
	if target.kind != .Reg {
		return nil
	}
	#partial switch target.reg {
	case .St0, .St1:
		pop := il_seq(c28x_move_sp(-1), il_setl("sw", c28x_popped_value(16)))
		return il_seq(pop, write_status(.St0 if target.reg == .St0 else .St1, "sw"))
	case .Dp_St1:
		pop := il_seq(c28x_move_sp(-2), il_setl("sw", c28x_popped_value(32)))
		return il_seq(
			pop,
			il_setl("s1", il_unsigned(16, il_varl("sw"))),
			write_status(.St1, "s1"),
			il_setg("dp", c28x_high_half(il_varl("sw"))),
		)
	}
	return nil
}

// SETC and CLRC name bits by a mask or, for the bits outside of it, one by its name.
c28x_lift_setc_clrc :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	operand := &instruction.ops[0]
	if instruction.nops != 1 {
		return nil
	}
	is_set := instruction.id == .Setc
	#partial switch operand.kind {
	case .Mode:
		effect: ^il.Effect
		for name, bit in MODE_BITS {
			if operand.imm & (1 << uint(bit)) != 0 {
				one := il_setg(name, c28x_bool(is_set))
				effect = one if effect == nil else il_seq(effect, one)
			}
		}
		return effect
	case .Reg:
		#partial switch operand.reg {
		case .Objmode:
			return il_setg("objmode", c28x_bool(is_set))
		case .Xf:
			return il_setg("xf", c28x_bool(is_set))
		case .M0m1map:
			return il_setg("m0m1map", c28x_bool(is_set))
		case .Amode:
			return il_setg("amode", c28x_bool(is_set))
		}
	}
	return nil
}

// The table of SPRU430F says for ZAPA that N is set and Z cleared, against its own
// ACC = 0. The flags follow the result like for every other write to ACC.
c28x_lift_zapa :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setg("acc", il_un(32, 0)),
		il_setg("p", il_un(32, 0)),
		il_setg("ovc", il_un(6, 0)),
		il_setg("n", il_false()),
		il_setg("z", il_true()),
	)
}

// ASP makes SP even and tells in SPA whether it moved. NASP moves it back.
c28x_lift_align_sp :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.id == .Asp {
		return il_branch(
			il_lsb(il_varg("sp")),
			il_seq(c28x_move_sp(1), il_setg("spa", il_true())),
			il_setg("spa", il_false()),
		)
	}
	return il_branch(il_varg("spa"), il_seq(c28x_move_sp(-1), il_setg("spa", il_false())), il_nop())
}

// ADRK and SBRK add a constant to the register which ARP selects, or subtract it.
c28x_lift_adjust_arp :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	operand := &instruction.ops[0]
	if instruction.nops != 1 || operand.kind != .Imm {
		return nil
	}
	add_or_sub := il_sub if instruction.id == .Sbrk else il_add
	effect: ^il.Effect
	#reverse for name, n in C28X_XAR_NAMES {
		one := il_setg(name, add_or_sub(il_varg(name), il_un(32, u64(operand.imm) & 0xff)))
		effect = one if effect == nil else il_branch(il_eq(il_varg("arp"), il_un(3, u64(n))), one, effect)
	}
	return effect
}

// The target of a long branch or call as an address of a byte, or nil. *XARn holds
// the address of a word.
@(private = "file")
long_target :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Pure {
	if c28x_is_target(operand) {
		return il_un(32, u64(operand.imm))
	}
	if operand.kind == .Mem && operand.mode == .Xar_None {
		return c28x_byte(il_logand(il_varg(C28X_XAR_NAMES[operand.arn & 7]), il_un(32, C28X_PROGRAM_MASK)))
	}
	return nil
}

c28x_lift_branch :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	if instruction.nops == 0 {
		return nil
	}
	if !c28x_is_target(target) {
		if instruction.id != .Lb || instruction.nops != 1 || target.kind != .Mem {
			return nil
		}
		address := long_target(target)
		return il_jmp(address) if address != nil else nil
	}
	condition := c28x_condition(instruction.cond)
	if condition == nil {
		return nil
	}
	jump := il_jmp(il_un(32, u64(target.imm)))
	switch instruction.cond {
	case C28X_CONDITION_UNC:
		il.rz_il_op_pure_free(condition)
		return jump
	case C28X_CONDITION_OV, C28X_CONDITION_NOV:
		return il_seq(
			il_setl("cc", condition),
			c28x_clear_tested_v(instruction.cond),
			il_branch(il_varl("cc"), jump, il_nop()),
		)
	}
	return il_branch(condition, jump, il_nop())
}

// BANZ tests ARn before it decrements it.
c28x_lift_banz :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, counter := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || target.kind != .Pcrel || !c28x_has_register16(counter) {
		return nil
	}
	return il_seq(
		il_setl("t", c28x_read16(counter)),
		c28x_write16(counter, il_sub(il_varl("t"), il_un(16, 1))),
		il_branch(il_inv(il_is_zero(il_varl("t"))), il_jmp(il_un(32, u64(target.imm))), il_nop()),
	)
}

// BAR branches if two auxiliary registers are equal, or if they are not.
c28x_lift_bar :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, left, right := &instruction.ops[0], &instruction.ops[1], &instruction.ops[2]
	if instruction.nops < 3 || target.kind != .Pcrel || !c28x_has_register16(left) || !c28x_has_register16(right) {
		return nil
	}
	if instruction.cond != C28X_CONDITION_EQ && instruction.cond != C28X_CONDITION_NEQ {
		return nil
	}
	condition := il_eq(c28x_read16(left), c28x_read16(right))
	if instruction.cond == C28X_CONDITION_NEQ {
		condition = il_inv(condition)
	}
	return il_branch(condition, il_jmp(il_un(32, u64(target.imm))), il_nop())
}

// LOOPZ and LOOPNZ run again until the bits of the mask are not zero, or zero. LOOP
// is set meanwhile.
c28x_lift_loop :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	mask := &instruction.ops[1]
	if instruction.nops != 2 || mask.kind != .Imm {
		return nil
	}
	again := il_varg("z") if instruction.id == .Loopz else il_inv(il_varg("z"))
	body := il_seq(
		il_setl("res", il_logand(il_varl(C28X_VALUE), il_un(16, u64(mask.imm) & 0xffff))),
		c28x_set_nz("res"),
		il_setl("lp", again),
		il_setg("loop", il_varl("lp")),
	)
	test := c28x_with_source(&instruction.ops[0], 16, body)
	if test == nil {
		return nil
	}
	// The jump has to come after the pointer has moved.
	return il_seq(test, il_branch(il_varl("lp"), il_jmp(il_un(32, pc)), il_nop()))
}

// The address after the instruction. Return addresses count words like the PC.
@(private = "file")
return_word :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Pure {
	return il_un(32, (pc + u64(instruction.size)) / C28X_WORD_BYTES & C28X_PROGRAM_MASK)
}

// A return address takes two words, the low half first (SPRU430F "LC").
@(private = "file")
push_return_address :: proc "contextless" (address: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("ra", address),
		c28x_push_value(16, il_unsigned(16, il_varl("ra"))),
		c28x_push_value(16, c28x_high_half(il_varl("ra"))),
	)
}

@(private = "file")
pop_return_address :: proc "contextless" (local: cstring) -> ^il.Effect {
	low := il_unsigned(32, c28x_popped_value(16))
	high := il_unsigned(32, c28x_popped_value(16))
	address := il_logor(il_shiftl0(il_varl("hi"), il_un(6, 16)), low)
	return il_seq(
		c28x_move_sp(-1),
		il_setl("hi", high),
		c28x_move_sp(-1),
		il_setl(local, il_logand(address, il_un(32, C28X_PROGRAM_MASK))),
	)
}

c28x_lift_lc :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	target := long_target(&instruction.ops[0]) if instruction.nops == 1 else nil
	if target == nil {
		return nil
	}
	return il_seq(
		il_setl("tg", target),
		push_return_address(return_word(instruction, pc)),
		il_jmp(il_varl("tg")),
	)
}

// LCR pushes RPC, which then takes the return address (SPRU430F "LCR").
c28x_lift_lcr :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	target := long_target(&instruction.ops[0]) if instruction.nops == 1 else nil
	if target == nil {
		return nil
	}
	return il_seq(
		push_return_address(il_varg("rpc")),
		il_setg("rpc", return_word(instruction, pc)),
		il_jmp(target),
	)
}

// FFC keeps the return address in XAR7.
c28x_lift_ffc :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	target := &instruction.ops[1]
	if instruction.nops != 2 || !c28x_is_target(target) {
		return nil
	}
	return il_seq(il_setg("xar7", return_word(instruction, pc)), il_jmp(il_un(32, u64(target.imm))))
}

c28x_lift_lret :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	enable := il_setg("intm", il_false()) if instruction.id == .Lrete else il_nop()
	return il_seq(pop_return_address("rt"), enable, il_jmp(c28x_byte(il_varl("rt"))))
}

c28x_lift_lretr :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 0 {
		return nil
	}
	return il_seq(
		il_setl("rt", il_varg("rpc")),
		pop_return_address("np"),
		il_setg("rpc", il_varl("np")),
		il_jmp(c28x_byte(il_varl("rt"))),
	)
}

// Code for the C2xLP runs in the page 0x3f, the top 64K words of the program memory,
// and its addresses have 16 bits. This is the address of the byte of such a one.
@(private = "file")
page_3f :: proc "contextless" (address: ^il.Pure) -> ^il.Pure {
	return c28x_byte(il_logor(il_un(32, 0x3f0000), il_unsigned(32, address)))
}

c28x_page_3f_at_al :: proc "contextless" () -> ^il.Pure {
	return page_3f(il_unsigned(16, il_varg("acc")))
}

// The ARPn operand of a branch of the C2xLP, if there is one.
@(private = "file")
select_arp_operand :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	for &operand in instruction.ops[:instruction.nops] {
		if c28x_is_register(&operand, .Arp) {
			return c28x_set_arp(u64(operand.imm))
		}
		if operand.kind == .Mem && operand.mode == .Arp_Set {
			return c28x_set_arp(u64(operand.arn))
		}
	}
	return il_nop()
}

// XB and XCALL. The return address is one word, and an XB which is not taken also
// continues in the page 0x3f (SPRU430F "XB pma,COND").
c28x_lift_xbranch :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	operand := &instruction.ops[0]
	is_call := instruction.id == .Xcall
	condition := c28x_condition(instruction.cond)
	if condition == nil {
		return nil
	}
	target: ^il.Pure
	if instruction.nops >= 1 && c28x_is_target(operand) {
		target = il_un(32, u64(operand.imm))
	} else if instruction.nops == 1 && c28x_is_register(operand, .Al) {
		target = c28x_page_3f_at_al()
	} else {
		il.rz_il_op_pure_free(condition)
		return nil
	}
	next := (pc + u64(instruction.size)) / C28X_WORD_BYTES & 0xffff
	push := c28x_push_value(16, il_un(16, next)) if is_call else il_nop()
	taken := il_seq(push, select_arp_operand(instruction), il_jmp(target))
	if instruction.cond == C28X_CONDITION_UNC {
		il.rz_il_op_pure_free(condition)
		return taken
	}
	not_taken := il_nop() if is_call else il_jmp(il_un(32, (0x3f0000 | next) * C28X_WORD_BYTES))
	return il_seq(
		il_setl("cc", condition),
		c28x_clear_tested_v(instruction.cond),
		il_branch(il_varl("cc"), taken, not_taken),
	)
}

c28x_lift_xret :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	condition := c28x_condition(instruction.cond)
	if condition == nil {
		return nil
	}
	taken := il_seq(c28x_move_sp(-1), il_jmp(page_3f(c28x_popped_value(16))))
	if instruction.cond == C28X_CONDITION_UNC {
		il.rz_il_op_pure_free(condition)
		return taken
	}
	return il_seq(
		il_setl("cc", condition),
		c28x_clear_tested_v(instruction.cond),
		il_branch(il_varl("cc"), taken, il_nop()),
	)
}

// XBANZ pma,*ind{,ARPn} first tests the register of ARP, then moves it, and then
// selects another one (SPRU430F "XBANZ").
c28x_lift_xbanz :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, pointer := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops < 2 || !c28x_is_target(target) || pointer.kind != .Mem {
		return nil
	}
	move := c28x_update_arp_pointer(pointer)
	return il_seq(
		il_setl("bz", il_inv(il_is_zero(il_unsigned(16, c28x_arp_register())))),
		move if move != nil else il_nop(),
		select_arp_operand(instruction),
		il_branch(il_varl("bz"), il_jmp(il_un(32, u64(target.imm))), il_nop()),
	)
}

@(private = "file")
restore_pair :: proc "contextless" (local: cstring) -> ^il.Effect {
	return il_seq(c28x_move_sp(-2), il_setl(local, c28x_popped_value(32)))
}

// Takes an interrupt (SPRU430F section 3.4): SP steps past the last used word, seven
// pairs are saved, and the vector comes from the table which VMAP selects. The PIE
// which some devices have outside of the core is not modelled. `flag` is the bit of
// IFR and IER which is cleared, or -1.
@(private = "file")
take_interrupt :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64, vector: u64, flag: int) -> ^il.Effect {
	save := il_seq(
		c28x_move_sp(1),
		c28x_push_value(32, join_halves(read_status(.St0), c28x_high_half(il_varg("xt")))),
		c28x_push_value(32, il_varg("acc")),
		c28x_push_value(32, il_varg("p")),
		c28x_push_value(32, join_halves(il_unsigned(16, il_varg("xar0")), il_unsigned(16, il_varg("xar1")))),
		c28x_push_value(32, join_halves(read_status(.St1), il_varg("dp"))),
		c28x_push_value(32, join_halves(il_varg("ier"), il_varg("dbgstat"))),
		c28x_push_value(32, return_word(instruction, pc)),
	)
	acknowledge: ^il.Effect
	if flag >= 0 {
		others := ~(u64(1) << uint(flag)) & 0xffff
		acknowledge = il_seq(
			il_setg("ifr", il_logand(il_varg("ifr"), il_un(16, others))),
			il_setg("ier", il_logand(il_varg("ier"), il_un(16, others))),
		)
	} else {
		acknowledge = il_nop()
	}
	mode := il_seq(
		il_seq(il_setg("intm", il_true()), il_setg("dbgm", il_true())),
		il_setg("loop", il_false()),
		il_setg("eallow", il_false()),
		il_setg("idlestat", il_false()),
	)
	entry := il_ite(il_varg("vmap"), il_un(32, 0x3fffc0 + 2 * vector), il_un(32, 2 * vector))
	return il_seq(
		save,
		acknowledge,
		mode,
		il_setl("vec", il_loadw(32, c28x_byte(entry))),
		il_jmp(c28x_byte(il_logand(il_varl("vec"), il_un(32, C28X_PROGRAM_MASK)))),
	)
}

c28x_lift_trap :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	vector := &instruction.ops[0]
	if instruction.nops != 1 || vector.kind != .Imm {
		return nil
	}
	return take_interrupt(instruction, pc, u64(vector.imm) & 31, -1)
}

// The page of INTR says "INTM = 0" against its own comment and section 3.4. EMUINT has
// no vector in the table of SPRU430F and is not lifted.
c28x_lift_intr :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	source := &instruction.ops[0]
	if instruction.nops != 1 {
		return nil
	}
	if source.kind == .Intr {
		flag := int(source.imm & 15)
		return take_interrupt(instruction, pc, u64(flag) + 1, flag)
	}
	return take_interrupt(instruction, pc, 18, -1) if c28x_is_register(source, .Nmi) else nil
}

// Undoes the save of an interrupt in the reverse order (SPRU430F "IRET").
c28x_lift_iret :: proc "contextless" () -> ^il.Effect {
	keep_high :: proc "contextless" (register: cstring) -> ^il.Pure {
		return il_logand(il_varg(register), il_un(32, 0xffff0000))
	}
	ar0 := il_logor(keep_high("xar0"), il_unsigned(32, il_unsigned(16, il_varl("ra"))))
	ar1 := il_logor(keep_high("xar1"), il_unsigned(32, il_shiftr0(il_varl("ra"), il_un(6, 16))))
	registers := il_seq(
		il_seq(restore_pair("rr"), restore_pair("ri")),
		il_seq(
			il_setg("ier", il_unsigned(16, il_varl("ri"))),
			il_setg("dbgstat", c28x_high_half(il_varl("ri"))),
		),
		il_seq(restore_pair("rs"), il_setl("s1", il_unsigned(16, il_varl("rs")))),
		il_seq(write_status(.St1, "s1"), il_setg("dp", c28x_high_half(il_varl("rs")))),
		il_seq(restore_pair("ra"), il_setg("xar0", ar0), il_setg("xar1", ar1)),
		il_seq(restore_pair("rp"), il_setg("p", il_varl("rp"))),
		il_seq(restore_pair("rc"), il_setg("acc", il_varl("rc"))),
		il_seq(restore_pair("rt"), il_setl("s0", il_unsigned(16, il_varl("rt"))), write_status(.St0, "s0")),
	)
	t := il_shiftl0(il_shiftr0(il_varl("rt"), il_un(6, 16)), il_un(6, 16))
	return il_seq(
		registers,
		il_setg("xt", il_logor(il_logand(il_varg("xt"), il_un(32, 0xffff)), t)),
		c28x_move_sp(-1),
		il_jmp(c28x_byte(il_logand(il_varl("rr"), il_un(32, C28X_PROGRAM_MASK)))),
	)
}
