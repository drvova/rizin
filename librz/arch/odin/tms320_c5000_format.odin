// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The text of an instruction of the C5000 families. The C55x writes numbers in
// upper case without a "#", and has its own spelling for words of accumulators.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(rodata, private = "file")
RELATIONS := [C55_Relation]cstring {
	.Eq = "==",
	.Ne = "!=",
	.Lt = "<",
	.Le = "<=",
	.Gt = ">",
	.Ge = ">=",
}

@(rodata, private = "file")
FLAG_CONDITIONS := [32]cstring {
	"overflow(ac0)",
	"overflow(ac1)",
	"overflow(ac2)",
	"overflow(ac3)",
	"tc1",
	"tc2",
	"carry",
	"overflow(govf)",
	"tc1 & tc2",
	"tc1 & !tc2",
	"!tc1 & tc2",
	"!tc1 & !tc2",
	"word_mode",
	"byte_mode",
	"",
	"",
	"!overflow(ac0)",
	"!overflow(ac1)",
	"!overflow(ac2)",
	"!overflow(ac3)",
	"!tc1",
	"!tc2",
	"!carry",
	"!overflow(govf)",
	"tc1 | tc2",
	"tc1 | !tc2",
	"!tc1 | tc2",
	"!tc1 | !tc2",
	"tc1 ^ tc2",
	"tc1 ^ !tc2",
	"!tc1 ^ tc2",
	"!tc1 ^ !tc2",
}

@(private = "file")
Text :: ^util.String_Buffer

@(private = "file")
write :: proc "contextless" (text: Text, parts: ..cstring) {
	for part in parts {
		util.rz_strbuf_append(text, part)
	}
}

// The mnemonic of the family for this number.
@(private = "file")
mnemonic :: proc "contextless" (family: ^C55_Family, id: u16) -> cstring {
	name := family.mnemonic(id) if family.mnemonic != nil else nil
	return name if name != nil else "invalid"
}

@(private = "file")
write_register :: proc "contextless" (text: Text, family: ^C55_Family, register: C55_Register) {
	info := c55_register_info(family, register)
	name: cstring = info.name if info != nil && info.name != nil else ""
	if family.arch == .C55x && c55_is_half(register) {
		write(text, "hi(" if register.sub == .Hi else "lo(", name, ")")
		return
	}
	write(text, name)
	switch register.sub {
	case .Lo:
		write(text, ".l")
	case .Hi:
		write(text, ".h")
	case .Guard:
		write(text, ".g")
	case .None:
	}
}

@(private = "file")
write_registers :: proc "contextless" (text: Text, family: ^C55_Family, operands: ..C55_Operand) {
	for operand, index in operands {
		if index > 0 {
			write(text, ", ")
		}
		write_register(text, family, operand.reg)
	}
}

// The addressing modes of the C54x.
@(private = "file")
write_c54x_memory :: proc "contextless" (text: Text, family: ^C55_Family, operand: ^C55_Operand) {
	#partial switch operand.amode {
	case .Direct:
		util.rz_strbuf_appendf(text, "@0x%x", u32(operand.disp) & 0x7f)
		return
	case .Mmr:
		// The registers of the peripherals have no name.
		if c55_register_info(family, operand.reg) != nil {
			write_register(text, family, operand.reg)
		} else {
			util.rz_strbuf_appendf(text, "0x%x", u32(operand.abs_addr & 0xffff))
		}
		return
	case .Absolute:
		util.rz_strbuf_appendf(text, "*(0x%x)", u32(operand.abs_addr & 0xffff))
		return
	case .Abs16:
		util.rz_strbuf_appendf(text, "*(0x%x)", u32(u16(operand.disp)))
		return
	case .Preinc, .Const_Idx_Pre:
		write(text, "*+")
	case:
		write(text, "*")
	}
	write_register(text, family, operand.reg)
	#partial switch operand.amode {
	case .Postinc:
		write(text, "+")
	case .Postdec:
		write(text, "-")
	case .Postadd:
		write(text, "+0")
	case .Postsub:
		write(text, "-0")
	case .Bitrev:
		write(text, "+0B")
	case .Bitrev_Sub:
		write(text, "-0B")
	case .Const_Idx, .Const_Idx_Pre:
		util.rz_strbuf_appendf(text, "(0x%x)", u32(u16(operand.disp)))
	}
	if operand.circular {
		write(text, "%")
	}
}

// *arN with everything around the register.
@(private = "file")
write_indirect :: proc "contextless" (text: Text, family: ^C55_Family, operand: ^C55_Operand) {
	is_c55x := family.arch == .C55x
	mode := operand.amode
	is_spaced := is_c55x && (operand.reg.cls != .Cdp || mode == .Bitrev || mode == .Bitrev_Sub)
	#partial switch mode {
	case .Preinc, .Const_Idx_Pre:
		write(text, "*+")
	case .Predec:
		write(text, "*-")
	case .Postadd, .Postsub, .Bitrev, .Bitrev_Sub:
		write(text, "*(")
	case:
		write(text, "*")
	}
	write_register(text, family, operand.reg)
	#partial switch mode {
	case .Postinc:
		write(text, "+")
	case .Postdec:
		write(text, "-")
	case .Indexed:
		util.rz_strbuf_appendf(text, "(short(#0x%x))", u32(u16(operand.disp)))
	case .Const_Idx, .Const_Idx_Pre:
		util.rz_strbuf_appendf(text, "(0x%x)" if is_c55x else "(#%u)", u32(u16(operand.disp)))
	case .Idxreg, .Idxscale:
		write(text, "(")
		write_register(text, family, operand.index)
		write(text, "<<#1)" if mode == .Idxscale else ")")
	case .Xar15:
		write(text, "(xar15)")
	case .Postadd, .Bitrev:
		write(text, " + " if is_spaced else "+")
		write_register(text, family, operand.index)
		write(text, "b)" if mode == .Bitrev else ")")
	case .Postsub, .Bitrev_Sub:
		write(text, " - " if is_spaced else "-")
		write_register(text, family, operand.index)
		write(text, "b)" if mode == .Bitrev_Sub else ")")
	}
}

@(private = "file")
write_memory :: proc "contextless" (text: Text, family: ^C55_Family, operand: ^C55_Operand) {
	if family.arch == .C2x || family.arch == .C5x {
		// The indirect modes have a text of their own in `raw`. The page is in DP.
		_ = util.precondition(operand.amode == .Direct)
		util.rz_strbuf_appendf(text, "0x%x", u32(operand.disp) & 0x7f)
		return
	}
	if family.arch == .C54x {
		write_c54x_memory(text, family, operand)
		return
	}
	is_c55x := family.arch == .C55x
	if operand.uns {
		write(text, "uns(")
	}
	switch operand.byte_sel {
	case 1:
		write(text, "high_byte(")
	case 2:
		write(text, "low_byte(")
	case 3:
		write(text, "byte(")
	}
	#partial switch operand.amode {
	case .Absolute:
		util.rz_strbuf_appendf(text, "*(0x%06llX)" if is_c55x else "*(#0x%llx)", operand.abs_addr)
	case .Mmr:
		write(text, "mmap(@")
		write_register(text, family, operand.reg)
		write(text, ")")
	case .Direct:
		util.rz_strbuf_appendf(text, "@#0x%x", u32(operand.disp) & 0x7f)
	case .Abs16:
		util.rz_strbuf_appendf(text, "abs16(0x%x)", u32(u16(operand.disp)))
	case:
		if operand.amode == .Indexed && operand.reg.cls == .Sp {
			util.rz_strbuf_appendf(text, "*sp(#%Xh)" if is_c55x else "*sp(#0x%x)", u32(u16(operand.disp)))
		} else {
			write_indirect(text, family, operand)
		}
	}
	if operand.byte_sel != 0 {
		write(text, ")")
	}
	if operand.uns {
		write(text, ")")
	}
}

// One of the two multiplications of a parallel pair, or an `amar`.
@(private = "file")
write_dual_half :: proc "contextless" (
	text: Text,
	family: ^C55_Family,
	instruction: ^C55_Instruction,
	operands: []C55_Operand,
	operation: C55_Lift_Op,
	is_shifted: bool,
) {
	write(text, "mac" if operation == .Mac else "mas" if operation == .Mas else "mpy")
	if instruction.round {
		write(text, "r")
	}
	if instruction.m40 {
		write(text, "40")
	}
	write(text, " ")
	write_memory(text, family, &operands[0])
	write(text, ", ")
	write_memory(text, family, &operands[1])
	write(text, ", ")
	write_register(text, family, operands[2].reg)
	if is_shifted {
		write(text, " >> #16")
	}
}

@(private = "file")
write_dual :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	if instruction.amar1 {
		write(text, "amar ")
		write_memory(text, family, &instruction.ops[0])
	} else {
		write_dual_half(text, family, instruction, instruction.ops[0:3], instruction.lop, instruction.shift1)
	}
	write(text, " :: ")
	write_dual_half(text, family, instruction, instruction.ops[3:6], instruction.lop2, instruction.shift2)
}

// maxdiff ACx, ACy, ACz, ACw, pair(TRN0) and the likes
@(private = "file")
write_difference :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	write(text, mnemonic(family, instruction.id), " ")
	write_registers(text, family, ..instruction.ops[:4])
	write(text, ", pair(" if instruction.diff_pair else ", ")
	write_register(text, family, instruction.ops[4].reg)
	if instruction.diff_pair {
		write(text, ")")
	}
}

@(private = "file")
write_mantissa :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	write(text, "mant ")
	write_registers(text, family, instruction.ops[0], instruction.ops[1])
	write(text, " :: nexp ")
	write_registers(text, family, instruction.ops[0], instruction.ops[2])
}

// Xmem, Tx, ACx after the mnemonic of a multiplication with a parallel move.
@(private = "file")
write_product :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	if instruction.side_load {
		write(text, "t3=")
	}
	write_memory(text, family, &instruction.ops[0])
	write(text, ", ")
	write_registers(text, family, instruction.ops[1], instruction.ops[2])
}

// An operation on Xmem with the parallel store of the high word of an
// accumulator to Ymem.
@(private = "file")
write_with_store :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	operands := &instruction.ops
	stored, memory: ^C55_Operand
	write(text, mnemonic(family, instruction.id), "r " if instruction.round else " ")
	if instruction.n_ops >= 5 {
		// macm Xmem, Tx, ACy
		write_product(text, family, instruction)
		stored, memory = &operands[4], &operands[3]
	} else {
		write_memory(text, family, &operands[0])
		write(text, " << #16, ")
		if instruction.n_ops == 4 && operands[2].kind == .Reg {
			// add Xmem << #16, ACx, ACy
			write_registers(text, family, operands[1], operands[2])
			stored, memory = &operands[2], &operands[3]
		} else {
			// mov Xmem << #16, ACy
			write_register(text, family, operands[1].reg)
			stored, memory = &operands[3], &operands[2]
		}
	}
	write(text, " :: mov hi(")
	write_register(text, family, stored.reg)
	write(text, " << t2), ")
	write_memory(text, family, memory)
}

// A multiplication with the parallel load of an accumulator.
@(private = "file")
write_with_load :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	write(text, mnemonic(family, instruction.id), "r " if instruction.round else " ")
	write_product(text, family, instruction)
	write(text, " :: mov ")
	write_memory(text, family, &instruction.ops[3])
	write(text, " << #16, ")
	write_register(text, family, instruction.ops[4].reg)
}

@(private = "file")
write_register_operand :: proc "contextless" (text: Text, family: ^C55_Family, operand: ^C55_Operand) {
	closing := 0
	open :: proc "contextless" (text: Text, name: cstring, closing: ^int) {
		write(text, name)
		closing^ += 1
	}
	if operand.wrap_uns {
		open(text, "uns(", &closing)
	}
	if operand.wrap_round {
		open(text, "rnd(", &closing)
	}
	if operand.wrap_half == 1 || operand.wrap_half == 2 {
		open(text, "hi(" if operand.wrap_half == 1 else "lo(", &closing)
	}
	if operand.dbl {
		write(text, "dbl(")
	}
	write_register(text, family, operand.reg)
	if operand.dbl {
		write(text, ")")
	}
	if operand.sh_by_reg {
		write(text, " << ")
		write_register(text, family, operand.index)
	} else if operand.sh_left && operand.shamt != 0 {
		util.rz_strbuf_appendf(text, " << #%d", c.int(operand.shamt))
	}
	for _ in 0 ..< closing {
		write(text, ")")
	}
}

// A constant of the C55x has as many digits as its field needs.
@(private = "file")
write_padded :: proc "contextless" (text: Text, value: u64, width: u8) {
	util.rz_strbuf_appendf(text, "0x%0*llX", c.int(max((c.int(width) + 3) / 4, 1)), value)
}

@(private = "file")
write_constant_operand :: proc "contextless" (text: Text, family: ^C55_Family, operand: ^C55_Operand) {
	is_c55x := family.arch == .C55x
	value := operand.imm
	switch {
	case operand.is_bit:
		util.rz_strbuf_appendf(text, "@#0x%llx", value)
	case operand.neg_imm, operand.imm_signed && i64(value) < 0 && !operand.hash_dec && !operand.addr:
		sign: cstring = "-0x%llX"
		if !is_c55x {
			sign = "-#0x%llx" if operand.neg_imm else "#-0x%llx"
		}
		util.rz_strbuf_appendf(text, sign, -value)
	case operand.hash_dec:
		util.rz_strbuf_appendf(text, "#%lld", i64(value))
	case operand.addr:
		format: cstring = "#0x%06llx"
		if is_c55x {
			format = "0x%06llX"
		} else if c55_is_word_oriented(family.arch) {
			format = "0x%llx"
		}
		util.rz_strbuf_appendf(text, format, value)
	case is_c55x:
		write_padded(text, value, operand.width)
	case:
		util.rz_strbuf_appendf(text, "#0x%llx", value)
	}
	if operand.sh_left && operand.shamt_hex {
		// Also a shift by zero is shown.
		util.rz_strbuf_appendf(text, " << 0x%X" if is_c55x else " << #0x%x", u32(u8(operand.shamt)))
	} else if operand.sh_left && operand.shamt != 0 {
		util.rz_strbuf_appendf(text, " << #%d", c.int(operand.shamt))
	}
}

@(private = "file")
write_memory_operand :: proc "contextless" (text: Text, family: ^C55_Family, operand: ^C55_Operand, is_all_unsigned: bool) {
	if operand.mem_round {
		write(text, "rnd(")
	}
	if operand.dbl {
		write(text, "dbl(")
	}
	if operand.dual_wrap {
		write(text, "dual(")
	}
	memory := operand^
	if is_all_unsigned {
		// The suffix "u" of the mnemonic stands for uns().
		memory.uns = false
	}
	write_memory(text, family, &memory)
	if operand.dbl {
		write(text, ")")
	}
	if operand.dual_wrap {
		write(text, ")")
	}
	if operand.sh_left && operand.shamt_hex {
		util.rz_strbuf_appendf(text, " << #0x%x", u32(u8(operand.shamt)))
	} else if operand.sh_left && operand.shamt != 0 {
		util.rz_strbuf_appendf(text, " << #%d", c.int(operand.shamt))
	}
	if operand.sh_mem_reg_set {
		write(text, " << ")
		write_register(text, family, operand.sh_mem_reg)
	}
	if operand.mem_round {
		write(text, ")")
	}
}

@(private = "file")
write_condition :: proc "contextless" (text: Text, family: ^C55_Family, operand: ^C55_Operand) {
	if operand.cond_is_flag {
		if int(operand.cond_flag) < len(FLAG_CONDITIONS) {
			write(text, FLAG_CONDITIONS[operand.cond_flag])
		}
		return
	}
	if operand.cmp_mem {
		write_memory(text, family, operand)
	} else {
		write_register(text, family, operand.reg)
	}
	write(text, " ", RELATIONS[operand.relop], " ")
	is_c55x := family.arch == .C55x
	switch {
	case operand.cmp_to_reg:
		write_register(text, family, operand.index)
	case operand.cmp_imm && is_c55x:
		write_padded(text, operand.imm, operand.width)
	case operand.cmp_imm:
		util.rz_strbuf_appendf(text, "#0x%llx", operand.imm)
	case:
		write(text, "0" if is_c55x else "#0")
	}
}

@(private = "file")
write_operands :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	for &operand, index in instruction.ops[:instruction.n_ops] {
		if operand.elide_if_eq_prev && index > 0 {
			// The destination can be left out if it is the source.
			previous := &instruction.ops[index - 1]
			if operand.kind == .Reg && previous.kind == .Reg && operand.reg == previous.reg {
				continue
			}
		}
		switch {
		case index == 0 || operand.space_join:
			write(text, " ")
		case operand.shl_join:
			write(text, " << ")
		case operand.qual_join:
			write(text, " || ")
		case:
			write(text, ", ")
		}
		if index == 0 && instruction.side_load {
			write(text, "t3=" if family.arch == .C55x else "t3 = ")
		}
		if operand.raw != nil {
			write(text, operand.raw)
			continue
		}
		#partial switch operand.kind {
		case .Reg:
			write_register_operand(text, family, &operand)
		case .Imm:
			write_constant_operand(text, family, &operand)
		case .Mem:
			write_memory_operand(text, family, &operand, instruction.uns_all)
		case .Cond:
			write_condition(text, family, &operand)
		}
		if index == 2 && instruction.shift16 {
			// The third operand is the accumulator which takes part.
			write(text, " >> #16")
		}
	}
}

@(private = "file")
write_general :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	if instruction.parallel {
		write(text, "|| ")
	}
	write(text, mnemonic(family, instruction.id))
	if instruction.fract {
		write(text, "f")
	}
	if instruction.round {
		write(text, "r")
	}
	if instruction.m40 {
		write(text, "40")
	}
	if instruction.uns_all {
		write(text, "u")
	}
	write_operands(text, family, instruction)
}

@(private = "file")
write_instruction :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) {
	switch {
	case instruction.dual:
		write_dual(text, family, instruction)
	case instruction.diff_form:
		write_difference(text, family, instruction)
	case instruction.mant_nexp:
		write_mantissa(text, family, instruction)
	case instruction.mac_store:
		write_with_store(text, family, instruction)
	case instruction.mac_mov:
		write_with_load(text, family, instruction)
	case:
		write_general(text, family, instruction)
	}
}

// The halves of a pair can be pairs again.
@(private = "file")
write_pair :: proc "contextless" (text: Text, family: ^C55_Family, instruction: ^C55_Instruction) -> bool {
	if !instruction.parallel_pair {
		write_instruction(text, family, instruction)
		return true
	}
	first, second := c55_decode_pair(family, instruction) or_return
	early, late := &first, &second
	if instruction.par_swap {
		early, late = late, early
	}
	write_pair(text, family, early) or_return
	write(text, " || ")
	return write_pair(text, family, late)
}

// The text of an instruction, which the caller frees. nil if a parallel pair
// cannot be decoded.
@(export)
c55_format :: proc "c" (family: ^C55_Family, instruction: ^C55_Instruction) -> [^]u8 {
	if family == nil || instruction == nil {
		return nil
	}
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	if !write_pair(&text, family, instruction) {
		util.rz_strbuf_fini(&text)
		return nil
	}
	return util.rz_strbuf_drain_nofree(&text)
}
