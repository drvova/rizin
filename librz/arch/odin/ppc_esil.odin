// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the PowerPC.
package rz_arch

import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
Text :: [64]u8

@(private = "file")
Builder :: struct {
	using instruction: ^Ppc_Instruction,
	esil:              ^util.String_Buffer,
	// The operands as ESIL
	operands:          [3]Text,
	address:           Text,
	// The registers of 32 bits must not get wider values
	all_ones:          cstring,
}

// Returns an operand as register or number. It is empty if it does not exist.
@(private = "file")
operand :: proc "contextless" (builder: ^Builder, index: int) -> cstring {
	text := &builder.operands[index]
	operand := ppc_operand(builder, index)
	switch operand.type {
	case cs.PPC_OP_REG:
		util.snprintf(raw_data(text[:]), len(text), "%s", cs.cs_reg_name(builder.handle, operand.reg))
	case cs.PPC_OP_IMM:
		util.snprintf(raw_data(text[:]), len(text), "0x%llx", operand.imm)
	case cs.PPC_OP_MEM:
		base := cs.cs_reg_name(builder.handle, operand.mem.base)
		util.snprintf(raw_data(text[:]), len(text), "%lld,%s,+,", i64(operand.mem.disp), base)
	case:
		text[0] = 0
	}
	return cstring(raw_data(text[:]))
}

@(private = "file")
special_register :: proc "contextless" (number: u32, text: ^Text) -> cstring {
	switch number {
	case 0x012:
		return "dsisr"
	case 0x013:
		return "dar"
	case 0x01a:
		return "srr0"
	case 0x01b:
		return "srr1"
	case 0x110:
		return "sprg0"
	case 0x111:
		return "sprg1"
	case 0x112:
		return "sprg2"
	case 0x113:
		return "sprg3"
	case 0x11f:
		return "pvr"
	case 0x32f:
		return "tar"
	case 0x3f0:
		return "hid0"
	case 0x3f1:
		return "hid1"
	case 0x3f3:
		return "hid2"
	case 0x3f4:
		return "hid4"
	case 0x3f6:
		return "hid5"
	case 0x3f9:
		return "hid6"
	}
	util.snprintf(raw_data(text[:]), len(text), "spr_%u", number)
	return cstring(raw_data(text[:]))
}

// Returns the base of a load or store and the address. The address ends with the
// addition, so "=" can be appended to update the base.
@(private = "file")
address :: proc "contextless" (builder: ^Builder) -> (base, expression: cstring) {
	index: cstring
	displacement: i64
	details := &builder.raw.detail.ppc
	for &operand in details.operands[:details.op_count] {
		if operand.type == cs.PPC_OP_MEM {
			base = cs.cs_reg_name(builder.handle, operand.mem.base)
			index = cs.cs_reg_name(builder.handle, operand.mem.offset)
			displacement = i64(operand.mem.disp)
			break
		}
	}
	if base == nil {
		base = "0"
	}
	text := &builder.address
	if index != nil {
		util.snprintf(raw_data(text[:]), len(text), "%s,%s,+", index, base)
	} else {
		util.snprintf(raw_data(text[:]), len(text), "%lld,%s,+", displacement, base)
	}
	return base, cstring(raw_data(text[:]))
}

@(private = "file")
set_load :: proc "contextless" (builder: ^Builder, bytes: u32, sign_extend := false) {
	base, address := address(builder)
	target := ppc_register(builder, 0)
	flags := ppc_memory_access(builder.id).flags
	extension: cstring = "~," if sign_extend else ""
	esil := builder.esil
	if flags >= {.Indexed, .Update} {
		// The target can be the index register, so the base is updated first
		util.rz_strbuf_setf(esil, "%s=,", address)
		if sign_extend {
			util.rz_strbuf_appendf(esil, "%u,", bytes * 8)
		}
		util.rz_strbuf_appendf(esil, "%s,[%u],%s%s,=", base, bytes, extension, target)
		return
	}
	if sign_extend {
		util.rz_strbuf_appendf(esil, "%u,", bytes * 8)
	}
	util.rz_strbuf_appendf(esil, "%s,[%u],%s%s,=", address, bytes, extension, target)
	if .Update in flags {
		util.rz_strbuf_appendf(esil, ",%s=", address)
	}
}

@(private = "file")
set_store :: proc "contextless" (builder: ^Builder, bytes: u32) {
	_, address := address(builder)
	util.rz_strbuf_setf(builder.esil, "%s,%s,=[%u]", ppc_register(builder, 0), address, bytes)
	if .Update in ppc_memory_access(builder.id).flags {
		util.rz_strbuf_appendf(builder.esil, ",%s=", address)
	}
}

// Clears the cache line of the address.
@(private = "file")
set_line_store :: proc "contextless" (builder: ^Builder) {
	_, address := address(builder)
	for offset := u32(0); offset < PPC_CACHE_LINE_SIZE; offset += 8 {
		separator: cstring = "," if offset != 0 else ""
		util.rz_strbuf_appendf(
			builder.esil,
			"%s0,%u,-%u,%s,&,+,=[8]",
			separator,
			offset,
			u32(PPC_CACHE_LINE_SIZE),
			address,
		)
	}
}

// Sets the first operand to x + y + carry_in and ca to the carry. x and y are
// registers or expressions which are not wider than the registers. carry_in can
// be nil.
@(private = "file")
set_sum_with_carry :: proc "contextless" (builder: ^Builder, x, y: cstring, carry_in: cstring = nil) {
	sum: [128]u8
	if carry_in != nil {
		util.snprintf(raw_data(sum[:]), len(sum), "%s,%s,%s,+,+", carry_in, y, x)
	} else {
		util.snprintf(raw_data(sum[:]), len(sum), "%s,%s,+", y, x)
	}
	target := operand(builder, 0)
	if builder.is_64 {
		// The sum has no bit 64: (x & y | (x | y) & ~sum) >> 63
		util.rz_strbuf_setf(
			builder.esil,
			"63,%s,%s,&,-1,%s,^,%s,%s,|,&,|,>>,%s,%s,=,ca,=",
			x,
			y,
			&sum,
			x,
			y,
			&sum,
			target,
		)
	} else {
		util.rz_strbuf_setf(builder.esil, "32,%s,>>,%s,%s,=,ca,=", &sum, &sum, target)
	}
}

// Sets a field of CR to 1 for equal, 2 for less than and 0 for greater than. The
// summary overflow is not stored.
@(private = "file")
set_compare :: proc "contextless" (builder: ^Builder) {
	field, x, y := operand(builder, 0), operand(builder, 1), operand(builder, 2)
	if util.str_is_empty(y) {
		field, x, y = "cr0", field, x
	}
	// ESIL has only signed compares of the width of the left register or of 64
	// bits for expressions.
	format: cstring = "%s"
	switch builder.id {
	case cs.PPC_INS_CMPLW, cs.PPC_INS_CMPLWI:
		format = "0xffffffff,%s,&"
	case cs.PPC_INS_CMPLD, cs.PPC_INS_CMPLDI:
		format = "0x8000000000000000,%s,^"
	case cs.PPC_INS_CMPW, cs.PPC_INS_CMPWI:
		format = "32,%s,~"
	}
	left, right: Text
	util.snprintf(raw_data(left[:]), len(left), format, x)
	util.snprintf(raw_data(right[:]), len(right), format, y)
	util.rz_strbuf_setf(
		builder.esil,
		"%s,%s,-,!,%s,=,%s,%s,<,?{,2,%s,|=,}",
		&right,
		&left,
		field,
		&right,
		&left,
		field,
	)
}

// Each byte of the target is 0xff if the bytes of the two registers are equal.
@(private = "file")
set_byte_compare :: proc "contextless" (builder: ^Builder) {
	x, y := operand(builder, 1), operand(builder, 2)
	util.rz_strbuf_set(builder.esil, "0,")
	for shift: u32 = 0; shift < builder.bits; shift += 8 {
		byte := u64(0xff) << shift
		util.rz_strbuf_appendf(builder.esil, "0x%llx,%s,%s,^,&,!,0x%llx,*,|,", byte, y, x, byte)
	}
	util.rz_strbuf_appendf(builder.esil, "%s,=", operand(builder, 0))
}

// Appends the condition of a branch, as value which is 0 or 1. It also decrements
// CTR if the field BO asks for it.
@(private = "file")
append_branch_condition :: proc "contextless" (builder: ^Builder) {
	options, bit := ppc_branch_options(builder), ppc_branch_condition_bit(builder)
	tests_cr, tests_ctr := options & PPC_BO_IGNORE_CR == 0, options & PPC_BO_IGNORE_CTR == 0
	if tests_cr {
		field := bit / 4
		// The masks of a field for less than, greater than (neither less than nor
		// equal), equal and summary overflow (never set)
		mask: u32
		switch bit % 4 {
		case 0:
			mask = 2
		case 1:
			mask = 3
		case 2:
			mask = 1
		case 3:
			mask = 4
		}
		is_greater := bit % 4 == 1
		is_inverted := is_greater == (options & PPC_BO_CR_IS_SET != 0)
		negation: cstring = "" if is_inverted else "!,"
		util.rz_strbuf_appendf(builder.esil, "%u,cr%u,&,!,%s", mask, field, negation)
	}
	if tests_ctr {
		negation: cstring = "" if options & PPC_BO_CTR_IS_ZERO != 0 else "!,"
		util.rz_strbuf_appendf(builder.esil, "1,ctr,-=,$z,%s", negation)
	}
	if tests_cr && tests_ctr {
		util.rz_strbuf_append(builder.esil, "&,")
	}
}

@(private = "file")
set_branch :: proc "contextless" (op: ^Analysis_Op, builder: ^Builder) {
	is_conditional, links := false, false
	switch builder.id {
	case cs.PPC_INS_BLRL, cs.PPC_INS_BCLRL, cs.PPC_INS_BCCTRL, cs.PPC_INS_BCL, cs.PPC_INS_BCLA:
		links = true
	}
	switch builder.id {
	case cs.PPC_INS_B, cs.PPC_INS_BA, cs.PPC_INS_BLR, cs.PPC_INS_BLRL:
	case:
		options := ppc_branch_options(builder)
		is_conditional = options & PPC_BO_IGNORE_CR == 0 || options & PPC_BO_IGNORE_CTR == 0
	}
	if is_conditional {
		append_branch_condition(builder)
		util.rz_strbuf_append(builder.esil, "?{,")
	}
	switch builder.id {
	case cs.PPC_INS_BCCTR, cs.PPC_INS_BCCTRL:
		util.rz_strbuf_append(builder.esil, "ctr,pc,=,")
	case cs.PPC_INS_BLR, cs.PPC_INS_BLRL, cs.PPC_INS_BCLR, cs.PPC_INS_BCLRL:
		util.rz_strbuf_append(builder.esil, "lr,pc,=,")
	case:
		util.rz_strbuf_appendf(builder.esil, "0x%llx,pc,=,", op.jump)
	}
	if is_conditional {
		util.rz_strbuf_append(builder.esil, "},")
	}
	if links {
		// LR is written even if the branch is not taken, and after it was read as
		// the target.
		util.rz_strbuf_appendf(builder.esil, "0x%llx,lr,=,", op.fail)
	}
}

// The format gets the third, the second and the first operand.
@(private = "file")
set_operation :: proc "contextless" (builder: ^Builder, format: cstring) {
	util.rz_strbuf_setf(builder.esil, format, operand(builder, 2), operand(builder, 1), operand(builder, 0))
}

@(private = "file")
set_move :: proc "contextless" (builder: ^Builder, source, target: cstring) {
	util.rz_strbuf_setf(builder.esil, "%s,%s,=", source, target)
}

@(private = "file")
set_sign_extension :: proc "contextless" (builder: ^Builder, bits: u32) {
	util.rz_strbuf_setf(builder.esil, "%u,%s,~,%s,=", bits, operand(builder, 1), operand(builder, 0))
}

@(private = "file")
set_rotation :: proc "contextless" (builder: ^Builder, mask: u64) {
	util.rz_strbuf_setf(
		builder.esil,
		"%s,%s,<<<,0x%llx,&,%s,=",
		operand(builder, 2),
		operand(builder, 1),
		mask,
		operand(builder, 0),
	)
}

// Returns the immediate shifted by 16 bits to the left, with its sign extended to
// the width of the registers.
@(private = "file")
shifted_immediate :: proc "contextless" (builder: ^Builder, index: int) -> u64 {
	shifted := u64(i64(i16(ppc_immediate(builder, index)))) << 16
	return shifted if builder.is_64 else u64(u32(shifted))
}

@(private = "file")
set_move_to_special :: proc "contextless" (builder: ^Builder) {
	source := operand(builder, 1)
	if builder.alias == cs.PPC_INS_ALIAS_MTXER {
		util.rz_strbuf_setf(
			builder.esil,
			"1,31,%s,>>,&,so,=,1,30,%s,>>,&,ov,=,1,29,%s,>>,&,ca,=,0xe0000000,%s,&,xer,=",
			source,
			source,
			source,
			source,
		)
		return
	}
	name: Text
	set_move(builder, source, special_register(u32(ppc_immediate(builder, 0)), &name))
}

@(private = "file")
set_move_from_special :: proc "contextless" (builder: ^Builder) {
	target := operand(builder, 0)
	if builder.alias == cs.PPC_INS_ALIAS_MFXER {
		util.rz_strbuf_setf(builder.esil, "31,so,<<,30,ov,<<,|,29,ca,<<,|,%s,=", target)
		return
	}
	name: Text
	set_move(builder, special_register(u32(ppc_immediate(builder, 1)), &name), target)
}

@(private = "file")
set_subtraction_with_carry :: proc "contextless" (builder: ^Builder) {
	inverted: Text
	util.snprintf(raw_data(inverted[:]), len(inverted), "%s,%s,^", builder.all_ones, operand(builder, 1))
	if builder.id == cs.PPC_INS_SUBFZE {
		set_sum_with_carry(builder, cstring(&inverted[0]), "ca")
		return
	}
	immediate: Text
	set_sum_with_carry(builder, cstring(&inverted[0]), wide_immediate(builder, &immediate), "1")
}

// Returns the third operand as number which is not wider than the registers.
@(private = "file")
wide_immediate :: proc "contextless" (builder: ^Builder, text: ^Text) -> cstring {
	value := u64(ppc_immediate(builder, 2))
	util.snprintf(raw_data(text[:]), len(text), "0x%llx", value if builder.is_64 else u64(u32(value)))
	return cstring(raw_data(text[:]))
}

// Sets the ESIL of an operation. Its targets must be known. The ESIL stays empty
// if the instruction is not supported.
ppc_set_esil :: proc "contextless" (op: ^Analysis_Op, instruction: ^Ppc_Instruction) {
	builder := Builder {
		instruction = instruction,
		esil        = &op.esil,
		all_ones    = "-1" if instruction.is_64 else "0xffffffff",
	}
	b := &builder
	esil := b.esil
	switch b.id {
	case cs.PPC_INS_CMPB:
		set_byte_compare(b)
	case cs.PPC_INS_CMPD,
	     cs.PPC_INS_CMPDI,
	     cs.PPC_INS_CMPLD,
	     cs.PPC_INS_CMPLDI,
	     cs.PPC_INS_CMPLW,
	     cs.PPC_INS_CMPLWI,
	     cs.PPC_INS_CMPW,
	     cs.PPC_INS_CMPWI:
		set_compare(b)
	case cs.PPC_INS_MFLR:
		set_move(b, "lr", operand(b, 0))
	case cs.PPC_INS_MTLR:
		set_move(b, operand(b, 0), "lr")
	case cs.PPC_INS_MFCTR:
		set_move(b, "ctr", operand(b, 0))
	case cs.PPC_INS_MTCTR:
		set_move(b, operand(b, 0), "ctr")
	case cs.PPC_INS_MFMSR:
		set_move(b, "msr", operand(b, 0))
	case cs.PPC_INS_MTMSR, cs.PPC_INS_MTMSRD:
		set_move(b, operand(b, 0), "msr")
	case cs.PPC_INS_MFSPR:
		set_move_from_special(b)
	case cs.PPC_INS_MTSPR:
		set_move_to_special(b)
	case cs.PPC_INS_LI:
		set_move(b, operand(b, 1), operand(b, 0))
	case cs.PPC_INS_LIS:
		util.rz_strbuf_setf(esil, "0x%llx,%s,=", shifted_immediate(b, 1), operand(b, 0))
	case cs.PPC_INS_EXTSB:
		set_sign_extension(b, 8)
	case cs.PPC_INS_EXTSH:
		set_sign_extension(b, 16)
	case cs.PPC_INS_EXTSW:
		set_sign_extension(b, 32)
	case cs.PPC_INS_SC:
		util.rz_strbuf_set(esil, "0,$")
	case cs.PPC_INS_SYNC,
	     cs.PPC_INS_ISYNC,
	     cs.PPC_INS_TLBSYNC,
	     cs.PPC_INS_SLBIA,
	     cs.PPC_INS_SLBIE,
	     cs.PPC_INS_SLBMFEE,
	     cs.PPC_INS_SLBMTE,
	     cs.PPC_INS_EIEIO,
	     cs.PPC_INS_NOP:
		util.rz_strbuf_set(esil, ",")
	case cs.PPC_INS_STB, cs.PPC_INS_STBU:
		set_store(b, 1)
	case cs.PPC_INS_STH, cs.PPC_INS_STHU:
		set_store(b, 2)
	case cs.PPC_INS_STW, cs.PPC_INS_STWU, cs.PPC_INS_STWUX, cs.PPC_INS_STWX:
		set_store(b, 4)
	case cs.PPC_INS_STWCX:
		set_store(b, 4)
		// The reservation is never lost
		util.rz_strbuf_append(esil, ",1,cr0,=")
	case cs.PPC_INS_STD, cs.PPC_INS_STDU:
		set_store(b, 8)
	case cs.PPC_INS_DCBZ:
		set_line_store(b)
	case cs.PPC_INS_LBZ, cs.PPC_INS_LBZCIX, cs.PPC_INS_LBZU, cs.PPC_INS_LBZUX, cs.PPC_INS_LBZX:
		set_load(b, 1)
	case cs.PPC_INS_LHZ, cs.PPC_INS_LHZU:
		set_load(b, 2)
	case cs.PPC_INS_LHA, cs.PPC_INS_LHAU, cs.PPC_INS_LHAUX, cs.PPC_INS_LHAX:
		set_load(b, 2, true)
	case cs.PPC_INS_LFIWZX,
	     cs.PPC_INS_LFS,
	     cs.PPC_INS_LFSU,
	     cs.PPC_INS_LFSUX,
	     cs.PPC_INS_LFSX,
	     cs.PPC_INS_LWARX,
	     cs.PPC_INS_LWZ,
	     cs.PPC_INS_LWZCIX,
	     cs.PPC_INS_LWZU,
	     cs.PPC_INS_LWZUX,
	     cs.PPC_INS_LWZX:
		set_load(b, 4)
	case cs.PPC_INS_LFIWAX, cs.PPC_INS_LWA, cs.PPC_INS_LWAUX, cs.PPC_INS_LWAX:
		set_load(b, 4, true)
	case cs.PPC_INS_LD,
	     cs.PPC_INS_LDARX,
	     cs.PPC_INS_LDCIX,
	     cs.PPC_INS_LDU,
	     cs.PPC_INS_LDUX,
	     cs.PPC_INS_LDX,
	     cs.PPC_INS_LFD,
	     cs.PPC_INS_LFDU,
	     cs.PPC_INS_LFDUX,
	     cs.PPC_INS_LFDX:
		set_load(b, 8)
	case cs.PPC_INS_SLW, cs.PPC_INS_SLWI:
		// The bits 5 to 0 are the amount, all bits are shifted out from 32 on
		set_operation(b, "0xffffffff,0x3f,%s,&,%s,<<,&,%s,=")
	case cs.PPC_INS_SRW, cs.PPC_INS_SRWI:
		set_operation(b, "0x3f,%s,&,0xffffffff,%s,&,>>,%s,=")
	case cs.PPC_INS_RLWINM:
		if b.is_64 {
			// The low half is rotated: it is written to both halves of the rotated value
			first, last := u64(ppc_immediate(b, 3)) + 32, u64(ppc_immediate(b, 4)) + 32
			util.rz_strbuf_setf(
				esil,
				"%s,0x100000001,0xffffffff,%s,&,*,<<<,0x%llx,&,%s,=",
				operand(b, 2),
				operand(b, 1),
				ppc_mask_64(first, last),
				operand(b, 0),
			)
		} else {
			first, last := u32(ppc_immediate(b, 3)), u32(ppc_immediate(b, 4))
			set_rotation(b, u64(ppc_mask_32(first, last)))
		}
	case cs.PPC_INS_RLDCL, cs.PPC_INS_RLDICL:
		set_rotation(b, ppc_mask_64(u64(ppc_immediate(b, 3)), 63))
	case cs.PPC_INS_RLDCR, cs.PPC_INS_RLDICR:
		set_rotation(b, ppc_mask_64(0, u64(ppc_immediate(b, 3))))
	case cs.PPC_INS_MULLW:
		set_operation(b, "32,%s,~,32,%s,~,*,%s,=")
	case cs.PPC_INS_MULLI, cs.PPC_INS_MULLD:
		set_operation(b, "%s,%s,*,%s,=")
	case cs.PPC_INS_DIVD:
		set_operation(b, "%s,%s,~/,%s,=")
	case cs.PPC_INS_DIVW:
		set_operation(b, "32,%s,~,32,%s,~,~/,%s,=")
	case cs.PPC_INS_DIVDU:
		set_operation(b, "%s,%s,/,%s,=")
	case cs.PPC_INS_DIVWU:
		set_operation(b, "0xffffffff,%s,&,0xffffffff,%s,&,/,%s,=")
	case cs.PPC_INS_SUBF:
		util.rz_strbuf_setf(esil, "%s,%s,-,%s,=", operand(b, 1), operand(b, 2), operand(b, 0))
	case cs.PPC_INS_SUBFIC, cs.PPC_INS_SUBFZE:
		set_subtraction_with_carry(b)
	case cs.PPC_INS_ADDI:
		immediate := i64(i16(ppc_immediate(b, 2)))
		util.rz_strbuf_setf(esil, "%lld,%s,+,%s,=", immediate, operand(b, 1), operand(b, 0))
	case cs.PPC_INS_ADDIS:
		value := shifted_immediate(b, 2)
		if b.alias == cs.PPC_INS_ALIAS_LIS {
			util.rz_strbuf_setf(esil, "0x%llx,%s,=", value, operand(b, 0))
		} else {
			util.rz_strbuf_setf(esil, "0x%llx,%s,+,%s,=", value, operand(b, 1), operand(b, 0))
		}
	case cs.PPC_INS_ADD:
		set_operation(b, "%s,%s,+,%s,=")
	case cs.PPC_INS_ADDC:
		set_sum_with_carry(b, operand(b, 1), operand(b, 2))
	case cs.PPC_INS_ADDIC:
		immediate: Text
		set_sum_with_carry(b, operand(b, 1), wide_immediate(b, &immediate))
	case cs.PPC_INS_ADDE:
		set_sum_with_carry(b, operand(b, 1), operand(b, 2), "ca")
	case cs.PPC_INS_ADDME:
		set_sum_with_carry(b, operand(b, 1), b.all_ones, "ca")
	case cs.PPC_INS_ADDZE:
		set_sum_with_carry(b, operand(b, 1), "ca")
	case cs.PPC_INS_AND, cs.PPC_INS_ANDI:
		set_operation(b, "%s,%s,&,%s,=")
	case cs.PPC_INS_ANDIS:
		set_operation(b, "16,%s,<<,%s,&,%s,=")
	case cs.PPC_INS_NAND:
		set_operation(b, "-1,%s,%s,&,^,%s,=")
	case cs.PPC_INS_OR, cs.PPC_INS_ORI:
		set_operation(b, "%s,%s,|,%s,=")
	case cs.PPC_INS_ORIS:
		set_operation(b, "16,%s,<<,%s,|,%s,=")
	case cs.PPC_INS_NOR:
		set_operation(b, "-1,%s,%s,|,^,%s,=")
	case cs.PPC_INS_XOR, cs.PPC_INS_XORI:
		set_operation(b, "%s,%s,^,%s,=")
	case cs.PPC_INS_XORIS:
		set_operation(b, "16,%s,<<,%s,^,%s,=")
	case cs.PPC_INS_BCTR:
		util.rz_strbuf_set(esil, "ctr,pc,=")
	case cs.PPC_INS_BCTRL:
		util.rz_strbuf_set(esil, "pc,lr,=,ctr,pc,=")
	case cs.PPC_INS_BL, cs.PPC_INS_BLA:
		util.rz_strbuf_setf(esil, "pc,lr,=,%s,pc,=", operand(b, 0))
	case cs.PPC_INS_B,
	     cs.PPC_INS_BA,
	     cs.PPC_INS_BC,
	     cs.PPC_INS_BCA,
	     cs.PPC_INS_BCL,
	     cs.PPC_INS_BCLA,
	     cs.PPC_INS_BLR,
	     cs.PPC_INS_BLRL,
	     cs.PPC_INS_BCLR,
	     cs.PPC_INS_BCLRL,
	     cs.PPC_INS_BCCTR,
	     cs.PPC_INS_BCCTRL:
		set_branch(op, b)
	}
	if b.raw.detail.ppc.update_cr0 && b.id != cs.PPC_INS_STWCX && !util.rz_strbuf_is_empty(esil) {
		result := operand(b, 0)
		util.rz_strbuf_appendf(esil, ",%s,!,cr0,=,0,%s,<,?{,2,cr0,|=,}", result, result)
	}
}
