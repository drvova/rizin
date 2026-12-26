// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions which the TMS320C5x has in addition to those of the C2x, and its
// names for those which both have.
package rz_arch

C5x_Id :: enum u16 {
	Lacc = 0x201, // load ACC with shift (C2x LAC)
	Lacl, // load ACC low, zero-extended
	Lacb, // load ACC from ACCB
	Sacb, // store ACC to ACCB
	Exar, // exchange ACC and ACCB
	Addb, // ACC += ACCB
	Sbb, // ACC -= ACCB
	Adcb, // ACC += ACCB + carry
	Sbbb, // ACC -= ACCB + borrow
	Crgt, // ACC = max(ACC, ACCB)
	Crlt, // ACC = min(ACC, ACCB)
	Andb, // ACC &= ACCB
	Orb, // ACC |= ACCB
	Xorb, // ACC ^= ACCB
	Rolb, // rotate ACC:ACCB left through carry
	Rorb, // rotate ACC:ACCB right through carry
	Sflb, // shift ACC:ACCB left
	Sfrb, // shift ACC:ACCB right
	Samm, // store ACC to a memory-mapped register
	Lamm, // load ACC from a memory-mapped register
	Lmmr, // load a memory-mapped register (long immediate addr)
	Smmr, // store a memory-mapped register (long immediate addr)
	Bldd, // block move data to data
	Blpd, // block move program to data
	Bldp, // block move data to program
	Mads, // multiply-accumulate with data move (BMAR address)
	Madd, // multiply-accumulate with data move and delay
	Splk, // store parallel long immediate constant
	Bcnd, // conditional branch
	Bcndd, // delayed conditional branch
	Cc, // conditional call
	Ccd, // delayed conditional call
	Retc, // conditional return
	Retcd, // delayed conditional return
	Retd, // unconditional delayed return
	Xc, // conditionally execute next n words
	Bsar, // barrel shift ACC right
	Zap, // clear ACC and PREG
	Zpr, // clear PREG
	Sath, // saturate ACC high
	Satl, // saturate ACC low
	Baccd, // delayed branch to ACC address
	Calad, // delayed call to ACC address
	Apl, // AND data with DBMR / long immediate
	Opl, // OR data with DBMR / long immediate
	Xpl, // XOR data with DBMR / long immediate
	Cpl, // compare data with DBMR / long immediate
	Rptb, // repeat block
	Rptz, // repeat next instruction, clearing ACC and PREG
	Setc, // set a control bit
	Clrc, // clear a control bit
	Idle2, // idle until interrupt (low-power)
	Nmi, // non-maskable interrupt
	Rete, // return from interrupt with enable
	Reti, // return from interrupt
	Intr, // software interrupt
	Bd, // delayed branch
	Calld, // delayed call
	Banzd, // delayed branch on AR not zero
	Lst, // load status register STn (C5x `#n`, mem form)
	Sst, // store status register STn (C5x `#n`, mem form)
}

@(rodata, private = "file")
INSTRUCTIONS := [C5x_Id]C2x_Instruction_Info {
	.Lacc  = {"lacc", OP_TYPE_MOV},
	.Lacl  = {"lacl", OP_TYPE_MOV},
	.Lacb  = {"lacb", OP_TYPE_MOV},
	.Sacb  = {"sacb", OP_TYPE_MOV},
	.Exar  = {"exar", OP_TYPE_MOV},
	.Addb  = {"addb", OP_TYPE_ADD},
	.Sbb   = {"sbb", OP_TYPE_SUB},
	.Adcb  = {"adcb", OP_TYPE_ADD},
	.Sbbb  = {"sbbb", OP_TYPE_SUB},
	.Crgt  = {"crgt", OP_TYPE_MOV},
	.Crlt  = {"crlt", OP_TYPE_MOV},
	.Andb  = {"andb", OP_TYPE_AND},
	.Orb   = {"orb", OP_TYPE_OR},
	.Xorb  = {"xorb", OP_TYPE_XOR},
	.Rolb  = {"rolb", OP_TYPE_SHL},
	.Rorb  = {"rorb", OP_TYPE_SHR},
	.Sflb  = {"sflb", OP_TYPE_SHL},
	.Sfrb  = {"sfrb", OP_TYPE_SHR},
	.Samm  = {"samm", OP_TYPE_MOV},
	.Lamm  = {"lamm", OP_TYPE_MOV},
	.Lmmr  = {"lmmr", OP_TYPE_MOV},
	.Smmr  = {"smmr", OP_TYPE_MOV},
	.Bldd  = {"bldd", OP_TYPE_MOV},
	.Blpd  = {"blpd", OP_TYPE_MOV},
	.Bldp  = {"bldp", OP_TYPE_MOV},
	.Mads  = {"mads", OP_TYPE_MOV},
	.Madd  = {"madd", OP_TYPE_MOV},
	.Splk  = {"splk", OP_TYPE_MOV},
	.Bcnd  = {"bcnd", OP_TYPE_CJMP},
	.Bcndd = {"bcndd", OP_TYPE_CJMP},
	.Cc    = {"cc", OP_TYPE_CCALL},
	.Ccd   = {"ccd", OP_TYPE_CCALL},
	.Retc  = {"retc", OP_TYPE_CRET},
	.Retcd = {"retcd", OP_TYPE_CRET},
	.Retd  = {"retd", OP_TYPE_RET},
	.Xc    = {"xc", OP_TYPE_CJMP},
	.Bsar  = {"bsar", OP_TYPE_SHR},
	.Zap   = {"zap", OP_TYPE_MOV},
	.Zpr   = {"zpr", OP_TYPE_MOV},
	.Sath  = {"sath", OP_TYPE_MOV},
	.Satl  = {"satl", OP_TYPE_MOV},
	.Baccd = {"baccd", OP_TYPE_UJMP},
	.Calad = {"calad", OP_TYPE_UCALL},
	.Apl   = {"apl", OP_TYPE_MOV},
	.Opl   = {"opl", OP_TYPE_MOV},
	.Xpl   = {"xpl", OP_TYPE_MOV},
	.Cpl   = {"cpl", OP_TYPE_MOV},
	.Rptb  = {"rptb", OP_TYPE_NOP},
	.Rptz  = {"rptz", OP_TYPE_NOP},
	.Setc  = {"setc", OP_TYPE_MOV},
	.Clrc  = {"clrc", OP_TYPE_MOV},
	.Idle2 = {"idle2", OP_TYPE_NULL},
	.Nmi   = {"nmi", OP_TYPE_NULL},
	.Rete  = {"rete", OP_TYPE_RET},
	.Reti  = {"reti", OP_TYPE_RET},
	.Intr  = {"intr", OP_TYPE_NULL},
	.Bd    = {"bd", OP_TYPE_JMP},
	.Calld = {"calld", OP_TYPE_CALL},
	.Banzd = {"banzd", OP_TYPE_CJMP},
	.Lst   = {"lst", OP_TYPE_MOV},
	.Sst   = {"sst", OP_TYPE_MOV},
}

c5x_mnemonic :: proc "c" (id: u16) -> cstring {
	if id >= u16(min(C5x_Id)) {
		return INSTRUCTIONS[C5x_Id(id)].mnemonic
	}
	#partial switch C2x_Id(id) {
	case .Addk, .Adlk:
		return "add"
	case .Subk, .Sblk:
		return "sub"
	case .Lark:
		return "lar"
	case .Lalk:
		return "lacc"
	case .Andk:
		return "and"
	case .Ork:
		return "or"
	case .Xork:
		return "xor"
	case .Rptk:
		return "rpt"
	case .Ldpk:
		return "ldp"
	}
	return c2x_mnemonic(id)
}

c5x_operation_type :: proc "c" (id: u16) -> u32 {
	return INSTRUCTIONS[C5x_Id(id)].type if id >= u16(min(C5x_Id)) else c2x_operation_type(id)
}
