// SPDX-FileCopyrightText: 2014-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of SPARC instructions.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The state of the analysis plugin.
Sparc_State :: struct {
	using capstone:   Capstone,
	// Of ^Sparc_Delayed_Branch. The key is the address of the delay slot, so for
	// ```
	// 0x800 call somewhere
	// 0x804 save
	// ```
	// it is 0x804.
	delayed_branches: ^util.HtUP,
}

// The arguments and results are the ones from the callee's point of view: what
// is an in register of the callee is an out register of the caller.
@(private = "file")
REGISTER_ROLES :: `=PC	pc
=SP	sp
=BP	fp
=A0	i0
=A1	i1
=A2	i2
=A3	i3
=A4	i4
=A5	i5
=R0	i0
=R1	i1
=R2	i2
=R3	i3
`

// SPARC V8. The registers of V9 are not a part of it, but V9 CPUs can also
// execute 32 bit code, and their FPU stays the same. They also make the RzIL
// simpler, RETT for example uses tnpc.
@(private = "file")
REGISTER_PROFILE_32 :: REGISTER_ROLES + `gpr	g0	.32	0	0
gpr	g1	.32	4	0
gpr	g2	.32	8	0
gpr	g3	.32	12	0
gpr	g4	.32	16	0
gpr	g5	.32	20	0
gpr	g6	.32	24	0
gpr	g7	.32	28	0
gpr	o0	.32	32	0
gpr	o1	.32	36	0
gpr	o2	.32	40	0
gpr	o3	.32	44	0
gpr	o4	.32	48	0
gpr	o5	.32	52	0
gpr	sp	.32	56	0
gpr	o7	.32	60	0
gpr	l0	.32	64	0
gpr	l1	.32	68	0
gpr	l2	.32	72	0
gpr	l3	.32	76	0
gpr	l4	.32	80	0
gpr	l5	.32	84	0
gpr	l6	.32	88	0
gpr	l7	.32	92	0
gpr	i0	.32	96	0
gpr	i1	.32	100	0
gpr	i2	.32	104	0
gpr	i3	.32	108	0
gpr	i4	.32	112	0
gpr	i5	.32	116	0
gpr	fp	.32	120	0
gpr	i7	.32	124	0
gpr	psr	.32	128	0
gpr	pc	.32	132	0
gpr	npc	.32	136	0
gpr	y	.32  	140	0
gpr	wim	.32	144	0
gpr	tbr	.32	148	0
gpr	asr	.32	152	0
gpr	csr	.32	160	0
gpr	asi	.32	164	0
ctr	ccr	.8	168	0
sys	tpc					.32 180 0
sys	tnpc				.32 184 0
sys	tstate			.32 188 0
sys	tt					.32 192 0
sys	tick				.32 196 0
sys	tba					.32 200 0
sys	pstate			.32 204 0
sys	tl					.32 208 0
sys	pil					.32 212 0
sys	cwp					.32 216 0
sys	cansave			.32 220 0
sys	canrestore	.32 224 0
sys	cleanwin		.32 228 0
sys	otherwin		.32 232 0
sys	wstate			.32 236 0
sys	fq					.32 240 0
sys	ver					.32 244 0
fpu	f0					.32 248 0
fpu	f1					.32 252 0
fpu	f2					.32 256 0
fpu	f3					.32 260 0
fpu	f4					.32 264 0
fpu	f5					.32 268 0
fpu	f6					.32 272 0
fpu	f7					.32 276 0
fpu	f8					.32 280 0
fpu	f9					.32 284 0
fpu	f10					.32 288 0
fpu	f11					.32 292 0
fpu	f12					.32 296 0
fpu	f13					.32 300 0
fpu	f14					.32 304 0
fpu	f15					.32 308 0
fpu	f16					.32 312 0
fpu	f17					.32 316 0
fpu	f18					.32 320 0
fpu	f19					.32 324 0
fpu	f20					.32 328 0
fpu	f21					.32 332 0
fpu	f22					.32 336 0
fpu	f23					.32 340 0
fpu	f24					.32 344 0
fpu	f25					.32 348 0
fpu	f26					.32 352 0
fpu	f27					.32 356 0
fpu	f28					.32 360 0
fpu	f29					.32 364 0
fpu	f30					.32 368 0
fpu	f31					.32 372 0
ctr	asr0				.32 380 0
ctr	asr1				.32 384 0
ctr	asr2				.32 388 0
ctr	asr3				.32 392 0
ctr	asr4				.32 396 0
ctr	asr5				.32 400 0
ctr	asr6				.32 404 0
ctr	asr7				.32 408 0
ctr	asr8				.32 412 0
ctr	asr9				.32 416 0
ctr	asr10				.32 420 0
ctr	asr11				.32 424 0
ctr	asr12				.32 428 0
ctr	asr13				.32 432 0
ctr	asr14				.32 436 0
ctr	asr15				.32 440 0
ctr	asr16				.32 444 0
ctr	asr17				.32 448 0
ctr	asr18				.32 452 0
ctr	asr19				.32 456 0
ctr	asr20				.32 460 0
ctr	asr21				.32 464 0
ctr	asr22				.32 468 0
ctr	asr23				.32 472 0
ctr	asr24				.32 476 0
ctr	asr25				.32 480 0
ctr	asr26				.32 484 0
ctr	asr27				.32 488 0
ctr	asr28				.32 492 0
ctr	asr29				.32 496 0
ctr	asr30				.32 500 0
ctr	asr31				.32 504 0
ctr	fprs				.3 508 0
gpr	fsr					.64 512 0
ctr	gsr					.64 520 0
fpu	f32					.64 528 0
fpu	f34					.64 536 0
fpu	f36					.64 544 0
fpu	f38					.64 552 0
fpu	f40					.64 560 0
fpu	f42					.64 568 0
fpu	f44					.64 576 0
fpu	f46					.64 584 0
fpu	f48					.64 592 0
fpu	f50					.64 600 0
fpu	f52					.64 608 0
fpu	f54					.64 616 0
fpu	f56					.64 624 0
fpu	f58					.64 632 0
fpu	f60					.64 640 0
fpu	f62					.64 648 0
`

// SPARC V9 and the later ones of Oracle. Several other registers replace PSR, WIM
// and TBR.
@(private = "file")
REGISTER_PROFILE_64 :: REGISTER_ROLES + `gpr	g0	.64	0	0
gpr	g1	.64	8	0
gpr	g2	.64	16	0
gpr	g3	.64	24	0
gpr	g4	.64	32	0
gpr	g5	.64	40	0
gpr	g6	.64	48	0
gpr	g7	.64	56	0
gpr	o0	.64	64	0
gpr	o1	.64	72	0
gpr	o2	.64	80	0
gpr	o3	.64	88	0
gpr	o4	.64	96	0
gpr	o5	.64	104	0
gpr	sp	.64	112	0
gpr	o7	.64	120	0
gpr	l0	.64	128	0
gpr	l1	.64	136	0
gpr	l2	.64	144	0
gpr	l3	.64	152	0
gpr	l4	.64	160	0
gpr	l5	.64	168	0
gpr	l6	.64	176	0
gpr	l7	.64	184	0
gpr	i0	.64	192	0
gpr	i1	.64	200	0
gpr	i2	.64	208	0
gpr	i3	.64	216	0
gpr	i4	.64	224	0
gpr	i5	.64	232	0
gpr	fp	.64	240	0
gpr	i7	.64	248	0
sys	tstate			.64 256 0
sys	tpc					.64 264 0
sys	tnpc				.64 272 0
gpr	y	.64	280	0
gpr	pc	.64	288	0
gpr	npc	.64	296	0
gpr	asr	.64	304	0
gpr	csr	.64	320	0
gpr	asi	.64	328	0
ctr	ccr	.8	336	0
sys	tt					.64 344 0
sys	tick				.64 352 0
sys	tba					.64 360 0
sys	pstate			.64 368 0
sys	tl					.64 376 0
sys	pil					.64 384 0
sys	cwp					.64 392 0
sys	cansave			.64 400 0
sys	canrestore	.64 408 0
sys	cleanwin		.64 416 0
sys	otherwin		.64 424 0
sys	wstate			.64 432 0
sys	fq					.64 440 0
sys	ver					.64 448 0
fpu	f0					.32 456 0
fpu	f1					.32 460 0
fpu	f2					.32 464 0
fpu	f3					.32 468 0
fpu	f4					.32 472 0
fpu	f5					.32 476 0
fpu	f6					.32 480 0
fpu	f7					.32 484 0
fpu	f8					.32 488 0
fpu	f9					.32 492 0
fpu	f10					.32 496 0
fpu	f11					.32 500 0
fpu	f12					.32 504 0
fpu	f13					.32 508 0
fpu	f14					.32 512 0
fpu	f15					.32 516 0
fpu	f16					.32 520 0
fpu	f17					.32 524 0
fpu	f18					.32 528 0
fpu	f19					.32 532 0
fpu	f20					.32 536 0
fpu	f21					.32 540 0
fpu	f22					.32 544 0
fpu	f23					.32 548 0
fpu	f24					.32 552 0
fpu	f25					.32 556 0
fpu	f26					.32 560 0
fpu	f27					.32 564 0
fpu	f28					.32 568 0
fpu	f29					.32 572 0
fpu	f30					.32 576 0
fpu	f31					.32 580 0
fpu	f32					.64 584 0
fpu	f34					.64 592 0
fpu	f36					.64 600 0
fpu	f38					.64 608 0
fpu	f40					.64 616 0
fpu	f42					.64 624 0
fpu	f44					.64 632 0
fpu	f46					.64 640 0
fpu	f48					.64 648 0
fpu	f50					.64 656 0
fpu	f52					.64 664 0
fpu	f54					.64 672 0
fpu	f56					.64 680 0
fpu	f58					.64 688 0
fpu	f60					.64 696 0
fpu	f62					.64 704 0
gpr	fsr					.64	712	0
ctr	gsr					.64 720 0
ctr	fprs				.3 728 0
ctr	asr0				.64 736 0
ctr	asr1				.64 744 0
ctr	asr2				.64 752 0
ctr	asr3				.64 760 0
ctr	asr4				.64 768 0
ctr	asr5				.64 776 0
ctr	asr6				.64 784 0
ctr	asr7				.64 792 0
ctr	asr8				.64 800 0
ctr	asr9				.64 808 0
ctr	asr10				.64 816 0
ctr	asr11				.64 824 0
ctr	asr12				.64 832 0
ctr	asr13				.64 840 0
ctr	asr14				.64 848 0
ctr	asr15				.64 856 0
ctr	asr16				.64 864 0
ctr	asr17				.64 872 0
ctr	asr18				.64 880 0
ctr	asr19				.64 888 0
ctr	asr20				.64 896 0
ctr	asr21				.64 904 0
ctr	asr22				.64 912 0
ctr	asr23				.64 920 0
ctr	asr24				.64 928 0
ctr	asr25				.64 936 0
ctr	asr26				.64 944 0
ctr	asr27				.64 952 0
ctr	asr28				.64 960 0
ctr	asr29				.64 968 0
ctr	asr30				.64 976 0
ctr	asr31				.64 984 0
`

@(private = "file")
analysis_init :: proc "c" (user: ^rawptr) -> c.bool {
	state := cast(^Sparc_State)util.calloc(1, size_of(Sparc_State))
	if state == nil {
		return false
	}
	state.delayed_branches = util.ht_up_new(nil, sparc_free_delayed_branch)
	if state.delayed_branches == nil {
		util.free(state)
		return false
	}
	user^ = state
	return true
}

@(private = "file")
analysis_fini :: proc "c" (user: rawptr) -> c.bool {
	state := cast(^Sparc_State)user
	if state == nil {
		return true
	}
	util.ht_up_free(state.delayed_branches)
	return capstone_fini(user)
}

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn) -> ^util.Structured_Data {
	if instruction.detail == nil {
		return nil
	}
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	details := &instruction.detail.sparc
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.SPARC_OP_REG:
			util.rz_structured_data_map_add_string(operand, "type", "reg")
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.SPARC_OP_IMM:
			util.rz_structured_data_map_add_string(operand, "type", "imm")
			util.rz_structured_data_map_add_signed(operand, "value", op.imm)
		case cs.SPARC_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "type", "mem")
			if op.mem.base != cs.SPARC_REG_INVALID {
				util.rz_structured_data_map_add_string(operand, "base", cs.cs_reg_name(handle, op.mem.base))
			}
			util.rz_structured_data_map_add_signed(operand, "disp", i64(op.mem.disp))
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}

@(private = "file")
memory_value :: proc "contextless" (analysis: ^Analysis, handle: cs.csh, operand: ^cs.cs_sparc_op) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	value.type = .Mem
	if operand.mem.base != cs.SPARC_REG_INVALID {
		value.reg = regs.rz_reg_get(analysis.reg, cs.cs_reg_name(handle, operand.mem.base), -1)
	}
	value.delta = i64(operand.mem.disp)
	return value
}

@(private = "file")
set_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, handle: cs.csh, operands: []cs.cs_sparc_op) {
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD:
		if len(operands) >= 1 && operands[0].type == cs.SPARC_OP_MEM {
			op.src[0] = memory_value(analysis, handle, &operands[0])
		}
	case OP_TYPE_STORE:
		if len(operands) >= 2 && operands[1].type == cs.SPARC_OP_MEM {
			op.dst = memory_value(analysis, handle, &operands[1])
		}
	}
}

// Branches on the condition codes of the CPU, the FPU or a coprocessor. See the
// table 6-5 of the Oracle SPARC Architecture 2015 for the delay slots.
@(private = "file")
analyze_branch :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn, operands: []cs.cs_sparc_op) {
	if len(operands) < 1 {
		return
	}
	details := &instruction.detail.sparc
	condition := sparc_condition(details.cc)
	is_annulled := details.hint & cs.SPARC_HINT_A != 0
	op.delay = 0 if condition == cs.SPARC_CC_ICC_A && is_annulled else 1
	if operands[0].type == cs.SPARC_OP_IMM {
		op.type = OP_TYPE_JMP
		if condition != cs.SPARC_CC_ICC_N {
			op.jump = u64(operands[0].imm)
		}
	} else {
		op.type = OP_TYPE_UJMP
	}
	if condition != cs.SPARC_CC_ICC_A {
		if condition != cs.SPARC_CC_ICC_N {
			op.type |= OP_TYPE_COND
		}
		op.fail = instruction.address + 2 * SPARC_INSTRUCTION_SIZE
	}
}

@(private = "file")
analyze_call :: proc "contextless" (op: ^Analysis_Op, operands: []cs.cs_sparc_op) {
	if len(operands) < 1 {
		return
	}
	switch operands[0].type {
	case cs.SPARC_OP_MEM:
	case cs.SPARC_OP_REG:
		op.type = OP_TYPE_UCALL
		op.delay = 1
	case:
		op.type = OP_TYPE_CALL
		op.delay = 1
		op.jump = u64(operands[0].imm)
	}
}

@(private = "file")
classify :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	details := &instruction.detail.sparc
	operands := details.operands[:details.op_count]
	switch instruction.id {
	case cs.SPARC_INS_INVALID:
		op.type = OP_TYPE_ILL
	case cs.SPARC_INS_MOV:
		op.type = OP_TYPE_MOV
	case cs.SPARC_INS_RETT:
		op.type = OP_TYPE_RET
		op.delay = 1
	case cs.SPARC_INS_UNIMP:
		op.type = OP_TYPE_UNK
	case cs.SPARC_INS_CALL:
		analyze_call(op, operands)
	case cs.SPARC_INS_NOP:
		op.type = OP_TYPE_NOP
	case cs.SPARC_INS_SUBCC:
		op.type = OP_TYPE_CMP if instruction.alias_id == cs.SPARC_INS_ALIAS_CMP else OP_TYPE_SUB
	case cs.SPARC_INS_JMPL:
		op.delay = 1
		switch instruction.alias_id {
		case cs.SPARC_INS_ALIAS_RET, cs.SPARC_INS_ALIAS_RETL:
			op.type = OP_TYPE_RET
		case cs.SPARC_INS_ALIAS_CALL:
			op.type = OP_TYPE_CALL
		case:
			op.type = OP_TYPE_UJMP
		}
	case cs.SPARC_INS_BR:
		op.type = OP_TYPE_CJMP
		op.delay = 1
		op.fail = instruction.address + 2 * SPARC_INSTRUCTION_SIZE
		if len(operands) >= 2 && operands[1].type == cs.SPARC_OP_IMM {
			op.jump = u64(operands[1].imm)
		}
	case cs.SPARC_INS_B, cs.SPARC_INS_CB, cs.SPARC_INS_FB:
		analyze_branch(op, instruction, operands)
	case cs.SPARC_INS_LDDA,
	     cs.SPARC_INS_LDA,
	     cs.SPARC_INS_LDQA,
	     cs.SPARC_INS_LDSBA,
	     cs.SPARC_INS_LDSHA,
	     cs.SPARC_INS_LDSWA,
	     cs.SPARC_INS_LDUBA,
	     cs.SPARC_INS_LDUHA,
	     cs.SPARC_INS_LDXA,
	     cs.SPARC_INS_LDD,
	     cs.SPARC_INS_LD,
	     cs.SPARC_INS_LDQ,
	     cs.SPARC_INS_LDSB,
	     cs.SPARC_INS_LDSH,
	     cs.SPARC_INS_LDSW,
	     cs.SPARC_INS_LDUB,
	     cs.SPARC_INS_LDUH,
	     cs.SPARC_INS_LDX:
		op.type = OP_TYPE_LOAD
	case cs.SPARC_INS_STBA,
	     cs.SPARC_INS_STDA,
	     cs.SPARC_INS_STA,
	     cs.SPARC_INS_STHA,
	     cs.SPARC_INS_STQA,
	     cs.SPARC_INS_STXA,
	     cs.SPARC_INS_STB,
	     cs.SPARC_INS_STD,
	     cs.SPARC_INS_ST,
	     cs.SPARC_INS_STH,
	     cs.SPARC_INS_STQ,
	     cs.SPARC_INS_STX:
		op.type = OP_TYPE_STORE
	case cs.SPARC_INS_ORCC,
	     cs.SPARC_INS_ORNCC,
	     cs.SPARC_INS_ORN,
	     cs.SPARC_INS_OR:
		op.type = OP_TYPE_OR
	case cs.SPARC_INS_FHSUBD,
	     cs.SPARC_INS_FHSUBS,
	     cs.SPARC_INS_FPSUB16,
	     cs.SPARC_INS_FPSUB16S,
	     cs.SPARC_INS_FPSUB32,
	     cs.SPARC_INS_FPSUB32S,
	     cs.SPARC_INS_FSUBD,
	     cs.SPARC_INS_FSUBQ,
	     cs.SPARC_INS_FSUBS,
	     cs.SPARC_INS_SUBX,
	     cs.SPARC_INS_SUBXCC,
	     cs.SPARC_INS_SUB,
	     cs.SPARC_INS_TSUBCCTV,
	     cs.SPARC_INS_TSUBCC:
		op.type = OP_TYPE_SUB
	case cs.SPARC_INS_ADDCC,
	     cs.SPARC_INS_ADDX,
	     cs.SPARC_INS_ADDXCC,
	     cs.SPARC_INS_ADDXC,
	     cs.SPARC_INS_ADDXCCC,
	     cs.SPARC_INS_ADD,
	     cs.SPARC_INS_FADDD,
	     cs.SPARC_INS_FADDQ,
	     cs.SPARC_INS_FADDS,
	     cs.SPARC_INS_FHADDD,
	     cs.SPARC_INS_FHADDS,
	     cs.SPARC_INS_FNADDD,
	     cs.SPARC_INS_FNADDS,
	     cs.SPARC_INS_FNHADDD,
	     cs.SPARC_INS_FNHADDS,
	     cs.SPARC_INS_FPADD16,
	     cs.SPARC_INS_FPADD16S,
	     cs.SPARC_INS_FPADD32,
	     cs.SPARC_INS_FPADD32S,
	     cs.SPARC_INS_FPADD64,
	     cs.SPARC_INS_TADDCCTV,
	     cs.SPARC_INS_TADDCC:
		op.type = OP_TYPE_ADD
	case cs.SPARC_INS_FDMULQ,
	     cs.SPARC_INS_FMUL8SUX16,
	     cs.SPARC_INS_FMUL8ULX16,
	     cs.SPARC_INS_FMUL8X16,
	     cs.SPARC_INS_FMUL8X16AL,
	     cs.SPARC_INS_FMUL8X16AU,
	     cs.SPARC_INS_FMULD,
	     cs.SPARC_INS_FMULD8SUX16,
	     cs.SPARC_INS_FMULD8ULX16,
	     cs.SPARC_INS_FMULQ,
	     cs.SPARC_INS_FMULS,
	     cs.SPARC_INS_FSMULD,
	     cs.SPARC_INS_MULX,
	     cs.SPARC_INS_SMULCC,
	     cs.SPARC_INS_SMUL,
	     cs.SPARC_INS_UMULCC,
	     cs.SPARC_INS_UMULXHI,
	     cs.SPARC_INS_UMUL,
	     cs.SPARC_INS_XMULX,
	     cs.SPARC_INS_XMULXHI:
		op.type = OP_TYPE_MUL
	case cs.SPARC_INS_FDIVD,
	     cs.SPARC_INS_FDIVQ,
	     cs.SPARC_INS_FDIVS,
	     cs.SPARC_INS_SDIVCC,
	     cs.SPARC_INS_SDIVX,
	     cs.SPARC_INS_SDIV,
	     cs.SPARC_INS_UDIVCC,
	     cs.SPARC_INS_UDIVX,
	     cs.SPARC_INS_UDIV:
		op.type = OP_TYPE_DIV
	}
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	state := cast(^Sparc_State)analysis.plugin_data
	mode: cs.cs_mode = cs.CS_MODE_64 if analysis.bits == 64 else cs.CS_MODE_32
	if analysis.big_endian != 0 {
		mode |= cs.CS_MODE_BIG_ENDIAN
	}
	if rz_analysis_is_cpu(analysis, "v9") {
		mode |= cs.CS_MODE_V9
	}
	is_open := state.handle != 0 && state.mode == mode
	if state.mode != mode {
		// The effects of the pending branches have the address width of the old mode.
		delayed_branches := util.ht_up_new(nil, sparc_free_delayed_branch)
		if delayed_branches == nil {
			return -1
		}
		util.ht_up_free(state.delayed_branches)
		state.delayed_branches = delayed_branches
	}
	if !capstone_open(state, cs.CS_ARCH_SPARC, mode, true) {
		return -1
	}
	if !is_open {
		// The operands of the instruction and not the ones of its alias.
		cs.cs_option(state.handle, cs.CS_OPT_DETAIL, cs.CS_OPT_ON | cs.CS_OPT_DETAIL_REAL)
	}
	instruction := capstone_disassemble_one(state, data, length, address)
	if instruction == nil {
		op.type = OP_TYPE_ILL
		return 0
	}
	defer cs.cs_free(instruction, 1)
	if mask & OP_MASK_IL != 0 {
		op.il_op = sparc_lift(state, instruction)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, instruction)
	}
	op.size = c.int(instruction.size)
	op.id = c.int(instruction.id)
	if instruction.detail != nil {
		classify(op, instruction)
		if mask & OP_MASK_VAL != 0 {
			details := &instruction.detail.sparc
			set_values(analysis, op, state.handle, details.operands[:details.op_count])
		}
	}
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	switch analysis.bits {
	case 32:
		return util.rz_str_dup(REGISTER_PROFILE_32)
	case 64:
		return util.rz_str_dup(REGISTER_PROFILE_64)
	}
	util.warn_if_reached()
	return nil
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size, .Text_Align, .Data_Align:
		return SPARC_INSTRUCTION_SIZE
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_analysis_plugin_sparc_cs: Analysis_Plugin = {
	name            = "sparc",
	desc            = "Capstone SPARC analysis",
	license         = "BSD",
	arch            = "sparc",
	bits            = 32 | 64,
	op              = analyze,
	init            = analysis_init,
	fini            = analysis_fini,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
	il_config       = sparc_il_config,
}
