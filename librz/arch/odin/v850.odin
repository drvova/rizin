// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the NEC/Renesas V850.
package rz_arch

import "core:c"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
GENERAL_REGISTERS :: "=PC	pc\n" +
	"=SP	sp\n" +
	"=ZF	z\n" +
	"=A0	r1\n" +
	"=A1	tp\n" +
	"=A2	r6\n" +
	"=A3	r7\n" +
	"=A4	r8\n" +
	"=SF	s\n" +
	"=OF	ov\n" +
	"=CF	cy\n" +
	"gpr	zero	.32	?   0\n" +
	"gpr	r0	.32	0   0\n" +
	"gpr	r1	.32	4   0\n" +
	"gpr	r2	.32	8   0\n" +
	"gpr	sp	.32	12  0\n" +
	"gpr	gp	.32	16  0\n" +
	"gpr	tp	.32	20  0\n" +
	"gpr	r6	.32	24  0\n" +
	"gpr	r7	.32	28  0\n" +
	"gpr	r8	.32	32  0\n" +
	"gpr	r9	.32	36  0\n" +
	"gpr	r10	.32	40  0\n" +
	"gpr	r11	.32	44  0\n" +
	"gpr	r12	.32	48  0\n" +
	"gpr	r13	.32	52  0\n" +
	"gpr	r14	.32	56  0\n" +
	"gpr	r15	.32	60  0\n" +
	"gpr	r16	.32	64  0\n" +
	"gpr	r17	.32	68  0\n" +
	"gpr	r18	.32	72  0\n" +
	"gpr	r19	.32	76  0\n" +
	"gpr	r20	.32	80  0\n" +
	"gpr	r21	.32	84  0\n" +
	"gpr	r22	.32	88  0\n" +
	"gpr	r23	.32	92  0\n" +
	"gpr	r24	.32	96  0\n" +
	"gpr	r25	.32	100 0\n" +
	"gpr	r26	.32	104 0\n" +
	"gpr	r27	.32	108 0\n" +
	"gpr	r28	.32	112 0\n" +
	"gpr	r29	.32	116 0\n" +
	"gpr	ep	.32	120 0\n" +
	"gpr	lp	.32	124 0\n" +
	"gpr	pc	.32	128 0\n" +
	"gpr	r30	.32	120 0\n"

@(private = "file")
SYSTEM_REGISTERS :: "gpr	EIPC	.32	132	0\n" +
	"gpr	EIPSW	.32	136	0\n" +
	"gpr	FEPC	.32	140	0\n" +
	"gpr	FEPSW	.32	144	0\n" +
	"gpr	ECR	.32	148	0\n" +
	"gpr	PSW	.32	152	0\n" +
	"gpr	FPSR	.32	156	0\n" +
	"gpr	FPEPC	.32	160	0\n" +
	"gpr	FPST	.32	164	0\n" +
	"gpr	FPCC	.32	168	0\n" +
	"gpr	FPCFG	.32	172	0\n" +
	"gpr	FPEC	.32	176	0\n" +
	"gpr	EIIC	.32	184	0\n" +
	"gpr	FEIC	.32	188	0\n" +
	"gpr	CTPC	.32	196	0\n" +
	"gpr	CTPSW	.32	200	0\n" +
	"gpr	CTBP	.32	212	0\n" +
	"gpr	EIWR	.32	240	0\n" +
	"gpr	FEWR	.32	244	0\n" +
	"gpr	BSEL	.32	256	0\n" +
	"gpr	MCFG0	.32	260	0\n" +
	"gpr	RBASE	.32	268	0\n" +
	"gpr	EBASE	.32	272	0\n" +
	"gpr	INTBP	.32	276	0\n" +
	"gpr	MCTL	.32	280	0\n" +
	"gpr	PID	.32	284	0\n" +
	"gpr	FPIPR	.32	288	0\n" +
	"gpr	SCCFG	.32	304	0\n" +
	"gpr	SCBP	.32	308	0\n" +
	"gpr	HTCFG0	.32	388	0\n" +
	"gpr	MEA	.32	412	0\n" +
	"gpr	ASID	.32	416	0\n" +
	"gpr	MEI	.32	420	0\n" +
	"gpr	ISPR	.32	428	0\n" +
	"gpr	PMR	.32	432	0\n" +
	"gpr	ICSR	.32	436	0\n" +
	"gpr	INTCFG	.32	440	0\n" +
	"gpr	MPM	.32	516	0\n" +
	"gpr	MPRC	.32	520	0\n" +
	"gpr	MPBRGN	.32	532	0\n" +
	"gpr	MPTRGN	.32	536	0\n" +
	"gpr	MCA	.32	548	0\n" +
	"gpr	MCS	.32	552	0\n" +
	"gpr	MCC	.32	556	0\n" +
	"gpr	MCR	.32	560	0\n"

@(private = "file")
PROTECTION_REGISTERS :: "gpr	MPLA0	.32	644	0\n" +
	"gpr	MPUA0	.32	648	0\n" +
	"gpr	MPAT0	.32	652	0\n" +
	"gpr	MPLA1	.32	660	0\n" +
	"gpr	MPUA1	.32	664	0\n" +
	"gpr	MPAT1	.32	668	0\n" +
	"gpr	MPLA2	.32	676	0\n" +
	"gpr	MPUA2	.32	680	0\n" +
	"gpr	MPAT2	.32	684	0\n" +
	"gpr	MPLA3	.32	692	0\n" +
	"gpr	MPUA3	.32	696	0\n" +
	"gpr	MPAT3	.32	700	0\n" +
	"gpr	MPLA4	.32	708	0\n" +
	"gpr	MPUA4	.32	712	0\n" +
	"gpr	MPAT4	.32	716	0\n" +
	"gpr	MPLA5	.32	724	0\n" +
	"gpr	MPUA5	.32	728	0\n" +
	"gpr	MPAT5	.32	732	0\n" +
	"gpr	MPLA6	.32	740	0\n" +
	"gpr	MPUA6	.32	744	0\n" +
	"gpr	MPAT6	.32	748	0\n" +
	"gpr	MPLA7	.32	756	0\n" +
	"gpr	MPUA7	.32	760	0\n" +
	"gpr	MPAT7	.32	764	0\n" +
	"gpr	MPLA8	.32	772	0\n" +
	"gpr	MPUA8	.32	776	0\n" +
	"gpr	MPAT8	.32	780	0\n" +
	"gpr	MPLA9	.32	788	0\n" +
	"gpr	MPUA9	.32	792	0\n" +
	"gpr	MPAT9	.32	796	0\n" +
	"gpr	MPLA10	.32	804	0\n" +
	"gpr	MPUA10	.32	808	0\n" +
	"gpr	MPAT10	.32	812	0\n" +
	"gpr	MPLA11	.32	820	0\n" +
	"gpr	MPUA11	.32	824	0\n" +
	"gpr	MPAT11	.32	828	0\n" +
	"gpr	MPLA12	.32	836	0\n" +
	"gpr	MPUA12	.32	840	0\n" +
	"gpr	MPAT12	.32	844	0\n" +
	"gpr	MPLA13	.32	852	0\n" +
	"gpr	MPUA13	.32	856	0\n" +
	"gpr	MPAT13	.32	860	0\n" +
	"gpr	MPLA14	.32	868	0\n" +
	"gpr	MPUA14	.32	872	0\n" +
	"gpr	MPAT14	.32	876	0\n" +
	"gpr	MPLA15	.32	884	0\n" +
	"gpr	MPUA15	.32	888	0\n" +
	"gpr	MPAT15	.32	892	0\n"

// The bits of the PSW.
@(private = "file")
FLAGS :: "gpr	npi  .1 152.7 0\n" +
	"gpr	epi  .1 152.6 0\n" +
	"gpr	id   .1 152.5 0\n" +
	"gpr	sat  .1 152.4 0\n" +
	"flg	cy  .1 152.3 0\n" +
	"flg	ov  .1 152.2 0\n" +
	"flg	s   .1 152.1 0\n" +
	"flg	z   .1 152.0 0\n"

@(private = "file")
REGISTER_PROFILE :: GENERAL_REGISTERS + SYSTEM_REGISTERS + PROTECTION_REGISTERS + FLAGS

@(private = "file")
Prelude :: struct {
	bytes: string,
	mask:  string,
}

// Guessed from the instructions at the beginning of functions.
@(rodata, private = "file")
PRELUDES := [?]Prelude {
	// movea 0xff, r0, r20
	{"\x20\xa6\xff\x00", "\xff\xff\xff\xff"},
	// mov r6, r7; ld.w ?[gp], r6; prepare {lp}, 0
	{"\x06\x38\x24\x37\x01\x00\x80\x07\x21\x00", "\xff\xff\xff\xff\x01\x00\xff\xff\xff\xff"},
	// ld.w ?[gp], r6; prepare {lp}, 0
	{"\x24\x37\x01\x00\x80\x07\x21\x00", "\xff\xff\x01\x00\xff\xff\xff\xff"},
	// prepare
	{"\x80\x07\x01\x00", "\xc0\xff\x1f\x00"},
	{"\x80\x07\x03\x00", "\xc0\xff\x1f\x00"},
	{"\x80\x07\x0b\x00\x00\x00", "\xc0\xff\x1f\x00\x00\x00"},
	{"\x80\x07\x13\x00\x00\x00", "\xc0\xff\x1f\x00\x00\x00"},
	{"\x80\x07\x1b\x00\x00\x00\x00\x00", "\xc0\xff\x1f\x00\x00\x00\x00\x00"},
	// trap
	{"\xe0\x07\x00\x01", "\xe0\xff\xff\xff"},
	// addi -48, sp, sp
	{"\x03\x1e\xd0\xff", "\xff\xff\xff\xff"},
	// add ?, sp
	{"\x50\x1a", "\xf0\xff"},
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < 2 {
		return -1
	}
	instruction, ok := v850_decode(data[:length], u32(a.pc))
	if !ok {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		op.size = -1
		return -1
	}
	v850_print(&op.buf_asm, &instruction)
	op.size = instruction.size
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	list := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	for prelude in PRELUDES {
		bytes, mask := transmute([]u8)prelude.bytes, transmute([]u8)prelude.mask
		util.rz_list_append(list, search.rz_search_keyword_new(raw_data(bytes), c.int(len(bytes)), raw_data(mask), c.int(len(mask)), nil))
	}
	return list
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return 2
	case .Max_Op_Size:
		return 8
	case .Data_Align, .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_asm_plugin_v850: Asm_Plugin = {
	name        = "v850",
	arch        = "v850",
	license     = "LGPL3",
	bits        = 32,
	desc        = "NEC/Renesas V850 disassembler",
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_v850: Analysis_Plugin = {
	name            = "v850",
	desc            = "V850 code analysis plugin",
	license         = "LGPL3",
	arch            = "v850",
	bits            = 32,
	esil            = 1,
	archinfo        = get_architecture_info,
	preludes        = get_preludes,
	op              = v850_analyze,
	get_reg_profile = get_register_profile,
	il_config       = v850_il_config,
}
