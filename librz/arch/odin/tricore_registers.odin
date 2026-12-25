// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers of TriCore: the profile, the names for RzIL and the core registers.
package rz_arch

TRICORE_REGISTER_PROFILE :: `=PC	pc
=SP	a10
=A0	a0
gpr	p0	.64	0	0
gpr	a0	.32	0	0
gpr	a1	.32	4	0
gpr	p2	.64	8	0
gpr	a2	.32	8	0
gpr	a3	.32	12	0
gpr	p4	.64	16	0
gpr	a4	.32	16	0
gpr	a5	.32	20	0
gpr	p6	.64	24	0
gpr	a6	.32	24	0
gpr	a7	.32	28	0
gpr	p8	.64	32	0
gpr	a8	.32	32	0
gpr	a9	.32	36	0
gpr	p10	.64	40	0
gpr	a10	.32	40	0
gpr	a11	.32	44	0
gpr	p12	.64	48	0
gpr	a12	.32	48	0
gpr	a13	.32	52	0
gpr	p14	.64	56	0
gpr	a14	.32	56	0
gpr	a15	.32	60	0
gpr	e0	.64	64	0
gpr	d0	.32	64	0
gpr	d1	.32	68	0
gpr	e2	.64	72	0
gpr	d2	.32	72	0
gpr	d3	.32	76	0
gpr	e4	.64	80	0
gpr	d4	.32	80	0
gpr	d5	.32	84	0
gpr	e6	.64	88	0
gpr	d6	.32	88	0
gpr	d7	.32	92	0
gpr	e8	.64	96	0
gpr	d8	.32	96	0
gpr	d9	.32	100	0
gpr	e10	.64	104	0
gpr	d10	.32	104	0
gpr	d11	.32	108	0
gpr	e12	.64	112	0
gpr	d12	.32	112	0
gpr	d13	.32	116	0
gpr	e14	.64	120	0
gpr	d14	.32	120	0
gpr	d15	.32	124	0
drx	PCXI	.32	128	0
drx	PSW	.32	132	0
drx	pc	.32	136	0
drx	SYSCON	.32	140	0
drx	CPU_ID	.32	144	0
drx	CORE_ID	.32	148	0
drx	BIV	.32	152	0
drx	BTV	.32	156	0
drx	ISP	.32	160	0
drx	ICR	.32	164	0
drx	FCX	.32	168	0
drx	LCX	.32	172	0
drx	COMPAT	.32	176	0
drx	DPR0_L	.32	180	0
drx	DPR0_U	.32	184	0
drx	DPR1_L	.32	188	0
drx	DPR1_U	.32	192	0
drx	DPR2_L	.32	196	0
drx	DPR2_U	.32	200	0
drx	DPR3_L	.32	204	0
drx	DPR3_U	.32	208	0
drx	DPR4_L	.32	212	0
drx	DPR4_U	.32	216	0
drx	DPR5_L	.32	220	0
drx	DPR5_U	.32	224	0
drx	DPR6_L	.32	228	0
drx	DPR6_U	.32	232	0
drx	DPR7_L	.32	236	0
drx	DPR7_U	.32	240	0
drx	DPR8_L	.32	244	0
drx	DPR8_U	.32	248	0
drx	DPR9_L	.32	252	0
drx	DPR9_U	.32	256	0
drx	DPR10_L	.32	260	0
drx	DPR10_U	.32	264	0
drx	DPR11_L	.32	268	0
drx	DPR11_U	.32	272	0
drx	DPR12_L	.32	276	0
drx	DPR12_U	.32	280	0
drx	DPR13_L	.32	284	0
drx	DPR13_U	.32	288	0
drx	DPR14_L	.32	292	0
drx	DPR14_U	.32	296	0
drx	DPR15_L	.32	300	0
drx	DPR15_U	.32	304	0
drx	CPR0_L	.32	308	0
drx	CPR0_U	.32	312	0
drx	CPR1_L	.32	316	0
drx	CPR1_U	.32	320	0
drx	CPR2_L	.32	324	0
drx	CPR2_U	.32	328	0
drx	CPR3_L	.32	332	0
drx	CPR3_U	.32	336	0
drx	CPR4_L	.32	340	0
drx	CPR4_U	.32	344	0
drx	CPR5_L	.32	348	0
drx	CPR5_U	.32	352	0
drx	CPR6_L	.32	356	0
drx	CPR6_U	.32	360	0
drx	CPR7_L	.32	364	0
drx	CPR7_U	.32	368	0
drx	CPR8_L	.32	372	0
drx	CPR8_U	.32	376	0
drx	CPR9_L	.32	380	0
drx	CPR9_U	.32	384	0
drx	CPR10_L	.32	388	0
drx	CPR10_U	.32	392	0
drx	CPR11_L	.32	396	0
drx	CPR11_U	.32	400	0
drx	CPR12_L	.32	404	0
drx	CPR12_U	.32	408	0
drx	CPR13_L	.32	412	0
drx	CPR13_U	.32	416	0
drx	CPR14_L	.32	420	0
drx	CPR14_U	.32	424	0
drx	CPR15_L	.32	428	0
drx	CPR15_U	.32	432	0
drx	CPXE_0	.32	436	0
drx	CPXE_1	.32	440	0
drx	CPXE_2	.32	444	0
drx	CPXE_3	.32	448	0
drx	CPXE_4	.32	452	0
drx	CPXE_5	.32	456	0
drx	CPXE_6	.32	460	0
drx	CPXE_7	.32	464	0
drx	DPRE_0	.32	468	0
drx	DPRE_1	.32	472	0
drx	DPRE_2	.32	476	0
drx	DPRE_3	.32	480	0
drx	DPRE_4	.32	484	0
drx	DPRE_5	.32	488	0
drx	DPRE_6	.32	492	0
drx	DPRE_7	.32	496	0
drx	DPWE_0	.32	500	0
drx	DPWE_1	.32	504	0
drx	DPWE_2	.32	508	0
drx	DPWE_3	.32	512	0
drx	DPWE_4	.32	516	0
drx	DPWE_5	.32	520	0
drx	DPWE_6	.32	524	0
drx	DPWE_7	.32	528	0
drx	TPS_CON	.32	532	0
drx	TPS_TIMER0	.32	536	0
drx	TPS_TIMER1	.32	540	0
drx	TPS_TIMER2	.32	544	0
drx	TPS_EXTIM_ENTRY_CVAL	.32	548	0
drx	TPS_EXTIM_ENTRY_LVAL	.32	552	0
drx	TPS_EXTIM_EXIT_CVAL	.32	556	0
drx	TPS_EXTIM_EXIT_LVAL	.32	560	0
drx	TPS_EXTIM_CLASS_EN	.32	564	0
drx	TPS_EXTIM_STAT	.32	568	0
drx	TPS_EXTIM_FCX	.32	572	0
drx	MMU_CON	.32	576	0
drx	MMU_ASI	.32	580	0
drx	MMU_TVA	.32	584	0
drx	MMU_TPA	.32	588	0
drx	MMU_TPX	.32	592	0
drx	MMU_TFA	.32	596	0
drx	MMU_TFAS	.32	600	0
drx	PMA01_	.32	604	0
drx	PMA01	.32	608	0
drx	PMA11	.32	612	0
drx	PMA21	.32	616	0
drx	DCON2	.32	620	0
drx	DCON1	.32	624	0
drx	SMACON	.32	628	0
drx	DSTR	.32	632	0
drx	DATR	.32	636	0
drx	DEADD	.32	640	0
drx	DIEAR	.32	644	0
drx	DIETR	.32	648	0
drx	DCON0	.32	652	0
drx	PSTR	.32	656	0
drx	PCON1	.32	660	0
drx	PCON2	.32	664	0
drx	PCON0	.32	668	0
drx	PIEAR	.32	672	0
drx	PIETR	.32	676	0
drx	DBGSR	.32	680	0
drx	EXEVT	.32	684	0
drx	CREVT	.32	688	0
drx	SWEVT	.32	692	0
drx	TR0EVT	.32	696	0
drx	TR0ADR	.32	700	0
drx	TR1EVT	.32	704	0
drx	TR1ADR	.32	708	0
drx	TR2EVT	.32	712	0
drx	TR2ADR	.32	716	0
drx	TR3EVT	.32	720	0
drx	TR3ADR	.32	724	0
drx	TR4EVT	.32	728	0
drx	TR4ADR	.32	732	0
drx	TR5EVT	.32	736	0
drx	TR5ADR	.32	740	0
drx	TR6EVT	.32	744	0
drx	TR6ADR	.32	748	0
drx	TR7EVT	.32	752	0
drx	TR7ADR	.32	756	0
drx	TRIG_ACC	.32	760	0
drx	DMS	.32	764	0
drx	DCX	.32	768	0
drx	TASK_ASI	.32	772	0
drx	DBGTCR	.32	776	0
drx	CCTRL	.32	780	0
drx	CCNT	.32	784	0
drx	ICNT	.32	788	0
drx	M1CNT	.32	792	0
drx	M2CNT	.32	796	0
drx	M3CNT	.32	800	0
drx	FPU_TRAP_CON	.32	804	0
drx	FPU_TRAP_PC	.32	808	0
drx	FPU_TRAP_OPC	.32	812	0
drx	FPU_TRAP_SRC1	.32	816	0
drx	FPU_TRAP_SRC2	.32	820	0
drx	FPU_TRAP_SRC3	.32	824	0
drx	set_FI	.1	900	0
drx	set_FV	.1	901	0
drx	set_FZ	.1	902	0
drx	set_FU	.1	903	0
drx	set_FX	.1	904	0
`

// Number of the address or data registers
TRICORE_BANK_SIZE :: 16

// The registers with global variables in RzIL: first the address registers, then the
// data registers and at last the others. nil is the end of the list.
@(rodata)
TRICORE_REGISTERS := [213]cstring {
	0x00 = "a0",
	0x01 = "a1",
	0x02 = "a2",
	0x03 = "a3",
	0x04 = "a4",
	0x05 = "a5",
	0x06 = "a6",
	0x07 = "a7",
	0x08 = "a8",
	0x09 = "a9",
	0x0a = "a10",
	0x0b = "a11",
	0x0c = "a12",
	0x0d = "a13",
	0x0e = "a14",
	0x0f = "a15",
	0x10 = "d0",
	0x11 = "d1",
	0x12 = "d2",
	0x13 = "d3",
	0x14 = "d4",
	0x15 = "d5",
	0x16 = "d6",
	0x17 = "d7",
	0x18 = "d8",
	0x19 = "d9",
	0x1a = "d10",
	0x1b = "d11",
	0x1c = "d12",
	0x1d = "d13",
	0x1e = "d14",
	0x1f = "d15",
	0x20 = "PCXI",
	0x21 = "PSW",
	0x22 = "PC",
	0x23 = "SYSCON",
	0x24 = "CPU_ID",
	0x25 = "CORE_ID",
	0x26 = "BIV",
	0x27 = "BTV",
	0x28 = "ISP",
	0x29 = "ICR",
	0x2a = "FCX",
	0x2b = "LCX",
	0x2c = "COMPAT",
	0x2d = "DPR0_L",
	0x2e = "DPR0_U",
	0x2f = "DPR1_L",
	0x30 = "DPR1_U",
	0x31 = "DPR2_L",
	0x32 = "DPR2_U",
	0x33 = "DPR3_L",
	0x34 = "DPR3_U",
	0x35 = "DPR4_L",
	0x36 = "DPR4_U",
	0x37 = "DPR5_L",
	0x38 = "DPR5_U",
	0x39 = "DPR6_L",
	0x3a = "DPR6_U",
	0x3b = "DPR7_L",
	0x3c = "DPR7_U",
	0x3d = "DPR8_L",
	0x3e = "DPR8_U",
	0x3f = "DPR9_L",
	0x40 = "DPR9_U",
	0x41 = "DPR10_L",
	0x42 = "DPR10_U",
	0x43 = "DPR11_L",
	0x44 = "DPR11_U",
	0x45 = "DPR12_L",
	0x46 = "DPR12_U",
	0x47 = "DPR13_L",
	0x48 = "DPR13_U",
	0x49 = "DPR14_L",
	0x4a = "DPR14_U",
	0x4b = "DPR15_L",
	0x4c = "DPR15_U",
	0x4d = "CPR0_L",
	0x4e = "CPR0_U",
	0x4f = "CPR1_L",
	0x50 = "CPR1_U",
	0x51 = "CPR2_L",
	0x52 = "CPR2_U",
	0x53 = "CPR3_L",
	0x54 = "CPR3_U",
	0x55 = "CPR4_L",
	0x56 = "CPR4_U",
	0x57 = "CPR5_L",
	0x58 = "CPR5_U",
	0x59 = "CPR6_L",
	0x5a = "CPR6_U",
	0x5b = "CPR7_L",
	0x5c = "CPR7_U",
	0x5d = "CPR8_L",
	0x5e = "CPR8_U",
	0x5f = "CPR9_L",
	0x60 = "CPR9_U",
	0x61 = "CPR10_L",
	0x62 = "CPR10_U",
	0x63 = "CPR11_L",
	0x64 = "CPR11_U",
	0x65 = "CPR12_L",
	0x66 = "CPR12_U",
	0x67 = "CPR13_L",
	0x68 = "CPR13_U",
	0x69 = "CPR14_L",
	0x6a = "CPR14_U",
	0x6b = "CPR15_L",
	0x6c = "CPR15_U",
	0x6d = "CPXE_0",
	0x6e = "CPXE_1",
	0x6f = "CPXE_2",
	0x70 = "CPXE_3",
	0x71 = "CPXE_4",
	0x72 = "CPXE_5",
	0x73 = "CPXE_6",
	0x74 = "CPXE_7",
	0x75 = "DPRE_0",
	0x76 = "DPRE_1",
	0x77 = "DPRE_2",
	0x78 = "DPRE_3",
	0x79 = "DPRE_4",
	0x7a = "DPRE_5",
	0x7b = "DPRE_6",
	0x7c = "DPRE_7",
	0x7d = "DPWE_0",
	0x7e = "DPWE_1",
	0x7f = "DPWE_2",
	0x80 = "DPWE_3",
	0x81 = "DPWE_4",
	0x82 = "DPWE_5",
	0x83 = "DPWE_6",
	0x84 = "DPWE_7",
	0x85 = "TPS_CON",
	0x86 = "TPS_TIMER0",
	0x87 = "TPS_TIMER1",
	0x88 = "TPS_TIMER2",
	0x89 = "TPS_EXTIM_ENTRY_CVAL",
	0x8a = "TPS_EXTIM_ENTRY_LVAL",
	0x8b = "TPS_EXTIM_EXIT_CVAL",
	0x8c = "TPS_EXTIM_EXIT_LVAL",
	0x8d = "TPS_EXTIM_CLASS_EN",
	0x8e = "TPS_EXTIM_STAT",
	0x8f = "TPS_EXTIM_FCX",
	0x90 = "MMU_CON",
	0x91 = "MMU_ASI",
	0x92 = "MMU_TVA",
	0x93 = "MMU_TPA",
	0x94 = "MMU_TPX",
	0x95 = "MMU_TFA",
	0x96 = "MMU_TFAS",
	0x97 = "PMA01_",
	0x98 = "PMA01",
	0x99 = "PMA11",
	0x9a = "PMA21",
	0x9b = "DCON2",
	0x9c = "DCON1",
	0x9d = "SMACON",
	0x9e = "DSTR",
	0x9f = "DATR",
	0xa0 = "DEADD",
	0xa1 = "DIEAR",
	0xa2 = "DIETR",
	0xa3 = "DCON0",
	0xa4 = "PSTR",
	0xa5 = "PCON1",
	0xa6 = "PCON2",
	0xa7 = "PCON0",
	0xa8 = "PIEAR",
	0xa9 = "PIETR",
	0xaa = "DBGSR",
	0xab = "EXEVT",
	0xac = "CREVT",
	0xad = "SWEVT",
	0xae = "TR0EVT",
	0xaf = "TR0ADR",
	0xb0 = "TR1EVT",
	0xb1 = "TR1ADR",
	0xb2 = "TR2EVT",
	0xb3 = "TR2ADR",
	0xb4 = "TR3EVT",
	0xb5 = "TR3ADR",
	0xb6 = "TR4EVT",
	0xb7 = "TR4ADR",
	0xb8 = "TR5EVT",
	0xb9 = "TR5ADR",
	0xba = "TR6EVT",
	0xbb = "TR6ADR",
	0xbc = "TR7EVT",
	0xbd = "TR7ADR",
	0xbe = "TRIG_ACC",
	0xbf = "DMS",
	0xc0 = "DCX",
	0xc1 = "TASK_ASI",
	0xc2 = "DBGTCR",
	0xc3 = "CCTRL",
	0xc4 = "CCNT",
	0xc5 = "ICNT",
	0xc6 = "M1CNT",
	0xc7 = "M2CNT",
	0xc8 = "M3CNT",
	0xc9 = "FPU_TRAP_CON",
	0xca = "FPU_TRAP_PC",
	0xcb = "FPU_TRAP_OPC",
	0xcc = "FPU_TRAP_SRC1",
	0xcd = "FPU_TRAP_SRC2",
	0xce = "FPU_TRAP_SRC3",
	0xcf = "set_FI",
	0xd0 = "set_FV",
	0xd1 = "set_FZ",
	0xd2 = "set_FU",
	0xd3 = "set_FX",
}

@(private = "file")
Core_Register :: struct {
	address: u16,
	name:    cstring,
}

// The registers for mfcr and mtcr without the general purpose registers, sorted by address
@(rodata, private = "file")
CORE_REGISTERS := [?]Core_Register {
	{0x8000, "MMU_CON"},
	{0x8004, "TASK_ASI"},
	{0x800c, "MMU_TVA"},
	{0x8010, "MMU_TPA"},
	{0x8014, "MMU_TPX"},
	{0x8018, "MMU_TFA"},
	{0x801c, "PMA01_"},
	{0x8020, "MMU_TFAS"},
	{0x8100, "PMA01"},
	{0x8104, "PMA11"},
	{0x8108, "PMA21"},
	{0x9000, "DCON2"},
	{0x9008, "DCON1"},
	{0x900c, "SMACON"},
	{0x9010, "DSTR"},
	{0x9018, "DATR"},
	{0x901c, "DEADD"},
	{0x9020, "DIEAR"},
	{0x9024, "DIETR"},
	{0x9040, "DCON0"},
	{0x9200, "PSTR"},
	{0x9204, "PCON1"},
	{0x9208, "PCON2"},
	{0x920c, "PCON0"},
	{0x9210, "PIEAR"},
	{0x9214, "PIETR"},
	{0x9400, "COMPAT"},
	{0xa000, "FPU_TRAP_CON"},
	{0xa004, "FPU_TRAP_PC"},
	{0xa008, "FPU_TRAP_OPC"},
	{0xa010, "FPU_TRAP_SRC1"},
	{0xa014, "FPU_TRAP_SRC2"},
	{0xa018, "FPU_TRAP_SRC3"},
	{0xc000, "DPR0_L"},
	{0xc004, "DPR0_U"},
	{0xc008, "DPR1_L"},
	{0xc00c, "DPR1_U"},
	{0xc010, "DPR2_L"},
	{0xc014, "DPR2_U"},
	{0xc018, "DPR3_L"},
	{0xc01c, "DPR3_U"},
	{0xc020, "DPR4_L"},
	{0xc024, "DPR4_U"},
	{0xc028, "DPR5_L"},
	{0xc02c, "DPR5_U"},
	{0xc030, "DPR6_L"},
	{0xc034, "DPR6_U"},
	{0xc038, "DPR7_L"},
	{0xc03c, "DPR7_U"},
	{0xc040, "DPR8_L"},
	{0xc044, "DPR8_U"},
	{0xc048, "DPR9_L"},
	{0xc04c, "DPR9_U"},
	{0xc050, "DPR10_L"},
	{0xc054, "DPR10_U"},
	{0xc058, "DPR11_L"},
	{0xc05c, "DPR11_U"},
	{0xc060, "DPR12_L"},
	{0xc064, "DPR12_U"},
	{0xc068, "DPR13_L"},
	{0xc06c, "DPR13_U"},
	{0xc070, "DPR14_L"},
	{0xc074, "DPR14_U"},
	{0xc078, "DPR15_L"},
	{0xc07c, "DPR15_U"},
	{0xd000, "CPR0_L"},
	{0xd004, "CPR0_U"},
	{0xd008, "CPR1_L"},
	{0xd00c, "CPR1_U"},
	{0xd010, "CPR2_L"},
	{0xd014, "CPR2_U"},
	{0xd018, "CPR3_L"},
	{0xd01c, "CPR3_U"},
	{0xd020, "CPR4_L"},
	{0xd024, "CPR4_U"},
	{0xd028, "CPR5_L"},
	{0xd02c, "CPR5_U"},
	{0xd030, "CPR6_L"},
	{0xd034, "CPR6_U"},
	{0xd038, "CPR7_L"},
	{0xd03c, "CPR7_U"},
	{0xd040, "CPR8_L"},
	{0xd044, "CPR8_U"},
	{0xd048, "CPR9_L"},
	{0xd04c, "CPR9_U"},
	{0xd050, "CPR10_L"},
	{0xd054, "CPR10_U"},
	{0xd058, "CPR11_L"},
	{0xd05c, "CPR11_U"},
	{0xd060, "CPR12_L"},
	{0xd064, "CPR12_U"},
	{0xd068, "CPR13_L"},
	{0xd06c, "CPR13_U"},
	{0xd070, "CPR14_L"},
	{0xd074, "CPR14_U"},
	{0xd078, "CPR15_L"},
	{0xd07c, "CPR15_U"},
	{0xe000, "CPXE_0"},
	{0xe004, "CPXE_1"},
	{0xe008, "CPXE_2"},
	{0xe00c, "CPXE_3"},
	{0xe010, "DPRE_0"},
	{0xe014, "DPRE_1"},
	{0xe018, "DPRE_2"},
	{0xe01c, "DPRE_3"},
	{0xe020, "DPWE_0"},
	{0xe024, "DPWE_1"},
	{0xe028, "DPWE_2"},
	{0xe02c, "DPWE_3"},
	{0xe040, "CPXE_4"},
	{0xe044, "CPXE_5"},
	{0xe048, "CPXE_6"},
	{0xe04c, "CPXE_7"},
	{0xe050, "DPRE_4"},
	{0xe054, "DPRE_5"},
	{0xe058, "DPRE_6"},
	{0xe05c, "DPRE_7"},
	{0xe060, "DPWE_4"},
	{0xe064, "DPWE_5"},
	{0xe068, "DPWE_6"},
	{0xe06c, "DPWE_7"},
	{0xe400, "TPS_CON"},
	{0xe404, "TPS_TIMER0"},
	{0xe408, "TPS_TIMER1"},
	{0xe40c, "TPS_TIMER2"},
	{0xe440, "TPS_EXTIM_ENTRY_CVAL"},
	{0xe444, "TPS_EXTIM_ENTRY_LVAL"},
	{0xe448, "TPS_EXTIM_EXIT_CVAL"},
	{0xe44c, "TPS_EXTIM_EXIT_LVAL"},
	{0xe450, "TPS_EXTIM_CLASS_EN"},
	{0xe454, "TPS_EXTIM_STAT"},
	{0xe458, "TPS_EXTIM_FCX"},
	{0xf000, "TR0EVT"},
	{0xf004, "TR0ADR"},
	{0xf008, "TR1EVT"},
	{0xf00c, "TR1ADR"},
	{0xf010, "TR2EVT"},
	{0xf014, "TR2ADR"},
	{0xf018, "TR3EVT"},
	{0xf01c, "TR3ADR"},
	{0xf020, "TR4EVT"},
	{0xf024, "TR4ADR"},
	{0xf028, "TR5EVT"},
	{0xf02c, "TR5ADR"},
	{0xf030, "TR6EVT"},
	{0xf034, "TR6ADR"},
	{0xf038, "TR7EVT"},
	{0xf03c, "TR7ADR"},
	{0xfc00, "CCTRL"},
	{0xfc04, "CCNT"},
	{0xfc08, "ICNT"},
	{0xfc0c, "M1CNT"},
	{0xfc10, "M2CNT"},
	{0xfc14, "M3CNT"},
	{0xfd00, "DBGSR"},
	{0xfd08, "EXEVT"},
	{0xfd0c, "CREVT"},
	{0xfd10, "SWEVT"},
	{0xfd30, "TRIG_ACC"},
	{0xfd40, "DMS"},
	{0xfd44, "DCX"},
	{0xfd48, "DBGTCR"},
	{0xfe00, "PCXI"},
	{0xfe04, "PSW"},
	{0xfe08, "PC"},
	{0xfe14, "SYSCON"},
	{0xfe18, "CPU_ID"},
	{0xfe1c, "CORE_ID"},
	{0xfe20, "BIV"},
	{0xfe24, "BTV"},
	{0xfe28, "ISP"},
	{0xfe2c, "ICR"},
	{0xfe38, "FCX"},
	{0xfe3c, "LCX"},
}

@(private = "file")
DATA_REGISTERS_ADDRESS :: 0xff00

@(private = "file")
ADDRESS_REGISTERS_ADDRESS :: 0xff80

@(private = "file")
REGISTER_BYTES :: 4

// Returns the name of the register with an address for mfcr and mtcr, or nil.
tricore_core_register :: proc "contextless" (address: u16) -> cstring {
	if address >= DATA_REGISTERS_ADDRESS && address % REGISTER_BYTES == 0 {
		is_address_register := address >= ADDRESS_REGISTERS_ADDRESS
		index := (address & 0x7f) / REGISTER_BYTES
		if index < TRICORE_BANK_SIZE {
			return TRICORE_REGISTERS[index if is_address_register else TRICORE_BANK_SIZE + index]
		}
		return nil
	}
	low, high := 0, len(CORE_REGISTERS)
	for low < high {
		middle := (low + high) / 2
		if CORE_REGISTERS[middle].address < address {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low < len(CORE_REGISTERS) && CORE_REGISTERS[low].address == address {
		return CORE_REGISTERS[low].name
	}
	return nil
}
