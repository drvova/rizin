// SPDX-FileCopyrightText: 2023 Jairus Martin <frmdstryr@protonmail.com>
// SPDX-FileCopyrightText: 2025 Alexandru Aioanei <alex03aioanei@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Siemens/Infineon C166. An active EXT sequence changes the
// meaning of the next instructions, so they have to be decoded in order.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: `=PC	IP
=A0	r8
=A1	r9
=A2	r10
=A3	r11
gpr	IP	.32	0	0
gpr	ODP3	.16	61894	0
gpr	XADRS5	.16	61468	0
gpr	PLLCON	.16	61904	0
gpr	SYSCON3	.16	61908	0
gpr	SYSCON1	.16	61916	0
gpr	r0	.16	64512	0
gpr	r1	.16	64514	0
gpr	r2	.16	64516	0
gpr	r3	.16	64518  	0
gpr	r4	.16	64520	0
gpr	r5	.16	64522	0
gpr	r6	.16	64524	0
gpr	r7	.16	64526	0
gpr	r8	.16	64528	0
gpr	r9	.16	64530	0
gpr	r10	.16	64532	0
gpr	r11	.16	64534	0
gpr	r12	.16	64536	0
gpr	r13	.16	64538	0
gpr	r14	.16	64540	0
gpr	r15	.16	64542	0
gpr	rl0	.8	64512	0
gpr	rh0	.8	64513	0
gpr	rl1	.8	64514	0
gpr	rh1	.8	64515	0
gpr	rl2	.8	64516	0
gpr	rh2	.8	64517	0
gpr	rl3	.8	64518	0
gpr	rh3	.8	64519	0
gpr	rl4	.8	64520	0
gpr	rh4	.8	64521	0
gpr	rl5	.8	64522	0
gpr	rh5	.8	64523	0
gpr	rl6	.8	64524	0
gpr	rh6	.8	64525	0
gpr	rl7	.8	64526	0
gpr	rh7	.8	64527	0
gpr	DPP0	.10	65024	0
gpr	DPP1	.10	65026	0
gpr	DPP2	.10	65028	0
gpr	DPP3	.10	65030	0
gpr	CSP	.8	65032	0
gpr	r_FE0A	.16	65034	0
gpr	MDH	.16	65036	0
gpr	MDL	.16	65038	0
gpr	CP	.16	65040	0
gpr	SP	.16	65042	0
gpr	STKOV	.16	65044	0
gpr	STKUN	.16	65046	0
gpr	CPUCON1	.16	65048	0
seg	VECSC	.2	65048.5	0
flg	WDTCTL	.1	65048.4	0
flg	SGTDIS	.1	65048.3	0
flg	INTSCXT	.1	65048.2	0
flg	BP	.1	65048.1	0
flg	ZCJ	.1	65048.0	0
gpr	CPUCON2	.16	65050	0
gpr	CPUCON3	.16	65052	0
gpr	CPUCON4	.16	65054	0
gpr	r_FE20	.16	65056	0
gpr	r_FE22	.16	65058	0
gpr	r_FE24	.16	65060	0
gpr	r_FE26	.16	65062	0
gpr	r_FE28	.16	65064	0
gpr	r_FE2A	.16	65066	0
gpr	r_FE2C	.16	65068	0
gpr	r_FE2E	.16	65070	0
gpr	r_FE30	.16	65072	0
gpr	r_FE32	.16	65074	0
gpr	r_FE34	.16	65076	0
gpr	r_FE36	.16	65078	0
gpr	r_FE38	.16	65080	0
gpr	r_FE3A	.16	65082	0
gpr	r_FE3C	.16	65084	0
gpr	r_FE3E	.16	65086	0
gpr	T2	.16	65088	0
gpr	T3	.16	65090	0
gpr	T4	.16	65092	0
gpr	T5	.16	65094	0
gpr	T6	.16	65096	0
gpr	CAPREL	.16	65098	0
gpr	r_FE4C	.16	65100	0
gpr	r_FE4E	.16	65102	0
gpr	T0	.16	65104	0
gpr	T1	.16	65106	0
gpr	T0REL	.16	65108	0
gpr	T1REL	.16	65110	0
gpr	r_FE58	.16	65112	0
gpr	r_FE5A	.16	65114	0
gpr	r_FE5C	.16	65116	0
gpr	r_FE5E	.16	65118	0
gpr	r_FE60	.16	65120	0
gpr	r_FE62	.16	65122	0
gpr	r_FE64	.16	65124	0
gpr	r_FE66	.16	65126	0
gpr	r_FE68	.16	65128	0
gpr	r_FE6A	.16	65130	0
gpr	r_FE6C	.16	65132	0
gpr	r_FE6E	.16	65134	0
gpr	r_FE70	.16	65136	0
gpr	r_FE72	.16	65138	0
gpr	r_FE74	.16	65140	0
gpr	r_FE76	.16	65142	0
gpr	r_FE78	.16	65144	0
gpr	r_FE7A	.16	65146	0
gpr	r_FE7C	.16	65148	0
gpr	CC31	.16	65150	0
gpr	CC0	.16	65152	0
gpr	CC1	.16	65154	0
gpr	CC2	.16	65156	0
gpr	CC3	.16	65158	0
gpr	CC4	.16	65160	0
gpr	CC5	.16	65162	0
gpr	CC6	.16	65164	0
gpr	CC7	.16	65166	0
gpr	CC8	.16	65168	0
gpr	CC9	.16	65170	0
gpr	CC10	.16	65172	0
gpr	CC11	.16	65174	0
gpr	CC12	.16	65176	0
gpr	CC13	.16	65178	0
gpr	CC14	.16	65180	0
gpr	CC15	.16	65182	0
gpr	ADDAT	.16	65184	0
gpr	r_FEA2	.16	65186	0
gpr	r_FEA4	.16	65188	0
gpr	r_FEA6	.16	65190	0
gpr	r_FEA8	.16	65192	0
gpr	r_FEAA	.16	65194	0
gpr	r_FEAC	.16	65196	0
gpr	WDT	.16	65198	0
gpr	S0TBUF	.16	65200	0
gpr	S0RBUF	.16	65202	0
gpr	S0BG	.16	65204	0
gpr	S1TBUF	.16	65208	0
gpr	S1RBUF	.16	65210	0
gpr	S1BG	.16	65212	0
gpr	r_FEBE	.16	65214	0
gpr	PECC0	.16	65216	0
gpr	PECC1	.16	65218	0
gpr	PECC2	.16	65220	0
gpr	PECC3	.16	65222	0
gpr	PECC4	.16	65224	0
gpr	PECC5	.16	65226	0
gpr	PECC6	.16	65228	0
gpr	PECC7	.16	65230	0
gpr	r_FED0	.16	65232	0
gpr	r_FED2	.16	65234	0
gpr	r_FED4	.16	65236	0
gpr	r_FED6	.16	65238	0
gpr	r_FED8	.16	65240	0
gpr	r_FEDA	.16	65242	0
gpr	r_FEDC	.16	65244	0
gpr	r_FEDE	.16	65246	0
gpr	r_FEE0	.16	65248	0
gpr	r_FEE2	.16	65250	0
gpr	r_FEE4	.16	65252	0
gpr	r_FEE6	.16	65254	0
gpr	r_FEE8	.16	65256	0
gpr	r_FEEA	.16	65258	0
gpr	r_FEEC	.16	65260	0
gpr	r_FEEE	.16	65262	0
gpr	r_FEF0	.16	65264	0
gpr	r_FEF2	.16	65266	0
gpr	r_FEF4	.16	65268	0
gpr	r_FEF6	.16	65270	0
gpr	r_FEF8	.16	65272	0
gpr	r_FEFA	.16	65274	0
gpr	r_FEFC	.16	65276	0
gpr	r_FEFE	.16	65278	0
gpr	P0	.16	65280	0
gpr	DP0	.16	65282	0
gpr	P1	.16	65284	0
gpr	DP1	.16	65286	0
gpr	P4	.16	65288	0
gpr	DP4	.16	65290	0
gpr	SPSEG	.16	65292	0
gpr	BUSCON0	.16	65292	0
gpr	MDC	.16	65294	0
gpr	PSW	.16	65296	0
flg	ilvl	.4	65296.12	0
flg	ien	.1	65296.11	0
flg	hlden	.1	65296.10 0
flg	bank	.2	65296.8	0
flg	usr1	.1	65296.7	0
flg	usr0	.1	65296.6	0
flg	mulip	.1	65296.5	0
flg	e	.1	65296.4	0
flg	z	.1	65296.3	0
flg	v	.1	65296.2	0
flg	c	.1	65296.1	0
flg	n	.1	65296.0	0
gpr	SYSCON	.16	65298	0
gpr	VECSEG	.16	65298	0
gpr	BUSCON1	.16	65300	0
gpr	BUSCON2	.16	65302	0
gpr	BUSCON3	.16	65304	0
gpr	BUSCON4	.16	65306	0
gpr	ZEROS	.16	65308	0
gpr	ONES	.16	65310	0
gpr	r_FF20	.16	65312	0
gpr	r_FF22	.16	65314	0
gpr	r_FF24	.16	65316	0
gpr	r_FF26	.16	65318	0
gpr	r_FF28	.16	65320	0
gpr	r_FF2A	.16	65322	0
gpr	r_FF2C	.16	65324	0
gpr	r_FF2E	.16	65326	0
gpr	r_FF30	.16	65328	0
gpr	r_FF32	.16	65330	0
gpr	r_FF34	.16	65332	0
gpr	r_FF36	.16	65334	0
gpr	r_FF38	.16	65336	0
gpr	r_FF3A	.16	65338	0
gpr	r_FF3C	.16	65340	0
gpr	r_FF3E	.16	65342	0
gpr	T2CON	.16	65344	0
gpr	T3CON	.16	65346	0
gpr	T4CON	.16	65348	0
gpr	T5CON	.16	65350	0
gpr	T6CON	.16	65352	0
gpr	r_FF4A	.16	65354	0
gpr	r_FF4C	.16	65356	0
gpr	r_FF4E	.16	65358	0
gpr	T01CON	.16	65360	0
gpr	CCM0	.16	65362	0
gpr	CCM1	.16	65364	0
gpr	CCM2	.16	65366	0
gpr	CCM3	.16	65368	0
gpr	r_FF5A	.16	65370	0
gpr	r_FF5C	.16	65372	0
gpr	r_FF5E	.16	65374	0
gpr	T2IC	.16	65376	0
gpr	T3IC	.16	65378	0
gpr	T4IC	.16	65380	0
gpr	T5IC	.16	65382	0
gpr	T6IC	.16	65384	0
gpr	CRIC	.16	65386	0
gpr	S0TIC	.16	65388	0
gpr	S0RIC	.16	65390	0
gpr	S0EIC	.16	65392	0
gpr	S1TIC	.16	65394	0
gpr	S1RIC	.16	65396	0
gpr	S1EIC	.16	65398	0
gpr	CC0IC	.16	65400	0
gpr	CC1IC	.16	65402	0
gpr	CC2IC	.16	65404	0
gpr	CC3IC	.16	65406	0
gpr	CC4IC	.16	65408	0
gpr	CC5IC	.16	65410	0
gpr	CC6IC	.16	65412	0
gpr	CC7IC	.16	65414	0
gpr	CC8IC	.16	65416	0
gpr	CC9IC	.16	65418	0
gpr	CC10IC	.16	65420	0
gpr	CC11IC	.16	65422	0
gpr	CC12IC	.16	65424	0
gpr	CC13IC	.16	65426	0
gpr	CC14IC	.16	65428	0
gpr	CC15IC	.16	65430	0
gpr	ADCIC	.16	65432	0
gpr	ADEIC	.16	65434	0
gpr	T0IC	.16	65436	0
gpr	T1IC	.16	65438	0
gpr	ADCON	.16	65440	0
gpr	P5	.16	65442	0
gpr	r_FFA4	.16	65444	0
gpr	r_FFA6	.16	65446	0
gpr	r_FFA8	.16	65448	0
gpr	FOCON	.16	65450	0
gpr	TFR	.16	65452	0
gpr	WDTCON	.16	65454	0
gpr	S0CON	.16	65456	0
gpr	r_FFB2	.16	65458	0
gpr	r_FFB4	.16	65460	0
gpr	r_FFB6	.16	65462	0
gpr	S1CON	.16	65464	0
gpr	r_FFBA	.16	65466	0
gpr	r_FFBC	.16	65468	0
gpr	r_FFBE	.16	65470	0
gpr	P2	.16	65472	0
gpr	DP2	.16	65474	0
gpr	P3	.16	65476	0
gpr	DP3	.16	65478	0
gpr	r_FFC8	.16	65480	0
gpr	r_FFCA	.16	65482	0
gpr	r_FFCC	.16	65484	0
gpr	r_FFCE	.16	65486	0
gpr	P7	.16	65488	0
gpr	r_FFD2	.16	65490	0
gpr	P8	.16	65492	0
gpr	r_FFD6	.16	65494	0
gpr	r_FFD8	.16	65496	0
gpr	MRW	.16	65498	0
gpr	MCW	.16	65500	0
gpr	MSW	.16	65502	0`

C166_Extension_Mode :: enum u8 {
	None,
	Atomic,
	// The value is the page of long and indirect addresses.
	Page,
	// The value is the segment of long and indirect addresses.
	Segment,
	// The value is the index of the register which contains the page.
	Page_Register,
	// The value is the index of the register which contains the segment.
	Segment_Register,
}

// The effect of ATOMIC, EXTR, EXTP(R) and EXTS(R).
C166_Extension :: struct {
	mode:                   C166_Extension_Mode,
	// The short addresses of registers are the ones of the ESFRs.
	has_extended_registers: bool,
	// Number of instructions until the sequence ends.
	remaining:              u8,
	value:                  u16,
}

// Each of the two plugins has its own.
C166_State :: struct {
	extension:      C166_Extension,
	// Of the instruction which was decoded last. It is not counted again.
	last_address:   u32,
	// Of ^Asm_Token_Pattern
	token_patterns: ^util.Pointer_Vector,
}

c166_start_extension :: proc "contextless" (state: ^C166_State, address: u32, extension: C166_Extension) {
	state.extension = extension
	state.last_address = address
}

// Has to be called after each instruction.
c166_advance_extension :: proc "contextless" (state: ^C166_State, address: u32) {
	if address == state.last_address {
		return
	}
	if state.extension.remaining > 0 {
		state.extension.remaining -= 1
	}
	if state.extension.remaining == 0 {
		state.extension = {}
	}
	state.last_address = address
}

@(private = "file")
Token_Pattern :: struct {
	type:    util.Asm_Token_Type,
	pattern: cstring,
}

// The first pattern which matches decides the type of a part of the text.
@(rodata, private = "file")
TOKEN_PATTERNS := [?]Token_Pattern {
	{.Meta, "^(.word.*)"},
	{.Register, "(0xf[0,a-f][0-9a-f]{2})"},
	{.Separator, "([\\s.,:#]+)"},
	{.Number, "(0x[f][0-9a-f]{1,3})"},
	{.Number, "(0x[^f][0-9a-f]+)"},
	{.Mnemonic, "^(jmpa[+-]?)"},
	{.Mnemonic, "^(calla[+-]?)"},
	// The repeat control of the instructions of the MAC unit
	{.Meta, "^([\\- USR]+[012]?)"},
	{.Mnemonic, "\\b(Co[\\w]+[12]?)"},
	{.Meta, "([\\[\\]\\-#])"},
	{.Meta, "(cc_[\\w\\/]+)"},
	// General purpose registers, or the names of special ones in upper case
	{.Register, "\\b(r[hl]?[0-9]{1,2}|[A-Z]+[A-Z0-9]*)\\b"},
	{.Mnemonic, "^([\\w]+[12]?)"},
	{.Separator, "(\\+)"},
	{.Number, "(data[2,3,4,5,8])"},
	{.Number, "(\\d+)"},
}

@(private = "file")
new_token_patterns :: proc "contextless" () -> ^util.Pointer_Vector {
	patterns := util.rz_pvector_new(rz_asm_token_pattern_free)
	if patterns == nil {
		return nil
	}
	for source in TOKEN_PATTERNS {
		pattern := (^Asm_Token_Pattern)(util.calloc(1, size_of(Asm_Token_Pattern)))
		if pattern == nil {
			util.rz_pvector_free(patterns)
			return nil
		}
		pattern.type = source.type
		pattern.pattern = util.rz_str_dup(source.pattern)
		util.rz_vector_push(&patterns.v, &pattern)
	}
	rz_asm_compile_token_patterns(patterns)
	return patterns
}

@(private = "file")
initialize :: proc "c" (user: ^rawptr) -> c.bool {
	state := (^C166_State)(util.calloc(1, size_of(C166_State)))
	if state == nil {
		util.rz_log(#procedure, #file, #line, .Fatal, nil, "Could not allocate memory for C166State!\n")
		return false
	}
	state.token_patterns = new_token_patterns()
	if state.token_patterns == nil {
		util.free(state)
		return false
	}
	user^ = state
	return true
}

@(private = "file")
finish :: proc "c" (user: rawptr) -> c.bool {
	if user == nil {
		return false
	}
	state := (^C166_State)(user)
	util.rz_pvector_free(state.token_patterns)
	util.free(state)
	return true
}

// The type of the tokens, which gives the color of the mnemonic. It is not always
// the type of the analysis.
@(rodata, private = "file")
TOKEN_TYPES := #partial [C166_Operation]u32 {
	.Add ..= .Addcb = OP_TYPE_ADD,
	.Sub ..= .Subcb = OP_TYPE_SUB,
	.Mul ..= .Mulu = OP_TYPE_MUL,
	.Div ..= .Divlu = OP_TYPE_DIV,
	.And ..= .Andb = OP_TYPE_AND,
	.Or ..= .Orb = OP_TYPE_OR,
	.Xor ..= .Xorb = OP_TYPE_XOR,
	.Cpl ..= .Negb = OP_TYPE_CPL,
	.Neg = OP_TYPE_UNK,
	.Prior = OP_TYPE_UNK,
	.Cmp ..= .Cmpi2 = OP_TYPE_CMP,
	.Shl = OP_TYPE_SHL,
	.Shr ..= .Ashr = OP_TYPE_SHR,
	.Rol = OP_TYPE_ROL,
	.Ror = OP_TYPE_ROR,
	.Mov ..= .Movbz = OP_TYPE_MOV,
	.Bmov ..= .Bmovn = OP_TYPE_MOV,
	.Bcmp = OP_TYPE_CMP,
	.Band ..= .Bxor = OP_TYPE_UNK,
	.Bclr ..= .Bfldh = OP_TYPE_STORE,
	.Jmpr ..= .Jnbs = OP_TYPE_CJMP,
	.Jmpi = OP_TYPE_RCJMP,
	.Callr ..= .Pcall = OP_TYPE_CALL,
	.Calla = OP_TYPE_CCALL,
	.Calli = OP_TYPE_IRCALL,
	.Trap = OP_TYPE_TRAP,
	.Ret ..= .Reti = OP_TYPE_RET,
	.Push = OP_TYPE_PUSH,
	.Pop = OP_TYPE_POP,
	.Nop = OP_TYPE_NOP,
	.Scxt = OP_TYPE_UNK,
	.Atomic ..= .Mac_Store = OP_TYPE_UNK,
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if a == nil || op == nil || data == nil || length < 1 {
		return -1
	}
	if length < 2 {
		c166_print_words(&op.buf_asm, {data[0], 0})
		op.size = 2
		return op.size
	}
	state := (^C166_State)(a.plugin_data)
	if state == nil {
		util.rz_log(#procedure, #file, #line, .Fatal, nil, "C166State was NULL.\n")
		return -1
	}
	code := data[:length]
	operation := C166_OPCODES[code[0]].operation
	if operation == .Unused {
		c166_print_words(&op.buf_asm, {code[0], code[1]})
		op.size = 2
		return op.size
	}
	address := u32(a.pc)
	op.size = c166_instruction_size(code[0])
	if instruction, ok := c166_decode(state, address, code); ok {
		c166_print(&op.buf_asm, &instruction)
	} else {
		// The missing bytes of a cut off instruction are shown as zero
		bytes: [4]u8
		copy(bytes[:op.size], code)
		c166_print_words(&op.buf_asm, bytes[:op.size])
	}
	c166_advance_extension(state, address)
	op.asm_toks = rz_asm_tokenize_asm_regex(&op.buf_asm, state.token_patterns)
	if op.asm_toks != nil {
		op.asm_toks.op_type = TOKEN_TYPES[operation]
	}
	return op.size
}

@(private = "file")
Cpu_Description :: struct {
	name, description: cstring,
}

// An empty name ends the list.
@(private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"c166-generic", "Siemens/Infineon C166 family"},
	{"c166v1", "Siemens/Infineon C16x v1 family"},
	{"c166v2", "Siemens/Infineon C16x v2 family"},
	{"st10", "STMicroelectronics ST10 family of 16-bit single-chip"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return ([^]cstring)(&cpu_descriptions)
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size:
		return 1
	case .Max_Op_Size:
		return 4
	}
	return -1
}

@(export)
rz_asm_plugin_c166: Asm_Plugin = {
	name         = "c166",
	arch         = "c166",
	bits         = 16,
	endian       = SYSTEM_ENDIAN_LITTLE,
	desc         = "Siemens/Infineon C166 microcontroller disassembler",
	license      = "LGPL3",
	disassemble  = disassemble,
	init         = initialize,
	fini         = finish,
	cpus         = "c166-generic,c166v1,c166v2,st10",
	get_cpu_desc = describe_cpus,
}

@(export)
rz_analysis_plugin_c166: Analysis_Plugin = {
	name            = "c166",
	desc            = "Siemens/Infineon C166 microcontroller analysis",
	license         = "LGPL3",
	arch            = "c166",
	bits            = 16,
	op              = c166_analyze,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
	il_config       = c166_il_config,
	init            = initialize,
	fini            = finish,
}
