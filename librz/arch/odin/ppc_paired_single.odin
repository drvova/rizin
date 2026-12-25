// SPDX-FileCopyrightText: 2017 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The paired single instructions of the PowerPC of the GameCube and the Wii,
// which Capstone does not know.
package rz_arch

@(private = "file")
Operand :: enum u8 {
	None,
	// The floating point registers
	Fa,
	Fb,
	Fc,
	Fd,
	// A field of CR
	Crf_D,
	// The quantisation of the indexed and of the other memory accesses
	W_Indexed,
	I_Indexed,
	W,
	I,
	Ra,
	Rb,
	// The displacement of 12 bits and the base in RA
	Memory,
}

@(private = "file")
Encoding :: struct {
	name:     cstring,
	opcode:   u32,
	mask:     u32,
	operands: [5]Operand,
}

@(rodata, private = "file")
encodings := [?]Encoding {
	{"psq_lx", 0x1000000c, 0xfc00007e, {.Fd, .Ra, .Rb, .W_Indexed, .I_Indexed}},
	{"psq_stx", 0x1000000e, 0xfc00007e, {.Fd, .Ra, .Rb, .W_Indexed, .I_Indexed}},
	{"psq_lux", 0x1000004c, 0xfc00007e, {.Fd, .Ra, .Rb, .W_Indexed, .I_Indexed}},
	{"psq_stux", 0x1000004e, 0xfc00007e, {.Fd, .Ra, .Rb, .W_Indexed, .I_Indexed}},
	{"psq_l", 0xe0000000, 0xfc000000, {.Fd, .Memory, .W, .I, .None}},
	{"psq_lu", 0xe4000000, 0xfc000000, {.Fd, .Memory, .W, .I, .None}},
	{"psq_st", 0xf0000000, 0xfc000000, {.Fd, .Memory, .W, .I, .None}},
	{"psq_stu", 0xf4000000, 0xfc000000, {.Fd, .Memory, .W, .I, .None}},
	{"ps_div", 0x10000024, 0xfc00003f, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_div.", 0x10000025, 0xfc00003f, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_sub", 0x10000028, 0xfc00003f, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_sub.", 0x10000029, 0xfc00003f, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_add", 0x1000002a, 0xfc00003f, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_add.", 0x1000002b, 0xfc00003f, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_sel", 0x1000002e, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_sel.", 0x1000002f, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_res", 0x10000030, 0xfc00003f, {.Fd, .Fb, .None, .None, .None}},
	{"ps_res.", 0x10000031, 0xfc00003f, {.Fd, .Fb, .None, .None, .None}},
	{"ps_mul", 0x10000032, 0xfc00003f, {.Fd, .Fa, .Fc, .None, .None}},
	{"ps_mul.", 0x10000033, 0xfc00003f, {.Fd, .Fa, .Fc, .None, .None}},
	{"ps_rsqrte", 0x10000034, 0xfc00003f, {.Fd, .Fb, .None, .None, .None}},
	{"ps_rsqrte.", 0x10000035, 0xfc00003f, {.Fd, .Fb, .None, .None, .None}},
	{"ps_msub", 0x10000038, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_msub.", 0x10000039, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_madd", 0x1000003a, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_madd.", 0x1000003b, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_nmsub", 0x1000003c, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_nmsub.", 0x1000003d, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_nmadd", 0x1000003e, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_nmadd.", 0x1000003f, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_neg", 0x10000050, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_neg.", 0x10000051, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_mr", 0x10000090, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_mr.", 0x10000091, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_nabs", 0x10000110, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_nabs.", 0x10000111, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_abs", 0x10000210, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_abs.", 0x10000211, 0xfc0007ff, {.Fd, .Fb, .None, .None, .None}},
	{"ps_sum0", 0x10000014, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_sum0.", 0x10000015, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_sum1", 0x10000016, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_sum1.", 0x10000017, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_muls0", 0x10000018, 0xfc00003f, {.Fd, .Fa, .Fc, .None, .None}},
	{"ps_muls0.", 0x10000019, 0xfc00003f, {.Fd, .Fa, .Fc, .None, .None}},
	{"ps_muls1", 0x1000001a, 0xfc00003f, {.Fd, .Fa, .Fc, .None, .None}},
	{"ps_muls1.", 0x1000001b, 0xfc00003f, {.Fd, .Fa, .Fc, .None, .None}},
	{"ps_madds0", 0x1000001c, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_madds0.", 0x1000001d, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_madds1", 0x1000001e, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_madds1.", 0x1000001f, 0xfc00003f, {.Fd, .Fa, .Fc, .Fb, .None}},
	{"ps_cmpu0", 0x10000000, 0xfc0007ff, {.Crf_D, .Fa, .Fb, .None, .None}},
	{"ps_cmpo0", 0x10000040, 0xfc0007ff, {.Crf_D, .Fa, .Fb, .None, .None}},
	{"ps_cmpu1", 0x10000080, 0xfc0007ff, {.Crf_D, .Fa, .Fb, .None, .None}},
	{"ps_cmpo1", 0x100000c0, 0xfc0007ff, {.Crf_D, .Fa, .Fb, .None, .None}},
	{"ps_merge00", 0x10000420, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_merge00.", 0x10000421, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_merge01", 0x10000460, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_merge01.", 0x10000461, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_merge10", 0x100004a0, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_merge10.", 0x100004a1, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_merge11", 0x100004e0, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"ps_merge11.", 0x100004e1, 0xfc0007ff, {.Fd, .Fa, .Fb, .None, .None}},
	{"dcbz_l", 0x100007ec, 0xfc0007ff, {.Ra, .Rb, .None, .None, .None}},
}

@(private = "file")
decode_operand :: proc "contextless" (operand: Operand, data: u32) -> Ppc_Operand {
	register_a, register_b := data >> 16 & 0x1f, data >> 11 & 0x1f
	switch operand {
	case .None:
	case .Fa:
		return {kind = .Float, value = register_a}
	case .Fb:
		return {kind = .Float, value = register_b}
	case .Fc:
		return {kind = .Float, value = data >> 6 & 0x1f}
	case .Fd:
		return {kind = .Float, value = data >> 21 & 0x1f}
	case .Crf_D:
		return {kind = .Condition, value = data >> 23 & 7}
	case .W_Indexed:
		return {kind = .Immediate, value = data >> 10 & 1}
	case .I_Indexed:
		return {kind = .Immediate, value = data >> 7 & 7}
	case .W:
		return {kind = .Immediate, value = data >> 15 & 1}
	case .I:
		return {kind = .Immediate, value = data >> 12 & 7}
	case .Ra:
		return {kind = .Register, value = register_a}
	case .Rb:
		return {kind = .Register, value = register_b}
	case .Memory:
		return {kind = .Memory, value = u32(i32(data << 20) >> 20), base = register_a}
	}
	return {}
}

ppc_paired_single_decode :: proc "contextless" (data: u32) -> (name: cstring, operands: Ppc_Operands, ok: bool) {
	for &encoding in encodings {
		if data & encoding.mask != encoding.opcode {
			continue
		}
		for operand in encoding.operands {
			if operand == .None {
				break
			}
			ppc_set_operand(&operands, decode_operand(operand, data))
		}
		return encoding.name, operands, true
	}
	return
}
