// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The register profiles of ARM and AArch64
package rz_arch

// The %s is the register with the number of the system call.
ARM64_REGISTER_PROFILE ::
	`=PC	pc
=SP	sp
=BP	x29
=A0	x0
=A1	x1
=A2	x2
=A3	x3
=ZF	zf
=SF	nf
=OF	vf
=CF	cf
=SN	%s
` +
	// 64bit
	`gpr	x0	.64	0	0
gpr	x1	.64	8	0
gpr	x2	.64	16	0
gpr	x3	.64	24	0
gpr	x4	.64	32	0
gpr	x5	.64	40	0
gpr	x6	.64	48	0
gpr	x7	.64	56	0
gpr	x8	.64	64	0
gpr	x9	.64	72	0
gpr	x10	.64	80	0
gpr	x11	.64	88	0
gpr	x12	.64	96	0
gpr	x13	.64	104	0
gpr	x14	.64	112	0
gpr	x15	.64	120	0
gpr	x16	.64	128	0
gpr	x17	.64	136	0
gpr	x18	.64	144	0
gpr	x19	.64	152	0
gpr	x20	.64	160	0
gpr	x21	.64	168	0
gpr	x22	.64	176	0
gpr	x23	.64	184	0
gpr	x24	.64	192	0
gpr	x25	.64	200	0
gpr	x26	.64	208	0
gpr	x27	.64	216	0
gpr	x28	.64	224	0
gpr	x29	.64	232	0
gpr	x30	.64	240	0
gpr	tmp	.64	288	0
` +
	// 32bit sub-registers
	`gpr	w0	.32	0	0
gpr	w1	.32	8	0
gpr	w2	.32	16	0
gpr	w3	.32	24	0
gpr	w4	.32	32	0
gpr	w5	.32	40	0
gpr	w6	.32	48	0
gpr	w7	.32	56	0
gpr	w8	.32	64	0
gpr	w9	.32	72	0
gpr	w10	.32	80	0
gpr	w11	.32	88	0
gpr	w12	.32	96	0
gpr	w13	.32	104	0
gpr	w14	.32	112	0
gpr	w15	.32	120	0
gpr	w16	.32	128	0
gpr	w17	.32	136	0
gpr	w18	.32	144	0
gpr	w19	.32	152	0
gpr	w20	.32	160	0
gpr	w21	.32	168	0
gpr	w22	.32	176	0
gpr	w23	.32	184	0
gpr	w24	.32	192	0
gpr	w25	.32	200	0
gpr	w26	.32	208	0
gpr	w27	.32	216	0
gpr	w28	.32	224	0
gpr	w29	.32	232	0
gpr	w30	.32	240	0
gpr	wsp	.32	248	0
gpr	wzr	.32	?	0
` +
	// Aliases
	`gpr	fp	.64	232	0
gpr	lr	.64	240	0
gpr	sp	.64	248	0
gpr	pc	.64	256	0
gpr	zr	.64	?	0
gpr	xzr	.64	?	0
` +
	// Flags
	`flg	pstate	.64	280	0   _____tfiae_____________j__qvczn
flg	vf	.1	280.28	0	overflow
flg	cf	.1	280.29	0	carry
flg	zf	.1	280.30	0	zero
flg	nf	.1	280.31	0	sign
` +
	// 64bit double
	`fpu	d0	.64	0	0
fpu	d1	.64	8	0
fpu	d2	.64	16	0
fpu	d3	.64	24	0
fpu	d4	.64	32	0
fpu	d5	.64	40	0
fpu	d6	.64	48	0
fpu	d7	.64	56	0
fpu	d8	.64	64	0
fpu	d9	.64	72	0
fpu	d10	.64	80	0
fpu	d11	.64	88	0
fpu	d12	.64	96	0
fpu	d13	.64	104	0
fpu	d14	.64	112	0
fpu	d15	.64	120	0
fpu	d16	.64	128	0
fpu	d17	.64	136	0
fpu	d18	.64	144	0
fpu	d19	.64	152	0
fpu	d20	.64	160	0
fpu	d21	.64	168	0
fpu	d22	.64	176	0
fpu	d23	.64	184	0
fpu	d24	.64	192	0
fpu	d25	.64	200	0
fpu	d26	.64	208	0
fpu	d27	.64	216	0
fpu	d28	.64	224	0
fpu	d29	.64	232	0
fpu	d30	.64	240	0
fpu	d31	.64	248	0
fpu	dsp	.64	248	0
` +
	// 32bit float sub-registers
	`fpu	s0	.32	0	0
fpu	s1	.32	8	0
fpu	s2	.32	16	0
fpu	s3	.32	24	0
fpu	s4	.32	32	0
fpu	s5	.32	40	0
fpu	s6	.32	48	0
fpu	s7	.32	56	0
fpu	s8	.32	64	0
fpu	s9	.32	72	0
fpu	s10	.32	80	0
fpu	s11	.32	88	0
fpu	s12	.32	96	0
fpu	s13	.32	104	0
fpu	s14	.32	112	0
fpu	s15	.32	120	0
fpu	s16	.32	128	0
fpu	s17	.32	136	0
fpu	s18	.32	144	0
fpu	s19	.32	152	0
fpu	s20	.32	160	0
fpu	s21	.32	168	0
fpu	s22	.32	176	0
fpu	s23	.32	184	0
fpu	s24	.32	192	0
fpu	s25	.32	200	0
fpu	s26	.32	208	0
fpu	s27	.32	216	0
fpu	s28	.32	224	0
fpu	s29	.32	232	0
fpu	s30	.32	240	0
fpu	s31	.32	248	0
` +
	// 16bit sub-registers
	`fpu	h0	.16	0	0
fpu	h1	.16	8	0
fpu	h2	.16	16	0
fpu	h3	.16	24	0
fpu	h4	.16	32	0
fpu	h5	.16	40	0
fpu	h6	.16	48	0
fpu	h7	.16	56	0
fpu	h8	.16	64	0
fpu	h9	.16	72	0
fpu	h10	.16	80	0
fpu	h11	.16	88	0
fpu	h12	.16	96	0
fpu	h13	.16	104	0
fpu	h14	.16	112	0
fpu	h15	.16	120	0
fpu	h16	.16	128	0
fpu	h17	.16	136	0
fpu	h18	.16	144	0
fpu	h19	.16	152	0
fpu	h20	.16	160	0
fpu	h21	.16	168	0
fpu	h22	.16	176	0
fpu	h23	.16	184	0
fpu	h24	.16	192	0
fpu	h25	.16	200	0
fpu	h26	.16	208	0
fpu	h27	.16	216	0
fpu	h28	.16	224	0
fpu	h29	.16	232	0
fpu	h30	.16	240	0
fpu	h31	.16	248	0
` +
	// 8bit sub-registers
	`fpu	b0	.8	0	0
fpu	b1	.8	8	0
fpu	b2	.8	16	0
fpu	b3	.8	24	0
fpu	b4	.8	32	0
fpu	b5	.8	40	0
fpu	b6	.8	48	0
fpu	b7	.8	56	0
fpu	b8	.8	64	0
fpu	b9	.8	72	0
fpu	b10	.8	80	0
fpu	b11	.8	88	0
fpu	b12	.8	96	0
fpu	b13	.8	104	0
fpu	b14	.8	112	0
fpu	b15	.8	120	0
fpu	b16	.8	128	0
fpu	b17	.8	136	0
fpu	b18	.8	144	0
fpu	b19	.8	152	0
fpu	b20	.8	160	0
fpu	b21	.8	168	0
fpu	b22	.8	176	0
fpu	b23	.8	184	0
fpu	b24	.8	192	0
fpu	b25	.8	200	0
fpu	b26	.8	208	0
fpu	b27	.8	216	0
fpu	b28	.8	224	0
fpu	b29	.8	232	0
fpu	b30	.8	240	0
fpu	b31	.8	248	0
fpu	bsp	.8	248	0
`

// The registers for ARM and Thumb. The bits of the CPSR that have no name are the
// mode, the disable bits of the interrupts and the reserved ones. A register of the
// system comes from one of the two profiles below.
ARM_REGISTER_PROFILE ::
	`=PC	r15
=LR	r14
=SP	sp
=BP	fp
=A0	r0
=A1	r1
=A2	r2
=A3	r3
=ZF	zf
=SF	nf
=OF	vf
=CF	cf
=SN	r7
gpr	sb	.32	36	0
gpr	sl	.32	40	0
gpr	fp	.32	44	0
gpr	ip	.32	48	0
gpr	sp	.32	52	0
gpr	lr	.32	56	0
gpr	pc	.32	60	0
gpr	r0	.32	0	0
gpr	r1	.32	4	0
gpr	r2	.32	8	0
gpr	r3	.32	12	0
gpr	r4	.32	16	0
gpr	r5	.32	20	0
gpr	r6	.32	24	0
gpr	r7	.32	28	0
gpr	r8	.32	32	0
gpr	r9	.32	36	0
gpr	r10	.32	40	0
gpr	r11	.32	44	0
gpr	r12	.32	48	0
gpr	r13	.32	52	0
gpr	r14	.32	56	0
gpr	r15	.32	60	0
flg	cpsr	.32	64	0
flg	tf	.1	.517	0	thumb
flg	ef	.1	.521	0	endian
flg	itc	.4	.522	0	if_then_count
flg	gef	.4	.528	0	great_or_equal
flg	jf	.1	.536	0	java
flg	qf	.1	.539	0	sticky_overflow
flg	vf	.1	.540	0	overflow
flg	cf	.1	.541	0	carry
flg	zf	.1	.542	0	zero
flg	nf	.1	.543	0	negative
` +
	// 32bit float sub-registers
	`fpu	s0	.32	68	0
fpu	s1	.32	72	0
fpu	s2	.32	76	0
fpu	s3	.32	80	0
fpu	s4	.32	84	0
fpu	s5	.32	88	0
fpu	s6	.32	92	0
fpu	s7	.32	96	0
fpu	s8	.32	100	0
fpu	s9	.32	104	0
fpu	s10	.32	108	0
fpu	s11	.32	112	0
fpu	s12	.32	116	0
fpu	s13	.32	120	0
fpu	s14	.32	124	0
fpu	s15	.32	128	0
fpu	s16	.32	132	0
fpu	s17	.32	136	0
fpu	s18	.32	140	0
fpu	s19	.32	144	0
fpu	s20	.32	148	0
fpu	s21	.32	152	0
fpu	s22	.32	156	0
fpu	s23	.32	160	0
fpu	s24	.32	164	0
fpu	s25	.32	168	0
fpu	s26	.32	172	0
fpu	s27	.32	176	0
fpu	s28	.32	180	0
fpu	s29	.32	184	0
fpu	s30	.32	188	0
fpu	s31	.32	192	0
` +
	// 64bit double
	`fpu	d0	.64	68	0
fpu	d1	.64	76	0
fpu	d2	.64	84	0
fpu	d3	.64	92	0
fpu	d4	.64	100	0
fpu	d5	.64	108	0
fpu	d6	.64	116	0
fpu	d7	.64	124	0
fpu	d8	.64	132	0
fpu	d9	.64	140	0
fpu	d10	.64	148	0
fpu	d11	.64	156	0
fpu	d12	.64	164	0
fpu	d13	.64	172	0
fpu	d14	.64	180	0
fpu	d15	.64	188	0
fpu	d16	.64	196	0
fpu	d17	.64	204	0
fpu	d18	.64	212	0
fpu	d19	.64	220	0
fpu	d20	.64	228	0
fpu	d21	.64	236	0
fpu	d22	.64	244	0
fpu	d23	.64	252	0
fpu	d24	.64	260	0
fpu	d25	.64	268	0
fpu	d26	.64	276	0
fpu	d27	.64	284	0
fpu	d28	.64	292	0
fpu	d29	.64	300	0
fpu	d30	.64	308	0
fpu	d31	.64	316	0
` +
	// 128bit double
	`fpu	q0	.128	68	0
fpu	q1	.128	84	0
fpu	q2	.128	100	0
fpu	q3	.128	116	0
fpu	q4	.128	132	0
fpu	q5	.128	148	0
fpu	q6	.128	164	0
fpu	q7	.128	180	0
fpu	q8	.128	196	0
fpu	q9	.128	212	0
fpu	q10	.128	228	0
fpu	q11	.128	244	0
fpu	q12	.128	260	0
fpu	q13	.128	276	0
fpu	q14	.128	292	0
fpu	q15	.128	308	0
flg    fpscr .32   324 0
`

// The special registers of the M-profile. ipsr holds the exception number, 0 in
// Thread mode. sp is the stack pointer in use, msp and psp hold the main and process
// ones while they are not. None shares a byte with another: in big endian, a field
// that starts at a byte is written as whole bytes.
ARM_REGISTER_PROFILE_MCLASS :: `sys	msp	.32	0	0
sys	psp	.32	4	0
sys	msplim	.32	8	0
sys	psplim	.32	12	0
sys	ipsr	.32	16	0
sys	primask	.1	.160	0
sys	basepri	.8	21	0
sys	faultmask	.1	.176	0
sys	control	.8	23	0
`

// The SPSR of the A- and R-profile. There are no processor modes, so it is the one of
// the current mode, without the banked ones.
ARM_REGISTER_PROFILE_SPSR :: "sys	spsr	.32	0	0\n"
