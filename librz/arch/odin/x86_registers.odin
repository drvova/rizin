// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers of x86 in 16, 32 and 64 bit mode.
package rz_arch

import util "rz:util/odin"

// Real mode
@(private = "file")
PROFILE_16 :: `=PC	ip
=SP	sp
=BP	bp
=A0	ax
=A1	bx
=A2	cx
=A3	dx
=A4	si
=A5	di
=SN	ah
gpr	ip	.16	48	0
gpr	ax	.16	24	0
gpr	ah	.8	25	0
gpr	al	.8	24	0
gpr	bx	.16	0	0
gpr	bh	.8	1	0
gpr	bl	.8	0	0
gpr	cx	.16	4	0
gpr	ch	.8	5	0
gpr	cl	.8	4	0
gpr	dx	.16	8	0
gpr	dh	.8	9	0
gpr	dl	.8	8	0
gpr	sp	.16	60	0
gpr	bp	.16	20	0
gpr	si	.16	12	0
gpr	di	.16	16	0
seg	cs	.16	52	0
seg	ss	.16	54	0
seg	ds	.16	56	0
seg	es	.16	58	0
gpr	flags	.16	56	0
flg	cf	.1	.448	0
flg	pf	.1	.450	0
flg	af	.1	.452	0
flg	zf	.1	.454	0
flg	sf	.1	.455	0
flg	tf	.1	.456	0
flg	if	.1	.457	0
flg	df	.1	.458	0
flg	of	.1	.459	0
flg	nt	.1	.462	0
`

// Protected mode
@(private = "file")
PROFILE_32 :: `=PC	eip
=SP	esp
=BP	ebp
=A0	eax
=A1	ebx
=A2	ecx
=A3	edx
=A4	esi
=A5	edi
=SN	eax
gpr	oeax	.32	44	0
gpr	eax	.32	24	0
gpr	ax	.16	24	0
gpr	ah	.8	25	0
gpr	al	.8	24	0
gpr	ebx	.32	0	0
gpr	bx	.16	0	0
gpr	bh	.8	1	0
gpr	bl	.8	0	0
gpr	ecx	.32	4	0
gpr	cx	.16	4	0
gpr	ch	.8	5	0
gpr	cl	.8	4	0
gpr	edx	.32	8	0
gpr	dx	.16	8	0
gpr	dh	.8	9	0
gpr	dl	.8	8	0
gpr	esi	.32	12	0
gpr	si	.16	12	0
gpr	edi	.32	16	0
gpr	di	.16	16	0
gpr	esp	.32	60	0
gpr	sp	.16	60	0
gpr	ebp	.32	20	0
gpr	bp	.16	20	0
gpr	eip	.32	48	0
gpr	ip	.16	48	0
seg	xds	.32	28	0
seg	ds	.16	28	0
seg	xes	.32	32	0
seg	es	.16	32	0
seg	xfs	.32	36	0
seg	fs	.16	36	0
seg	xgs	.32	40	0
seg	gs	.16	40	0
seg	xss	.32	64	0
seg	ss	.16	64	0
seg	xcs	.32	52	0
seg	cs	.16	52	0
flg	eflags	.32	.448	0	c1p.a.zstido.n.rv
flg	flags	.16	.448	0
flg	cf	.1	.448	0
flg	pf	.1	.450	0
flg	af	.1	.452	0
flg	zf	.1	.454	0
flg	sf	.1	.455	0
flg	tf	.1	.456	0
flg	if	.1	.457	0
flg	df	.1	.458	0
flg	of	.1	.459	0
flg	nt	.1	.462	0
flg	rf	.1	.464	0
flg	vm	.1	.465	0
flg	ac	.1	.466	0
drx	dr0	.32	0	0
drx	dr1	.32	4	0
drx	dr2	.32	8	0
drx	dr3	.32	12	0
drx	dr4	.32	16	0
drx	dr5	.32	20	0
drx	dr6	.32	24	0
drx	dr7	.32	28	0
ctr	cr0	.32	0	0
ctr	cr1	.32	4	0
ctr	cr2	.32	8	0
ctr	cr3	.32	12	0
ctr	cr4	.32	16	0
ctr	cr5	.32	20	0
ctr	cr6	.32	24	0
ctr	cr7	.32	28	0
fpu    cwd .16 0   0
fpu    swd .16 2   0
fpu    ftw .16 4   0
fpu    fop .16 6   0
fpu    frip .64 8   0
fpu    frdp .64 16  0
fpu    mxcsr .32 24  0
fpu    mxcr_mask .32 28  0
fpu    st0 .80 32  0
fpu    st1 .80 48  0
fpu    st2 .80 64  0
fpu    st3 .80 80  0
fpu    st4 .80 96  0
fpu    st5 .80 112  0
fpu    st6 .80 128  0
fpu    st7 .80 144  0
xmm@fpu    xmm0  .128 160  4
fpu    xmm0l .64 160  0
fpu    xmm0h .64 168  0
xmm@fpu    xmm1  .128 176  4
fpu    xmm1l .64 176  0
fpu    xmm1h .64 184  0
xmm@fpu    xmm2  .128 192  4
fpu    xmm2l .64 192  0
fpu    xmm2h .64 200  0
xmm@fpu    xmm3  .128 208  4
fpu    xmm3l .64 208  0
fpu    xmm3h .64 216  0
xmm@fpu    xmm4  .128 224  4
fpu    xmm4l .64 224  0
fpu    xmm4h .64 232  0
xmm@fpu    xmm5  .128 240  4
fpu    xmm5l .64 240  0
fpu    xmm5h .64 248  0
xmm@fpu    xmm6  .128 256  4
fpu    xmm6l .64 256  0
fpu    xmm6h .64 264  0
xmm@fpu    xmm7  .128 272  4
fpu    xmm7l .64 272  0
fpu    xmm7h .64 280  0
`

// The arguments of the calling convention of Windows in 64 bit mode
@(private = "file")
ARGUMENTS_MS :: `# RAX     return value
# RCX     argument 1
# RDX     argument 2
# R8      argument 3
# R9      argument 4
# R10-R11 syscall/sysret
# R12-R15 GP preserved
# RSI     preserved source
# RDI     preserved destination
# RSP     stack pointer
=PC	rip
=SP	rsp
=BP	rbp
=A0	rcx
=A1	rdx
=A2	r8
=A3	r9
=SN	rax
`

// The arguments of the calling convention of System V in 64 bit mode
@(private = "file")
ARGUMENTS_SYSV :: `=PC	rip
=SP	rsp
=BP	rbp
=A0	rdi
=A1	rsi
=A2	rdx
=A3	rcx
=A4	r8
=A5	r9
=A6	r10
=A7	r11
=SN	rax
`

// 64 bit mode, without the arguments
@(private = "file")
PROFILE_64 :: `gpr	rax	.64	80	0
gpr	eax	.32	80	0
gpr	ax	.16	80	0
gpr	al	.8	80	0
gpr	ah	.8	81	0
gpr	rbx	.64	40	0
gpr	ebx	.32	40	0
gpr	bx	.16	40	0
gpr	bl	.8	40	0
gpr	bh	.8	41	0
gpr	rcx	.64	88	0
gpr	ecx	.32	88	0
gpr	cx	.16	88	0
gpr	cl	.8	88	0
gpr	ch	.8	89	0
gpr	rdx	.64	96	0
gpr	edx	.32	96	0
gpr	dx	.16	96	0
gpr	dl	.8	96	0
gpr	dh	.8	97	0
gpr	rsi	.64	104	0
gpr	esi	.32	104	0
gpr	si	.16	104	0
gpr	sil	.8	104	0
gpr	rdi	.64	112	0
gpr	edi	.32	112	0
gpr	di	.16	112	0
gpr	dil	.8	112	0
gpr	r8	.64	72	0
gpr	r8d	.32	72	0
gpr	r8w	.16	72	0
gpr	r8b	.8	72	0
gpr	r9	.64	64	0
gpr	r9d	.32	64	0
gpr	r9w	.16	64	0
gpr	r9b	.8	64	0
gpr	r10	.64	56	0
gpr	r10d	.32	56	0
gpr	r10w	.16	56	0
gpr	r10b	.8	56	0
gpr	r11	.64	48	0
gpr	r11d	.32	48	0
gpr	r11w	.16	48	0
gpr	r11b	.8	48	0
gpr	r12	.64	24	0
gpr	r12d	.32	24	0
gpr	r12w	.16	24	0
gpr	r12b	.8	24	0
gpr	r13	.64	16	0
gpr	r13d	.32	16	0
gpr	r13w	.16	16	0
gpr	r13b	.8	16	0
gpr	r14	.64	8	0
gpr	r14d	.32	8	0
gpr	r14w	.16	8	0
gpr	r14b	.8	8	0
gpr	r15	.64	0	0
gpr	r15d	.32	0	0
gpr	r15w	.16	0	0
gpr	r15b	.8	0	0
gpr	rip	.64	128	0
gpr	rbp	.64	32	0
gpr	ebp	.32	32	0
gpr	bp	.16	32	0
gpr	bpl	.8	32	0
seg	cs	.64	136	0
flg	rflags	.64	144	0	c1p.a.zstido.n.rv
flg	eflags	.32	144	0	c1p.a.zstido.n.rv
flg	cf	.1	144.0	0	carry
flg	pf	.1	144.2	0	parity
flg	af	.1	144.4	0	adjust
flg	zf	.1	144.6	0	zero
flg	sf	.1	144.7	0	sign
flg	tf	.1	.1160	0	trap
flg	if	.1	.1161	0	interrupt
flg	df	.1	.1162	0	direction
flg	of	.1	.1163	0	overflow
flg	nt	.1	.1166	0
flg	rf	.1	.1168	0
flg	vm	.1	.1169	0
flg	ac	.1	.1170	0
gpr	rsp	.64	152	0
gpr	esp	.32	152	0
gpr	sp	.16	152	0
gpr	spl	.8	152	0
seg	ss	.64	160	0
seg	fs_base	.64	168	0
seg	gs_base	.64	176	0
seg	ds	.64	184	0
seg	es	.64	192	0
seg	fs	.64	200	0
seg	gs	.64	208	0
drx	dr0	.64	0	0
drx	dr1	.64	8	0
drx	dr2	.64	16	0
drx	dr3	.64	24	0
drx	dr4	.64	32	0
drx	dr5	.64	40	0
drx	dr6	.64	48	0
drx	dr7	.64	56	0
ctr	cr0	.64	0	0
ctr	cr1	.64	8	0
ctr	cr2	.64	16	0
ctr	cr3	.64	24	0
ctr	cr4	.64	32	0
ctr	cr5	.64	40	0
ctr	cr6	.64	48	0
ctr	cr7	.64	56	0
fpu    cwd .16 0   0
fpu    swd .16 2   0
fpu    ftw .16 4   0
fpu    fop .16 6   0
fpu    frip .64 8   0
fpu    frdp .64 16  0
fpu    mxcsr .32 24  0
fpu    mxcr_mask .32 28  0
fpu    st0 .80 32  0
fpu    st1 .80 48  0
fpu    st2 .80 64  0
fpu    st3 .80 80  0
fpu    st4 .80 96  0
fpu    st5 .80 112  0
fpu    st6 .80 128  0
fpu    st7 .80 144  0
xmm@fpu    xmm0  .128 160  4
fpu    xmm0l .64 160  0
fpu    xmm0h .64 168  0
xmm@fpu    xmm1  .128 176  4
fpu    xmm1l .64 176  0
fpu    xmm1h .64 184  0
xmm@fpu    xmm2  .128 192  4
fpu    xmm2l .64 192  0
fpu    xmm2h .64 200  0
xmm@fpu    xmm3  .128 208  4
fpu    xmm3l .64 208  0
fpu    xmm3h .64 216  0
xmm@fpu    xmm4  .128 224  4
fpu    xmm4l .64 224  0
fpu    xmm4h .64 232  0
xmm@fpu    xmm5  .128 240  4
fpu    xmm5l .64 240  0
fpu    xmm5h .64 248  0
xmm@fpu    xmm6  .128 256  4
fpu    xmm6l .64 256  0
fpu    xmm6h .64 264  0
xmm@fpu    xmm7  .128 272  4
fpu    xmm7l .64 272  0
fpu    xmm7h .64 280  0
xmm@fpu    xmm8  .128 288  4
fpu    xmm8l .64 288  0
fpu    xmm8h .64 296  0
xmm@fpu    xmm9  .128 304  4
fpu    xmm9l .64 304  0
fpu    xmm9h .64 312  0
xmm@fpu    xmm10  .128 320  4
fpu    xmm10l .64 320  0
fpu    xmm10h .64 328  0
xmm@fpu    xmm11  .128 336  4
fpu    xmm11l .64 336  0
fpu    xmm11h .64 344  0
xmm@fpu    xmm12  .128 352  4
fpu    xmm12l .64 352  0
fpu    xmm12h .64 360  0
xmm@fpu    xmm13  .128 368  4
fpu    xmm13l .64 368  0
fpu    xmm13h .64 376  0
xmm@fpu    xmm14  .128 384  4
fpu    xmm14l .64 384  0
fpu    xmm14h .64 392  0
xmm@fpu    xmm15  .128 400  4
fpu    xmm15l .64 400  0
fpu    xmm15h .64 408  0
fpu    x64   .64 416  0
`

@(private = "file")
is_windows_convention :: proc "contextless" (analysis: ^Analysis) -> bool {
	convention := rz_analysis_cc_default(analysis)
	return convention != nil && convention == "ms"
}

x86_get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	switch analysis.bits {
	case 16:
		return util.rz_str_dup(PROFILE_16)
	case 32:
		return util.rz_str_dup(PROFILE_32)
	case 64:
		return util.rz_str_dup(
			ARGUMENTS_MS + PROFILE_64 if is_windows_convention(analysis) else ARGUMENTS_SYSV + PROFILE_64,
		)
	}
	return nil
}
