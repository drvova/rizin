// SPDX-FileCopyrightText: 2015 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2020 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers of a thread as they are in the CONTEXT structure of Windows,
// see Context_I386 and the other types in windows_abi.odin.
package rz_debug

WINDOWS_PROFILE_X86: cstring : `=PC	eip
=SP	esp
=BP	ebp
=A0	eax
=A1	ebx
=A2	ecx
=A3	edi
drx@gpr	dr0	.32	4	0
drx@gpr	dr1	.32	8	0
drx@gpr	dr2	.32	12	0
drx@gpr	dr3	.32	16	0
drx@gpr	dr6	.32	20	0
drx@gpr	dr7	.32	24	0
fpu@gpr	ctw	.32     28	0
fpu@gpr	stw	.32     32	0
fpu@gpr	tag	.32     36	0
fpu@gpr	ero	.32     40	0
fpu@gpr	ers	.32     44	0
fpu@gpr	dao	.32     48	0
fpu@gpr	das	.32     52	0
fpu@gpr	st0	.80	56	0
fpu@gpr	st1	.80	66	0
fpu@gpr	st2	.80	76	0
fpu@gpr	st3	.80	86	0
fpu@gpr	st4	.80	96	0
fpu@gpr	st5	.80	106	0
fpu@gpr	st6	.80	116	0
fpu@gpr	st7	.80	126	0
fpu@gpr	spare   .32     136	0
mmx@gpr	mm0	.64	56	0
mmx@gpr	mm1	.64	66	0
mmx@gpr	mm2	.64	76	0
mmx@gpr	mm3	.64	86	0
mmx@gpr	mm4	.64	96	0
mmx@gpr	mm5	.64	106	0
mmx@gpr	mm6	.64	116	0
mmx@gpr	mm7	.64	126	0
gpr@gpr	edi	.32	156	0
gpr@gpr	esi	.32	160	0
gpr@gpr	ebx	.32	164	0
gpr@gpr	edx	.32	168	0
gpr@gpr	ecx	.32	172	0
gpr@gpr	eax	.32	176	0
gpr@gpr	ebp	.32	180	0
gpr@gpr	eip	.32	184	0
gpr@gpr	eflags	.32	192	0	c1p.a.zstido.n.rv
gpr@gpr	esp	.32	196	0
seg@gpr	gs	.32	140	0
seg@gpr	fs	.32	144	0
seg@gpr	es	.32	148	0
seg@gpr	ds	.32	152	0
seg@gpr	cs	.32	188	0
seg@gpr	ss	.32	200	0
gpr@gpr	cf	.1	.1536	0	carry
gpr@gpr	pf	.1	.1538	0	parity
gpr@gpr	af	.1	.1540	0	adjust
gpr@gpr	zf	.1	.1542	0	zero
gpr@gpr	sf	.1	.1543	0	sign
gpr@gpr	tf	.1	.1544	0	trap
gpr@gpr	if	.1	.1545	0	interrupt
gpr@gpr	df	.1	.1546	0	direction
gpr@gpr	of	.1	.1547	0	overflow
xmm@gpr	xmm0	.128	364	0
xmm@gpr	xmm1	.128	380	0
xmm@gpr	xmm2	.128	396	0
xmm@gpr	xmm3	.128	412	0
xmm@gpr	xmm4	.128	428	0
xmm@gpr	xmm5	.128	444	0
xmm@gpr	xmm6	.128	460	0
xmm@gpr	xmm7	.128	476	0
`

WINDOWS_PROFILE_X64: cstring : (
	"=PC\trip\n" +
	"=SP\trsp\n" +
	"=BP\trbp\n" +
	"=R0\trax\n" +
	"=A0\trcx\n" +
	"=A1\trdx\n" +
	"=A2\tr8\n" +
	"=A3\tr9\n" +
	"gpr\tmxcsr\t4\t0x034\t0\t\n" +
	"seg\tcs\t2\t0x038\t0\t\n" +
	"seg\tds\t2\t0x03A\t0\t\n" +
	"seg\tes\t2\t0x03C\t0\t\n" +
	"seg\tfs\t2\t0x03E\t0\t\n" +
	"seg\tgs\t2\t0x040\t0\t\n" +
	"seg\tss\t2\t0x042\t0\t\n" +
	"flg\trflags\t8\t0x044\t0\tc1p.a.zstido.n.rv\n" +
	"flg\teflags\t4\t0x044\t0\tc1p.a.zstido.n.rv\n" +
	"drx\tdr0\t8\t0x048\t0\t\n" +
	"drx\tdr1\t8\t0x050\t0\t\n" +
	"drx\tdr2\t8\t0x058\t0\t\n" +
	"drx\tdr3\t8\t0x060\t0\t\n" +
	"drx\tdr6\t8\t0x068\t0\t\n" +
	"drx\tdr7\t8\t0x070\t0\t\n" +
	"gpr\trax\t8\t0x078\t0\t\n" +
	"gpr\teax\t4\t0x078\t0\t\n" +
	"gpr\tax\t2\t0x078\t0\t\n" +
	"gpr\tal\t1\t0x078\t0\t\n" +
	"gpr\trcx\t8\t0x080\t0\t\n" +
	"gpr\tecx\t4\t0x080\t0\t\n" +
	"gpr\tcx\t2\t0x080\t0\t\n" +
	"gpr\tcl\t1\t0x080\t0\t\n" +
	"gpr\trdx\t8\t0x088\t0\t\n" +
	"gpr\tedx\t4\t0x088\t0\t\n" +
	"gpr\tdx\t2\t0x088\t0\t\n" +
	"gpr\tdl\t1\t0x088\t0\t\n" +
	"gpr\trbx\t8\t0x090\t0\t\n" +
	"gpr\tebx\t4\t0x090\t0\t\n" +
	"gpr\tbx\t2\t0x090\t0\t\n" +
	"gpr\tbl\t1\t0x090\t0\t\n" +
	"gpr\trsp\t8\t0x098\t0\t\n" +
	"gpr\tesp\t4\t0x098\t0\t\n" +
	"gpr\tsp\t2\t0x098\t0\t\n" +
	"gpr\tspl\t1\t0x098\t0\t\n" +
	"gpr\trbp\t8\t0x0A0\t0\t\n" +
	"gpr\tebp\t4\t0x0A0\t0\t\n" +
	"gpr\tbp\t2\t0x0A0\t0\t\n" +
	"gpr\tbpl\t1\t0x0A0\t0\t\n" +
	"gpr\trsi\t8\t0x0A8\t0\t\n" +
	"gpr\tesi\t4\t0x0A8\t0\t\n" +
	"gpr\tsi\t2\t0x0A8\t0\t\n" +
	"gpr\tsil\t1\t0x0A8\t0\t\n" +
	"gpr\trdi\t8\t0x0B0\t0\t\n" +
	"gpr\tedi\t4\t0x0B0\t0\t\n" +
	"gpr\tdi\t2\t0x0B0\t0\t\n" +
	"gpr\tdil\t1\t0x0B0\t0\t\n" +
	"gpr\tr8\t8\t0x0B8\t0\t\n" +
	"gpr\tr8d\t4\t0x0B8\t0\t\n" +
	"gpr\tr8w\t2\t0x0B8\t0\t\n" +
	"gpr\tr8b\t1\t0x0B8\t0\t\n" +
	"gpr\tr9\t8\t0x0C0\t0\t\n" +
	"gpr\tr9d\t4\t0x0C0\t0\t\n" +
	"gpr\tr9w\t2\t0x0C0\t0\t\n" +
	"gpr\tr9b\t1\t0x0C0\t0\t\n" +
	"gpr\tr10\t8\t0x0C8\t0\t\n" +
	"gpr\tr10d\t4\t0x0C8\t0\t\n" +
	"gpr\tr10w\t2\t0x0C8\t0\t\n" +
	"gpr\tr10b\t1\t0x0C8\t0\t\n" +
	"gpr\tr11\t8\t0x0D0\t0\t\n" +
	"gpr\tr11d\t4\t0x0D0\t0\t\n" +
	"gpr\tr11w\t2\t0x0D0\t0\t\n" +
	"gpr\tr11b\t1\t0x0D0\t0\t\n" +
	"gpr\tr12\t8\t0x0D8\t0\t\n" +
	"gpr\tr12d\t4\t0x0D8\t0\t\n" +
	"gpr\tr12w\t2\t0x0D8\t0\t\n" +
	"gpr\tr12b\t1\t0x0D8\t0\t\n" +
	"gpr\tr13\t8\t0x0E0\t0\t\n" +
	"gpr\tr13d\t4\t0x0E0\t0\t\n" +
	"gpr\tr13w\t2\t0x0E0\t0\t\n" +
	"gpr\tr13b\t1\t0x0E0\t0\t\n" +
	"gpr\tr14\t8\t0x0E8\t0\t\n" +
	"gpr\tr14d\t4\t0x0E8\t0\t\n" +
	"gpr\tr14w\t2\t0x0E8\t0\t\n" +
	"gpr\tr14b\t1\t0x0E8\t0\t\n" +
	"gpr\tr15\t8\t0x0F0\t0\t\n" +
	"gpr\tr15d\t4\t0x0F0\t0\t\n" +
	"gpr\tr15w\t2\t0x0F0\t0\t\n" +
	"gpr\tr15b\t1\t0x0F0\t0\t\n" +
	"gpr\trip\t8\t0x0F8\t0\t\n" +
	"gpr\tcf\t.1\t.544\t0\tcarry\n" +
	"gpr\tpf\t.1\t.546\t0\tparity\n" +
	"gpr\taf\t.1\t.548\t0\tadjust\n" +
	"gpr\tzf\t.1\t.550\t0\tzero\n" +
	"gpr\tsf\t.1\t.551\t0\tsign\n" +
	"gpr\ttf\t.1\t.552\t0\ttrap\n" +
	"gpr\tif\t.1\t.553\t0\tinterrupt\n" +
	"gpr\tdf\t.1\t.554\t0\tdirection\n" +
	"gpr\tof\t.1\t.555\t0\toverflow\n"
)

WINDOWS_PROFILE_ARM: cstring : `=PC     pc
=SP     sp
=BP     fp
=LR     lr
=A0     r0
=A1     r1
=A2     r2
=A3     r3
=ZF     zf
=SF     nf
=OF     vf
=CF     cf
gpr     r0      .32     4      0
gpr     r1      .32     8      0
gpr     r2      .32     12     0
gpr     r3      .32     16     0
gpr     r4      .32     20     0
gpr     r5      .32     24     0
gpr     r6      .32     28     0
gpr     r7      .32     32     0
gpr     r8      .32     36     0
gpr     r9      .32     40     0
gpr     r10     .32     44     0
gpr     r11     .32     48     0
gpr     ip      .32     52     0
gpr     sp      .32     56     0
gpr     lr      .32     60     0
gpr     pc      .32     64     0
flg     cpsr    .32     68     0   _____tfiae_____________j__qvczn
flg     vf      .1      68.28  0       overflow
flg     cf      .1      68.29  0       carry
flg     zf      .1      68.30  0       zero
flg     nf      .1      68.31  0       sign
flg     fpscr   .32     72     0
flg     fvf     .1      72.28  0       overflow
flg     fcf     .1      72.29  0       carry
flg     fzf     .1      72.30  0       zero
flg     fnf     .1      72.31  0       sign
fpu     q0      .128    80     0
fpu     q1      .128    96     0
fpu     q2      .128    112    0
fpu     q3      .128    128    0
fpu     q4      .128    144    0
fpu     q5      .128    160    0
fpu     q6      .128    176    0
fpu     q7      .128    192    0
fpu     q8      .128    208    0
fpu     q9      .128    224    0
fpu     q10     .128    240    0
fpu     q11     .128    256    0
fpu     q12     .128    272    0
fpu     q13     .128    288    0
fpu     q14     .128    304    0
fpu     q15     .128    320    0
drx     bcr0    .32     336    0
drx     bcr1    .32     340    0
drx     bcr2    .32     344    0
drx     bcr3    .32     348    0
drx     bcr4    .32     352    0
drx     bcr5    .32     356    0
drx     bcr6    .32     360    0
drx     bcr7    .32     364    0
drx     bvr0    .32     368    0
drx     bvr1    .32     372    0
drx     bvr2    .32     376    0
drx     bvr3    .32     380    0
drx     bvr4    .32     384    0
drx     bvr5    .32     388    0
drx     bvr6    .32     392    0
drx     bvr7    .32     396    0
drx     wcr0    .32     400    0
drx     wvr0    .32     404    0
`

WINDOWS_PROFILE_ARM64: cstring : `=PC     pc
=SP     sp
=BP     fp
=LR     lr
=A0     x0
=A1     x1
=A2     x2
=A3     x3
=ZF     zf
=SF     nf
=OF     vf
=CF     cf
=SN     x16
flg     cpsr    .32     4       0   _____tfiae_____________j__qvczn
flg     vf      .1      4.28    0       overflow
flg     cf      .1      4.29    0       carry
flg     zf      .1      4.30    0       zero
flg     nf      .1      4.31    0       sign
gpr     x0      .64     8       0
gpr     x1      .64     16      0
gpr     x2      .64     24      0
gpr     x3      .64     32      0
gpr     x4      .64     40      0
gpr     x5      .64     48      0
gpr     x6      .64     56      0
gpr     x7      .64     64      0
gpr     x8      .64     72      0
gpr     x9      .64     80      0
gpr     x10     .64     88      0
gpr     x11     .64     96      0
gpr     x12     .64     104     0
gpr     x13     .64     112     0
gpr     x14     .64     120     0
gpr     x15     .64     128     0
gpr     x16     .64     136     0
gpr     x17     .64     144     0
gpr     x18     .64     152     0
gpr     x19     .64     160     0
gpr     x20     .64     168     0
gpr     x21     .64     176     0
gpr     x22     .64     184     0
gpr     x23     .64     192     0
gpr     x24     .64     200     0
gpr     x25     .64     208     0
gpr     x26     .64     216     0
gpr     x27     .64     224     0
gpr     x28     .64     232     0
gpr     w0      .32     8       0
gpr     w1      .32     16      0
gpr     w2      .32     24      0
gpr     w3      .32     32      0
gpr     w4      .32     40      0
gpr     w5      .32     48      0
gpr     w6      .32     56      0
gpr     w7      .32     64      0
gpr     w8      .32     72      0
gpr     w9      .32     80      0
gpr     w10     .32     88      0
gpr     w11     .32     96      0
gpr     w12     .32     104     0
gpr     w13     .32     112     0
gpr     w14     .32     120     0
gpr     w15     .32     128     0
gpr     w16     .32     136     0
gpr     w17     .32     144     0
gpr     w18     .32     152     0
gpr     w19     .32     160     0
gpr     w20     .32     168     0
gpr     w21     .32     176     0
gpr     w22     .32     184     0
gpr     w23     .32     192     0
gpr     w24     .32     200     0
gpr     w25     .32     208     0
gpr     w26     .32     216     0
gpr     w27     .32     224     0
gpr     w28     .32     232     0
gpr     fp      .64     240     0
gpr     lr      .64     248     0
gpr     sp      .64     256     0
gpr     pc      .64     264     0
fpu     v0      .128    272     0
fpu     v1      .128    288     0
fpu     v2      .128    304     0
fpu     v3      .128    320     0
fpu     v4      .128    336     0
fpu     v5      .128    352     0
fpu     v6      .128    368     0
fpu     v7      .128    384     0
fpu     v8      .128    400     0
fpu     v9      .128    416     0
fpu     v10     .128    432     0
fpu     v11     .128    448     0
fpu     v12     .128    464     0
fpu     v13     .128    480     0
fpu     v14     .128    496     0
fpu     v15     .128    512     0
fpu     v16     .128    528     0
fpu     v17     .128    544     0
fpu     v18     .128    560     0
fpu     v19     .128    576     0
fpu     v20     .128    592     0
fpu     v21     .128    608     0
fpu     v22     .128    624     0
fpu     v23     .128    640     0
fpu     v24     .128    656     0
fpu     v25     .128    672     0
fpu     v26     .128    688     0
fpu     v27     .128    704     0
fpu     v28     .128    720     0
fpu     v29     .128    736     0
fpu     v30     .128    752     0
fpu     v31     .128    768     0
flg     fpcr    .32     784     0
flg     fpsr    .32     788     0
flg     fvf     .1      788.28  0       overflow
flg     fcf     .1      788.29  0       carry
flg     fzf     .1      788.30  0       zero
flg     fnf     .1      788.31  0       sign
drx     bcr0    .32     792     0
drx     bcr1    .32     796     0
drx     bcr2    .32     800     0
drx     bcr3    .32     804     0
drx     bcr4    .32     808     0
drx     bcr5    .32     812     0
drx     bcr6    .32     816     0
drx     bcr7    .32     820     0
drx     bvr0    .64     824     0
drx     bvr1    .64     832     0
drx     bvr2    .64     840     0
drx     bvr3    .64     848     0
drx     bvr4    .64     856     0
drx     bvr5    .64     864     0
drx     bvr6    .64     872     0
drx     bvr7    .64     880     0
drx     wcr0    .32     888     0
drx     wcr1    .32     892     0
drx     wvr0    .64     896     0
drx     wvr1    .64     904     0
`
