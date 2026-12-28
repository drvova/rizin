// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

// The register profiles of the PIC families.
package rz_arch

// Used by the baseline as well.
PIC_MIDRANGE_REGISTER_PROFILE :: `=PC	pc
=SP	stkptr
gpr	indf0	.8	0	0
gpr	indf1	.8	1	0
gpr	pcl	.8	2	0
gpr	status	.8	3	0
flg	c	.1	3.0	0
flg	dc	.1	3.1	0
flg	z	.1	3.2	0
flg	pd	.1	3.3	0
flg	to	.1	3.4	0
gpr	fsr0l	.8	4	0
gpr	fsr0h	.8	5	0
gpr	fsr1l	.8	6	0
gpr	fsr1h	.8	7	0
gpr	bsr	.8	8	0
gpr	wreg	.8	9	0
gpr	pclath	.8	10	0
gpr	intcon	.8	11	0
gpr	pc	.16	12	0
gpr	stkptr	.8	14	0
gpr	_sram	.32 15	0
gpr	_stack	.32 19	0
gpr tosl .8 24 0
gpr tosh .8 25 0
gpr tris .8 26 0
gpr _bank .8 27 0
gpr _callers .240 28 0
`

PIC_HIGHEND_REGISTER_PROFILE :: `#pc lives in nowhere actually
=PC	pc
=SP	tos
=A0	porta
=A1	portb
gpr	pc	.32	0	0
gpr	pcl	.8	0	0
gpr	pclath	.8	1	0
gpr	pclatu	.8	2	0
#bsr max is 0b111
gpr	bsr	.8	4	0
#tos doesn't exist
#general rule of thumb any register of size >8 bits has no existence
gpr	tos	.32	5	0
gpr	tosl	.8	5	0
gpr	tosh	.8	6	0
gpr	tosu	.8	7	0
gpr	indf0	.16	9	0
gpr	fsr0	.12	9	0
gpr	fsr0l	.8	9	0
gpr	fsr0h	.8	10	0
gpr	indf1	.16	11	0
gpr	fsr1	.12	11	0
gpr	fsr1l	.8	11	0
gpr	fsr1h	.8	12	0
gpr	indf2	.16	13	0
gpr	fsr2	.12	13	0
gpr	fsr2l	.8	13	0
gpr	fsr2h	.8	14	0
gpr	tblptr	.22	15	0
gpr	tblptrl	.8	15	0
gpr	tblptrh	.8	16	0
gpr	tblptru	.8	17	0
gpr	rcon	.8	18	0
gpr	memcon	.8	19	0
gpr	intcon	.8	20	0
gpr	intcon2	.8	21	0
gpr	intcon3	.8	22	0
gpr	pie1	.8	23	0
gpr	porta	.7	29	0
gpr	trisa	.8	30	0
gpr	portb	.8	33	0
gpr	trisb	.8	34	0
gpr	latb	.8	35	0
gpr	portc	.8	36	0
gpr	trisc	.8	37	0
gpr	latc	.8	38	0
gpr	portd	.8	39	0
gpr	trisd	.8	40	0
gpr	latd	.8	41	0
gpr	pspcon	.8	42	0
gpr	porte	.8	43	0
gpr	trise	.8	44	0
gpr	late	.8	45	0
gpr	t0con	.8	46	0
gpr	t1con	.8	47	0
gpr	t2con	.8	48	0
gpr	tmr1h	.8	50	0
gpr	tmr0h	.8	51	0
gpr	tmr1l	.8	52	0
gpr	tmr2	.8	53	0
gpr	pr2	.8	54	0
gpr	ccpr1h	.8	55	0
gpr	postinc2 .8	56	0
gpr	ccpr1l	.8	57	0
gpr	postdec2 .8	58	0
gpr	ccp1con	.8	59	0
gpr	preinc2	.8	60	0
gpr	ccpr2h	.8	61	0
gpr	plusw2	.8	62	0
gpr	ccpr2l	.8	63	0
gpr	ccp2con	.8	64	0
gpr	status	.8	65	0
flg	c	.1	.520	0
flg	dc	.1	.521	0
flg	z	.1	.522	0
flg	ov	.1	.523	0
flg	n	.1	.524	0
gpr	prod	.16	66	0
gpr	prodl	.8	66	0
gpr	prodh	.8	67	0
gpr	osccon	.8	68	0
gpr	tmr3h	.8	69	0
gpr	lvdcon	.8	70	0
gpr	tmr3l	.8	71	0
gpr	wdtcon	.8	72	0
gpr	t3con	.8	73	0
gpr	spbrg	.8	74	0
gpr	postinc0 .8	75	0
gpr	rcreg	.8	76	0
gpr	postdec0 .8	77	0
gpr	txreg	.8	78	0
gpr	preinc0	.8	79	0
gpr	txsta	.8	80	0
gpr	plusw0	.8	81	0
gpr	rcsta	.8	82	0
gpr	sspbuf	.8	83	0
gpr	wreg	.8	84	0
gpr	sspadd	.8	85	0
gpr	sspstat	.8	86	0
gpr	postinc1 .8	87	0
gpr	sspcon1	.8	88	0
gpr	postdec1 .8	89	0
gpr	sspcon2	.8	90	0
gpr	preinc1	.8	91	0
gpr	adresh	.8	92	0
gpr	plusw1	.8	93	0
gpr	adresl	.8	94	0
gpr	adcon0	.8	95	0
#stkprt max is 0b11111
gpr	stkptr	.8	96	0
gpr	tablat	.8	97	0
gpr	_sram	.8	98	0
gpr	_stack	.768	104	0
gpr	_skip	.8	100	0
gpr wregs .8 101 0
gpr statuss .8 102 0
gpr bsrs .8 103 0
`
