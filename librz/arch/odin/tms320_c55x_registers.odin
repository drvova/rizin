// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-FileCopyrightText: 2014 montekki <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers of the C55x.
package rz_arch

// The numbers of the registers of the class Special.
C55x_Special :: enum u8 {
	Carry,
	Borrow,
	Dp,
	Cdp,
	Bsa01,
	Bsa23,
	Bsa45,
	Bsa67,
	Bsac,
	Sp,
	Ssp,
	Bk03,
	Bk47,
	Bkc,
	Dph,
	Pdp,
	Csr,
	Brc0,
	Brc1,
	Trn0,
	Trn1,
	Rptc,
	Xsp,
	Xssp,
	Xdp,
	Xcdp,
}

@(rodata, private = "file")
ACCUMULATORS := [?]C55_Register_Info{{"ac0", "ac0", 40}, {"ac1", "ac1", 40}, {"ac2", "ac2", 40}, {"ac3", "ac3", 40}}

@(rodata, private = "file")
TEMPORARIES := [?]C55_Register_Info{{"t0", "t0", 16}, {"t1", "t1", 16}, {"t2", "t2", 16}, {"t3", "t3", 16}}

@(rodata, private = "file")
AUXILIARIES := [?]C55_Register_Info {
	{"ar0", "ar0", 16},
	{"ar1", "ar1", 16},
	{"ar2", "ar2", 16},
	{"ar3", "ar3", 16},
	{"ar4", "ar4", 16},
	{"ar5", "ar5", 16},
	{"ar6", "ar6", 16},
	{"ar7", "ar7", 16},
}

@(rodata, private = "file")
EXTENDED_AUXILIARIES := [?]C55_Register_Info {
	{"xar0", "xar0", 23},
	{"xar1", "xar1", 23},
	{"xar2", "xar2", 23},
	{"xar3", "xar3", 23},
	{"xar4", "xar4", 23},
	{"xar5", "xar5", 23},
	{"xar6", "xar6", 23},
	{"xar7", "xar7", 23},
}

@(rodata, private = "file")
STACK_POINTER := [?]C55_Register_Info{{"sp", "sp", 16}}

// The IL knows only the extended pointer to the coefficients.
@(rodata, private = "file")
COEFFICIENT_POINTER := [?]C55_Register_Info{{"cdp", "xcdp", 23}}

@(rodata, private = "file")
STATUS := [?]C55_Register_Info{{"st0_55", "st0_55", 16}, {"st1_55", "st1_55", 16}, {"st2_55", "st2_55", 16}, {"st3_55", "st3_55", 16}}

@(rodata, private = "file")
TESTS := [?]C55_Register_Info{{name = "TC1", width = 1}, {name = "TC2", width = 1}}

@(rodata, private = "file")
SPECIALS := [C55x_Special]C55_Register_Info {
	.Carry = {name = "CARRY", width = 1},
	.Borrow = {name = "BORROW", width = 1},
	.Dp = {"dp", "dp", 16},
	.Cdp = {"cdp", "cdp", 16},
	.Bsa01 = {"bsa01", "bsa01", 16},
	.Bsa23 = {"bsa23", "bsa23", 16},
	.Bsa45 = {"bsa45", "bsa45", 16},
	.Bsa67 = {"bsa67", "bsa67", 16},
	.Bsac = {"bsac", "bsac", 16},
	.Sp = {"sp", "sp", 16},
	.Ssp = {"ssp", "ssp", 16},
	.Bk03 = {"bk03", "bk03", 16},
	.Bk47 = {"bk47", "bk47", 16},
	.Bkc = {"bkc", "bkc", 16},
	.Dph = {"dph", "dph", 7},
	.Pdp = {"pdp", "pdp", 9},
	.Csr = {"csr", "csr", 16},
	.Brc0 = {"brc0", "brc0", 16},
	.Brc1 = {"brc1", "brc1", 16},
	.Trn0 = {"trn0", "trn0", 16},
	.Trn1 = {"trn1", "trn1", 16},
	.Rptc = {"rptc", "rptc", 16},
	.Xsp = {name = "xsp", width = 23},
	.Xssp = {name = "xssp", width = 23},
	.Xdp = {name = "xdp", width = 23},
	.Xcdp = {name = "xcdp", width = 23},
}

c55x_register_info :: proc "c" (class: C55_Register_Class, number: u8, sub: C55_Sub_Register) -> ^C55_Register_Info {
	bank: []C55_Register_Info
	#partial switch class {
	case .Ac:
		bank = ACCUMULATORS[:]
	case .T:
		bank = TEMPORARIES[:]
	case .Ar:
		bank = AUXILIARIES[:]
	case .Xar:
		bank = EXTENDED_AUXILIARIES[:]
	case .Sp:
		bank = STACK_POINTER[:]
	case .Cdp:
		bank = COEFFICIENT_POINTER[:]
	case .St:
		bank = STATUS[:]
	case .Tc:
		bank = TESTS[:]
	case .Special:
		return &SPECIALS[C55x_Special(number)] if number <= u8(max(C55x_Special)) else nil
	}
	return &bank[number] if int(number) < len(bank) else nil
}
