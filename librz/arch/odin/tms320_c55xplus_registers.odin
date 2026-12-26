// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers of the C55x+.
package rz_arch

@(rodata, private = "file")
ACCUMULATORS := [?]C55_Register_Info {
	{"ac0", "ac0", 40},
	{"ac1", "ac1", 40},
	{"ac2", "ac2", 40},
	{"ac3", "ac3", 40},
	{"ac4", "ac4", 40},
	{"ac5", "ac5", 40},
	{"ac6", "ac6", 40},
	{"ac7", "ac7", 40},
	{"ac8", "ac8", 40},
	{"ac9", "ac9", 40},
	{"ac10", "ac10", 40},
	{"ac11", "ac11", 40},
	{"ac12", "ac12", 40},
	{"ac13", "ac13", 40},
	{"ac14", "ac14", 40},
	{"ac15", "ac15", 40},
	{"ac16", "ac16", 40},
	{"ac17", "ac17", 40},
	{"ac18", "ac18", 40},
	{"ac19", "ac19", 40},
	{"ac20", "ac20", 40},
	{"ac21", "ac21", 40},
	{"ac22", "ac22", 40},
	{"ac23", "ac23", 40},
	{"ac24", "ac24", 40},
	{"ac25", "ac25", 40},
	{"ac26", "ac26", 40},
	{"ac27", "ac27", 40},
	{"ac28", "ac28", 40},
	{"ac29", "ac29", 40},
	{"ac30", "ac30", 40},
	{"ac31", "ac31", 40},
}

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
	{"ar8", "ar8", 16},
	{"ar9", "ar9", 16},
	{"ar10", "ar10", 16},
	{"ar11", "ar11", 16},
	{"ar12", "ar12", 16},
	{"ar13", "ar13", 16},
	{"ar14", "ar14", 16},
	{"ar15", "ar15", 16},
}

@(rodata, private = "file")
EXTENDED_AUXILIARIES := [?]C55_Register_Info {
	{"xar0", "xar0", 24},
	{"xar1", "xar1", 24},
	{"xar2", "xar2", 24},
	{"xar3", "xar3", 24},
	{"xar4", "xar4", 24},
	{"xar5", "xar5", 24},
	{"xar6", "xar6", 24},
	{"xar7", "xar7", 24},
	{"xar8", "xar8", 24},
	{"xar9", "xar9", 24},
	{"xar10", "xar10", 24},
	{"xar11", "xar11", 24},
	{"xar12", "xar12", 24},
	{"xar13", "xar13", 24},
	{"xar14", "xar14", 24},
	{"xar15", "xar15", 24},
}

@(rodata, private = "file")
TEMPORARIES := [?]C55_Register_Info {
	{"t0", "t0", 16},
	{"t1", "t1", 16},
	{"t2", "t2", 16},
	{"t3", "t3", 16},
}

@(rodata, private = "file")
STACK_POINTERS := [?]C55_Register_Info{{"sp", "sp", 16}, {"ssp", "ssp", 16}}

@(rodata, private = "file")
DATA_PAGES := [?]C55_Register_Info{{"dp", "dp", 16}, {"dph", "dph", 16}}

@(rodata, private = "file")
TRANSITIONS := [?]C55_Register_Info {
	{"trn0", "trn0", 16},
	{"trn1", "trn1", 16},
	{"trn2", "trn2", 16},
	{"trn3", "trn3", 16},
	{"trn4", "trn4", 16},
	{"trn5", "trn5", 16},
	{"trn6", "trn6", 16},
	{"trn7", "trn7", 16},
}

// The other registers have the number that selects them in an instruction. The
// numbers from 192 to 207 are the bits of ST0.
@(rodata, private = "file")
SPECIALS := [256]C55_Register_Info {
	0 ..= 55 = {},
	56 = {"csr", "csr", 16},
	57 = {"rptc", "rptc", 16},
	58 = {"brc0", "brc0", 16},
	59 = {"brc1", "brc1", 16},
	60 ..= 61 = {},
	62 = {name = "config", width = 16},
	63 = {name = "cpurev", width = 16},
	64 ..= 147 = {},
	148 = {name = "xssp", width = 24},
	149 = {name = "xsp", width = 24},
	150 = {name = "xdp", width = 24},
	151 = {},
	152 = {name = "rsa0", width = 16},
	153 = {name = "rsa1", width = 16},
	154 = {name = "rea0", width = 16},
	155 = {name = "rea1", width = 16},
	156 = {name = "dbgpaddr", width = 16},
	157 = {name = "dbgpdata", width = 16},
	158 = {},
	159 = {name = "reta", width = 16},
	160 ..= 179 = {},
	180 = {name = "xssp.h", width = 24},
	181 = {name = "xsp.h", width = 24},
	182 = {name = "xdp.h", width = 24},
	183 = {"pdp", "pdp", 9},
	184 = {"bsa01", "bsa01", 16},
	185 = {"bsa23", "bsa23", 16},
	186 = {"bsa45", "bsa45", 16},
	187 = {"bsa67", "bsa67", 16},
	188 = {"bsac", "bsac", 16},
	189 = {"bkc", "bkc", 16},
	190 = {"bk03", "bk03", 16},
	191 = {"bk47", "bk47", 16},
	192 = {name = "st0_dp07", width = 16},
	193 = {name = "st0_dp08", width = 16},
	194 = {name = "st0_dp09", width = 16},
	195 = {name = "st0_dp10", width = 16},
	196 = {name = "st0_dp11", width = 16},
	197 = {name = "st0_dp12", width = 16},
	198 = {name = "st0_dp13", width = 16},
	199 = {name = "st0_dp14", width = 16},
	200 = {name = "st0_dp15", width = 16},
	201 = {name = "st0_acov1", width = 16},
	202 = {name = "st0_acov0", width = 16},
	203 = {name = "st0_carry", width = 16},
	204 = {name = "st0_tc2", width = 16},
	205 = {name = "st0_tc1", width = 16},
	206 = {name = "st0_acov3", width = 16},
	207 = {name = "st0_acov2", width = 16},
	208 ..= 223 = {},
	224 = {name = "st0", width = 16},
	225 = {name = "st1", width = 16},
	226 = {name = "st2", width = 16},
	227 = {name = "st3", width = 16},
	228 = {"st0_55", "st0_55", 16},
	229 = {"st1_55", "st1_55", 16},
	230 = {},
	231 = {"st3_55", "st3_55", 16},
	232 = {name = "ier0", width = 16},
	233 = {name = "ier1", width = 16},
	234 = {name = "ifr0", width = 16},
	235 = {name = "ifr1", width = 16},
	236 = {name = "dbier0", width = 16},
	237 = {name = "dbier1", width = 16},
	238 = {name = "ivpd", width = 16},
	239 = {name = "ivph", width = 16},
	240 = {name = "rsa0.h", width = 16},
	241 = {name = "rsa1.h", width = 16},
	242 = {name = "rea0.h", width = 16},
	243 = {name = "rea1.h", width = 16},
	244 = {name = "bios", width = 16},
	245 = {"brs1", "brs1", 16},
	246 = {name = "iir", width = 16},
	247 = {name = "ber", width = 16},
	248 = {name = "rsa0.l", width = 16},
	249 = {name = "rsa1.l", width = 16},
	250 = {name = "rea0.l", width = 16},
	251 = {name = "rea1.l", width = 16},
	252 = {name = "tsdr", width = 16},
	253 ..= 255 = {},
}

// The registers beyond the ones of the other classes
C55XPLUS_CSR :: 56
C55XPLUS_XSSP :: 148
C55XPLUS_XSP :: 149
C55XPLUS_XDP :: 150
C55XPLUS_ST0_BITS :: 192
C55XPLUS_ST0 :: 228

c55xplus_register_info :: proc "c" (class: C55_Register_Class, number: u8, sub: C55_Sub_Register) -> ^C55_Register_Info {
	bank: []C55_Register_Info
	#partial switch class {
	case .Ac:
		bank = ACCUMULATORS[:]
	case .Ar:
		bank = AUXILIARIES[:]
	case .Xar:
		bank = EXTENDED_AUXILIARIES[:]
	case .T:
		bank = TEMPORARIES[:]
	case .Sp:
		bank = STACK_POINTERS[:]
	case .Dp:
		bank = DATA_PAGES[:]
	case .Trn:
		bank = TRANSITIONS[:]
	case .Special:
		return &SPECIALS[number] if SPECIALS[number].name != nil else nil
	}
	return &bank[number] if int(number) < len(bank) else nil
}

// The first numbers of the groups of registers in the instructions. T0 to T3
// follow AR15.
C55XPLUS_AR :: 32
C55XPLUS_T :: 48
C55XPLUS_SP :: 53
C55XPLUS_AC_HIGH :: 64
C55XPLUS_AC_LOW :: 96
C55XPLUS_XAR :: 128

// The register with a number from an instruction. The class is None for the
// reserved numbers.
c55xplus_register :: proc "contextless" (number: u8) -> C55_Register {
	switch number {
	case 0 ..< 32:
		return {cls = .Ac, num = number}
	case C55XPLUS_AR ..< C55XPLUS_T:
		return {cls = .Ar, num = number - C55XPLUS_AR}
	case C55XPLUS_T ..< 52:
		return {cls = .T, num = number - C55XPLUS_T}
	case 52:
		return {cls = .Sp, num = 1}
	case C55XPLUS_SP:
		return {cls = .Sp}
	case 54:
		return {cls = .Dp}
	case C55XPLUS_AC_HIGH ..< C55XPLUS_AC_LOW:
		return {cls = .Ac, num = number - C55XPLUS_AC_HIGH, sub = .Hi}
	case C55XPLUS_AC_LOW ..< C55XPLUS_XAR:
		return {cls = .Ac, num = number - C55XPLUS_AC_LOW, sub = .Lo}
	case C55XPLUS_XAR ..< 144:
		return {cls = .Xar, num = number - C55XPLUS_XAR}
	case 160 ..< 176:
		return {cls = .Xar, num = number - 160, sub = .Hi}
	case 192 ..< 208:
		return {cls = .Ac, num = number - 192, sub = .Guard}
	case 208 ..< 224:
		return {}
	}
	return {cls = .Special, num = number}
}

// The register with a number of six bits, of which the highest one selects the
// registers with 24 bits.
c55xplus_wide_register :: proc "contextless" (selector: u8) -> C55_Register {
	number := selector & 0x3f
	switch number {
	case 0 ..< 32:
		return {cls = .Ac, num = number}
	case 32 ..< 48:
		return {cls = .Xar, num = number - 32}
	case 52:
		return {cls = .Special, num = C55XPLUS_XSSP}
	case 53:
		return {cls = .Special, num = C55XPLUS_XSP}
	case 54:
		return {cls = .Special, num = C55XPLUS_XDP}
	}
	return {}
}
