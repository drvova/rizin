// SPDX-FileCopyrightText: 2024-2026 moste00 <ubermenchun@gmail.com>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: BSD-3-Clause

// The Capstone modes of the CPUs, architecture strings and extensions of RISC-V.
package rz_arch

import "core:c"
import "core:c/libc"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

RISCV_CPUS :: "rv32,rv64,rocket-rv32,rocket-rv64,sifive-e20,sifive-e21,sifive-e24,sifive-e31,sifive-e34,sifive-e76,sifive-s21,sifive-s51,sifive-s54,sifive-s76,sifive-u54,sifive-u74,sifive-x280,sifive-p450,sifive-p670,syntacore-scr1-base,syntacore-scr1-max,veyron-v1,xiangshan-nanhu,spacemit-x60"
RISCV_FEATURES :: "f,d,v,zfinx,zdinx,zhinx,zhinxmin,c,zcmp,zcmt,zce,zicfiss,a,zba,zbb,zbc,zbkb,zbkc,zbkx,zbs,corev,thead,sifive,bitmanip"

@(private = "file")
RV32 :: cs.CS_MODE_RISCV32
@(private = "file")
RV64 :: cs.CS_MODE_RISCV64
@(private = "file")
C :: cs.CS_MODE_RISCV_C
@(private = "file")
FD :: cs.CS_MODE_RISCV_FD
@(private = "file")
V :: cs.CS_MODE_RISCV_V
@(private = "file")
ZFINX :: cs.CS_MODE_RISCV_ZFINX
@(private = "file")
ZCE :: cs.CS_MODE_RISCV_ZCMP_ZCMT_ZCE
@(private = "file")
ZICFISS :: cs.CS_MODE_RISCV_ZICFISS
@(private = "file")
E :: cs.CS_MODE_RISCV_E
@(private = "file")
A :: cs.CS_MODE_RISCV_A
@(private = "file")
COREV :: cs.CS_MODE_RISCV_COREV
@(private = "file")
THEAD :: cs.CS_MODE_RISCV_THEAD
@(private = "file")
SIFIVE :: cs.CS_MODE_RISCV_SIFIVE
@(private = "file")
ZBA :: cs.CS_MODE_RISCV_ZBA
@(private = "file")
ZBB :: cs.CS_MODE_RISCV_ZBB
@(private = "file")
ZBC :: cs.CS_MODE_RISCV_ZBC
@(private = "file")
ZBKB :: cs.CS_MODE_RISCV_ZBKB
@(private = "file")
ZBKC :: cs.CS_MODE_RISCV_ZBKC
@(private = "file")
ZBKX :: cs.CS_MODE_RISCV_ZBKX
@(private = "file")
ZBS :: cs.CS_MODE_RISCV_ZBS
// Capstone rejects CS_MODE_RISCV_BITMANIP
@(private = "file")
BITMANIP :: ZBA | ZBB | ZBC | ZBS
@(private = "file")
RV32_AC :: RV32 | A | C
@(private = "file")
RV32_AFDC :: RV32_AC | FD
@(private = "file")
RV64_AC :: RV64 | A | C
@(private = "file")
RV64_AFDC :: RV64_AC | FD
@(private = "file")
RV64_AFDCV :: RV64_AFDC | V

@(private = "file")
Extension_Set :: struct {
	name: cstring,
	mode: cs.cs_mode,
}

@(rodata, private = "file")
CPUS := [?]Extension_Set {
	{"rv32", RV32},
	{"rv64", RV64},
	{"rocket-rv32", RV32},
	{"rocket-rv64", RV64},
	{"rv32e", RV32 | E},
	{"mips-p8700", RV64_AFDC | ZBA | ZBB},
	{"sifive-e20", RV32 | C},
	{"sifive-e21", RV32_AC},
	{"sifive-e24", RV32_AFDC},
	{"sifive-e31", RV32_AC},
	{"sifive-e34", RV32_AFDC},
	{"sifive-e76", RV32_AFDC},
	{"sifive-s21", RV64_AC},
	{"sifive-s51", RV64_AC},
	{"sifive-s54", RV64_AFDC},
	{"sifive-s76", RV64_AFDC},
	{"sifive-u54", RV64_AFDC},
	{"sifive-u74", RV64_AFDC},
	{"sifive-x280", RV64_AFDCV | ZBA | ZBB | SIFIVE},
	{"sifive-x390", RV64_AFDCV | SIFIVE},
	{"sifive-p450", RV64_AFDC},
	{"sifive-p470", RV64_AFDCV},
	{"sifive-p550", RV64_AFDC | ZBA | ZBB},
	{"sifive-p670", RV64_AFDCV},
	{"sifive-p870", RV64_AFDCV | BITMANIP},
	{"syntacore-scr1-base", RV32 | C},
	{"syntacore-scr1-max", RV32 | C},
	{"syntacore-scr3-rv32", RV32 | C},
	{"syntacore-scr3-rv64", RV64 | A | C},
	{"syntacore-scr4-rv32", RV32 | FD | C},
	{"syntacore-scr4-rv64", RV64_AFDC},
	{"syntacore-scr5-rv32", RV32_AFDC},
	{"syntacore-scr5-rv64", RV64_AFDC},
	{"syntacore-scr7", RV64_AFDCV | ZBA | ZBB | ZBC | ZBS},
	{"tt-ascalon-x", RV64_AFDCV},
	{"veyron-v1", RV64_AFDC | ZBA | ZBB | ZBC | ZBS},
	{"xiangshan-nanhu", RV64_AFDC | ZBA | ZBB | ZBC | ZBS},
	{"xiangshan-kunminghu", RV64_AFDCV | ZBC},
	{"spacemit-a100", RV64_AFDCV | ZBC | ZBKC},
	{"spacemit-x60", RV64_AFDCV | ZBC | ZBKC},
	{"spacemit-x100", RV64_AFDCV | ZBC | ZBKC},
	{"rp2350-hazard3", RV32_AC | ZBA | ZBB | ZBC | ZBS | ZCE | ZBKB},
	{"andes-a25", RV32_AFDC},
	{"andes-ax25", RV64_AFDC},
	{"andes-n45", RV32_AFDC},
	{"andes-nx45", RV64_AFDC},
	{"andes-a45", RV32_AFDC},
	{"andes-ax45", RV64_AFDC},
	{"andes-ax45mpv", RV64_AFDCV},
	{"et-soc1", RV64 | FD | C},
	{"an-erbium", RV64 | FD | C},
	{"xt-c910v2", RV64_AFDC | ZBC | THEAD},
	{"xt-c920v2", RV64_AFDCV | ZBC | THEAD},
}

@(rodata, private = "file")
FEATURES := [?]Extension_Set {
	{"f", FD},
	{"d", FD},
	{"v", V},
	{"zfinx", ZFINX},
	{"zdinx", ZFINX},
	{"zhinx", ZFINX},
	{"zhinxmin", ZFINX},
	{"c", C},
	{"zcmp", ZCE},
	{"zcmt", ZCE},
	{"zce", ZCE},
	{"zicfiss", ZICFISS},
	{"a", A},
	{"zba", ZBA},
	{"zbb", ZBB},
	{"zbc", ZBC},
	{"zbkb", ZBKB},
	{"zbkc", ZBKC},
	{"zbkx", ZBKX},
	{"zbs", ZBS},
	{"corev", COREV},
	{"thead", THEAD},
	{"sifive", SIFIVE},
	{"bitmanip", BITMANIP},
}

// The extensions in the order of their names. Those without a mode are part of every mode, or unknown to Capstone.
@(rodata, private = "file")
EXTENSIONS := [?]Extension_Set {
	{"a", A},
	{"c", C},
	{"d", FD},
	{"f", FD},
	{"h", 0},
	{"i", 0},
	{"m", 0},
	{"smaia", 0},
	{"smepmp", 0},
	{"ssaia", 0},
	{"svinval", 0},
	{"svnapot", 0},
	{"svpbmt", 0},
	{"v", V},
	{"za128rs", 0},
	{"za64rs", 0},
	{"zacas", 0},
	{"zawrs", 0},
	{"zba", ZBA},
	{"zbb", ZBB},
	{"zbc", ZBC},
	{"zbkb", ZBKB},
	{"zbkc", ZBKC},
	{"zbkx", ZBKX},
	{"zbs", ZBS},
	{"zca", 0},
	{"zcb", 0},
	{"zcd", 0},
	{"zce", ZCE},
	{"zcf", 0},
	{"zcmop", 0},
	{"zcmp", ZCE},
	{"zcmt", ZCE},
	{"zdinx", ZFINX},
	{"zfa", 0},
	{"zfbfmin", 0},
	{"zfh", 0},
	{"zfhmin", 0},
	{"zfinx", ZFINX},
	{"zhinx", ZFINX},
	{"zhinxmin", ZFINX},
	{"zic64b", 0},
	{"zicbom", 0},
	{"zicbop", 0},
	{"zicboz", 0},
	{"ziccamoa", 0},
	{"ziccif", 0},
	{"zicclsm", 0},
	{"ziccrse", 0},
	{"zicfilp", 0},
	{"zicfiss", ZICFISS},
	{"zicntr", 0},
	{"zicond", 0},
	{"zicsr", 0},
	{"zifencei", 0},
	{"zihintntl", 0},
	{"zihintpause", 0},
	{"zihpm", 0},
	{"zimop", 0},
	{"zk", 0},
	{"zkn", 0},
	{"zknd", 0},
	{"zkne", 0},
	{"zknh", 0},
	{"zkr", 0},
	{"zks", 0},
	{"zksed", 0},
	{"zksh", 0},
	{"zkt", 0},
	{"zmmul", 0},
	{"ztso", 0},
	{"zvbb", 0},
	{"zvbc", 0},
	{"zve32f", 0},
	{"zve32x", 0},
	{"zve64d", 0},
	{"zve64f", 0},
	{"zve64x", 0},
	{"zvfbfmin", 0},
	{"zvfbfwma", 0},
	{"zvfh", 0},
	{"zvfhmin", 0},
	{"zvkb", 0},
	{"zvkg", 0},
	{"zvkn", 0},
	{"zvknc", 0},
	{"zvkned", 0},
	{"zvkng", 0},
	{"zvknha", 0},
	{"zvknhb", 0},
	{"zvks", 0},
	{"zvksc", 0},
	{"zvksed", 0},
	{"zvksg", 0},
	{"zvksh", 0},
	{"zvkt", 0},
	{"zvl1024b", 0},
	{"zvl128b", 0},
	{"zvl16384b", 0},
	{"zvl2048b", 0},
	{"zvl256b", 0},
	{"zvl32768b", 0},
	{"zvl32b", 0},
	{"zvl4096b", 0},
	{"zvl512b", 0},
	{"zvl64b", 0},
	{"zvl65536b", 0},
	{"zvl8192b", 0},
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

@(private = "file")
is_blank :: proc "contextless" (text: cstring) -> bool {
	for bytes := ([^]u8)(text); bytes[0] != 0; bytes = bytes[1:] {
		if libc.isspace(c.int(bytes[0])) == 0 {
			return false
		}
	}
	return true
}

@(private = "file")
has_prefix :: proc "contextless" (text: [^]u8, prefix: string) -> bool {
	for i in 0 ..< len(prefix) {
		if text[i] != prefix[i] {
			return false
		}
	}
	return true
}

// Parsers of an architecture string take the index of the next character and
// return the index behind what they accepted, or the same index after an error.

@(private = "file")
expect_character :: proc "contextless" (text: [^]u8, character: u8, index: int) -> int {
	if text[index] == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid architecture string: expected %c, found end of string\n", c.int(character))
		return index
	}
	if text[index] != character {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid architecture string: expected %c to equal %c\n", c.int(i8(text[index])), c.int(character))
		return index
	}
	return index + 1
}

@(private = "file")
skip_digits :: proc "contextless" (text: [^]u8, index: int) -> int {
	index := index
	for is_digit(text[index]) {
		index += 1
	}
	return index
}

@(private = "file")
skip_to_separator :: proc "contextless" (text: [^]u8, index: int) -> int {
	index := index
	for text[index] != 0 && text[index] != '_' {
		index += 1
	}
	return index
}

// A version is <major>p<minor>.
@(private = "file")
skip_version :: proc "contextless" (text: [^]u8, index: int) -> int {
	separator := skip_digits(text, index)
	minor := expect_character(text, 'p', separator)
	if minor == separator {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid architecture string: expected the version separator 'p' at index %zu" +
			"in archiecture string %s, found %c instead\n",
			uint(separator),
			cstring(text),
			c.int(i8(text[separator])),
		)
		return separator
	}
	return skip_digits(text, minor)
}

@(private = "file")
skip_bad_header :: proc "contextless" (text: [^]u8, index: int) -> int {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Bad architecture string header at index %zu in archiecture string %s" +
		"\n Will continue parsing the rest of the string from the next '_'\n",
		uint(index),
		cstring(text),
	)
	return skip_to_separator(text, index)
}

// The header is rv32i<version>_ or rv64i<version>_.
@(private = "file")
skip_header :: proc "contextless" (text: [^]u8) -> int {
	if !has_prefix(text, "rv") {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid architecture string: expected %s to equal %s\n", cstring(text), cstring("rv"))
		return skip_bad_header(text, 0)
	}
	bits :: 2
	if !has_prefix(text[bits:], "32") && !has_prefix(text[bits:], "64") {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid architecture string: expected %s to equal any string from [",
			cstring(text),
		)
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s,", cstring("32"))
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s,", cstring("64"))
		util.rz_log(#procedure, #file, #line, .Error, nil, "]\n")
		return skip_bad_header(text, bits)
	}
	base :: 4
	version := expect_character(text, 'i', base)
	if version == base {
		return skip_bad_header(text, base)
	}
	separator := skip_version(text, version)
	if separator == version {
		return skip_bad_header(text, version)
	}
	extensions := expect_character(text, '_', separator)
	if extensions == separator {
		return skip_bad_header(text, separator)
	}
	return extensions
}

// Accepts the characters that begin the name of an extension. The mode is 0 if
// they are no complete name.
@(private = "file")
take_extension :: proc "contextless" (text: [^]u8, index: int) -> (end: int, mode: cs.cs_mode) {
	// The names of EXTENSIONS[first:last] begin with the accepted characters.
	first, last := 0, len(EXTENSIONS)
	for end = index;; end += 1 {
		length := end - index
		character_of :: #force_inline proc "contextless" (extension, position: int) -> u8 {
			return ([^]u8)(EXTENSIONS[extension].name)[position]
		}
		mode = EXTENSIONS[first].mode if character_of(first, length) == 0 else 0
		if text[end] == 0 {
			return
		}
		for first < last && character_of(first, length) < text[end] {
			first += 1
		}
		next := first
		for next < last && character_of(next, length) == text[end] {
			next += 1
		}
		if next == first {
			return
		}
		last = next
	}
}

// The extensions are <name><version>, separated by '_'.
@(private = "file")
extensions_mode :: proc "contextless" (text: [^]u8, start: int) -> (modes: cs.cs_mode) {
	index := start
	for text[index] != 0 {
		end, mode := take_extension(text, index)
		index = end
		switch character := text[index]; {
		case character == 0:
			modes |= mode
			return
		case is_digit(character):
			modes |= mode
			index = skip_version(text, index)
		case character == '_':
			// There is no version, which is tolerated
			modes |= mode
			index = skip_version(text, index + 1)
		case:
			index = skip_to_separator(text, index)
		}
		if text[index] != 0 {
			index = expect_character(text, '_', index)
		}
	}
	return
}

// The mode of a CPU or of an architecture string such as rv32i2p1_m2p0.
@(private = "file")
cpu_mode :: proc "contextless" (cpu: cstring) -> cs.cs_mode {
	if cpu == nil || is_blank(cpu) || cpu == "riscv" {
		util.rz_log(#procedure, #file, #line, .Info, nil, "RISCV: empty architecture string, no non-default extensions enabled\n")
		return 0
	}
	for &known in CPUS {
		if cpu == known.name {
			return known.mode
		}
	}
	text := ([^]u8)(cpu)
	return extensions_mode(text, skip_header(text))
}

// The mode of a list of FEATURES, separated by commas. Others are ignored.
@(private = "file")
features_mode :: proc "contextless" (features: cstring) -> (modes: cs.cs_mode) {
	if util.str_is_empty(features) {
		return 0
	}
	names := util.rz_str_split_duplist(features, ",", true)
	defer util.rz_list_free(names)
	for node := names.head if names != nil else nil; node != nil; node = node.next {
		name := cstring(node.val)
		for &feature in FEATURES {
			if name == feature.name {
				modes |= feature.mode
			}
		}
	}
	return
}

// The mode for a base ISA of 32 or 64 bits with the extensions of the CPU and
// the features. The register size of the CPU is ignored, because the registers
// and the IL have the one of bits.
riscv_mode :: proc "contextless" (bits: c.int, cpu: cstring, features: cstring = nil) -> cs.cs_mode {
	base: cs.cs_mode = RV64 if bits == 64 else RV32
	return base | (cpu_mode(cpu) | features_mode(features)) &~ (RV32 | RV64)
}
