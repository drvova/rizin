// SPDX-FileCopyrightText: 2012-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2018-2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of MIPS and the names of the variables in the instructions.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// A digit from 1 to 3 is an operand, but not in the text from a # to the next space.
// The base of a memory operand comes after its displacement.
@(rodata, private = "file")
lexicon := [?]Pseudo_Grammar {
	{"add", 3, "1 = 2 + 3"},
	{"addi", 4, "1 = 2 + 3"},
	{"addiu", 5, "1 = 2 + 3"},
	{"addu", 4, "1 = 2 + 3"},
	{"and", 3, "1 = 2 & 3"},
	{"andi", 4, "1 = 2 & 3"},
	{"b", 1, "goto 1"},
	{"bal", 3, "call 1"},
	{"bgezal", 6, "if (1 >= 0) call 2"},
	{"beq", 3, "if (1 == 2) goto 3"},
	{"beqz", 4, "if (!1) goto 2"},
	{"bgez", 4, "if (1 >= 0) goto 2"},
	{"bgtz", 4, "if (1 > 0) goto 2"},
	{"blez", 4, "if (1 <= 0) goto 2"},
	{"bltz", 4, "if (1 < 0) goto 2"},
	{"bltzal", 6, "if (1 < 0) call 2"},
	{"bne", 3, "if (1 != 2) goto 3"},
	{"bnez", 4, "if (1) goto 2"},
	{"j", 1, "goto 1"},
	{"jal", 3, "call 1"},
	{"jalr", 4, "call 1"},
	{"jr", 2, "goto 1"},
	{"lb", 2, "1 = byte [3 + 2]"},
	{"lbu", 3, "1 = (unsigned) byte [3 + 2]"},
	{"lh", 2, "1 = halfword [3 + 2]"},
	{"lhu", 3, "1 = (unsigned) halfword [3 + 2]"},
	{"li", 2, "1 = 2"},
	{"lui", 3, "1 = 2 << #16"},
	{"lw", 2, "1 = word [3 + 2]"},
	{"mfhi", 4, "1 = hi"},
	{"mflo", 4, "1 = lo"},
	{"move", 4, "1 = 2"},
	{"movn", 4, "if (3) 1 = 2"},
	{"movz", 4, "if (!3) 1 = 2"},
	{"mult", 4, "(hi,lo) = 1 * 2"},
	{"multu", 5, "unsigned (hi,lo) = 1 * 2"},
	{"mul", 3, "1 = 2 * 3"},
	{"mulu", 4, "1 = 2 * 3"},
	{"negu", 4, "1 = -2"},
	{"nop", 3, ""},
	{"nor", 3, "1 = ~(2 | 3)"},
	{"or", 2, "1 = 2 | 3"},
	{"ori", 3, "1 = 2 | 3"},
	{"sb", 2, "byte [3 + 2] = 1"},
	{"sh", 2, "halfword [3 + 2] = 1"},
	{"sll", 3, "1 = 2 << 3"},
	{"sllv", 4, "1 = 2 << 3"},
	{"slt", 3, "1 = (2 < 3)"},
	{"slti", 4, "1 = (2 < 3)"},
	{"sltiu", 5, "1 = (unsigned) (2 < 3)"},
	{"sltu", 4, "1 = (unsigned) (2 < 3)"},
	{"sra", 3, "1 = (signed) 2 >> 3"},
	{"srav", 4, "1 = (signed) 2 >> 3"},
	{"srl", 3, "1 = 2 >> 3"},
	{"srlv", 4, "1 = 2 >> 3"},
	{"subu", 4, "1 = 2 - 3"},
	{"sub", 3, "1 = 2 - 3"},
	{"sw", 2, "word [3 + 2] = 1"},
	{"syscall", 7, "syscall"},
	{"xor", 3, "1 = 2 ^ 3"},
	{"xori", 4, "1 = 2 ^ 3"},
}

@(rodata, private = "file")
direct := [?]Pseudo_Direct{{"jr ra", "return"}}

@(rodata, private = "file")
replacements := [?]Pseudo_Replace{{" + 0]", "]", 0}, {"+ -", "- ", 1}, {"0 << 16", "0", 1}}

// The operands without the characters around them. A memory operand without
// displacement gets the displacement 0.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	copy := util.rz_str_ndup(([^]u8)(assembly), int(length))
	if copy == nil {
		return nil
	}
	defer util.free(rawptr(copy))
	text := ([^]u8)(copy)[:length + 1]
	used := 0
	is_without_displacement := false
	for i := 0; i < int(length); i += 1 {
		switch text[i] {
		case ',':
			i += 1
		case '(':
			text[i] = ' '
			if i < 1 || libc.isxdigit(c.int(text[i - 1])) == 0 {
				i += 1
				is_without_displacement = true
			}
		case ')':
			text[i] = 0
		case 'z':
			ZERO :: "zero"
			if i + len(ZERO) <= int(length) && string(text[i:][:len(ZERO)]) == ZERO {
				i += len(ZERO) - 1
				text[i] = '0'
			}
		}
		text[used] = text[i]
		used += 1
	}
	text[used] = 0
	tokens := util.rz_str_split_duplist(copy, " ", true)
	if tokens != nil && is_without_displacement {
		util.rz_list_insert(tokens, tokens.length - 1, rawptr(util.rz_str_dup("0")))
	}
	return tokens
}

@(private = "file")
parse :: proc "c" (_: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	config := Pseudo_Config {
		direct         = raw_data(direct[:]),
		direct_length  = len(direct),
		replace        = raw_data(replacements[:]),
		replace_length = len(replacements),
		lexicon        = raw_data(lexicon[:]),
		lexicon_length = len(lexicon),
		max_args       = 4,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, assembly, output)
}

// Same as strtoll() with base 0 in C, which accepts the prefix 0b.
@(private = "file")
read_integer :: proc "contextless" (text: cstring) -> i64 {
	digits, is_negative := util.binary_digits(text)
	if digits == nil {
		return i64(libc.strtoll(text, nil, 0))
	}
	LIMIT :: u64(max(i64))
	magnitude := u64(libc.strtoull(digits, nil, 2))
	return i64(-min(magnitude, LIMIT + 1) if is_negative else min(magnitude, LIMIT))
}

@(private = "file")
Access_Pattern :: struct {
	expression:             cstring,
	// The groups of the expression. The sign is 0 if it belongs to the displacement.
	register, displacement: int,
	sign:                   int,
}

// -0x18(fp)
@(rodata, private = "file")
assembly_access := Access_Pattern {
	expression   = "(-?(0x)?[0-9a-f]+)\\(([a-z][0-9a-z])\\)",
	register     = 3,
	displacement = 1,
}

// fp - 0x42
@(rodata, private = "file")
pseudo_access := Access_Pattern {
	expression   = "([a-z][0-9a-z])\\s*(\\+|-)\\s*((0x)?[0-9a-f]+h?)",
	register     = 1,
	displacement = 3,
	sign         = 2,
}

// Replaces the access to a variable on the stack with its name. Writes to output
// and returns false if text has none.
@(private = "file")
replace_variable :: proc "contextless" (
	parse: ^Parse,
	function: ^Analysis_Function,
	address: u64,
	text: cstring,
	output: ^util.String_Buffer,
) -> bool {
	if parse.var_expr_for_reg_access == nil || function == nil {
		return false
	}
	pattern := &pseudo_access if parse.pseudo else &assembly_access
	regex := util.rz_regex_new(pattern.expression, util.REGEX_EXTENDED | util.REGEX_CASELESS, 0, nil)
	if regex == nil {
		return false
	}
	defer util.rz_regex_free(regex)
	matches := util.rz_regex_match_first(regex, text, util.REGEX_ZERO_TERMINATED, 0, 0)
	if matches == nil {
		return false
	}
	defer util.rz_pvector_free(matches)
	groups := util.pointers(matches)
	if len(groups) <= max(pattern.register, pattern.displacement) {
		return false
	}
	bytes := ([^]u8)(text)
	match := (^util.Regex_Match)(groups[pattern.register])
	register := util.rz_str_ndup(bytes[match.start:], int(match.length))
	if register == nil {
		return false
	}
	defer util.free(rawptr(register))
	displacement := read_integer(cstring(bytes[(^util.Regex_Match)(groups[pattern.displacement]).start:]))
	if pattern.sign != 0 && bytes[(^util.Regex_Match)(groups[pattern.sign]).start] == '-' {
		displacement = -displacement
	}
	variable := parse.var_expr_for_reg_access(function, address, register, displacement)
	if variable == nil {
		return false
	}
	defer util.free(rawptr(variable))

	match = (^util.Regex_Match)(groups[0])
	util.rz_strbuf_append_n(output, bytes, match.start)
	if parse.localvar_only {
		util.rz_strbuf_appendf(output, "%s" if parse.pseudo else "(%s)", variable)
	} else if parse.pseudo {
		sign: c.int = '-' if displacement < 0 else '+'
		util.rz_strbuf_appendf(output, "%s %c %s", register, sign, variable)
	} else {
		util.rz_strbuf_appendf(output, "%s(%s)", variable, register)
	}
	util.rz_strbuf_append(output, cstring(bytes[match.start + match.length:]))
	return true
}

@(private = "file")
substitute :: proc "c" (
	parse: ^Parse,
	function: ^Analysis_Function,
	op: ^Analysis_Op,
	data, output: cstring,
	size: c.int,
) -> c.bool {
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	text := data
	if replace_variable(parse, function, op.addr, data, &buffer) {
		text = cstring(util.rz_strbuf_get(&buffer))
	}
	length := len(text)
	if int(size) <= length {
		return false
	}
	libc.memcpy(rawptr(output), rawptr(text), c.size_t(length + 1))
	return true
}

@(export)
rz_parse_plugin_mips_cs_pseudo: Parse_Plugin = {
	name   = "mips.pseudo",
	desc   = "MIPS pseudo syntax",
	parse  = parse,
	subvar = substitute,
}
