// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of ARM and AArch64 and the names of the variables in the instructions
package rz_arch

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

// A digit from 1 to 5 is an operand, but not in the text from a # to the next space.
// The first entry for a mnemonic with enough operands is used.
@(rodata, private = "file")
lexicon := [?]Pseudo_Grammar {
	{"abs", 3, "1 = abs(1)"},
	{"adc", 3, "1 = 2 + 3"},
	{"add", 3, "1 = 2 + 3"},
	{"add.w", 5, "1 = 2 + 3"},
	{"adds", 4, "1 = 2 + 3"},
	{"addw", 4, "1 = 2 + 3"},
	{"adf", 3, "1 = 2 + 3"},
	{"adr", 3, "1 = 2"},
	{"adrp", 4, "1 = 2"},
	{"and", 3, "1 = 2 & 3"},
	{"ands", 4, "1 &= 2"},
	{"asl", 3, "1 = 2 << 3"},
	{"asls", 4, "1 = 2 << 3"},
	{"asr", 3, "1 = 2 >> 3"},
	{"asrs", 4, "1 = 2 >> 3"},
	{"b", 1, "goto 1"},
	{"b.gt", 4, "if (? > ?) goto 1"},
	{"b.le", 4, "if (? < ?) goto 1"},
	{"b.w", 3, "goto 1"},
	{"beq", 3, "if (? == ?) goto 1"},
	{"bge", 3, "if (? >= ?) goto 1"},
	{"bkpt", 4, "breakpoint 1"},
	{"bl", 2, "1 ()"},
	{"blx", 3, "1 ()"},
	{"bxeq", 4, "if (? == ?) goto 1"},
	{"call", 4, "1 ()"},
	{"cbnz", 4, "if (1) goto 2"},
	{"cbz", 3, "if (!1) goto 2"},
	{"cmf", 3, "if (1 == 2)"},
	{"cmn", 3, "if (1 != 2)"},
	{"cmp", 3, "if (1 == 2)"},
	{"div", 3, "1 = 2 / 3"},
	{"dvf", 3, "1 = 2 / 3"},
	{"eor", 3, "1 = 2 ^ 3"},
	{"fcmp", 4, "if (1 == 2)"},
	{"fdiv", 4, "1 = 2 / 3"},
	{"fdv", 3, "1 = 2 / 3"},
	{"fml", 3, "1 = 2 * 3"},
	{"fmov", 4, "1 = 2"},
	{"fmul", 4, "1 = 2 * 3"},
	{"fsub", 4, "1 = 2 - 3"},
	{"ldp", 3, "(1, 2) = 3"},
	{"ldr", 3, "1 = 2"},
	{"ldr.w", 5, "1 = 2"},
	{"ldrb", 4, "1 = (byte) 2 + 3"},
	{"ldrh", 4, "1 = (word) 2 + 3"},
	{"ldrsb", 5, "1 = (byte) 2 + 3"},
	{"ldrsw", 5, "1 = 2 + 3"},
	{"ldrsw", 5, "1 = 2"},
	{"lsl", 3, "1 = 2 << 3"},
	{"lsls", 4, "1 = 2 << 3"},
	{"lsr", 3, "1 = 2 >> 3"},
	{"lsrs", 4, "1 = 2 >> 3"},
	{"mov", 3, "1 = 2"},
	{"movk", 4, "1 = 2"},
	{"movn", 4, "1 = ~2"},
	{"movz", 4, "1 = 2"},
	{"muf", 3, "1 = 2 * 3"},
	{"mul", 3, "1 = 2 * 3"},
	{"muls", 4, "1 = 2 * 3"},
	{"mvn", 3, "1 = ~2"},
	{"neg", 3, "1 = !2"},
	{"orr", 3, "1 = 2 | 3"},
	{"rmf", 3, "1 = 2 % 3"},
	{"sbc", 3, "1 = 2 - 3"},
	{"sqt", 3, "1 = sqrt(2)"},
	{"stp", 3, "3 = (1, 2)"},
	{"str", 3, "2 = 1"},
	{"strb", 4, "2 = (byte) 1"},
	{"strh", 4, "2 = (half) 1"},
	{"strh.w", 6, "2 = (half) 1"},
	{"stur", 4, "2 = 1"},
	{"sub", 3, "1 = 2 - 3"},
	{"subs", 4, "1 = 2 - 3"},
	{"swp", 3, "swap(1, 2)"},
	{"sxtb", 4, "1 = (char) 2"},
	{"sxth", 4, "1 = (short) 2"},
	{"sxtw", 4, "1 = 2"},
	{"tst", 3, "if ((1 & 2) == 0)"},
	{"udf", 3, "undefined 2"},
	{"udiv", 4, "1 = (unsigned) 2 / 3"},
	{"vmov.i32", 8, "1 = 2"},
	// Thumb
	{"lsl.w", 5, "1 = 2 << 3"},
	{"lsr.w", 5, "1 = 2 >> 3"},
	{"movs", 4, "1 = 2"},
	{"movt", 4, "1 |= 2 << #16"},
	{"movw", 4, "1 = 2"},
	{"pop", 3, "pop 1"},
	{"pop.w", 5, "pop 1"},
	{"push", 4, "push 1"},
	{"push.w", 6, "push 1"},
	{"sub", 3, "1 -= 2"},
	{"sub.w", 5, "1 = 2 - 3"},
	{"subs", 4, "1 -= 2"},
	{"tst.w", 5, "if ((1 & 2) == 0)"},
	{"vdiv.f64", 8, "1 = (float) 2 / 3"},
	{"vmov", 4, "1 = (float) 2 . 3"},
	{"vpop", 4, "pop(1)"},
	{"vpush", 5, "push(1)"},
}

@(rodata, private = "file")
direct := [?]Pseudo_Direct{{"beq lr", "if (? == ?) return"}, {"bx lr", "return"}}

@(rodata, private = "file")
replacements := [?]Pseudo_Replace {
	{" + 0]", "]", 0},
	{"+ -", "- ", 1},
	{"0 << 16", "0", 1},
	{"{", "(", 1},
	{"}", ")", 1},
}

// The operands without the characters around them. The commas of the last memory
// operand or list of registers get a plus sign or a space.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	copy := util.rz_str_ndup(([^]u8)(assembly), int(length))
	if copy == nil {
		return nil
	}
	defer util.free(rawptr(copy))
	text := ([^]u8)(copy)[:length + 1]
	used := 0
	separator: cstring
	is_grouped := false
	for i := 0; i < int(length); i += 1 {
		switch text[i] {
		case ',':
			if is_grouped && text[i + 1] == ' ' {
				text[used] = ','
				used += 1
				i += 1
				continue
			}
			if !is_grouped {
				i += 1
			}
		case '(', ')':
			text[i] = ' '
		case '[':
			is_grouped = true
			separator = " + "
		case ']':
			is_grouped = false
		case '{':
			// A list of one register loses its brace if there is another operand behind it.
			rest := string(text[i + 1:length])
			end := strings.index_byte(rest, '}')
			comma := strings.index_byte(rest, ',')
			if end >= 0 && comma < end {
				is_grouped = true
				separator = ", "
			} else {
				i += 1
			}
		case '}':
			if separator == nil {
				i += 1
			}
			is_grouped = false
		case 'w', 'x':
			if text[i + 1] == 'z' && text[i + 2] == 'r' {
				i += 2
				text[i] = '0'
			}
		}
		text[used] = text[i]
		used += 1
	}
	text[used] = 0
	tokens := util.rz_str_split_duplist(copy, " ", true)
	if tokens == nil || separator == nil {
		return tokens
	}
	for iterator := tokens.head; iterator != nil; iterator = iterator.next {
		iterator.val = util.rz_str_replace(([^]u8)(iterator.val), ",", separator, 1)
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
		max_args       = 5,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, assembly, output)
}

@(private = "file")
Access_Pattern :: struct {
	expression:   cstring,
	// The groups of the expression. The register is the first one, and the sign is 0
	// if it belongs to the displacement.
	displacement: int,
	sign:         int,
}

// [fp, -0x42]
@(rodata, private = "file")
assembly_access := Access_Pattern {
	expression   = "\\[([a-z][0-9a-z][0-9]?),\\s+(-?(0x)?[0-9a-f]+)\\]",
	displacement = 2,
}

// [fp - 0x42]
@(rodata, private = "file")
pseudo_access := Access_Pattern {
	expression   = "\\[([a-z][0-9a-z][0-9]?)\\s*(\\+|-)\\s*(-?(0x)?[0-9a-f]+)\\]",
	displacement = 3,
	sign         = 2,
}

// Replaces the memory operand which accesses a variable on the stack. Writes to output
// and returns false if text has none. A calculation of an address is not changed.
@(private = "file")
replace_variable :: proc "contextless" (
	parse: ^Parse,
	function: ^Analysis_Function,
	address: u64,
	text: cstring,
	output: ^util.String_Buffer,
) -> bool {
	if parse.var_expr_for_reg_access == nil || function == nil || libc.strchr(text, '[') == nil {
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
	if len(groups) <= pattern.displacement {
		return false
	}
	bytes := ([^]u8)(text)
	match := (^util.Regex_Match)(groups[1])
	register := util.rz_str_ndup(bytes[match.start:], int(match.length))
	if register == nil {
		return false
	}
	defer util.free(rawptr(register))
	displacement, _ := read_integer(cstring(bytes[(^util.Regex_Match)(groups[pattern.displacement]).start:]))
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
		util.rz_strbuf_appendf(output, "[%s]", variable)
	} else {
		sign: c.int = '-' if displacement < 0 else '+'
		util.rz_strbuf_appendf(output, "[%s %c %s]", register, sign, variable)
	}
	util.rz_strbuf_append(output, cstring(bytes[match.start + match.length:]))
	return true
}

// Finds what is behind the pc in a memory operand.
@(private = "file")
find_pc_displacement :: proc "contextless" (text: cstring, is_pseudo: bool) -> cstring {
	PREFIX_LENGTH :: len("[pc ")
	operand: cstring
	if is_pseudo {
		operand = util.rz_str_casestr(text, "[pc +")
		if operand == nil {
			operand = util.rz_str_casestr(text, "[pc -")
		}
	} else {
		operand = util.rz_str_casestr(text, "[pc, ")
	}
	return cstring(([^]u8)(operand)[PREFIX_LENGTH:]) if operand != nil else nil
}

// Replaces a memory operand relative to the pc with its address. Writes to output and
// returns false if text has none.
@(private = "file")
replace_pc_operand :: proc "contextless" (
	parse: ^Parse,
	op: ^Analysis_Op,
	text: cstring,
	output: ^util.String_Buffer,
) -> bool {
	operand := find_pc_displacement(text, bool(parse.pseudo))
	if operand == nil {
		return false
	}
	number := operand
	minus := libc.strchr(operand, '-')
	if minus != nil {
		number = cstring(minus[1:])
	}
	number = util.rz_str_trim_head_ro(number)
	if !util.rz_is_valid_input_num_value(nil, number) {
		return false
	}
	analysis := parse.analb.analysis
	is_thumb :=
		analysis != nil && rz_analysis_get_bits(analysis) == 16 ||
		op.size == 2 ||
		libc.strstr(text, ".w") != nil ||
		libc.strstr(text, ".W") != nil
	displacement := util.rz_num_get(nil, number)
	address := (op.addr + (4 if is_thumb else 8)) &~ 3
	address = address - displacement if minus != nil else address + displacement

	BRACKET_TO_DISPLACEMENT :: len("pc ")
	prefix_length := uintptr(rawptr(operand)) - uintptr(rawptr(text)) - BRACKET_TO_DISPLACEMENT
	util.rz_strbuf_append_n(output, ([^]u8)(text), c.size_t(prefix_length))
	end := libc.strchr(operand, ']')
	util.rz_strbuf_appendf(output, "0x%08llx%s", address, cstring(end) if end != nil else "]")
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
	with_address, with_variable: util.String_Buffer
	util.rz_strbuf_init(&with_address)
	defer util.rz_strbuf_fini(&with_address)
	util.rz_strbuf_init(&with_variable)
	defer util.rz_strbuf_fini(&with_variable)
	text := data
	if parse.subrel && replace_pc_operand(parse, op, text, &with_address) {
		text = cstring(util.rz_strbuf_get(&with_address))
	}
	if replace_variable(parse, function, op.addr, text, &with_variable) {
		text = cstring(util.rz_strbuf_get(&with_variable))
	}
	length := len(text)
	if int(size) <= length {
		return false
	}
	libc.memcpy(rawptr(output), rawptr(text), c.size_t(length + 1))
	return true
}

@(export)
rz_parse_plugin_arm_cs_pseudo: Parse_Plugin = {
	name   = "arm.pseudo",
	desc   = "ARM/ARM64 pseudo syntax",
	parse  = parse,
	subvar = substitute,
}
