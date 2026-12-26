// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of x86 and the names of the variables in the instructions.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// $1 to $3 are the operands.
@(private = "file")
Pseudo_Code :: struct {
	mnemonic: string,
	text:     string,
}

@(rodata, private = "file")
pseudo_codes := [?]Pseudo_Code {
	{"adc", "$1 += $2"},
	{"add", "$1 += $2"},
	{"and", "$1 &= $2"},
	{"call", "$1 ()"},
	{"cmove", "if (!var) $1 = $2"},
	{"cmovl", "if (var < 0) $1 = $2"},
	{"cmovz", "if (!var) $1 = $2"},
	{"cmp", "var = $1 - $2"},
	{"cmpsb", "while (CX != 0) { var = *(DS*16 + SI) - *(ES*16 + DI); SI++; DI++; CX--; if (!var) break; }"},
	{"cmpsq", "var = $1 - $2"},
	{"cmpsw", "while (CX != 0) { var = *(DS*16 + SI) - *(ES*16 + DI); SI+=4; DI+=4; CX--; if (!var) break; }"},
	{"dec", "$1--"},
	{"div", "$1 /= $2"},
	{"fabs", "abs($1)"},
	{"fadd", "$1 = $1 + $2"},
	{"fcomp", "var = $1 - $2"},
	{"fcos", "$1 = cos($1)"},
	{"fdiv", "$1 = $1 / $2"},
	{"fiadd", "$1 = $1 + $2"},
	{"ficom", "var = $1 - $2"},
	{"fidiv", "$1 = $1 / $2"},
	{"fimul", "$1 = $2 * $3"},
	{"fisub", "$1 = $1 - $2"},
	{"fmul", "$1 = $2 * $3"},
	{"fnop", " "},
	{"frndint", "$1 = (int) $1"},
	{"fsin", "$1 = sin($1)"},
	{"fsqrt", "$1 = sqrt($1)"},
	{"fsub", "$1 = $1 - $2"},
	{"fxch", "$1,$2 = $2,$1"},
	{"idiv", "$1 /= $2"},
	{"imul", "$1 = $2 * $3"},
	{"in", "$1 = io[$2]"},
	{"inc", "$1++"},
	{"ja", "if (((unsigned) var) > 0) goto $1"},
	{"jb", "if (((unsigned) var) < 0) goto $1"},
	{"jbe", "if (((unsigned) var) <= 0) goto $1"},
	{"je", "if (!var) goto $1"},
	{"jg", "if (var > 0) goto $1"},
	{"jge", "if (var >= 0) goto $1"},
	{"jle", "if (var <= 0) goto $1"},
	{"jmp", "goto $1"},
	{"jnbe", "if (((unsigned) var) > 0) goto $1"},
	{"jne", "if (var) goto $1"},
	{"jnl", "if (var >= 0) goto $1"},
	{"jnle", "if (var > 0) goto $1"},
	{"jnz", "if (var) goto $1"},
	{"jz", "if (!var) goto $1"},
	{"lea", "$1 = $2"},
	{"mov", "$1 = $2"},
	{"movabs", "$1 = $2"},
	{"movaps", "$1 = $2"},
	{"movdqa", "$1 = $2"},
	{"movdqu", "$1 = $2"},
	{"movntdq", "$1 = $2"},
	{"movnti", "$1 = $2"},
	{"movntpd", "$1 = $2"},
	{"movq", "$1 = $2"},
	{"movsd", "$1 = $2"},
	{"movsx", "$1 = $2"},
	{"movsxd", "$1 = $2"},
	{"movups", "$1 = $2"},
	{"movzx", "$1 = $2"},
	{"mul", "$1 = $2 * $3"},
	{"mulss", "$1 = $2 * $3"},
	{"neg", "$1 ~= $1"},
	{"nop", ""},
	{"not", "$1 = !$1"},
	{"or", "$1 |= $2"},
	{"out", "io[$1] = $2"},
	{"palignr", "$1 = $2 align $3"},
	{"pcmpeqb", "$1 == $2"},
	{"pextrb", "$1 = (byte) $2 [$3]"},
	{"pop", "pop $1"},
	{"push", "push $1"},
	{"pxor", "$1 ^= $2"},
	{"ret", "return"},
	{"sal", "$1 <<= $2"},
	{"sar", "$1 >>= $2"},
	{"sbb", "$1 = $1 - $2"},
	{"sete", "$1 = e"},
	{"setne", "$1 = ne"},
	{"setnz", "$1 = ne"},
	{"setz", "$1 = e"},
	{"shl", "$1 <<<= $2"},
	{"shld", "$1 <<<= $2"},
	{"shlr", "$1 >>>= $2"},
	{"shr", "$1 >>>= $2"},
	{"sub", "$1 -= $2"},
	{"swap", "var = $1; $1 = $2; $2 = var"},
	{"test", "var = $1 & $2"},
	{"xadd", "$1,$2 = $2,$1+$2"},
	{"xchg", "$1,$2 = $2,$1"},
	{"xor", "$1 ^= $2"},
	{"xorps", "$1 ^= $2"},
}

// The mnemonic and up to 3 operands. The last one has all the rest of the text.
@(private = "file")
Words :: [4]string

@(private = "file")
index_of :: proc "contextless" (text, wanted: string) -> int {
	for i in 0 ..= len(text) - len(wanted) {
		if text[i:][:len(wanted)] == wanted {
			return i
		}
	}
	return -1
}

@(private = "file")
contains :: proc "contextless" (text, wanted: string) -> bool {
	return index_of(text, wanted) >= 0
}

@(private = "file")
skip_spaces :: proc "contextless" (text: string) -> string {
	text := text
	for len(text) > 0 && text[0] == ' ' {
		text = text[1:]
	}
	return text
}

@(private = "file")
split_words :: proc "contextless" (assembly: string) -> (words: Words) {
	end := index_of(assembly, " ")
	if end < 0 {
		end = index_of(assembly, "\t")
	}
	if end < 0 {
		words[0] = assembly
		return
	}
	words[0] = assembly[:end]
	rest := skip_spaces(assembly[end + 1:])
	for i in 1 ..< len(words) {
		comma := index_of(rest, ",") if i + 1 < len(words) else -1
		if comma < 0 {
			words[i] = rest
			break
		}
		words[i] = rest[:comma]
		rest = skip_spaces(rest[comma + 1:])
	}
	return
}

@(private = "file")
append_text :: proc "contextless" (output: ^util.String_Buffer, text: string) {
	if len(text) > 0 {
		util.rz_strbuf_append_n(output, raw_data(text), c.size_t(len(text)))
	}
}

// Write the pseudo code of an instruction with count words. An unknown one is
// written as it is, with a space at the end.
@(private = "file")
write_pseudo_code :: proc "contextless" (output: ^util.String_Buffer, words: Words, count: int) {
	words := words
	if count > 2 && words[0] == "xor" && words[1] == words[2] {
		words[0] = "mov"
		words[2] = "0"
	}
	for code in pseudo_codes {
		if code.mnemonic != words[0] {
			continue
		}
		start := 0
		for i := 0; i < len(code.text); i += 1 {
			if code.text[i] == '$' {
				append_text(output, code.text[start:i])
				append_text(output, words[code.text[i + 1] - '0'])
				i += 1
				start = i + 1
			}
		}
		append_text(output, code.text[start:])
		return
	}
	for word, i in words[:count] {
		append_text(output, word)
		append_text(output, " " if i == 0 || i == count - 1 else ",")
	}
}

// Whether the first operand is st0 if only one is written.
@(private = "file")
has_implicit_st0 :: proc "contextless" (mnemonic: string) -> bool {
	switch mnemonic {
	case "fadd", "fcomp", "fdiv", "fiadd", "ficom", "fidiv", "fimul", "fisub", "fmul", "fsub":
		return true
	}
	return false
}

// Whether the pseudo code has the product and both factors.
@(private = "file")
is_product_of_two :: proc "contextless" (mnemonic: string) -> bool {
	switch mnemonic {
	case "fimul", "fmul", "imul", "mul", "mulss":
		return true
	}
	return false
}

// The register which is multiplied by the only operand of an instruction
@(private = "file")
multiplicand :: proc "contextless" (operand: string) -> string {
	if len(operand) == 0 {
		return "al"
	}
	last := operand[len(operand) - 1]
	switch operand[0] {
	case 'q': // qword
		return "rax"
	case 'r': // rax, r8, r8d, r8w, r8b
		switch last {
		case 'd':
			return "eax"
		case 'w':
			return "ax"
		case 'b':
			return "al"
		}
		return "rax"
	case 'e':
		return "eax"
	case 'w': // word
		return "ax"
	}
	if len(operand) == 2 { // cx, di, cl, ch
		return "al" if last == 'l' || last == 'h' else "ax"
	}
	DOUBLE_WORD :: "dword"
	is_double_word := len(operand) >= len(DOUBLE_WORD) && operand[:len(DOUBLE_WORD)] == DOUBLE_WORD
	return "eax" if is_double_word else "al"
}

@(private = "file")
RETURN_SIZE :: 32

// The state of the parser keeps the last value which was written to rax or a
// part of it, for a return.
@(private = "file")
parse :: proc "c" (parser: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	LIMIT :: 256
	assembly := string(assembly)
	if len(assembly) >= LIMIT {
		return false
	}
	words := split_words(assembly)
	count := 0
	for word in words {
		count += int(len(word) > 0)
	}
	if count == 2 && has_implicit_st0(words[0]) {
		words[1], words[2] = "st0", words[1]
		count += 1
	}
	util.rz_strbuf_set(output, "")

	if contains(words[0], "mul") {
		if !is_product_of_two(words[0]) {
			// Written as it is
		} else if count == 2 {
			operand := words[1]
			words[1], words[2] = multiplicand(operand), multiplicand(operand)
			words[3] = operand
		} else if count == 3 {
			words[2], words[3] = words[1], words[2]
		}
	} else if contains(words[0], "lea") {
		address: [LIMIT]u8
		used := 0
		for character in transmute([]u8)words[2] {
			if character != '[' && character != ']' {
				address[used] = character
				used += 1
			}
		}
		words[2] = string(address[:used])
		write_pseudo_code(output, words, count)
		return true
	} else if parser.retleave_asm == nil &&
	   (contains(words[1], "ax") || contains(words[1], "ah") || contains(words[1], "al")) {
		value := ([^]u8)(util.malloc(RETURN_SIZE))
		if value == nil {
			return false
		}
		util.snprintf(value, RETURN_SIZE, "return %.*s", c.int(len(words[2])), raw_data(words[2]))
		parser.retleave_asm = cstring(value)
	} else if contains(words[0], "pop") && contains(words[1], "bp") {
		words[0], words[1] = " ", " "
	} else if parser.retleave_asm != nil {
		value := parser.retleave_asm
		parser.retleave_asm = nil
		defer util.free(rawptr(value))
		if contains(words[0], "ret") {
			util.rz_strbuf_set(output, value)
			return true
		}
	}
	write_pseudo_code(output, words, count)
	return true
}

@(private = "file")
Access_Pattern :: struct {
	expression:             cstring,
	// The groups of the expression. The sign is 0 if it belongs to the displacement.
	register, displacement: int,
	sign:                   int,
}

// -0x18(%rbp)
@(rodata, private = "file")
att_access := Access_Pattern {
	expression   = "(-?(0x)?[0-9a-f]+)\\(%([re][0-9a-z][0-9a-z])\\)",
	register     = 3,
	displacement = 1,
}

// rbp - 0x42. A register such as edx must not be mistaken for the hex number ed.
@(rodata, private = "file")
intel_access := Access_Pattern {
	expression   = "([re][0-9a-z][0-9a-z])\\s*(\\+|-)\\s*((0x)?[0-9a-f]+h?)(?![0-9a-z_])",
	register     = 1,
	displacement = 3,
	sign         = 2,
}

@(private = "file")
read_displacement :: proc "contextless" (text: cstring, length: int) -> (displacement: i64) {
	last := ([^]u8)(text)[length - 1] if length > 0 else 0
	if last == 'h' || last == 'H' {
		// The hexadecimal numbers of MASM
		return i64(libc.strtoll(text, nil, 16))
	}
	displacement, _ = read_integer(text)
	return
}

// Replaces the access to a variable on the stack with its name. Writes to output
// and returns false if text has none.
@(private = "file")
replace_variable :: proc "contextless" (
	parser: ^Parse,
	function: ^Analysis_Function,
	address: u64,
	text: cstring,
	is_att: bool,
	output: ^util.String_Buffer,
) -> bool {
	if parser.var_expr_for_reg_access == nil || function == nil {
		return false
	}
	pattern := &att_access if is_att else &intel_access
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
	match = (^util.Regex_Match)(groups[pattern.displacement])
	displacement := read_displacement(cstring(bytes[match.start:]), int(match.length))
	if pattern.sign != 0 && bytes[(^util.Regex_Match)(groups[pattern.sign]).start] == '-' {
		displacement = -displacement
	}
	variable := parser.var_expr_for_reg_access(function, address, register, displacement)
	if variable == nil {
		return false
	}
	defer util.free(rawptr(variable))

	match = (^util.Regex_Match)(groups[0])
	util.rz_strbuf_append_n(output, bytes, match.start)
	if parser.localvar_only {
		util.rz_strbuf_append(output, variable)
	} else if is_att {
		util.rz_strbuf_appendf(output, "%s(%%%s)", variable, register)
	} else {
		sign: c.int = '-' if displacement < 0 else '+'
		util.rz_strbuf_appendf(output, "%s %c %s", register, sign, variable)
	}
	util.rz_strbuf_append(output, cstring(bytes[match.start + match.length:]))
	return true
}

// Replace an address which is relative to the next instruction with the absolute
// one. The text is changed, and the result is a new one, or nil if there is no
// such address.
@(private = "file")
replace_relative_address :: proc "contextless" (text: [^]u8, next: u64, is_att: bool) -> cstring {
	if is_att {
		BASE :: "(%rip)"
		base := ([^]u8)(util.rz_str_casestr(cstring(text), BASE))
		if base == nil {
			return nil
		}
		base[0] = 0
		start := int(uintptr(base)) - int(uintptr(text))
		for start > 0 && text[start] != ' ' {
			start -= 1
		}
		if start == 0 {
			return nil
		}
		text[start] = 0
		address := next + util.rz_num_math_ut64(nil, cstring(text[start + 1:]))
		return util.rz_str_newf("%s 0x%08llx%s", text, address, base[len(BASE):])
	}
	base := ([^]u8)(util.rz_str_casestr(cstring(text), "[rip"))
	if base == nil {
		return nil
	}
	address := next
	if plus := libc.strchr(cstring(base), '+'); plus != nil {
		address += util.rz_num_get(nil, cstring(plus[1:]))
	}
	if minus := libc.strchr(cstring(base), '-'); minus != nil {
		address -= util.rz_num_get(nil, cstring(minus[1:]))
	}
	end: cstring = "]"
	if found := libc.strchr(cstring(base), ']'); found != nil {
		end = cstring(found)
	}
	base[1] = 0
	return util.rz_str_newf("%s0x%08llx%s", text, address, end)
}

@(private = "file")
substitute :: proc "c" (
	parser: ^Parse,
	function: ^Analysis_Function,
	op: ^Analysis_Op,
	data, output: cstring,
	size: c.int,
) -> c.bool {
	copy := util.rz_str_dup(data)
	if copy == nil {
		return false
	}
	defer util.free(rawptr(copy))
	is_att := libc.strchr(data, '%') != nil
	absolute: cstring
	if parser.subrel {
		absolute = replace_relative_address(([^]u8)(copy), op.addr + u64(op.size), is_att)
	}
	defer util.free(rawptr(absolute))
	text := absolute if absolute != nil else copy

	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	if replace_variable(parser, function, op.addr, text, is_att, &buffer) {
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
rz_parse_plugin_x86_zydis_pseudo: Parse_Plugin = {
	name   = "x86.pseudo",
	desc   = "X86 pseudo syntax",
	parse  = parse,
	subvar = substitute,
}
