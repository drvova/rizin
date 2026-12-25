// SPDX-FileCopyrightText: 2015-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2018-2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Turns the instructions of the PowerPC into pseudo code.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The mnemonic and up to five operands
@(private = "file")
MAX_WORDS :: 6

@(private = "file")
WORD_SIZE :: 128

@(private = "file")
Word :: [WORD_SIZE]u8

@(private = "file")
Number_Text :: [32]u8

@(private = "file")
hexadecimal :: proc "contextless" (text: cstring) -> u64 {
	return u64(libc.strtol(text, nil, 16))
}

@(private = "file")
special_register_name :: proc "contextless" (number: u64, output: ^Number_Text) -> cstring {
	switch u32(number) {
	case 0x000:
		return "mq"
	case 0x001:
		return "xer"
	case 0x004:
		return "rtcu"
	case 0x005:
		return "rtcl"
	case 0x008:
		return "lr"
	case 0x009:
		return "ctr"
	case 0x012:
		return "dsisr"
	case 0x013:
		return "dar"
	case 0x016:
		return "dec"
	case 0x019:
		return "sdr1"
	case 0x01a:
		return "srr0"
	case 0x01b:
		return "srr1"
	case 0x100:
		return "vrsave"
	case 0x10c:
		return "tbrl"
	case 0x10d:
		return "tbru"
	case 0x110:
		return "sprg0"
	case 0x111:
		return "sprg1"
	case 0x112:
		return "sprg2"
	case 0x113:
		return "sprg3"
	case 0x11a:
		return "ear"
	case 0x11c:
		return "tbl"
	case 0x11d:
		return "tbu"
	case 0x11f:
		return "pvr"
	case 0x200:
		return "spefscr"
	case 0x210:
		return "ibat0u"
	case 0x211:
		return "ibat0l"
	case 0x212:
		return "ibat1u"
	case 0x213:
		return "ibat1l"
	case 0x214:
		return "ibat2u"
	case 0x215:
		return "ibat2l"
	case 0x216:
		return "ibat3u"
	case 0x217:
		return "ibat3l"
	case 0x218:
		return "dbat0u"
	case 0x219:
		return "dbat0l"
	case 0x21a:
		return "dbat1u"
	case 0x21b:
		return "dbat1l"
	case 0x21c:
		return "dbat2u"
	case 0x21d:
		return "dbat2l"
	case 0x21e:
		return "dbat3u"
	case 0x21f:
		return "dbat3l"
	case 0x3a8:
		return "ummcr0"
	case 0x3ac:
		return "ummcr1"
	case 0x3a9:
		return "upmc1"
	case 0x3aa:
		return "upmc2"
	case 0x3ab:
		return "usia"
	case 0x3ad:
		return "upmc3"
	case 0x3ae:
		return "upmc4"
	case 0x3b8:
		return "mmcr0"
	case 0x3b9:
		return "pmc1"
	case 0x3ba:
		return "pmc2"
	case 0x3bb:
		return "sia"
	case 0x3bc:
		return "mmcr1"
	case 0x3bd:
		return "pmc3"
	case 0x3be:
		return "pmc4"
	case 0x3bf:
		return "sda"
	case 0x3d0:
		return "dmiss"
	case 0x3d1:
		return "dcmp"
	case 0x3d2:
		return "hash1"
	case 0x3d3:
		return "hash2"
	case 0x3d4:
		return "imiss"
	case 0x3d5:
		return "icmp"
	case 0x3d6:
		return "rpa"
	case 0x3f0:
		return "hid0"
	case 0x3f1:
		return "hid1"
	case 0x3f2:
		return "iabr"
	case 0x3f3:
		return "hid2"
	case 0x3f4:
		return "hid4"
	case 0x3f5:
		return "dabr"
	case 0x3f6:
		return "hid5"
	case 0x3f9:
		return "hid6"
	case 0x3fb:
		return "ictc"
	case 0x3fc:
		return "thrm1"
	case 0x3fd:
		return "thrm2"
	case 0x3fe:
		return "thrm3"
	case 0x3ff:
		return "pir"
	}
	util.snprintf(raw_data(output[:]), len(output), "spr_%u", u32(number))
	return cstring(raw_data(output[:]))
}

// The condition in the first operand of a trap.
@(private = "file")
trap_operator :: proc "contextless" (condition: u64) -> cstring {
	switch u32(condition) {
	case 1, 8:
		return ">"
	case 2, 16:
		return "<"
	case 4, 31:
		return "=="
	case 5, 12:
		return ">="
	case 6, 20:
		return "<="
	case 24:
		return "!="
	}
	return "?"
}

// The operands D and E of the rotations are the first and the last bit of a mask.
// Returns the mask instead of them, nil if the operand is not such a bit.
@(private = "file")
mask_text :: proc "contextless" (words: []cstring, operand: int, output: ^Number_Text) -> cstring {
	if operand < 4 {
		return nil
	}
	mnemonic := words[0]
	mask: u64
	switch {
	case util.rz_str_startswith(mnemonic, "rlwinm") && operand == 4:
		mask = ppc_mask_64(hexadecimal(words[4]) + 32, hexadecimal(words[5]) + 32)
	case (mnemonic == "rldcl" || mnemonic == "rldicl") && operand == 4:
		mask = ppc_mask_64(hexadecimal(words[4]), 63)
	case mnemonic == "rldic" && operand == 4:
		mask = ppc_mask_64(hexadecimal(words[4]), 63 - hexadecimal(words[3]))
	case (mnemonic == "rldcr" || mnemonic == "rldicr") && operand == 4:
		mask = ppc_mask_64(0, hexadecimal(words[4]))
	case util.rz_str_startswith(mnemonic, "rldimi"):
		mask = ppc_mask_64(hexadecimal(words[4]), 63 - hexadecimal(words[3]))
		if operand == 5 {
			mask = ~mask
		}
	case util.rz_str_startswith(mnemonic, "rlwimi"):
		word_mask := ppc_mask_32(u32(hexadecimal(words[4])), u32(hexadecimal(words[5])))
		mask = u64(~word_mask if operand == 5 else word_mask)
	case util.rz_str_startswith(mnemonic, "rlwnm") && operand == 4:
		mask = u64(ppc_mask_32(u32(hexadecimal(words[4])), u32(hexadecimal(words[5]))))
	case:
		return nil
	}
	util.snprintf(raw_data(output[:]), len(output), "0x%llx", mask)
	return cstring(raw_data(output[:]))
}

@(private = "file")
append_string :: proc "contextless" (text: ^util.String_Buffer, part: string) {
	if part != "" {
		util.rz_strbuf_append_n(text, raw_data(part), len(part))
	}
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, words: []cstring, operand: int) {
	buffer: Number_Text = ---
	mnemonic, word := words[0], words[operand]
	replacement := mask_text(words, operand, &buffer)
	if replacement == nil {
		switch mnemonic {
		case "td", "tdi", "tw", "twi":
			if operand == 1 {
				replacement = trap_operator(hexadecimal(word))
			}
		case "mfspr":
			if operand == 2 {
				replacement = special_register_name(hexadecimal(word), &buffer)
			}
		case "mtspr":
			if operand == 1 {
				replacement = special_register_name(hexadecimal(word), &buffer)
			}
		}
	}
	util.rz_strbuf_append(text, replacement if replacement != nil else word)
}

// Returns the number of the operand which the letter at position stands for, or 0
// if it is only text.
@(private = "file")
operand_at :: proc "contextless" (template: ^Ppc_Pseudo_Template, position: int) -> int {
	is_letter :: #force_inline proc "contextless" (character: u8) -> bool {
		return 'A' <= character && character <= 'J'
	}
	character := template.text[position]
	if !is_letter(character) || int(character - 'A') > template.operands {
		return 0
	}
	if position + 1 < len(template.text) && is_letter(template.text[position + 1]) {
		return 0
	}
	return int(character - '@')
}

@(private = "file")
find_template :: proc "contextless" (templates: []Ppc_Pseudo_Template, mnemonic: string) -> ^Ppc_Pseudo_Template {
	for &template in templates {
		if template.mnemonic == mnemonic {
			return &template
		}
	}
	return nil
}

@(private = "file")
append_pseudo_code :: proc "contextless" (text: ^util.String_Buffer, words: []cstring) {
	mnemonic := string(words[0])
	condition_template := find_template(ppc_condition_templates[:], mnemonic)
	template := condition_template
	if template == nil {
		template = find_template(ppc_pseudo_templates[:], mnemonic)
	}
	if template == nil {
		count := 0
		for word in words {
			count += int(!util.str_is_empty(word))
		}
		for word, i in words[:count] {
			util.rz_strbuf_append(text, word)
			util.rz_strbuf_append(text, " " if i == 0 || i == count - 1 else ", ")
		}
		return
	}
	copied := 0
	for i in 0 ..< len(template.text) {
		operand := operand_at(template, i)
		if operand == 0 {
			continue
		}
		append_string(text, template.text[copied:i])
		copied = i + 1
		if condition_template != nil && util.str_is_empty(words[template.operands]) {
			// The field cr0 is not printed. Move the operands to make place for it.
			#reverse for &word, position in words[2:template.operands + 1] {
				word = words[position + 1]
			}
			words[1] = "cr0"
		}
		append_operand(text, words, operand)
	}
	append_string(text, template.text[copied:])
}

// Splits the text into the mnemonic and the operands, the last word gets the rest
// of the text. Longer words are cut. The words which do not exist are empty.
@(private = "file")
split_words :: proc "contextless" (text: [^]u8, words: ^[MAX_WORDS]Word) {
	find :: #force_inline proc "contextless" (text: [^]u8, separator: c.int) -> [^]u8 {
		return ([^]u8)(libc.strchr(cstring(text), separator))
	}
	end := find(text, ' ')
	if end == nil {
		end = find(text, '\t')
	}
	rest := text
	for &word, i in words {
		if i > 0 {
			end = find(rest, ',') if i < MAX_WORDS - 1 else nil
		}
		if end != nil {
			end[0] = 0
		}
		util.rz_str_ncpy(raw_data(word[:]), cstring(rest), len(word))
		if end == nil {
			return
		}
		rest = end[1:]
		for rest[0] == ' ' {
			rest = rest[1:]
		}
	}
}

@(rodata, private = "file")
operators := [?]cstring{"+", "-", "&", "|", "^", ">>", "<<"}

// Replaces "x = x <operator>" by "x <operator>=".
@(private = "file")
use_assignment_operator :: proc "contextless" (text: [^]u8, target: cstring) -> [^]u8 {
	text := text
	long_form, short_form: [64]u8 = ---, ---
	for operator in operators {
		long_length := util.snprintf(raw_data(long_form[:]), len(long_form), "%s = %s %s", target, target, operator)
		if int(long_length) >= len(long_form) {
			continue
		}
		util.snprintf(raw_data(short_form[:]), len(short_form), "%s %s=", target, operator)
		text = util.rz_str_replace(text, cstring(raw_data(long_form[:])), cstring(raw_data(short_form[:])), 0)
	}
	return text
}

@(private = "file")
parse :: proc "c" (_: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	if assembly == "jr ra" {
		util.rz_strbuf_set(output, "return")
		return true
	}
	text := ([^]u8)(util.rz_str_dup(assembly))
	if text == nil {
		return false
	}
	defer util.free(text)
	util.rz_str_replace_char(text, '(', ',')
	util.rz_str_replace_char(text, ')', ' ')
	util.rz_str_trim(text)
	util.rz_strbuf_set(output, "")
	if text[0] == 0 {
		return true
	}

	buffers: [MAX_WORDS]Word
	split_words(text, &buffers)
	words: [MAX_WORDS]cstring
	for &buffer, i in buffers {
		words[i] = cstring(raw_data(buffer[:]))
	}
	is_target_source := words[1] == words[2]
	target := words[1]
	append_pseudo_code(output, words[:])

	code := ([^]u8)(util.rz_str_dup(cstring(util.rz_strbuf_get(output))))
	code = util.rz_str_replace(code, "+ -", "- ", 0)
	code = util.rz_str_replace(code, " + ]", "]  ", 0)
	if is_target_source {
		code = use_assignment_operator(code, target)
	}
	code = util.rz_str_replace(code, ":", "0000", 0)
	util.rz_strbuf_set(output, cstring(code))
	util.free(code)
	return true
}

@(export)
rz_parse_plugin_ppc_cs_pseudo: Parse_Plugin = {
	name  = "ppc.pseudo",
	desc  = "PowerPC pseudo syntax",
	parse = parse,
}
