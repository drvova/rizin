// SPDX-FileCopyrightText: 2018-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Converts instructions of any architecture to pseudo code with a grammar.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Mirrors RzPseudoGrammar. The digits in grammar are replaced by the tokens of
// the instruction, where 0 is the mnemonic. A '#' and the characters after it up
// to the next white space are ignored, so that "1 = 2 << #16" is possible.
Pseudo_Grammar :: struct {
	mnemonic:        cstring,
	mnemonic_length: c.size_t,
	grammar:         cstring,
}

// Mirrors RzPseudoDirect, the pseudo code of one whole instruction.
Pseudo_Direct :: struct {
	expected: cstring,
	pseudo:   cstring,
}

// Mirrors RzPseudoReplace, which is applied to the pseudo code.
Pseudo_Replace :: struct {
	expected: cstring,
	replace:  cstring,
	// 0 for the first match, 1 for all matches
	flag:     c.int,
}

// Mirrors RzPseudoConfig.
Pseudo_Config :: struct {
	direct:         [^]Pseudo_Direct,
	direct_length:  c.size_t,
	replace:        [^]Pseudo_Replace,
	replace_length: c.size_t,
	lexicon:        [^]Pseudo_Grammar,
	lexicon_length: c.size_t,
	max_args:       c.int,
	// Returns a list of strings, which this package releases, or nil.
	tokenize:       proc "c" (assembly: cstring, length: c.size_t) -> ^util.List,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Pseudo_Grammar) == 24)
	#assert(size_of(Pseudo_Direct) == 16)
	#assert(size_of(Pseudo_Replace) == 24)
	#assert(size_of(Pseudo_Config) == 64)
}

@(private = "file")
find_grammar :: proc "contextless" (config: ^Pseudo_Config, mnemonic: string) -> cstring {
	for &entry in config.lexicon[:config.lexicon_length] {
		if entry.mnemonic_length == len(mnemonic) &&
		   libc.strncmp(entry.mnemonic, cstring(raw_data(mnemonic)), len(mnemonic)) == 0 {
			return entry.grammar
		}
	}
	return nil
}

@(private = "file")
append_grammar :: proc "contextless" (
	output: ^util.String_Buffer,
	grammar: [^]u8,
	tokens: ^util.List,
	max_args: c.int,
) {
	// The text which is not written yet starts here.
	start := 0
	index := 0
	for ; grammar[index] != 0; index += 1 {
		if number := c.int(grammar[index]) - '0'; number > 0 && number < max_args {
			token := cstring(util.rz_list_get_n(tokens, u32(number)))
			util.rz_strbuf_append_n(output, grammar[start:], c.size_t(index - start))
			util.rz_strbuf_append(output, token if token != nil else "?")
			start = index + 1
		} else if grammar[index] == '#' {
			util.rz_strbuf_append_n(output, grammar[start:], c.size_t(index - start))
			start = index + 1
			for grammar[index + 1] != 0 && grammar[index + 1] != ' ' && grammar[index + 1] != '\t' {
				index += 1
			}
		}
	}
	if start < index {
		util.rz_strbuf_append_n(output, grammar[start:], c.size_t(index - start))
	}
}

// Append the pseudo code of assembly to output. Instructions without a grammar
// become inline assembly, and the ones which do nothing have no text.
@(export)
rz_pseudo_convert :: proc "c" (
	config: ^Pseudo_Config,
	assembly: cstring,
	output: ^util.String_Buffer,
) -> c.bool {
	if !util.precondition(config != nil && config.tokenize != nil && config.lexicon != nil) {
		return false
	}
	text := string(assembly)
	if text == "invalid" || text == "nop" || (len(text) >= 5 && text[:5] == "trunc") {
		return true
	}
	for &direct in config.direct[:config.direct_length] {
		if direct.expected == assembly {
			util.rz_strbuf_set(output, direct.pseudo)
			return true
		}
	}
	mnemonic := text[:libc.strcspn(assembly, " ")]
	grammar := find_grammar(config, mnemonic)
	tokens := config.tokenize(assembly, c.size_t(len(text))) if grammar != nil else nil
	if tokens == nil {
		util.rz_strbuf_setf(output, "asm(\"%s\")", assembly)
		return true
	}
	defer util.rz_list_free(tokens)
	append_grammar(output, ([^]u8)(grammar), tokens, config.max_args)
	if config.replace_length == 0 {
		return true
	}
	result := util.rz_strbuf_drain_nofree(output)
	for &entry in config.replace[:config.replace_length] {
		result = util.rz_str_replace(result, entry.expected, entry.replace, entry.flag)
	}
	util.rz_strbuf_set(output, cstring(result))
	util.free(result)
	return true
}
