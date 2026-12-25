// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import util "rz:util/odin"

@(rodata, private = "file")
LEXICON := [?]Pseudo_Grammar {
	{"+iget-wide-volatile", 19, "1 = (wide-volatile) 2 [3]"},
	{"+invoke-interface/range", 23, "call 2 1"},
	{"+invoke-virtual-quick", 21, "call 2 1"},
	{"add-double", 10, "1 = (double)(2 + 3)"},
	{"add-double/2addr", 16, "1 += (double)2"},
	{"add-int", 7, "1 = (int)(2 + 3)"},
	{"add-int/2addr", 13, "1 += 2"},
	{"add-int/lit16", 13, "1 = 2 + 3"},
	{"add-int/lit8", 12, "1 = 2 + 3"},
	{"add-long", 8, "1 = 2 + 3"},
	{"aget", 4, "1 = 2[3]"},
	{"aget-boolean", 12, "1 = (boolean) 2[3]"},
	{"aget-byte", 9, "1 = (byte) 2[3]"},
	{"aget-char", 9, "1 = (char) 2[3]"},
	{"aget-object", 11, "1 = (object) 2[3]"},
	{"aget-short", 10, "1 = (short) 2[3]"},
	{"aget-wide", 9, "1 = (wide) 2[3]"},
	{"and-byte", 8, "1 &= (byte) 2"},
	{"and-int", 7, "1 = (int)(2 & 3)"},
	{"and-long/2addr", 14, "1 &= (long) 2"},
	{"aput", 4, "2[3] = 1"},
	{"aput-boolean", 12, "2[3] = (bool) 1"},
	{"aput-byte", 9, "2[3] = (byte) 1"},
	{"aput-char", 9, "2[3] = (char) 1"},
	{"aput-object", 11, "2[3] = (object) 1"},
	{"aput-short", 10, "2[3] = (short) 1"},
	{"aput-wide", 9, "2[3] = (wide) 1"},
	{"array-length", 12, "1 = Array.length (2)"},
	{"check-cast", 10, "if (1 instanceof 2)"},
	{"cmp-int", 7, "1 = (2 == 3)"},
	{"cmp-long", 8, "1 = (2 == 3)"},
	{"cmpg-double", 11, "1 = (2 == 3)"},
	{"cmpg-float", 10, "1 = (2 == 3)"},
	{"cmpl-double", 11, "1 = (double)(2 == 3)"},
	{"cmpl-float", 10, "1 = (float)(2 == 3)"},
	{"cmpl-int", 8, "1 = (int)(2 == 3)"},
	{"const", 5, "1 = 2"},
	{"const-class", 11, "1 = (class) 2"},
	{"const-string", 12, "1 = (string) 2"},
	{"const-string/jumbo", 18, "1 = (jumbo-string) 2"},
	{"const-wide", 10, "1 = (wide) 2"},
	{"const-wide/16", 13, "1 = 2"},
	{"const-wide/32", 13, "1 = 2"},
	{"const-wide/high16", 17, "1 = 2"},
	{"const/16", 8, "1 = 2"},
	{"const/4", 7, "1 = (wide) 2"},
	{"const/high16", 12, "1 = 2"},
	{"div-double", 10, "1 = (double) 2 / 3"},
	{"div-double/2addr", 16, "1 /= (double) 2"},
	{"div-float", 9, "1 = 2 / 3"},
	{"div-float/2addr", 15, "1 /= (float) 2"},
	{"div-int", 7, "1 = (int)(2 / 3)"},
	{"div-int/2addr", 13, "1 /= 2"},
	{"div-int/lit16", 13, "1 = 2 / 3"},
	{"div-int/lit8", 12, "1 = 2 / 3"},
	{"double-to-int", 13, "1 = (int) 2"},
	{"double-to-long", 14, "1 = (long) 2"},
	{"filled-new-array", 16, "1 = new Array(2)"},
	{"float-to-double", 15, "1 = (double)(float) 2"},
	{"float-to-int", 12, "1 = (int)(float) 2"},
	{"float-to-long", 13, "1 = (long)(float) 2"},
	{"goto/16", 7, "goto 1"},
	{"goto/32", 7, "goto 1"},
	{"if-eq", 5, "if (1 == 2) goto 3"},
	{"if-eqz", 6, "if (!1) goto 2"},
	{"if-ge", 5, "if (1 >= 2) goto 3"},
	{"if-gtz", 6, "if (1 > 0) goto 2"},
	{"if-le", 5, "if (1 <= 2) goto 3"},
	{"if-lt", 5, "if (1 < 2) goto 3"},
	{"if-ltz", 6, "if (1 < 0) goto 2"},
	{"if-ne", 5, "if (1 != 2) goto 3"},
	{"if-nez", 6, "if (1) goto 2"},
	{"iget", 4, "1 = 2[3]"},
	{"iget-boolean", 12, "1 = (bool) 2 [3]"},
	{"iget-byte", 9, "1 = (byte) 2 [3]"},
	{"iget-char", 9, "1 = (char) 2 [3]"},
	{"iget-object", 11, "1 = (2) 3"},
	{"iget-short", 10, "1 = (short) 2 [3]"},
	{"iget-wide", 9, "1 = (wide) 2 [3]"},
	{"instance-of", 11, "1 = insteanceof (2) == 3"},
	{"int-to-byte", 11, "1 = (byte) 2"},
	{"int-to-double", 13, "1 = (double) 2"},
	{"int-to-long", 11, "1 = (long) 2"},
	{"invoke-direct", 13, "call 2 1"},
	{"invoke-direct/range", 19, "call 2 1"},
	{"invoke-interface", 16, "call 2 1"},
	{"invoke-interface/range", 22, "call 2 1"},
	{"invoke-polymorphic", 18, "call polymorphic 2 1"},
	{"invoke-static", 13, "call 2 1"},
	{"invoke-super", 12, "call super 2 1"},
	{"invoke-super/range", 18, "call super 2 1"},
	{"invoke-virtual", 14, "call 2 1"},
	{"invoke-virtual/range", 20, "call 2 1"},
	{"iput", 4, "2[3] = 1"},
	{"iput-boolean", 12, "2[3] = (bool) 1"},
	{"iput-byte", 9, "2[3] = (byte) 1"},
	{"iput-char", 9, "2[3] = (char) 1"},
	{"iput-int", 8, "2[3] = (int) 1"},
	{"iput-object", 11, "2[3] = (object) 1"},
	{"long-to-double", 14, "1 = (double) 2"},
	{"long-to-float", 13, "1 = (float)(long) 2"},
	{"long-to-int", 11, "1 = (int)(long) 2"},
	{"move", 4, "1 = 2"},
	{"move-exception", 14, "1 = exception"},
	{"move-object", 11, "1 = (object) 2"},
	{"move-object/16", 14, "1 = (object) 2"},
	{"move-object/from16", 18, "1 = (object) 2"},
	{"move-result", 11, "1 = result"},
	{"move-result-object", 18, "1 = (object) result"},
	{"move-result-wide", 16, "1 = (wide) result"},
	{"move-wide", 9, "1 = 2"},
	{"move-wide/16", 12, "1 = 2"},
	{"move-wide/from16", 16, "1 = (wide) 2"},
	{"move/16", 7, "1 = 2"},
	{"move/from16", 11, "1 = 2"},
	{"mul-double", 10, "1 = 2 * 3"},
	{"mul-float", 9, "1 = 2 * 3"},
	{"mul-float/2addr", 15, "1 *= 2"},
	{"mul-int", 7, "1 = (int)(2 * 3)"},
	{"mul-int/lit8", 12, "1 = (2 * 3)"},
	{"mul-long", 8, "1 = 2 * 3"},
	{"neg-double", 10, "1 = -2"},
	{"neg-float", 9, "1 = -2"},
	{"neg-long", 8, "1 = -2"},
	{"new-array", 9, "1 = new array (2, 3)"},
	{"new-instance", 12, "1 = 2.new"},
	{"nop", 3, ""},
	{"not-int", 7, "1 = !2"},
	{"or-int", 6, "1 = (int)(2 | 3)"},
	{"or-int/2addr", 12, "1 |= 2"},
	{"or-long", 7, "1 = (long)(2 | 3)"},
	{"packed-switch", 13, "switch 2"},
	{"rem-double", 10, "1 = (double) 2 % 3"},
	{"rem-double/2addr", 16, "1 %= (double) 2"},
	{"rem-float", 9, "1 = (float) 2 % 3"},
	{"rem-float/2addr", 15, "1 %= (float) 2"},
	{"rem-long", 8, "1 = (long) 2 % 3"},
	{"rem-long/2addr", 14, "1 %= 2"},
	{"return-object", 13, "return (object) 1"},
	{"return-void", 11, "return"},
	{"return-wide", 11, "return (wide) 1"},
	{"rsub-int", 8, "1 = 2 - 3"},
	{"sget", 4, "1 = 2"},
	{"sget-boolean", 12, "1 = (bool) 2"},
	{"sget-byte", 9, "1 = (byte) 2"},
	{"sget-char", 9, "1 = (char) 2"},
	{"sget-object", 11, "1 = (object) 2"},
	{"sget-short", 10, "1 = (short) 2"},
	{"shl-int", 7, "1 = (int) 2 << 3"},
	{"shl-int/2addr", 13, "1 <<= 2"},
	{"shl-long", 8, "1 = (long) 2 << 3"},
	{"shr-int", 7, "1 = (int) 2 >> 3"},
	{"shr-long", 8, "1 = (long) 2 >> 3"},
	{"shr-long/2addr", 14, "1 >>= 2"},
	{"sparse-switch", 13, "switch 2"},
	{"sput", 4, "2 = 1"},
	{"sput-boolean", 12, "2 = (bool) 1"},
	{"sput-char", 9, "2 = (char) 1"},
	{"sput-object", 11, "2 = (object) 1"},
	{"sput-wide", 9, "2 = (wide) 1"},
	{"sub-float", 9, "1 = 2 - 3"},
	{"sub-float/2addr", 15, "1 -= 2"},
	{"sub-int", 7, "1 = (int) 2 - 3"},
	{"sub-int/2addr", 13, "1 -= 2"},
	{"sub-long", 8, "1 = (long) 2 - 3"},
	{"sub-long/2addr", 14, "1 -= (long) 2"},
	{"ushl-int/2addr", 14, "1 <<<= 2"},
	{"ushr-int", 8, "1 = (int) 2 >>> 3"},
	{"ushr-int/2addr", 14, "1 >>>= 2"},
	{"ushr-long", 9, "1 = (long) 2 >>> 3"},
	{"xor-byte", 8, "1 = (byte)(2 ^ 3)"},
	{"xor-int", 7, "1 = (int)(2 ^ 3)"},
	{"xor-int/2addr", 13, "1 ^= 2"},
	{"xor-long", 8, "1 = (long)(2 ^ 3)"},
	{"xor-short", 9, "1 = (short)(2 ^ 3)"},
}

@(rodata, private = "file")
REPLACEMENTS := [?]Pseudo_Replace{{"{", "(", 1}, {"}", ")", 1}, {";", "", 1}}

// Split the instruction at its spaces. The registers between braces are one
// token.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := ([^]u8)(util.rz_str_ndup(([^]u8)(assembly), int(length)))
	if text == nil {
		return nil
	}
	is_list, has_list: bool
	write := 0
	for read := 0; read < int(length); read += 1 {
		switch text[read] {
		case ',':
			// Outside of braces the comma is removed, and inside the space.
			if !is_list {
				read += 1
			} else if text[read + 1] == ' ' {
				text[write] = ','
				write += 1
				read += 1
				continue
			}
		case '{':
			is_list = true
			has_list = true
		case '}':
			is_list = false
		}
		text[write] = text[read]
		write += 1
	}
	text[write] = 0
	tokens := util.rz_str_split_duplist(cstring(text), " ", true)
	util.free(text)
	if tokens != nil && has_list {
		for node := tokens.head; node != nil; node = node.next {
			node.val = util.rz_str_replace(([^]u8)(node.val), ",", ", ", 1)
		}
	}
	return tokens
}

@(private = "file")
parse :: proc "c" (parser: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	config := Pseudo_Config {
		replace        = raw_data(&REPLACEMENTS),
		replace_length = len(REPLACEMENTS),
		lexicon        = raw_data(&LEXICON),
		lexicon_length = len(LEXICON),
		max_args       = 4,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, assembly, output)
}

@(export)
rz_parse_plugin_dalvik_pseudo: Parse_Plugin = {
	name  = "dalvik.pseudo",
	desc  = "DALVIK pseudo syntax",
	parse = parse,
}
