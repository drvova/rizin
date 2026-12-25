// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of compiled Lua code.
package rz_arch

import "core:c"
import util "rz:util/odin"

// A digit from 1 to 3 is an operand, but not in the text from a # to the next space.
@(private = "file")
lexicon := [?]Pseudo_Grammar {
	{"move", 4, "1 := 2"},
	{"loadi", 5, "1 := 2"},
	{"loadf", 5, "1 := (lua_Number)2"},
	{"loadk", 5, "1 := K[2]"},
	{"loadkx", 6, "1 := K[extra arg]"},
	{"loadfalse", 9, "1 := false"},
	{"lfalseskip", 10, "1 := false; pc++"},
	{"loadtrue", 8, "1 := true"},
	{"loadnil", 7, "r[1], r[1+#1], ..., r[1+2] := nil"},
	{"getupval", 8, "1 := UpValue[2]"},
	{"setupval", 8, "UpValue[2] := 1"},
	{"gettabup", 8, "1 := UpValue[2][K[3]:shortstring]"},
	{"gettable", 8, "1 := r[2][r[3]]"},
	{"geti", 4, "1 := r[2][3]"},
	{"getfield", 8, "1 := 2[K[3]:shortstring]"},
	{"settabup", 8, "UpValue[1][K[2]:shortstring] := RK(3)"},
	{"settable", 8, "r[1][r[2]] := RK(3)"},
	{"seti", 4, "r[1][2] := RK(3)"},
	{"setfield", 8, "1[K[2]:shortstring] := RK(3)"},
	{"newtable", 8, "1 := {} (size = 2,3)"},
	{"self", 4, "2 := 1 (self), 3 := 2[3]"}, // r3=r1 (self), r2=r1['batch_deposit']
	{"addi", 4, "1 := 2 + 3"},
	{"addk", 4, "1 := 2 + K[3]:number"},
	{"subk", 4, "1 := 2 - K[3]:number"},
	{"mulk", 4, "1 := 2 * K[3]:number"},
	{"modk", 4, "1 := 2 % K[3]:number"},
	{"powk", 4, "1 := 2 ^ K[3]:number"},
	{"divk", 4, "1 := 2 / K[3]:number"},
	{"idivk", 5, "1 := 2 // K[3]:number"},
	{"bandk", 5, "1 := 2 & K[3]:integer"},
	{"bork", 4, "1 := 2 & K[3]:integer"},
	{"bxork", 5, "1 := 2 & K[3]:integer"},
	{"shri", 4, "1 := 2 >> 3"},
	{"shli", 4, "1 := 3 << 2"},
	{"add", 3, "1 := 2 + 3"},
	{"sub", 3, "1 := 2 - 3"},
	{"mul", 3, "1 := 2 * 3"},
	{"mod", 3, "1 := 2 % 3"},
	{"pow", 3, "1 := 2 ^ 3"},
	{"div", 3, "1 := 2 / 3"},
	{"idiv", 4, "1 := 2 // 3"},
	{"band", 4, "1 := 2 & 3"},
	{"bor", 3, "1 := 2 | 3"},
	{"bxor", 4, "1 := 2 ~ 3"},
	{"shl", 3, "1 := 2 << 3"},
	{"shr", 3, "1 := 2 >> 3"},
	{"mmbin", 5, "call 3 metamethod over 1 and 2"},
	{"mmbini", 6, "call 3 metamethod over 1 and 2"},
	{"mmbink", 6, "call 3 metamethod over 1 and K[2]"},
	{"unm", 3, "1 := -2"},
	{"bnot", 4, "1 := ~2"},
	{"not", 3, "1 := not 2"},
	{"len", 3, "1 := #R[2] (length operator)"},
	{"concat", 6, "1 := 1..2"},
	{"close", 5, "close all upvalues >= 1"},
	{"tbc", 3, "mark variable 1 \"to be closed\""},
	{"jmp", 3, "goto pc + 1"},
	{"eq", 2, "if ((1 == 2) ~= k) then pc++"},
	{"lt", 2, "if ((1 < 2) ~= k) then pc++"},
	{"le", 2, "if ((1 <= 2) ~= k) then pc++"},
	{"eqk", 3, "if ((1 == K[2]) ~= k) then pc++"},
	{"eqi", 3, "if ((1 == 2) ~= k) then pc++"},
	{"lti", 3, "if ((1 < 2) ~= k) then pc++"},
	{"lei", 3, "if ((1 <= 2) ~= k) then pc++"},
	{"ti", 2, "if ((1 > 2) ~= k) then pc++"},
	{"gei", 3, "if ((1 >= 2) ~= k) then pc++"},
	{"gti", 3, "if ((1 > 2) ~= k) then pc++"},
	{"test", 4, "if (1 != k) then pc++"},
	{"testset", 7, "if (not 2 == k) then pc++ else 1 := 2"},
	{"call", 4, "call 1; (2 in; 2 out)"},
	{"tailcall", 8, "return 1(R[1+#1], ... ,R[1+2-#1])"},
	{"return", 6, "return 1, ... ,r[2+3-#2]"},
	{"return0", 7, "return;"},
	{"return1", 7, "return#1 1"},
	{"forloop", 7, "update counters; if loop continues then pc-=2;"},
	{"forprep", 7, "<check values and prepare counters>; if not to run then pc+=2+#1;"},
	{"tforprep", 8, "create upvalue for r[1 + #3]; pc+=2"},
	{"tforcall", 8, "r[1+#4], ... ,r[1+#3+2] := 1(r[1+#1], r[1+#2]);"},
	{"tforloop", 8, "if r[1+#2] ~= nil then { 1=r[1+#2]; pc -= 2 }"},
	{"setlist", 7, "1[3+i] := r[1+i], #1 <= i <= 2"},
	{"closure", 7, "1 := closure(2)"},
	{"vararg", 6, "1, r[..+#1], ..., r[..+2-#2] = vararg"},
	{"varargprep", 10, "varargs, 1"},
	{"extraarg", 8, "extra (larger) argument for previous opcode (1)"},
}

@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := util.rz_str_ndup(([^]u8)(assembly), int(length))
	if text == nil {
		return nil
	}
	defer util.free(rawptr(text))
	return util.rz_str_split_duplist(text, " ", true)
}

@(private = "file")
parse :: proc "c" (_: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	config := Pseudo_Config {
		lexicon        = raw_data(lexicon[:]),
		lexicon_length = len(lexicon),
		max_args       = 4,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, assembly, output)
}

@(export)
rz_parse_plugin_luac_pseudo: Parse_Plugin = {
	name  = "luac.pseudo",
	desc  = "luac pseudo syntax",
	parse = parse,
}
