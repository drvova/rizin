// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <rz_util.h>
#include "asm-arm.h"
#include "armass16_const.h"

// TODO: only lo registers accessible in thumb arm

typedef struct {
	ut64 off;
	ut32 o; ///< the assembled instruction
	char op[128];
	char opstr[128];
	char *a[16]; /* only 15 arguments can be used! */
} ArmOpcode;

static int strcmpnull(const char *a, const char *b) {
	return (a && b) ? strcmp(a, b) : -1;
}

static const ut64 M_BIT = 0x1;
static const ut64 S_BIT = 0x2;
static const ut64 C_BITS = 0x3c;
static const ut64 DOTN_BIT = 0x40;
static const ut64 DOTW_BIT = 0x80;
static const ut64 L_BIT = 0x100;
static const ut64 X_BIT = 0x200;
static const ut64 TWO_BIT = 0x400;
static const ut64 IE_BIT = 0x800;
static const ut64 ID_BIT = 0x1000;
static const ut64 EA_BIT = 0x2000;
static const ut64 FD_BIT = 0x4000;
static const ut64 T_BIT = 0x8000;
static const ut64 B_BIT = 0x10000;
static const ut64 H_BIT = 0x20000;
static const ut64 D_BIT = 0x40000;
static const ut64 W_BIT = 0x80000;
static const ut64 EIGHT_BIT = 0x100000;
static const ut64 SIXTEEN_BIT = 0x200000;
static const ut64 BB_BIT = 0x400000;
static const ut64 BT_BIT = 0x800000;
static const ut64 TB_BIT = 0x1000000;
static const ut64 TT_BIT = 0x2000000;
static const ut64 RZ_BIT = 0x4000000;
static const ut64 IA_BIT = 0x8000000;
static const ut64 DB_BIT = 0x10000000;
static const ut64 SH_BIT = 0x20000000;
static const ut64 WB_BIT = 0x40000000;
static const ut64 WT_BIT = 0x80000000;
static const ut64 C_MATCH_BIT = 0x100000000;

static char *parse_hints(char *input) {
	if (!strcmpnull(input, "unst")) {
		return "6";
	}
	if (!strcmpnull(input, "un")) {
		return "7";
	}
	if (!strcmpnull(input, "st")) {
		return "14";
	}
	if (!strcmpnull(input, "sy")) {
		return "15";
	}
	return "-1";
}

static st8 iflag(char *input) {
	st8 res = 0;
	rz_str_case(input, false);

	for (; *input; input++) {
		switch (*input) {
		case 'a':
			res |= 0x4;
			break;
		case 'i':
			res |= 0x2;
			break;
		case 'f':
			res |= 0x1;
			break;
		default:
			return -1;
		}
	}
	return res;
}

/// Get the number of the condition at the start of str, or -1
static int thumb_condition(const char *str) {
	static const struct {
		char name[3];
		ut8 code;
	} conditions[] = {
		{ "eq", 0 }, { "ne", 1 }, { "cs", 2 }, { "hs", 2 }, { "cc", 3 }, { "lo", 3 }, { "mi", 4 }, { "pl", 5 }, { "vs", 6 },
		{ "vc", 7 }, { "hi", 8 }, { "ls", 9 }, { "ge", 10 }, { "lt", 11 }, { "gt", 12 }, { "le", 13 }, { "al", 14 }, { "nv", 15 }
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(conditions); i++) {
		if (rz_str_startswith(str, conditions[i].name)) {
			return conditions[i].code;
		}
	}
	return -1;
}

static ut64 cqcheck(char **input) {
	ut64 res = 0;
	ut8 offset = 0;

	const int cond = thumb_condition(*input);
	if (cond != -1) {
		res |= C_MATCH_BIT;
		res |= cond << 2;
		*input += 2;
		offset += 2;
	}
	if (rz_str_startswith(*input, ".n")) {
		res |= DOTN_BIT;
		*input += 2;
		offset += 2;
	} else if (rz_str_startswith(*input, ".w")) {
		res |= DOTW_BIT;
		*input += 2;
		offset += 2;
	}

	if (**input == '\0') {
		return res;
	}
	*input -= offset;
	return 0;
}

static ut64 opmask(char *input, char *opcode, ut64 allowed_mask) {
	ut64 res = 0;

	rz_str_case(input, false);
	if (strlen(opcode) > strlen(input)) {
		return 0;
	}
	if (rz_str_startswith(input, opcode)) {
		input += strlen(opcode);
		res |= M_BIT;
		res |= cqcheck(&input);

		if ((*input == 's') && (S_BIT & allowed_mask)) {
			res |= S_BIT;
			input++;
		}
		res |= cqcheck(&input);

		if ((rz_str_startswith(input, "wb")) && (WB_BIT & allowed_mask)) {
			res |= WB_BIT;
			input += 2;
		} else if ((rz_str_startswith(input, "wt")) && (WT_BIT & allowed_mask)) {
			res |= WT_BIT;
			input += 2;
		}
		res |= cqcheck(&input);
		if ((rz_str_startswith(input, "db")) && (DB_BIT & allowed_mask)) {
			res |= DB_BIT;
			input += 2;
		} else if ((rz_str_startswith(input, "ea")) && (EA_BIT & allowed_mask)) {
			res |= EA_BIT;
			input += 2;
		} else if ((rz_str_startswith(input, "ia")) && (IA_BIT & allowed_mask)) {
			res |= IA_BIT;
			input += 2;
		} else if ((rz_str_startswith(input, "fd")) && (FD_BIT & allowed_mask)) {
			res |= FD_BIT;
			input += 2;
		}
		res |= cqcheck(&input);
		if ((*input == 'l') && (L_BIT & allowed_mask)) {
			res |= L_BIT;
			input++;
		}
		res |= cqcheck(&input);
		if ((rz_str_startswith(input, "bb")) && (BB_BIT & allowed_mask)) {
			res |= BB_BIT;
			input += 2;
		} else if ((rz_str_startswith(input, "tt")) && (TT_BIT & allowed_mask)) {
			res |= TT_BIT;
			input += 2;
		} else if ((rz_str_startswith(input, "bt")) && (BT_BIT & allowed_mask)) {
			res |= BT_BIT;
			input += 2;
		} else if ((rz_str_startswith(input, "tb")) && (TB_BIT & allowed_mask)) {
			res |= TB_BIT;
			input += 2;
		}
		res |= cqcheck(&input);
		if ((*input == 'w') && (W_BIT & allowed_mask)) {
			res |= W_BIT;
			input++;
		}
		if ((*input == 'b') && (B_BIT & allowed_mask)) {
			res |= B_BIT;
			input++;
		} else if ((*input == 'h') && (H_BIT & allowed_mask)) {
			res |= H_BIT;
			input++;
		} else if ((*input == 'd') && (D_BIT & allowed_mask)) {
			res |= D_BIT;
			input++;
		}
		if ((*input == 't') && (T_BIT & allowed_mask) && !(res & W_BIT)) {
			res |= T_BIT;
			input++;
		}
		res |= cqcheck(&input);
		if ((*input == 'r') && (RZ_BIT & allowed_mask)) {
			res |= RZ_BIT;
			input++;
		}
		res |= cqcheck(&input);
		if ((*input == '2') && (TWO_BIT & allowed_mask)) {
			res |= TWO_BIT;
			input++;
		}
		if ((*input == '8') && (EIGHT_BIT & allowed_mask)) {
			res |= EIGHT_BIT;
			input++;
		} else if ((rz_str_startswith(input, "16")) && (SIXTEEN_BIT & allowed_mask)) {
			res |= SIXTEEN_BIT;
			input += 2;
		}
		res |= cqcheck(&input);
		if ((*input == 'l') && (L_BIT & allowed_mask) && (res & TWO_BIT) && !(res & L_BIT)) {
			res |= L_BIT;
			input++;
		}
		if ((*input == 'x') && (X_BIT & allowed_mask)) {
			res |= X_BIT;
			input++;
		}
		res |= cqcheck(&input);
		if ((rz_str_startswith(input, "id")) && (ID_BIT & allowed_mask)) {
			res |= ID_BIT;
			input += 2;
		}
		if ((rz_str_startswith(input, "ie")) && (IE_BIT & allowed_mask)) {
			res |= IE_BIT;
			input += 2;
		}
		res |= cqcheck(&input);
		if ((rz_str_startswith(input, "sh")) && (SH_BIT & allowed_mask) && !(res & SIXTEEN_BIT)) {
			res |= SH_BIT;
			input += 2;
		}
		res |= cqcheck(&input);
		if (!(res & C_MATCH_BIT)) {
			res |= 15 << 2; // nv is the default condition
		}
		if (*input == 0) {
			return res;
		}
	}
	return 0;
}

static ut32 itmask(char *input) {
	ut32 res = 0;
	ut32 i, length;
	rz_str_case(input, false);
	if (2 > strlen(input)) {
		return 0;
	}
	if (rz_str_startswith(input, "it")) {
		input += 2;
		res |= 1; // matched
		if (strlen(input) > 3) {
			return 0;
		}
		res |= (strlen(input) & 0x3) << 4;
		length = strlen(input);
		for (i = 0; i < length; i++, input++) {
			if (*input == 'e') {
				res |= 1 << (3 - i);
				continue;
			}
			if (*input == 't') {
				continue;
			}
			return 0;
		}
		return res;
	}
	return 0;
}

/// Decode str as number of 32 bits, which can be signed, sign extended to 64 bits or unsigned
static ut64 getnum(const char *str, bool *err) {
	char *endptr;
	*err = false;

	if (!str) {
		*err = true;
		return 0;
	}
	while (*str == '$' || *str == '#') {
		str++;
	}
	errno = 0;
	const st64 val = (st64)strtoull(str, &endptr, 0);
	if (str != endptr && *endptr == '\0' && !errno && val >= ST32_MIN && val <= UT32_MAX) {
		return val;
	}
	*err = true;
	return 0;
}

static ut64 getnumbang(const char *str, bool *err) {
	ut64 res;

	if (!str || !*str || !rz_str_endswith(str, "!")) {
		*err = true;
		return 0;
	}
	char *temp = rz_str_ndup(str, strlen(str) - 1);
	if (!temp) {
		return -1;
	}
	*err = false;
	res = getnum(temp, err);
	free(temp);
	return res; // err propagates
}

static st32 firstsigdigit(ut32 num) {
	st32 f = -1;
	st32 b = -1;
	ut32 forwardmask = 0x80000000;
	ut32 backwardmask = 0x1;
	ut32 i;
	for (i = 0; i < 32; i++) {
		if ((forwardmask & num) && (f == -1)) {
			f = i;
		}
		if ((backwardmask & num) && (b == -1)) {
			b = 32 - i;
		}
		forwardmask >>= 1;
		backwardmask <<= 1;
	}

	if ((b - f) < 9) {
		return f;
	}
	return -1;
}

static ut32 getthbimmed(st32 number) {
	ut32 res = 0;
	if (number < 0) {
		res |= 1 << 18;
	}
	number >>= 1;
	res |= ((number & 0xff) << 8);
	number >>= 8;
	res |= (number & 0x07);
	number >>= 3;
	res |= ((number & 0xff) << 24);
	number >>= 8;
	res |= ((number & 0x3) << 16);
	number >>= 2;
	if (number < 0) {
		res |= ((number & 0x1) << 3);
		number >>= 1;
		res |= ((number & 0x1) << 5);
	} else {
		res |= ((!(number & 0x1)) << 3);
		number >>= 1;
		res |= ((!(number & 0x1)) << 5);
	}
	return res;
}

static ut32 getthzeroimmed12(ut32 number) {
	ut32 res = 0;
	res |= (number & 0x800) << 7;
	res |= (number & 0x700) >> 4;
	res |= (number & 0x0ff) << 8;
	return res;
}

static ut32 getthzeroimmed16(ut32 number) {
	ut32 res = 0;
	res |= (number & 0xf000) << 12;
	res |= (number & 0x0800) << 7;
	res |= (number & 0x0700) >> 4;
	res |= (number & 0x00ff) << 8;
	return res;
}

static ut32 getthimmed12(const char *str, bool *err) {
	ut64 num = getnum(str, err);
	if (*err) {
		return 0;
	}

	st32 FSD = 0;
	ut64 result = 0;
	if (num <= 0xff) {
		return num << 8;
	} else if (((num & 0xff00ff00) == 0) && ((num & 0x00ff0000) == ((num & 0x000000ff) << 16))) {
		result |= (num & 0x000000ff) << 8;
		result |= 0x00000010;
		return result;
	} else if (((num & 0x00ff00ff) == 0) && ((num & 0xff000000) == ((num & 0x0000ff00) << 16))) {
		result |= num & 0x0000ff00;
		result |= 0x00000020;
		return result;
	} else if (((num & 0xff000000) == ((num & 0x00ff0000) << 8)) && ((num & 0xff000000) == ((num & 0x0000ff00) << 16)) && ((num & 0xff000000) == ((num & 0x000000ff) << 24))) {
		result |= num & 0x0000ff00;
		result |= 0x00000030;
		return result;
	} else {
		FSD = firstsigdigit(num);
		if (FSD != -1) {
			result |= ((num >> (24 - FSD)) & 0x0000007f) << 8;
			result |= ((8 + FSD) & 0x1) << 15;
			result |= ((8 + FSD) & 0xe) << 3;
			result |= ((8 + FSD) & 0x10) << 14;
			return result;
		} else {
			*err = true;
			return 0;
		}
	}
}

/// Get the number from 0 to 15 which follows the letter of a register, or -1
static int getindex(const char *digits) {
	char *end;
	if (!IS_DIGIT(*digits)) {
		return -1;
	}
	const long index = strtol(digits, &end, 10);
	return *end || index > 15 ? -1 : (int)index;
}

// ret register #; -1 if failed
static st64 getreg(const char *str) {
	int i;
	const char *aliases[] = { "sb", "sl", "fp", "ip", "sp", "lr", "pc", NULL };
	if (!str || !*str) {
		return -1;
	}
	if (*str == 'r') {
		return getindex(str + 1);
	}
	for (i = 0; aliases[i]; i++) {
		if (!strcmpnull(str, aliases[i])) {
			return 9 + i;
		}
	}
	return -1;
}

static st32 getlistmask(char *input) {
	st32 tempres, res = 0;
	int i, j, start, end;
	char *temp = NULL;
	char *otemp = NULL;
	char *temp2 = malloc(strlen(input) + 1);
	if (!temp2) {
		res = -1;
		goto end;
	}
	temp = (char *)malloc(strlen(input) + 1);
	if (!temp) {
		res = -1;
		goto end;
	}
	otemp = temp;
	while (*input != '\0') {
		for (; *input == ' '; input++) {
			;
		}
		for (i = 0; input[i] != ',' && input[i] != '\0'; i++) {
			;
		}
		rz_str_ncpy(temp, input, i + 1);

		input += i;
		if (*input != '\0') {
			input++;
		}

		for (i = 0; temp[i] != '-' && temp[i] != '\0'; i++) {
			;
		}
		if (i == strlen(temp)) {
			tempres = getreg(temp);
			if (tempres == -1 || tempres > 15) {
				res = -1;
				goto end;
			}
			res |= 1 << tempres;
		} else {
			strncpy(temp2, temp, i);
			temp2[i] = 0;
			temp += i + 1;
			start = getreg(temp2);
			if (start == -1 || start > 15) {
				res = -1;
				goto end;
			}
			end = getreg(temp);
			if (end == -1 || end > 15) {
				res = -1;
				goto end;
			}

			if (start > end) {
				res = -1;
				goto end;
			}
			for (j = start; j <= end; j++) {
				res |= 1 << j;
			}
		}
	}
end:
	free(otemp);
	free(temp2);
	return res;
}

static st32 getregmemstart(const char *input) {
	if ((strlen(input) < 1) || (!(*input == '['))) {
		return -1;
	}
	input++;
	return getreg(input);
}

static st32 getregmemstartend(const char *input) {
	st32 res;
	if (!input || (strlen(input) < 2) || (*input != '[') || !rz_str_endswith(input, "]")) {
		return -1;
	}
	input++;
	char *temp = rz_str_ndup(input, strlen(input) - 1);
	if (!temp) {
		return -1;
	}
	res = getreg(temp);
	free(temp);
	return res;
}

static st32 getregmemend(const char *input) {
	st32 res;
	if (!input || !*input || !rz_str_endswith(input, "]")) {
		return -1;
	}

	char *temp = rz_str_ndup(input, strlen(input) - 1);
	if (!temp) {
		return -1;
	}
	res = getreg(temp);
	free(temp);
	return res;
}

static st32 getreglist(const char *input) {
	st32 res;

	if (!input || (strlen(input) < 2) || (*input != '{') || !rz_str_endswith(input, "}")) {
		return -1;
	}
	if (*input) {
		input++;
	}
	char *temp = rz_str_ndup(input, strlen(input) - 1);
	if (!temp) {
		return -1;
	}
	res = getlistmask(temp);
	free(temp);
	return res;
}

static st32 getnummemend(const char *input, bool *err) {
	st32 res;
	*err = false;
	if (!input || !*input || !rz_str_endswith(input, "]")) {
		*err = true;
		return -1;
	}
	char *temp = rz_str_ndup(input, strlen(input) - 1);
	if (!temp) {
		*err = true;
		return -1;
	}
	res = getnum(temp, err);
	free(temp);
	return res;
}

static st32 getnummemendbang(const char *input, bool *err) {
	st32 res;
	*err = false;
	if (!input || (strlen(input) < 2) || (input[strlen(input) - 2] != ']' || !rz_str_endswith(input, "!"))) {
		*err = true;
		return 0;
	}
	char *temp = rz_str_ndup(input, strlen(input) - 2);
	if (!temp) {
		*err = true;
		return 0;
	}
	res = getnum(temp, err);
	free(temp);
	return res;
}

static st32 getregmembang(const char *input) {
	st32 res;
	if (!input || !*input || !rz_str_endswith(input, "!")) {
		return -1;
	}
	char *temp = rz_str_ndup(input, strlen(input) - 1);
	if (!temp) {
		return -1;
	}
	res = getreg(temp);
	free(temp);
	return res;
}

static int getcoproc(const char *str) {
	return str && *str == 'p' ? getindex(str + 1) : -1;
}

static int getcoprocreg(const char *str) {
	return str && *str == 'c' ? getindex(str + 1) : -1;
}

static ut8 interpret_msrbank(char *str, ut8 *spsr) {
	const char fields[] = { 'c', 'x', 's', 'f', 0 };
	int res = 0;
	int i, j;
	if (rz_str_startswith(str, "spsr_")) {
		*spsr = 1;
	} else {
		*spsr = 0;
	}

	if (rz_str_startswith(str, "apsr_")) {
		if (!(strcmp(str + 5, "g"))) {
			return 0x4;
		}
		if (!(strcmp(str + 5, "nzcvq"))) {
			return 0x8;
		}
		if (!(strcmp(str + 5, "nzcvqg"))) {
			return 0xc;
		}
	}
	if (rz_str_startswith(str, "cpsr_") || rz_str_startswith(str, "spsr_")) {
		for (i = 0; str[5 + i]; i++) {
			for (j = 0; fields[j]; j++) {
				if (str[5 + i] == fields[j]) {
					break;
				}
			}
			if (!(fields[j])) {
				return 0;
			}
			res |= 1 << j;
		}
		return res;
	}
	return 0;
}

#define THUMB_SHIFT_ASR 0x2000
#define THUMB_SHIFT_ROR 0x3000

/// Get the encoding of the types and amounts which are valid as second operand
static ut32 thumb_getshift(const char *str, bool *err) {
	// only immediate shifts are ever used by thumb-2. Bit positions are different from ARM.
	const char *shifts[] = {
		"LSL", "LSR", "ASR", "ROR", 0, "RRX"
	};
	char *type = rz_str_dup(str);
	char *arg;
	char *space;
	ut32 res = 0;
	ut32 shift = false;
	*err = false;
	ut32 argn;
	ut32 i;

	rz_str_case(type, true);

	if (!strcmp(type, shifts[5])) {
		// handle RRX alias case
		res |= 3 << 12;
		free(type);
		return res;
	}

	space = strchr(type, ' ');
	if (!space) {
		free(type);
		*err = true;
		return 0;
	}
	*space = 0;
	arg = rz_str_dup(++space);

	for (i = 0; shifts[i]; i++) {
		if (!strcmp(type, shifts[i])) {
			shift = true;
			break;
		}
	}
	if (!shift) {
		*err = true;
		free(type);
		free(arg);
		return 0;
	}
	res |= i << 12;

	argn = getnum(arg, err);
	const bool right = i == 1 || i == 2;
	if (*err || argn > (right ? 32 : 31)) {
		*err = true;
		free(type);
		free(arg);
		return 0;
	}
	if (!argn) {
		// no shift, a zero in the encodings of the other types has another meaning
		res = 0;
	}
	res |= ((argn & 0x1c) << 2);
	res |= ((argn & 0x3) << 14);

	free(type);
	free(arg);
	return res;
}

static st32 getshiftmemend(const char *input) {
	st32 res;
	if (!input || !*input || !rz_str_endswith(input, "]")) {
		return -1;
	}

	char *temp = rz_str_ndup(input, strlen(input) - 1);
	if (!temp) {
		return -1;
	}
	bool err = false;
	res = thumb_getshift(temp, &err);
	free(temp);
	return err ? -1 : res;
}

static ut64 thumb_selector(char *args[]) {
	bool err = false;
	ut64 res = 0;
	ut8 i;
	for (i = 0; i < 15; i++) {
		if (args[i] == NULL) {
			break;
		}
		if (getreg(args[i]) != -1) {
			res |= 1ULL << (i * 4);
			continue;
		}
		getnum(args[i], &err);
		if (!err) {
			res |= 2ULL << (i * 4);
			continue;
		}
		thumb_getshift(args[i], &err);
		if (!err) {
			res |= 3ULL << (i * 4);
			continue;
		}
		if (getcoproc(args[i]) != -1) {
			res |= 4ULL << (i * 4);
			continue;
		}
		if (getcoprocreg(args[i]) != -1) {
			res |= 5ULL << (i * 4);
			continue;
		}
		if (getregmemstart(args[i]) != -1) {
			res |= 6ULL << (i * 4);
			continue;
		}
		if (getregmemstartend(args[i]) != -1) {
			res |= 7ULL << (i * 4);
			continue;
		}
		getnummemend(args[i], &err);
		if (!err) {
			res |= 8ULL << (i * 4);
			continue;
		}
		getnummemendbang(args[i], &err);
		if (!err) {
			res |= 9ULL << (i * 4);
			continue;
		}
		if (getregmembang(args[i]) != -1) {
			res |= 0xAULL << (i * 4);
			continue;
		}
		if (getreglist(args[i]) != -1) {
			res |= 0xBULL << (i * 4);
			continue;
		}
		if (getregmemend(args[i]) != -1) {
			res |= 0xCULL << (i * 4);
			continue;
		}
		if (getshiftmemend(args[i]) != -1) {
			res |= 0xDULL << (i * 4);
			continue;
		}
		getnumbang(args[i], &err);
		if (!err) {
			res |= 0xEULL << (i * 4);
			continue;
		}
		res |= 0xFULL << (i * 4);
	}
	return res;
}

static void arm_opcode_parse(ArmOpcode *ao, const char *str) {
	memset(ao, 0, sizeof(ArmOpcode));
	if (strlen(str) + 1 >= sizeof(ao->op)) {
		return;
	}
	strncpy(ao->op, str, sizeof(ao->op) - 1);
	strcpy(ao->opstr, ao->op);
	char *c = strchr(ao->op, ' ');
	if (!c) {
		return;
	}
	// the last entry is always NULL
	for (size_t i = 0; i < RZ_ARRAY_SIZE(ao->a) - 1; i++) {
		while (*c == ' ') {
			*c++ = '\0';
		}
		if (!*c) {
			break;
		}
		// found start of new argument
		ao->a[i] = c;
		// find end of new argument
		while (*c && *c != ',') {
			if (*c == '{') {
				// reglists like "{r0, r1, r2}" should be a single arg
				c = strchr(c, '}');
				if (!c) {
					return;
				}
			}
			c++;
		}
		if (!*c) {
			rz_str_trim_tail(ao->a[i]);
			break;
		}
		*c = '\0';
		rz_str_trim_tail(ao->a[i]);
		c++;
	}
}

static st32 thumb_getoffset(const char *label, ut64 cur) {
	bool err;
	const ut32 target = getnum(label, &err);
	return (st32)(target - 4 - (ut32)cur);
}

/// Encode the rotation by 0, 8, 16 or 24 bits of the instructions which extend a part of a register
static bool thumb_rotation(const char *str, ut32 *out) {
	bool err;
	const ut32 shift = thumb_getshift(str, &err);
	if (err || (shift && ((shift & 0x0000f010) != THUMB_SHIFT_ROR || shift == THUMB_SHIFT_ROR))) {
		return false;
	}
	*out = (shift & 0x00000060) << 7;
	return true;
}

static st8 std_16bit_2reg(ArmOpcode *ao, ut64 m) {
	ut8 rd = getreg(ao->a[0]);
	ut8 rn = getreg(ao->a[1]);
	if ((rd < 8) && (rn < 8) && !(m & DOTW_BIT)) {
		ao->o |= rd << 8;
		ao->o |= rn << 11;
		return 2;
	}
	return 0;
}

static st8 mem_16bit_2reg(ArmOpcode *ao, ut64 m) {
	ut8 rd = getreg(ao->a[0]);
	ut8 rn = getregmemstart(ao->a[1]);
	if ((rd < 8) && (rn < 8) && !(m & DOTW_BIT)) {
		ao->o |= rd << 8;
		ao->o |= rn << 11;
		return 2;
	}
	return 0;
}

static st8 std_32bit_2reg(ArmOpcode *ao, ut64 m, bool shift) {
	bool err = false;
	ut8 rd = getreg(ao->a[0]);
	ut8 rn = getreg(ao->a[1]);
	if ((rd > 15) || (rn > 15) || (m & DOTN_BIT)) {
		return -1;
	}
	if (m & S_BIT) {
		ao->o |= 1 << 28;
	}
	if (shift) {
		err = false;
		ut32 shiftnum = thumb_getshift(ao->a[2], &err);
		if (err) {
			return -1;
		}
		ao->o |= shiftnum;
		ao->o |= rd << 24;
		ao->o |= rn << 8;
	} else {
		ao->o |= rd;
		ao->o |= rn << 24;
	}
	return 4;
}

static st8 mem_32bit_2reg(ArmOpcode *ao, ut64 m) {
	ut8 rd = getreg(ao->a[0]);
	ut8 rn = getregmemstart(ao->a[1]);
	if ((rd > 15) || (rn > 15) || (m & DOTN_BIT)) {
		return -1;
	}
	ao->o |= rd << 4;
	ao->o |= rn << 24;
	return 4;
}

static st8 std_32bit_3reg(ArmOpcode *ao, ut64 m, bool shift) {
	bool err = false;
	ut8 rd = getreg(ao->a[0]);
	ut8 rn = getreg(ao->a[1]);
	ut8 rm = getreg(ao->a[2]);
	if ((rd > 15) || (rn > 15) || (rm > 15) || (m & DOTN_BIT)) {
		return -1;
	}
	ao->o |= rd;
	ao->o |= rn << 24;
	ao->o |= rm << 8;
	if (shift) {
		err = false;
		ut32 shiftnum = thumb_getshift(ao->a[3], &err);
		if (err) {
			return -1;
		}
		ao->o |= shiftnum;
	}
	if (m & S_BIT) {
		ao->o |= 1 << 28;
	}
	return 4;
}

/// Encode the operands of instructions with the order Rd, Rm, Rn
static st8 std_32bit_3reg_swapped(ArmOpcode *ao, ut64 m) {
	char *rm = ao->a[1];
	ao->a[1] = ao->a[2];
	ao->a[2] = rm;
	return std_32bit_3reg(ao, m, false);
}

static void std_opt_2(ArmOpcode *ao) {
	ao->a[2] = ao->a[1];
	ao->a[1] = ao->a[0];
}

static void std_opt_3(ArmOpcode *ao) {
	ao->a[3] = ao->a[2];
	ao->a[2] = ao->a[1];
	ao->a[1] = ao->a[0];
}

#define THUMB_LOAD (1 << 28)

/// Encode ldc and stc with their addressing modes
static int thumb_coproc_transfer(ArmOpcode *ao, ut64 m, ut64 argt, bool load) {
	bool err = false;
	int reg;
	st32 num = 0;
	switch (argt) {
	case THUMB_COPROC_COREG_BRACKREGBRACK:
		ao->o = 0x00ed0000;
		reg = getregmemstartend(ao->a[2]);
		break;
	case THUMB_COPROC_COREG_BRACKREG_CONSTBRACK:
		ao->o = 0x00ed0000;
		reg = getregmemstart(ao->a[2]);
		num = getnummemend(ao->a[3], &err);
		break;
	case THUMB_COPROC_COREG_BRACKREGBRACK_CONST:
		ao->o = 0x20ec0000;
		reg = getregmemstartend(ao->a[2]);
		num = getnum(ao->a[3], &err);
		break;
	case THUMB_COPROC_COREG_BRACKREG_CONSTBRACKBANG:
		ao->o = 0x20ed0000;
		reg = getregmemstart(ao->a[2]);
		num = getnummemendbang(ao->a[3], &err);
		break;
	default:
		return -1;
	}
	if (err || (num > 1020) || (num < -1020) || (num % 4 != 0)) {
		return -1;
	}
	if (load) {
		ao->o |= THUMB_LOAD;
	}
	if (m & L_BIT) {
		ao->o |= 1 << 30;
	}
	if (m & TWO_BIT) {
		ao->o |= 1 << 20;
	}
	if (num < 0) {
		num = -num;
	} else {
		ao->o |= 1U << 31;
	}
	ao->o |= getcoproc(ao->a[0]);
	ao->o |= getcoprocreg(ao->a[1]) << 4;
	ao->o |= reg << 24;
	ao->o |= (num >> 2) << 8;
	return 4;
}

/// Encode the 32 bit forms of ldm and stm. They need two registers, the forms for one are those of ldr and str.
static int thumb_transfer_multiple(ArmOpcode *ao, bool load, bool before, bool wb, ut32 reg, ut32 list) {
	if (!(list & (list - 1))) {
		if (before || wb) {
			ao->o = 0x40f80408; // offset of 4 bytes
			ao->o |= before ? 0x4 : 0x2;
			ao->o |= wb ? 0x1 : 0;
		} else {
			ao->o = 0xc0f80000;
		}
		for (ut32 i = 0; i < 16; i++) {
			ao->o |= list & (1 << i) ? i << 4 : 0;
		}
	} else {
		ao->o = before ? 0x00e90000 : 0x80e80000;
		ao->o |= wb ? 1 << 29 : 0;
		ao->o |= (list & 0x000000ff) << 8;
		ao->o |= (list & 0x0000ff00) >> 8;
	}
	if (load) {
		ao->o |= THUMB_LOAD;
	}
	ao->o |= reg << 24;
	return 4;
}

/// Check the base register and the variant of ldr and str for the addressing mode
static bool thumb_transfer_valid(ArmOpcode *ao, ut64 m, ut64 argt, bool load) {
	bool offset = true;
	const char *base = ao->a[1];
	switch (argt) {
	case THUMB_REG_CONST:
		return !(m & T_BIT);
	case THUMB_REG_REG_BRACKREGBRACK:
	case THUMB_REG_REG_BRACKREG_CONSTBRACK:
		base = ao->a[2];
		// intentional fallthrough
	case THUMB_REG_BRACKREGBRACK:
	case THUMB_REG_BRACKREG_CONSTBRACK:
		break;
	case THUMB_REG_REG_BRACKREGBRACK_CONST:
	case THUMB_REG_REG_BRACKREG_CONSTBRACKBANG:
		base = ao->a[2];
		// intentional fallthrough
	default:
		offset = false;
		break;
	}
	if ((m & T_BIT) && (!offset || (m & D_BIT))) {
		return false;
	}
	// the encodings with the program counter as base are those of the literals
	const bool pc = base && (getregmemstart(base) == 15 || getregmemstartend(base) == 15);
	return !pc || (load && offset && !(m & T_BIT));
}

// TODO: group similar instructions like for non-thumb
static int thumb_encode(ArmOpcode *ao, ut64 off, const char *str) {
	ut64 m;
	ao->o = UT32_MAX;
	bool err = false;
	if (opmask(ao->op, "udf", 0)) {
		const ut64 num = getnum(ao->a[0], &err);
		if (err || num > 255 || ao->a[1]) {
			return -1;
		}
		ao->o = 0xde;
		ao->o |= num << 8;
		return 2;
	} else if ((m = opmask(ao->op, "add", S_BIT | W_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		if ((m & W_BIT) && ((m & S_BIT) || (argt != THUMB_REG_CONST && argt != THUMB_REG_REG_CONST))) {
			return -1;
		}
		switch (argt) {
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 num = getnum(ao->a[2], &err);

			// only the forms for low registers set the flags in 16 bits
			const bool wide = m & (DOTW_BIT | W_BIT);
			if ((reg1 > 15) || (reg2 > 15)) {
				return -1;
			}

			if (reg2 == 13) {
				if ((reg1 < 8) && (num < 1024) && (num % 4 == 0) && !wide && !(m & S_BIT)) {
					ao->o = 0x00a8;
					ao->o |= reg1;
					ao->o |= (num >> 2) << 8;
					return 2;
				}

				if ((reg1 == 13) && (num < 512) && (num % 4 == 0) && !wide && !(m & S_BIT)) {
					ao->o = 0x00b0;
					ao->o |= (num >> 2) << 8;
					return 2;
				}

				err = false;
				ut32 thnum = getthimmed12(ao->a[2], &err);
				if (!err && (!(m & W_BIT))) {
					ao->o = 0x0df10000;
					ao->o |= reg1;
					ao->o |= thnum;
					if (m & S_BIT) {
						ao->o |= 1 << 28;
					}
					return 4;
				}

				if (num > 4095 || (m & S_BIT)) {
					return -1;
				}

				ao->o = 0x0df20000;
				ao->o |= reg1;
				ao->o |= getthzeroimmed12(num);
				return 4;
			}

			if (num < 8 && !wide) {
				ao->o = 0x001c;
				ao->o |= (num & 0x3) << 14;
				ao->o |= (num >> 2);
				if (std_16bit_2reg(ao, m)) {
					return 2;
				}
			}

			if ((reg1 < 8) && (reg1 == reg2) && (num < 256) && !wide) {
				ao->o = 0x0030;
				ao->o |= reg1;
				ao->o |= num << 8;
				return 2;
			}

			err = false;
			ut32 thnum = getthimmed12(ao->a[2], &err);
			// this encoding is not defined for the program counter
			if (!err && !(m & W_BIT) && reg2 != 15) {
				ao->o = 0x00f10000;
				ao->o |= thnum;
				return std_32bit_2reg(ao, m, false);
			}

			if (num > 4095 || (m & S_BIT)) {
				return -1;
			}

			ao->o = 0x00f20000;
			ao->o |= getthzeroimmed12(num);
			return std_32bit_2reg(ao, m, false);
		} break;
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut32 shift = thumb_getshift(ao->a[3], &err);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15)) {
				return -1;
			}

			if (reg2 == 13) {
				if ((reg1 == reg3) && (!(m & (DOTW_BIT | S_BIT))) && (shift == 0)) {
					ao->o = 0x6844;
					ao->o |= (reg1 & 0x7) << 8;
					ao->o |= (reg1 >> 3) << 15;
					return 2;
				}

				if ((reg1 == 13) && (!(m & (DOTW_BIT | S_BIT))) && (shift == 0)) {
					ao->o = 0x8544;
					ao->o |= reg3 << 11;
					return 2;
				}

				ao->o = 0x0deb0000;
				ao->o |= reg1;
				ao->o |= reg3 << 8;
				ao->o |= shift;
				if (m & S_BIT) {
					ao->o |= 1 << 28;
				}
				return 4;
			}

			if ((reg3 < 8) && (!(m & DOTW_BIT)) && (shift == 0)) {
				ao->o = 0x0018;
				ao->o |= (reg3 >> 2);
				ao->o |= (reg3 & 0x3) << 14;
				if (std_16bit_2reg(ao, m)) {
					return 2;
				}
			}

			if ((reg1 == reg2) && (!(m & (DOTW_BIT | S_BIT))) && (shift == 0)) {
				ao->o = 0x0044;
				ao->o |= (reg1 & 0x7) << 8;
				ao->o |= (reg1 >> 3) << 15;
				ao->o |= reg3 << 11;
				return 2;
			}

			ao->o = 0x00eb0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "adc", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			ao->o = 0x40f10000;
			ao->o |= getthimmed12(ao->a[2], &err);
			if (err) {
				return -1;
			}
			return std_32bit_2reg(ao, m, false);
		} break;
		case THUMB_REG_REG: {
			ao->o = 0x4041;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x40eb0000;
			return std_32bit_3reg(ao, m, false);
		} break;
		case THUMB_REG_REG_SHIFT: {
			std_opt_3(ao);
		}
			// intentional fallthrough
			// a bit naughty, perhaps?
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0x40eb0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "adr", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg = getreg(ao->a[0]);
			st32 label = getnum(ao->a[1], &err);
			if (!(m & DOTW_BIT) && (reg < 8) && (label < 1024) && (label >= 0) && (label % 4 == 0)) {
				ao->o = 0x00a0;
				ao->o |= reg;
				ao->o |= (label / 4) << 8;
				return 2;
			} else if ((label < 0) && (label > -4096)) {
				if (m & DOTN_BIT) {
					// this is explicitly an error
					return -1;
				}
				ao->o = 0xaff20000;
				ao->o |= reg;
				ao->o |= getthzeroimmed12(-label);
				return 4;
			} else if ((label >= 0) && (label < 4096)) {
				if (m & DOTN_BIT) {
					// this is explicitly an error
					return -1;
				}
				ao->o = 0x0ff20000;
				ao->o |= reg;
				ao->o |= getthzeroimmed12(label);
				return 4;
			}
			return -1;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "and", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			ao->o = 0x0040;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x00ea0000;
			return std_32bit_3reg(ao, m, false);
		} break;
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			ut32 imm = getthimmed12(ao->a[2], &err);
			if (err) {
				return -1;
			}
			ao->o = 0x00f00000;
			ao->o |= imm;
			return std_32bit_2reg(ao, m, false);
		} break;
		case THUMB_REG_REG_SHIFT: {
			std_opt_3(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0x00ea0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "asr", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 imm = getnum(ao->a[2], &err);
			if (imm > 32) {
				return -1;
			}
			ao->o = imm ? 0x0010 : 0; // asr 0 is encoded as lsl 0
			ao->o |= (imm & 0x3) << 14;
			ao->o |= (imm & 0x1c) >> 2;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			ao->o = imm ? 0x4fea2000 : 0x4fea0000;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			ao->o |= (imm & 0x3) << 14;
			ao->o |= (imm & 0x1c) << 2;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->o = 0x0041;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x40fa00f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "b", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_CONST: {
			st32 offset = thumb_getoffset(ao->a[0], off);
			if (offset % 2 != 0) {
				return -1;
			}

			if ((m & C_BITS) >= (14 << 2)) { // always
				if ((offset >= -2048) && (offset <= 2046) && (!(m & DOTW_BIT))) {
					ao->o = 0x00e0;
					ao->o |= ((offset / 2 & 0xff) << 8);
					ao->o |= ((offset / 2 & 0x700) >> 8);
					return 2;
				}
				if ((offset < -16777216) || (offset > 16777214) || (offset % 2 != 0)) {
					return -1;
				}
				ao->o = 0x00f00090;
				ao->o |= getthbimmed(offset);
				return 4;
			} else {
				if ((offset >= -256) && (offset <= 254) && (!(m & DOTW_BIT))) {
					ao->o = 0x00d0;
					ao->o |= (ut16)((offset / 2) << 8);
					ao->o |= ((m & C_BITS) >> 2);
					return 2;
				}
				if ((offset < -1048576) || (offset > 1048574) || (offset % 2 != 0)) {
					return -1;
				}

				ao->o = 0x00f00080;
				ao->o |= (ut32)(offset & 0x80000) >> 16;
				ao->o |= (ut32)(offset & 0x40000) >> 13;
				ao->o |= (ut32)(offset & 0x3f000) << 12;
				ao->o |= (ut32)(offset & 0xe00) >> 9;
				ao->o |= (ut32)(offset & 0x1fe) << 7;
				if (offset < 0) {
					ao->o |= 1 << 18;
				}
				ao->o |= (((m & C_BITS) & 0xc) << 28);
				ao->o |= (((m & C_BITS) & 0x30) << 12);
				return 4;
			}
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "bl", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_CONST: {
			st32 offset = thumb_getoffset(ao->a[0], off);
			ao->o = 0x00f000d0;
			if ((offset > 16777214) || (offset < -16777216) || (offset % 2 != 0)) {
				return -1;
			}
			ao->o |= getthbimmed(offset);
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "bx", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG: {
			ut32 reg1 = getreg(ao->a[0]);
			ao->o = 0x0047;
			ao->o |= reg1 << 11;
			return 2;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "blx", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG: {
			ut32 reg1 = getreg(ao->a[0]);
			ao->o = 0x8047;
			ao->o |= reg1 << 11;
			return 2;
		} break;
		case THUMB_CONST: {
			st32 offset = thumb_getoffset(ao->a[0], off);
			ao->o = 0x00f000c0;
			if ((offset > 16777214) || (offset < -16777216) || (offset % 2 != 0)) {
				return -1;
			}
			// relative to Align(PC, 4), the target is an ARM instruction
			offset = RZ_MIN((offset + (st32)(off & 0x2)) & ~3, 16777212);
			ao->o |= getthbimmed(offset);
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "bfc", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST_CONST: {
			if (m & DOTN_BIT) {
				// this is explicitly an error
				return -1;
			}
			ut8 reg1 = getreg(ao->a[0]);
			ut32 lsb = getnum(ao->a[1], &err);
			ut32 width = getnum(ao->a[2], &err);
			ut32 msb = lsb + width - 1;
			if ((lsb > 31) || (width < 1) || (width > 32 - lsb)) {
				return -1;
			}
			ao->o = 0x6ff30000;
			ao->o |= reg1;
			ao->o |= ((lsb & 0x1c) << 2);
			ao->o |= ((lsb & 0x3) << 14);
			ao->o |= (msb << 8);
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "bfi", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_CONST_CONST: {
			ut32 lsb = getnum(ao->a[2], &err);
			ut32 width = getnum(ao->a[3], &err);
			ut32 msb = lsb + width - 1;
			if ((lsb > 31) || (width < 1) || (width > 32 - lsb) || (getreg(ao->a[1]) == 15)) {
				return -1;
			}
			ao->o = 0x60f30000;
			ao->o |= ((lsb & 0x1c) << 2);
			ao->o |= ((lsb & 0x3) << 14);
			ao->o |= (msb << 8);
			return std_32bit_2reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "bic", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			ao->o = 0x8043;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x20ea0000;
			return std_32bit_3reg(ao, m, false);
		} break;
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			ao->o = 0x20f00000;
			ao->o |= getthimmed12(ao->a[2], &err);
			if (err) {
				return -1;
			}
			return std_32bit_2reg(ao, m, false);
		} break;
		case THUMB_REG_REG_SHIFT: {
			std_opt_3(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0x20ea0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "bkpt", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_CONST: {
			ut32 num = getnum(ao->a[0], &err);
			if (num > 255) {
				return -1;
			}
			ao->o = 0x00be;
			ao->o |= num << 8;
			return 2;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "cbnz", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			st32 offset = thumb_getoffset(ao->a[1], off);
			// A target before the instruction can be an address which is not final, see arm_branch()
			if ((reg1 > 7) || (offset > 126) || (offset % 2 != 0)) {
				return -1;
			}
			ao->o = 0x00b9;
			ao->o |= reg1 << 8;
			ao->o |= (offset & 0x3e) << 10;
			ao->o |= (offset & 0x40) >> 5;
			return 2;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "cbz", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			st32 offset = thumb_getoffset(ao->a[1], off);
			// A target before the instruction can be an address which is not final, see arm_branch()
			if ((reg1 > 7) || (offset > 126) || (offset % 2 != 0)) {
				return -1;
			}
			ao->o = 0x00b1;
			ao->o |= reg1 << 8;
			ao->o |= (offset & 0x3e) << 10;
			ao->o |= (offset & 0x40) >> 5;
			return 2;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "cdp", TWO_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_COPROC_CONST_COREG_COREG_COREG: {
			ao->a[5] = "0";
		}
			// intentional fallthrough
		case THUMB_COPROC_CONST_COREG_COREG_COREG_CONST: {
			ut32 coproc = getcoproc(ao->a[0]);
			ut32 opc1 = getnum(ao->a[1], &err);
			ut8 reg1 = getcoprocreg(ao->a[2]);
			ut8 reg2 = getcoprocreg(ao->a[3]);
			ut8 reg3 = getcoprocreg(ao->a[4]);
			ut32 opc2 = getnum(ao->a[5], &err);
			if ((coproc > 15) || (opc1 > 15) || (opc2 > 7)) {
				return -1;
			}
			ao->o = 0x00ee0000;
			if (m & TWO_BIT) {
				ao->o |= 1 << 20;
			}
			ao->o |= coproc;
			ao->o |= opc1 << 28;
			ao->o |= reg1 << 4;
			ao->o |= reg2 << 24;
			ao->o |= reg3 << 8;
			ao->o |= opc2 << 13;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "clrex", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			ao->o = 0xbff32f8f;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "clz", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			ao->o = 0xb0fa80f0;
			ao->a[2] = ao->a[1];
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "cmn", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut32 num = getthimmed12(ao->a[1], &err);
			if (err) {
				return -1;
			}
			ao->o = 0x10f1000f;
			ao->o |= reg1 << 24;
			ao->o |= num;
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->o = 0xc042;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			ao->a[2] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			ao->o = 0x10eb000f;
			return std_32bit_2reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "cmp", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut32 num = getnum(ao->a[1], &err);
			if ((num < 256) && (reg1 < 8) && (!(m & DOTW_BIT))) {
				ao->o = 0x0028;
				ao->o |= reg1;
				ao->o |= num << 8;
				return 2;
			}
			num = getthimmed12(ao->a[1], &err);
			if (err) {
				return -1;
			}
			ao->o = 0xb0f1000f;
			ao->o |= reg1 << 24;
			ao->o |= num;
			return 4;
		} break;
		case THUMB_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ao->o = 0x8042;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			if (!(m & DOTW_BIT)) {
				ao->o = 0x0045;
				ao->o |= ((reg1 & 0x7) << 8);
				ao->o |= ((reg1 & 0x8) << 12);
				ao->o |= reg2 << 11;
				return 2;
			}
			ao->a[2] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 shift = thumb_getshift(ao->a[2], &err);
			ao->o = 0xb0eb000f;
			ao->o |= reg1 << 24;
			ao->o |= reg2 << 8;
			ao->o |= shift;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "cps", ID_BIT | IE_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_OTHER: {
			st8 aif = iflag(ao->a[0]);
			if ((aif <= 0) || (!(m & ID_BIT) == !(m & IE_BIT))) {
				return -1;
			}
			if (!(m & DOTW_BIT)) {
				ao->o = 0x60b6;
				ao->o |= aif << 8;
				if (m & ID_BIT) {
					ao->o |= 1 << 12;
				}
				return 2;
			}
			ao->o = 0xaff30084; // the mode does not change
			ao->o |= aif << 13;
			if (m & ID_BIT) {
				ao->o |= 1 << 1;
			}
			return 4;
		} break;
		case THUMB_OTHER_CONST: {
			st8 aif = iflag(ao->a[0]);
			ut32 mode = getnum(ao->a[1], &err);
			if ((mode > 31) || (aif <= 0) || (!(m & ID_BIT) == !(m & IE_BIT))) {
				return -1;
			}
			ao->o = 0xaff30085;
			ao->o |= mode << 8;
			ao->o |= aif << 13;
			if (m & ID_BIT) {
				ao->o |= 1 << 1;
			}
			return 4;
		} break;
		case THUMB_CONST: {
			ut32 mode = getnum(ao->a[0], &err);
			if ((m & ID_BIT) || (m & IE_BIT) || (mode > 31)) {
				return -1;
			}
			ao->o = 0xaff30081;
			ao->o |= mode << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "dbg", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_CONST: {
			ut32 option = getnum(ao->a[0], &err);
			if (option > 15) {
				return -1;
			}
			ao->o = 0xaff3f080;
			ao->o |= option << 8;
			return 4;
		}
		default:
			return -1;
		}
	} else if (opmask(ao->op, "dmb", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			ao->o = 0xbff35f8f;
			return 4;
		} break;
		case THUMB_OTHER: {
			rz_str_case(ao->a[0], false);
			if (strcmpnull(ao->a[0], "sy")) {
				return -1;
			}
			ao->a[0] = "15";
		}
			// intentional fallthrough
		case THUMB_CONST: {
			ut32 option = getnum(ao->a[0], &err);
			if (option != 15) {
				return -1;
			}
			ao->o = 0xbff3508f;
			ao->o |= option << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "dsb", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			ao->o = 0xbff34f8f;
			return 4;
		}
			// intentional fallthrough
		case THUMB_OTHER: {
			rz_str_case(ao->a[0], false);
			if (!strcmpnull((ao->a[0] = parse_hints(ao->a[0])), "-1")) {
				return -1;
			}
		}
			// intentional fallthrough
		case THUMB_CONST: {
			ut32 option = getnum(ao->a[0], &err);
			if ((option != 6) && (option != 7) && (option != 14) && (option != 15)) {
				return -1;
			}
			ao->o = 0xbff3408f;
			ao->o |= option << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "eor", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST:
			std_opt_2(ao);
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			err = false;
			ut32 imm = getthimmed12(ao->a[2], &err);
			if (err) {
				return -1;
			}
			ao->o = 0x80f00000;
			ao->o |= imm;
			return std_32bit_2reg(ao, m, false);
		} break;
		case THUMB_REG_REG: {
			ao->o = 0x4040;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG:
			ao->a[3] = "lsl 0";
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT:
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0x80ea0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "isb", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			ao->o = 0xbff36f8f;
			return 4;
		}
			// intentional fallthrough
		case THUMB_OTHER: {
			rz_str_case(ao->a[0], false);
			if (strcmpnull(ao->a[0], "sy")) {
				return -1;
			}
			ao->a[0] = "15";
		}
			// intentional fallthrough
		case THUMB_CONST: {
			ut32 option = getnum(ao->a[0], &err);
			if (option != 15) {
				return -1;
			}
			ao->o = 0xbff3608f;
			ao->o |= option << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = itmask(ao->op))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_OTHER: {
			ut16 i;
			const int cond = thumb_condition(ao->a[0]);
			if (cond == -1 || strlen(ao->a[0]) != 2) {
				return -1;
			}
			ao->o = 0x00bf;
			ao->o |= cond << 12;

			ut8 nrcs = (m & 0x30) >> 4;
			ut8 thiset = 0;

			for (i = 0; i < nrcs; i++) {
				thiset = ((m & (1 << (3 - i))) >> (3 - i));
				ao->o |= ((cond & 0x1) ^ thiset) << (11 - i);
			}
			ao->o |= 1 << (11 - i);
			return 2;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "ldc", TWO_BIT | L_BIT))) {
		return thumb_coproc_transfer(ao, m, thumb_selector(ao->a), true);
	} else if ((m = opmask(ao->op, "ldm", DB_BIT | EA_BIT | IA_BIT | FD_BIT))) {
		bool wb = false;
		switch (thumb_selector(ao->a)) {
		case THUMB_REGBANG_LIST: {
			wb = true;
			ao->a[0][strlen(ao->a[0]) - 1] = '\0';
		}
			// intentional fallthrough
		case THUMB_REG_LIST: {
			ut8 reg = getreg(ao->a[0]);
			const ut32 list = getreglist(ao->a[1]);
			const bool loads_base = list & (1 << reg);
			const bool before = m & (DB_BIT | EA_BIT);
			if (!list || (list & 0x2000) || (wb && loads_base)) {
				return -1;
			}
			// The 16 bit form writes the base register back, unless it is loaded
			if (!before && !(list & 0xff00) && (reg < 8) && !(m & DOTW_BIT) && (wb || loads_base)) {
				ao->o = 0x00c8;
				ao->o |= reg;
				ao->o |= list << 8;
				return 2;
			}
			return thumb_transfer_multiple(ao, true, before, wb, reg, list);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "ldr", B_BIT | H_BIT | D_BIT | T_BIT | S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut32 ldrsel = m & (B_BIT | H_BIT | D_BIT);
		if ((m & S_BIT) && !(m & (B_BIT | H_BIT))) {
			return -1;
		}
		// loads of bytes and halfwords to the program counter are the hints pld and pli
		if (!thumb_transfer_valid(ao, m, argt, true) || ((m & (B_BIT | H_BIT)) && (getreg(ao->a[0]) == 15))) {
			return -1;
		}
		switch (argt) {
		case THUMB_REG_CONST:
			ao->a[2] = ao->a[1];
			strcat(ao->a[2], "]");
			ao->a[1] = "[r15";
			// intentional fallthrough
		case THUMB_REG_BRACKREGBRACK:
			if (ao->a[2] == NULL) { // double fallthrough
				ao->a[1][strlen(ao->a[1]) - 1] = '\0';
				ao->a[2] = "0]";
			}
			// intentional fallthrough
		case THUMB_REG_BRACKREG_CONSTBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getregmemstart(ao->a[1]);
			st32 num = getnummemend(ao->a[2], &err);
			if (ldrsel == 0) {
				if (m & T_BIT) {
					if ((num < 0) || (num > 255)) {
						return -1;
					}
					ao->o = 0x50f8000e;
					ao->o |= num << 8;
					return mem_32bit_2reg(ao, m);
				}
				if (reg2 == 15) {
					if ((num > 4095) || (num < -4095)) {
						return -1;
					}
					if ((reg1 < 8) && (num >= 0) && (num < 1024) && (num % 4 == 0) && (!(m & DOTW_BIT))) {
						ao->o = 0x0048;
						ao->o |= reg1;
						ao->o |= (num >> 2) << 8;
						return 2;
					}
					ao->o = 0x5ff80000;
					if (num < 0) {
						num = -num;
					} else {
						ao->o |= 1 << 31;
					}
					ao->o |= reg1 << 4;
					ao->o |= (num & 0xff) << 8;
					ao->o |= (num & 0x0f00) >> 8;
					return 4;
				}
				if ((reg2 == 13) && (reg1 < 8) && (num >= 0) && (num < 1024) && (num % 4 == 0) && (!(m & DOTW_BIT))) {
					ao->o = 0x0098;
					ao->o |= reg1;
					ao->o |= (num >> 2) << 8;
					return 2;
				}
				if ((num >= 0) && (num < 128) && (num % 4 == 0)) {
					ao->o = 0x0068;
					ao->o |= (num >> 4);
					ao->o |= ((num >> 2) & 0x3) << 14;
					if (mem_16bit_2reg(ao, m)) {
						return 2;
					}
				}
				if ((num > 4095) || (num < -255)) {
					return -1;
				}
				if (num >= 0) {
					ao->o = 0xd0f80000;
					ao->o |= (num & 0xff) << 8;
					ao->o |= (num & 0xf00) >> 8;
					return mem_32bit_2reg(ao, m);
				}
				ao->o = 0x50f8000c;
				ao->o |= (-num & 0xff) << 8;
				return mem_32bit_2reg(ao, m);
			} else if (ldrsel == B_BIT) {
				if (m & T_BIT) {
					if ((num < 0) || (num > 255)) {
						return -1;
					}
					ao->o = 0x10f8000e;
					if (m & S_BIT) {
						ao->o |= 1 << 16;
					}
					ao->o |= num << 8;
					return mem_32bit_2reg(ao, m);
				}
				if (reg2 == 15) {
					if ((num > 4095) || (num < -4095)) {
						return -1;
					}
					ao->o = 0x1ff80000;
					if (m & S_BIT) {
						ao->o |= 1 << 16;
					}
					if (num < 0) {
						num = -num;
					} else {
						ao->o |= 1 << 31;
					}
					ao->o |= reg1 << 4;
					ao->o |= (num & 0xff) << 8;
					ao->o |= (num & 0x0f00) >> 8;
					return 4;
				}
				if ((num >= 0) && (num < 32) && (!(m & S_BIT))) {
					ao->o = 0x0078;
					ao->o |= (num >> 2);
					ao->o |= (num & 0x3) << 14;
					if (mem_16bit_2reg(ao, m)) {
						return 2;
					}
				}
				if ((num > 4095) || (num < -255)) {
					return -1;
				}
				if (num >= 0) {
					ao->o = 0x90f80000;
					if (m & S_BIT) {
						ao->o |= 1 << 16;
					}
					ao->o |= (num & 0xff) << 8;
					ao->o |= (num & 0xf00) >> 8;
					return mem_32bit_2reg(ao, m);
				}
				ao->o = 0x10f8000c;
				if (m & S_BIT) {
					ao->o |= 1 << 16;
				}
				ao->o |= -num << 8;
				return mem_32bit_2reg(ao, m);
			} else if (ldrsel == H_BIT) {
				if (m & T_BIT) {
					if ((num < 0) || (num > 255)) {
						return -1;
					}
					ao->o = 0x30f8000e;
					if (m & S_BIT) {
						ao->o |= 1 << 16;
					}
					ao->o |= num << 8;
					return mem_32bit_2reg(ao, m);
				}
				if (reg2 == 15) {
					if ((num > 4095) || (num < -4095)) {
						return -1;
					}
					ao->o = 0x3ff80000;
					if (m & S_BIT) {
						ao->o |= 1 << 16;
					}
					if (num < 0) {
						num = -num;
					} else {
						ao->o |= 1 << 31;
					}
					ao->o |= reg1 << 4;
					ao->o |= (num & 0xff) << 8;
					ao->o |= (num & 0x0f00) >> 8;
					return 4;
				}
				if ((num >= 0) && (num < 64) && (num % 2 == 0) && (!(m & S_BIT))) {
					ao->o = 0x0088;
					ao->o |= (num >> 3);
					ao->o |= ((num >> 1) & 0x3) << 14;
					if (mem_16bit_2reg(ao, m)) {
						return 2;
					}
				}
				if ((num > 4095) || (num < -255)) {
					return -1;
				}
				if (num >= 0) {
					ao->o = 0xb0f80000;
					if (m & S_BIT) {
						ao->o |= 1 << 16;
					}
					ao->o |= (num & 0xff) << 8;
					ao->o |= (num & 0xf00) >> 8;
					return mem_32bit_2reg(ao, m);
				}
				ao->o = 0x30f8000c;
				if (m & S_BIT) {
					ao->o |= 1 << 16;
				}
				ao->o |= -num << 8;
				return mem_32bit_2reg(ao, m);
			} else {
				return -1;
			}
		} break;
		case THUMB_REG_BRACKREGBRACK_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getregmemstartend(ao->a[1]);
			st32 num = getnum(ao->a[2], &err);
			if ((num < -255) || (num > 255)) {
				return -1;
			}
			if (ldrsel == 0) {
				ao->o = 0x50f80009;
			} else if (ldrsel == B_BIT) {
				ao->o = 0x10f80009;
			} else if (ldrsel == H_BIT) {
				ao->o = 0x30f80009;
			} else {
				return -1;
			}
			if (m & S_BIT) {
				ao->o |= 1 << 16;
			}
			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 1;
			}
			ao->o |= num << 8;
			ao->o |= reg1 << 4;
			ao->o |= reg2 << 24;
			return 4;
		} break;
		case THUMB_REG_BRACKREG_CONSTBRACKBANG: {
			st32 num = getnummemendbang(ao->a[2], &err);
			if ((num < -255) || (num > 255)) {
				return -1;
			}
			if (ldrsel == 0) {
				ao->o = 0x50f8000d;
			} else if (ldrsel == B_BIT) {
				ao->o = 0x10f8000d;
			} else if (ldrsel == H_BIT) {
				ao->o = 0x30f8000d;
			} else {
				return -1;
			}
			if (m & S_BIT) {
				ao->o |= 1 << 16;
			}
			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 1;
			}
			ao->o |= num << 8;
			return mem_32bit_2reg(ao, m);
		} break;
		case THUMB_REG_BRACKREG_REGBRACK: {
			ut8 reg3 = getregmemend(ao->a[2]);
			if (reg3 < 8) {
				if (ldrsel == 0) {
					ao->o = 0x0058;
				} else if (ldrsel == B_BIT) {
					if (m & S_BIT) {
						ao->o = 0x0056;
					} else {
						ao->o = 0x005c;
					}
				} else if (ldrsel == H_BIT) {
					if (m & S_BIT) {
						ao->o = 0x005e;
					} else {
						ao->o = 0x005a;
					}
				} else {
					return -1;
				}
				ao->o |= (reg3 & 0x3) << 14;
				ao->o |= (reg3 & 0x4) >> 2;
				if (mem_16bit_2reg(ao, m)) {
					return 2;
				}
			}
			ao->a[2][strlen(ao->a[2]) - 1] = '\0';
			ao->a[3] = "lsl 0]";
		}
			// intentional fallthrough
		case THUMB_REG_BRACKREG_REG_SHIFTBRACK: {
			ut8 reg3 = getreg(ao->a[2]);
			ut32 shift = getshiftmemend(ao->a[3]);

			shift >>= 2;
			if (shift & 0xffffcfff) {
				return -1;
			}

			if (ldrsel == 0) {
				ao->o = 0x50f80000;
			} else if (ldrsel == B_BIT) {
				ao->o = 0x10f80000;
			} else if (ldrsel == H_BIT) {
				ao->o = 0x30f80000;
			} else {
				return -1;
			}
			if (m & S_BIT) {
				ao->o |= 1 << 16;
			}
			ao->o |= reg3 << 8;
			ao->o |= shift;
			return mem_32bit_2reg(ao, m);
		} break;
		case THUMB_REG_REG_BRACKREGBRACK: {
			ao->a[2][strlen(ao->a[2]) - 1] = '\0';
			ao->a[3] = "0]";
		}
			// intentional fallthrough
		case THUMB_REG_REG_BRACKREG_CONSTBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstart(ao->a[2]);
			st32 num = getnummemend(ao->a[3], &err);

			if ((num > 1020) || (num < -1020) || (num % 4 != 0) || (ldrsel != D_BIT)) {
				return -1;
			}
			ao->o = 0x50e90000;
			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 31;
			}
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= (num >> 2) << 8;
			return 4;
		} break;
		case THUMB_REG_REG_BRACKREGBRACK_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstartend(ao->a[2]);
			st32 num = getnum(ao->a[3], &err);
			if ((num > 1020) || (num < -1020) || (num % 4 != 0) || (ldrsel != D_BIT)) {
				return -1;
			}
			ao->o = 0x70e80000;
			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 31;
			}
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= (num >> 2) << 8;
			return 4;
		} break;
		case THUMB_REG_REG_BRACKREG_CONSTBRACKBANG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstart(ao->a[2]);
			st32 num = getnummemendbang(ao->a[3], &err);
			if ((num > 1020) || (num < -1020) || (num % 4 != 0) || (ldrsel != D_BIT)) {
				return -1;
			}
			ao->o = 0x70e90000;
			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 31;
			}
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= (num >> 2) << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "ldrex", B_BIT | H_BIT | D_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut32 ldrsel = m & (B_BIT | H_BIT | D_BIT);
		switch (argt) {
		case THUMB_REG_BRACKREGBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getregmemstartend(ao->a[1]);

			if (ldrsel == B_BIT) {
				ao->o = 0xd0e84f0f;
				ao->o |= reg1 << 4;
				ao->o |= reg2 << 24;
				return 4;
			} else if (ldrsel == H_BIT) {
				ao->o = 0xd0e85f0f;
				ao->o |= reg1 << 4;
				ao->o |= reg2 << 24;
				return 4;
			} else if (ldrsel == 0) {
				ao->a[1][strlen(ao->a[1]) - 1] = '\0';
				ao->a[2] = "0]";
			} else {
				return -1;
			}
		}
			// intentional fallthrough
		case THUMB_REG_BRACKREG_CONSTBRACK: {
			st32 num = getnummemend(ao->a[2], &err);
			if ((ldrsel != 0) || (num < 0) || (num > 1020) || (num % 4 != 0)) {
				return -1;
			}
			ao->o = 0x50e8000f;
			ao->o |= (num >> 2) << 8;
			return mem_32bit_2reg(ao, m);
		} break;
		case THUMB_REG_REG_BRACKREGBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstartend(ao->a[2]);
			if (!(ldrsel & D_BIT)) {
				return -1;
			}
			ao->o = 0xd0e87f00;
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "lsl", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 num = getnum(ao->a[2], &err);
			if (num > 31) {
				return -1;
			}
			ao->o = 0x0000;
			if (std_16bit_2reg(ao, m)) {
				ao->o |= (num & 0x03) << 14;
				ao->o |= num >> 2;
				return 2;
			}
			ao->o = 0x4fea0000;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			ao->o |= (num >> 2) << 4;
			ao->o |= (num & 0x3) << 14;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->o = 0x8040;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x00fa00f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "lsr", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 num = getnum(ao->a[2], &err);
			if (num > 32) {
				return -1;
			}
			ao->o = num ? 0x0008 : 0; // lsr 0 is encoded as lsl 0
			if (std_16bit_2reg(ao, m)) {
				ao->o |= (num & 0x03) << 14;
				ao->o |= (num & 0x1c) >> 2;
				return 2;
			}
			ao->o = num ? 0x4fea1000 : 0x4fea0000;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			ao->o |= (num & 0x1c) << 2;
			ao->o |= (num & 0x3) << 14;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->o = 0xc040;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x20fa00f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mcr", RZ_BIT | TWO_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_COPROC_CONST_REG_COREG_COREG: {
			ao->a[5] = "0";
		}
			// intentional fallthrough
		case THUMB_COPROC_CONST_REG_COREG_COREG_CONST: {
			ut32 coproc = getcoproc(ao->a[0]);
			ut32 opc1 = getnum(ao->a[1], &err);
			ut32 reg1 = getreg(ao->a[2]);
			ut32 coreg1 = getcoprocreg(ao->a[3]);
			ut32 coreg2 = getcoprocreg(ao->a[4]);
			ut32 opc2 = getnum(ao->a[5], &err);

			if ((coproc > 15) || (opc1 > 7) || (reg1 > 15) || (coreg1 > 15) || (coreg2 > 15) || (opc2 > 7) || (m & RZ_BIT)) {
				return -1;
			}

			ao->o = 0x00ee1000;
			if (m & TWO_BIT) {
				ao->o |= 1 << 20;
			}
			ao->o |= coproc;
			ao->o |= opc1 << 29;
			ao->o |= reg1 << 4;
			ao->o |= coreg1 << 24;
			ao->o |= coreg2 << 8;
			ao->o |= opc2 << 13;
			return 4;
		} break;
		case THUMB_COPROC_CONST_REG_REG_COREG: {
			ut32 coproc = getcoproc(ao->a[0]);
			ut32 opc = getnum(ao->a[1], &err);
			ut32 reg1 = getreg(ao->a[2]);
			ut32 reg2 = getreg(ao->a[3]);
			ut32 coreg = getcoprocreg(ao->a[4]);

			if ((coproc > 15) || (opc > 15) || (reg1 > 15) || (reg2 > 15) || (coreg > 15) || (!(m & RZ_BIT))) {
				return -1;
			}

			ao->o = 0x40ec0000;
			if (m & TWO_BIT) {
				ao->o |= 1 << 20;
			}
			ao->o |= coproc;
			ao->o |= opc << 12;
			ao->o |= reg1 << 4;
			ao->o |= reg2 << 24;
			ao->o |= coreg << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mla", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut32 reg4 = getreg(ao->a[3]);
			if (reg4 > 15) {
				return -1;
			}
			ao->o = 0x00fb0000;
			ao->o |= reg4 << 4;

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mls", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut32 reg4 = getreg(ao->a[3]);
			if (reg4 > 15) {
				return -1;
			}
			ao->o = 0x00fb1000;
			ao->o |= reg4 << 4;

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mov", S_BIT | W_BIT | T_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut32 reg1 = getreg(ao->a[0]);
			err = false;
			ut32 num = getnum(ao->a[1], &err);

			if ((reg1 > 15) || ((m & S_BIT) && (m & (W_BIT | T_BIT)))) {
				return -1;
			}

			if ((m & W_BIT) || (m & T_BIT)) {
				ut32 wnum = getnum(ao->a[1], &err);
				if (wnum > 65535) {
					return -1;
				}
				ao->o = 0x40f20000;
				if (m & T_BIT) {
					ao->o |= 1 << 31;
				}
				ao->o |= reg1;
				ao->o |= getthzeroimmed16(wnum);
				return 4;
			}

			if (err) {
				return -1;
			}

			if ((num < 256) && (reg1 < 8) && (!(m & DOTW_BIT))) {
				ao->o = 0x0020;
				ao->o |= reg1;
				ao->o |= num << 8;
				return 2;
			}

			ut32 thnum = getthimmed12(ao->a[1], &err);
			if (err) {
				if ((m & S_BIT) || (num > 65535)) {
					return -1;
				}
				ao->o = 0x40f20000; // movw
				ao->o |= reg1;
				ao->o |= getthzeroimmed16(num);
				return 4;
			}

			ao->o = 0x4ff00000;
			ao->o |= reg1;
			ao->o |= thnum;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		case THUMB_REG_REG: {
			ut32 reg1 = getreg(ao->a[0]);
			ut32 reg2 = getreg(ao->a[1]);

			if ((reg1 > 15) || (reg2 > 15) || (m & (W_BIT | T_BIT))) {
				return -1;
			}

			if ((!(m & S_BIT)) && (!(m & DOTW_BIT))) {
				ao->o = 0x0046;
				ao->o |= (reg1 & 0x7) << 8;
				ao->o |= (reg1 & 0x8) << 12;
				ao->o |= reg2 << 11;
				return 2;
			}

			if ((reg1 < 8) && (reg2 < 8) && (!(m & DOTW_BIT))) {
				ao->o = 0;
				ao->o |= reg1 << 8;
				ao->o |= reg2 << 11;
				return 2;
			}

			ao->o = 0x4fea0000;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mrc", TWO_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_COPROC_CONST_REG_COREG_COREG: {
			ao->a[5] = "0";
		}
			// intentional fallthrough
		case THUMB_COPROC_CONST_REG_COREG_COREG_CONST: {
			ut32 coproc = getcoproc(ao->a[0]);
			ut32 opc1 = getnum(ao->a[1], &err);
			ut32 reg1 = getreg(ao->a[2]);
			ut32 coreg1 = getcoprocreg(ao->a[3]);
			ut32 coreg2 = getcoprocreg(ao->a[4]);
			ut32 opc2 = getnum(ao->a[5], &err);

			if ((coproc > 15) || (opc1 > 7) || (reg1 > 15) || (coreg1 > 15) || (coreg2 > 15) || (opc2 > 7)) {
				return -1;
			}

			ao->o = 0x10ee1000;
			if (m & TWO_BIT) {
				ao->o |= 1 << 20;
			}
			ao->o |= coproc;
			ao->o |= opc1 << 29;
			ao->o |= reg1 << 4;
			ao->o |= coreg1 << 24;
			ao->o |= coreg2 << 8;
			ao->o |= opc2 << 13;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mrrc", TWO_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_COPROC_CONST_REG_REG_COREG: {
			ut32 coproc = getcoproc(ao->a[0]);
			ut32 opc = getnum(ao->a[1], &err);
			ut32 reg1 = getreg(ao->a[2]);
			ut32 reg2 = getreg(ao->a[3]);
			ut32 coreg = getcoprocreg(ao->a[4]);

			if ((coproc > 15) || (opc > 15) || (reg1 > 15) || (reg2 > 15) || (coreg > 15)) {
				return -1;
			}

			ao->o = 0x50ec0000;
			if (m & TWO_BIT) {
				ao->o |= 1 << 20;
			}
			ao->o |= coproc;
			ao->o |= opc << 12;
			ao->o |= reg1 << 4;
			ao->o |= reg2 << 24;
			ao->o |= coreg << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "mrs", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_OTHER: {
			ut32 reg1 = getreg(ao->a[0]);
			rz_str_case(ao->a[1], false);

			if (reg1 > 15) {
				return -1;
			}

			if ((!strcmp(ao->a[1], "cpsr")) || (!strcmp(ao->a[1], "apsr"))) {
				ao->o = 0xeff30080;
				ao->o |= reg1;
				return 4;
			}

			if (!strcmp(ao->a[1], "spsr")) {
				ao->o = 0xfff30080;
				ao->o |= reg1;
				return 4;
			}

			return -1;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "msr", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_OTHER_REG: {
			rz_str_case(ao->a[0], false);
			ut8 spsr = 0;
			ut8 bank = interpret_msrbank(ao->a[0], &spsr);
			ut32 reg1 = getreg(ao->a[1]);

			if ((bank == 0) || (reg1 > 15)) {
				return -1;
			}

			ao->o = 0x80f30080;
			ao->o |= reg1 << 24;
			ao->o |= bank;
			if (spsr != 0) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mul", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg3 = getreg(ao->a[2]);

			ao->o = 0x4043;
			if ((reg1 == reg3) && (std_16bit_2reg(ao, m))) {
				return 2;
			}

			ao->o = 0x00fb00f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "mvn", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			err = false;
			ut32 num = getthimmed12(ao->a[1], &err);

			if ((reg1 > 15) || err) {
				return -1;
			}

			ao->o = 0x6ff00000;
			ao->o |= reg1;
			ao->o |= num;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->a[2] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 shift = thumb_getshift(ao->a[2], &err);

			if ((reg1 > 15) || (reg2 > 15)) {
				return -1;
			}

			ao->o = 0xc043;
			if ((shift == 0) && (std_16bit_2reg(ao, m))) {
				return 2;
			}

			ao->o = 0x6fea0000;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			ao->o |= shift;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "nop", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			if (m & DOTW_BIT) {
				ao->o = 0xaff30080;
				return 4;
			}
			ao->o = 0x00bf;
			return 2;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "orn", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			err = false;
			ut32 num = getthimmed12(ao->a[2], &err);

			if (err) {
				return -1;
			}

			ao->o = 0x60f00000;
			ao->o |= num;
			return (std_32bit_2reg(ao, m, false));
		} break;
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0x60ea0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "orr", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			err = false;
			ut32 num = getthimmed12(ao->a[2], &err);

			if (err) {
				return -1;
			}

			ao->o = 0x40f00000;
			ao->o |= num;
			return std_32bit_2reg(ao, m, false);
		} break;
		case THUMB_REG_REG: {
			ao->o = 0x0043;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0x40ea0000;
			return (std_32bit_3reg(ao, m, true));
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "pkh", BT_BIT | TB_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & TB_BIT) {
				// without a shift it is pkhbt with swapped sources
				char *tmp = ao->a[1];
				ao->a[1] = ao->a[2];
				ao->a[2] = tmp;
				m ^= TB_BIT | BT_BIT;
			}
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ut32 shift = thumb_getshift(ao->a[3], &err);

			if (((m & TB_BIT) && ((shift & 0x00003000) != 0x00002000)) || ((m & BT_BIT) && ((shift & 0x00003000) != 0)) || ((m & (TB_BIT | BT_BIT)) == 0)) {
				return -1;
			}

			ao->o = 0xc0ea0000;
			return (std_32bit_3reg(ao, m, true));
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "pld", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_BRACKREG_CONSTBRACK: {
			ut8 reg1 = getregmemstart(ao->a[0]);
			st32 num = getnummemend(ao->a[1], &err);

			if (reg1 == 15) {
				if ((num < -4095) || (num > 4095)) {
					return -1;
				}
				ao->o = 0x1ff800f0;
				if (num >= 0) {
					ao->o |= 1 << 31;
				} else {
					num = -num;
				}
				ao->o |= (num & 0x0ff) << 8;
				ao->o |= (num & 0xf00) >> 8;
				return 4;
			}

			if ((reg1 > 15) || (num < -255) || (num > 4095)) {
				return -1;
			}

			if (num >= 0) {
				ao->o = 0x90f800f0;
				ao->o |= (num & 0x0ff) << 8;
				ao->o |= (num & 0xf00) >> 8;
				ao->o |= reg1 << 24;
				return 4;
			}
			num = -num;
			ao->o = 0x10f800fc;
			ao->o |= num << 8;
			ao->o |= reg1 << 24;
			return 4;
		} break;
		case THUMB_BRACKREG_REGBRACK: {
			ao->a[1][strlen(ao->a[1]) - 1] = '\0';
			ao->a[2] = "lsl 0]";
		}
			// intentional fallthrough
		case THUMB_BRACKREG_REG_SHIFTBRACK: {
			ut8 reg1 = getregmemstart(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 shift = getshiftmemend(ao->a[2]) >> 2;

			if ((reg1 > 14) || (reg2 > 15) || ((shift & 0xffffcfff) != 0)) {
				return -1;
			}

			ao->o = 0x10f800f0;
			ao->o |= reg1 << 24;
			ao->o |= reg2 << 8;
			ao->o |= shift;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "pli", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_BRACKREG_CONSTBRACK: {
			ut8 reg1 = getregmemstart(ao->a[0]);
			st32 num = getnummemend(ao->a[1], &err);

			if (reg1 == 15) {
				if ((num < -4095) || (num > 4095)) {
					return -1;
				}
				ao->o = 0x1ff900f0;
				if (num >= 0) {
					ao->o |= 1 << 31;
				} else {
					num = -num;
				}
				ao->o |= (num & 0x0ff) << 8;
				ao->o |= (num & 0xf00) >> 8;
				return 4;
			}

			if ((reg1 > 15) || (num < -255) || (num > 4095)) {
				return -1;
			}

			if (num >= 0) {
				ao->o = 0x90f900f0;
				ao->o |= (num & 0x0ff) << 8;
				ao->o |= (num & 0xf00) >> 8;
				ao->o |= reg1 << 24;
				return 4;
			}
			num = -num;
			ao->o = 0x10f900fc;
			ao->o |= num << 8;
			ao->o |= reg1 << 24;
			return 4;
		} break;
		case THUMB_BRACKREG_REGBRACK: {
			ao->a[1][strlen(ao->a[1]) - 1] = '\0';
			ao->a[2] = "lsl 0]";
		}
			// intentional fallthrough
		case THUMB_BRACKREG_REG_SHIFTBRACK: {
			ut8 reg1 = getregmemstart(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 shift = getshiftmemend(ao->a[2]) >> 2;

			if ((reg1 > 14) || (reg2 > 15) || ((shift & 0xffffcfff) != 0)) {
				return -1;
			}

			ao->o = 0x10f900f0;
			ao->o |= reg1 << 24;
			ao->o |= reg2 << 8;
			ao->o |= shift;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "pop", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_LIST: {
			st32 list = getreglist(ao->a[0]);
			if ((list <= 0) || ((list & (1 << 13)) != 0)) {
				return -1;
			}
			if ((!(m & DOTW_BIT)) && ((list & 0x00007f00) == 0)) {
				ao->o = 0x00bc;
				ao->o |= (list & 0x8000) >> 15;
				ao->o |= (list & 0xff) << 8;
				return 2;
			}
			return thumb_transfer_multiple(ao, true, false, true, 13, list);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "push", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_LIST: {
			st32 list = getreglist(ao->a[0]);
			if ((list <= 0) || ((list & 0x0000a000) != 0)) {
				return -1;
			}
			if ((!(m & DOTW_BIT)) && ((list & 0x00001f00) == 0)) {
				ao->o = 0x00b4;
				ao->o |= (list & 0x4000) >> 14;
				ao->o |= (list & 0xff) << 8;
				return 2;
			}
			return thumb_transfer_multiple(ao, false, true, true, 13, list);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "qadd", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & SIXTEEN_BIT) {
				ao->o = 0x90fa10f0;
			} else if (m & EIGHT_BIT) {
				ao->o = 0x80fa10f0;
			} else {
				ao->o = 0x80fa80f0;
				return std_32bit_3reg_swapped(ao, m);
			}

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "qasx", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xa0fa10f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "qdadd", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x80fa90f0;
			return std_32bit_3reg_swapped(ao, m);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "qdsub", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x80fab0f0;
			return std_32bit_3reg_swapped(ao, m);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "qsax", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xe0fa10f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "qsub", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & SIXTEEN_BIT) {
				ao->o = 0xd0fa10f0;
			} else if (m & EIGHT_BIT) {
				ao->o = 0xc0fa10f0;
			} else {
				ao->o = 0x80faa0f0;
				return std_32bit_3reg_swapped(ao, m);
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "rbit", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			ao->a[2] = ao->a[1];
			ao->o = 0x90faa0f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "rev", SIXTEEN_BIT | SH_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			if (m & SIXTEEN_BIT) {
				ao->o = 0x40ba;
			} else if (m & SH_BIT) {
				ao->o = 0xc0ba;
			} else {
				ao->o = 0x00ba;
			}

			if (std_16bit_2reg(ao, m)) {
				return 2;
			}

			if (m & SIXTEEN_BIT) {
				ao->o = 0x90fa90f0;
			} else if (m & SH_BIT) {
				ao->o = 0x90fab0f0;
			} else {
				ao->o = 0x90fa80f0;
			}
			ao->a[2] = ao->a[1];
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "rfe", IA_BIT | FD_BIT | DB_BIT | EA_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut32 wb = 0;
		switch (argt) {
		case THUMB_REGBANG: {
			ao->a[0][strlen(ao->a[0]) - 1] = '\0';
			wb = 0x20000000;
		}
			// intentional fallthrough
		case THUMB_REG: {
			ut8 reg1 = getreg(ao->a[0]);

			if (reg1 > 15) {
				return -1;
			}

			if ((m & DB_BIT) || (m & EA_BIT)) {
				ao->o = 0x10e800c0;
			} else {
				ao->o = 0x90e900c0;
			}

			ao->o |= reg1 << 24;
			ao->o |= wb;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "ror", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 num = getnum(ao->a[2], &err);

			if ((reg1 > 15) || (reg2 > 15) || (num > 31) || (num < 1)) {
				return -1;
			}

			ao->o = 0x4fea3000;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			ao->o |= (num & 0x3) << 14;
			ao->o |= (num & 0x1c) << 2;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->o = 0xc041;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x60fa00f0;
			return (std_32bit_3reg(ao, m, false));
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "rrx", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);

			if ((reg1 > 15) || (reg2 > 15)) {
				return -1;
			}

			ao->o = 0x4fea3000;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			if (m & S_BIT) {
				ao->o |= 1 << 28;
			}
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "rsb", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			err = false;
			ut32 num = getthimmed12(ao->a[2], &err);

			if (err) {
				return -1;
			}

			ao->o = 0x4042;
			if ((num == 0) && std_16bit_2reg(ao, m)) {
				return 2;
			}

			ao->o = 0xc0f10000;
			ao->o |= num;
			return (std_32bit_2reg(ao, m, false));
		} break;
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0xc0eb0000;
			return (std_32bit_3reg(ao, m, true));
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sadd", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & SIXTEEN_BIT) {
				ao->o = 0x90fa00f0;
			} else if (m & EIGHT_BIT) {
				ao->o = 0x80fa00f0;
			} else {
				return -1;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sasx", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xa0fa00f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sbc", S_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			ao->o = 0x8041;
			if (std_16bit_2reg(ao, m)) {
				return 2;
			}
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ao->o = 0x60eb0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			ao->o = 0x60f10000;
			err = false;
			ut32 num = getthimmed12(ao->a[2], &err);

			if (err) {
				return -1;
			}
			ao->o |= num;

			return std_32bit_2reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sbfx", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_CONST_CONST: {
			ut32 lsb = getnum(ao->a[2], &err);
			ut32 width = getnum(ao->a[3], &err);
			if ((lsb > 31) || (width < 1) || (width > 32 - lsb)) {
				return -1;
			}
			ao->o = 0x40f30000;
			ao->o |= ((lsb & 0x1c) << 2);
			ao->o |= ((lsb & 0x3) << 14);
			ao->o |= ((width - 1) << 8);
			return std_32bit_2reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sdiv", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x90fbf0f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sel", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xa0fa80f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "setend", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_OTHER: {
			rz_str_case(ao->a[0], false);
			ao->o = 0x50b6;
			if (!(strcmpnull(ao->a[0], "be"))) {
				ao->o |= 1 << 11;
				return 2;
			} else if (!(strcmpnull(ao->a[0], "le"))) {
				return 2;
			} else {
				return -1;
			}
			break;
		}
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sev", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE:
			if (m & DOTW_BIT) {
				ao->o = 0xaff30480;
				return 4;
			} else {
				ao->o = 0x40bf;
				return 2;
			}
			break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "shadd", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & SIXTEEN_BIT) {
				ao->o = 0x90fa20f0;
			} else if (m & EIGHT_BIT) {
				ao->o = 0x80fa20f0;
			} else {
				return -1;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "shasx", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xa0fa20f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "shsax", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xe0fa20f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "shsub", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & SIXTEEN_BIT) {
				ao->o = 0xd0fa20f0;
			} else if (m & EIGHT_BIT) {
				ao->o = 0xc0fa20f0;
			} else {
				return -1;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "smc", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_CONST: {
			err = false;
			ut32 num = getnum(ao->a[0], &err);

			if (err || (num > 15)) {
				return -1;
			}

			ao->o = 0xf0f70080;
			ao->o |= num << 24;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smla", BB_BIT | BT_BIT | TB_BIT | TT_BIT | WB_BIT | WT_BIT | L_BIT | D_BIT | X_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getreg(ao->a[3]);

			const ut64 part = m & (BB_BIT | BT_BIT | TB_BIT | TT_BIT | WB_BIT | WT_BIT | D_BIT);
			if ((part & (part - 1)) || ((m & X_BIT) && part != D_BIT) || ((m & L_BIT) && (part & (WB_BIT | WT_BIT)))) {
				return -1;
			}
			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15) || (m & DOTN_BIT)) {
				return -1;
			}
			if (m & L_BIT) {
				if (m & BB_BIT) {
					ao->o = 0xc0fb8000;
				} else if (m & BT_BIT) {
					ao->o = 0xc0fb9000;
				} else if (m & TB_BIT) {
					ao->o = 0xc0fba000;
				} else if (m & TT_BIT) {
					ao->o = 0xc0fbb000;
				} else if (m & D_BIT) {
					ao->o = 0xc0fbc000;
					if (m & X_BIT) {
						ao->o |= 1 << 12;
					}
				} else {
					ao->o = 0xc0fb0000;
				}
				ao->o |= reg1 << 4;
				ao->o |= reg2;
				ao->o |= reg3 << 24;
				ao->o |= reg4 << 8;
				return 4;
			}
			if (m & BB_BIT) {
				ao->o = 0x10fb0000;
				ao->o |= reg4 << 4;
				return std_32bit_3reg(ao, m, false);
			}
			if (m & BT_BIT) {
				ao->o = 0x10fb1000;
				ao->o |= reg4 << 4;
				return std_32bit_3reg(ao, m, false);
			}
			if (m & TB_BIT) {
				ao->o = 0x10fb2000;
				ao->o |= reg4 << 4;
				return std_32bit_3reg(ao, m, false);
			}
			if (m & TT_BIT) {
				ao->o = 0x10fb3000;
				ao->o |= reg4 << 4;
				return std_32bit_3reg(ao, m, false);
			}
			if (m & D_BIT) {
				ao->o = 0x20fb0000;
				if (m & X_BIT) {
					ao->o |= 1 << 12;
				}
				ao->o |= reg4 << 4;
				return std_32bit_3reg(ao, m, false);
			}
			if (m & WB_BIT) {
				ao->o = 0x30fb0000;
				ao->o |= reg4 << 4;
				return std_32bit_3reg(ao, m, false);
			}
			if (m & WT_BIT) {
				ao->o = 0x30fb1000;
				ao->o |= reg4 << 4;
				return std_32bit_3reg(ao, m, false);
			}
			return -1;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smlsd", X_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg4 = getreg(ao->a[3]);

			if (reg4 > 15) {
				return -1;
			}
			ao->o = 0x40fb0000;
			if (m & X_BIT) {
				ao->o |= 1 << 12;
			}
			ao->o |= reg4 << 4;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smlsld", X_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getreg(ao->a[3]);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15) || (m & DOTN_BIT)) {
				return -1;
			}
			ao->o = 0xd0fbc000;

			if (m & X_BIT) {
				ao->o |= 1 << 12;
			}

			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= reg4 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smmla", RZ_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg4 = getreg(ao->a[3]);

			if (reg4 > 15) {
				return -1;
			}
			ao->o = 0x50fb0000;
			if (m & RZ_BIT) {
				ao->o |= 1 << 12;
			}
			ao->o |= reg4 << 4;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smmls", RZ_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg4 = getreg(ao->a[3]);

			if (reg4 > 15) {
				return -1;
			}
			ao->o = 0x60fb0000;
			if (m & RZ_BIT) {
				ao->o |= 1 << 12;
			}
			ao->o |= reg4 << 4;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smmul", RZ_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x50fb00f0;
			if (m & RZ_BIT) {
				ao->o |= 1 << 12;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smuad", X_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x20fb00f0;
			if (m & X_BIT) {
				ao->o |= 1 << 12;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smul", BB_BIT | BT_BIT | TB_BIT | TT_BIT | WB_BIT | WT_BIT | L_BIT))) {
		const ut64 part = m & (BB_BIT | BT_BIT | TB_BIT | TT_BIT | WB_BIT | WT_BIT);
		if ((part & (part - 1)) || (part && (m & L_BIT))) {
			return -1;
		}
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & BB_BIT) {
				ao->o = 0x10fb00f0;
			} else if (m & BT_BIT) {
				ao->o = 0x10fb10f0;
			} else if (m & TB_BIT) {
				ao->o = 0x10fb20f0;
			} else if (m & TT_BIT) {
				ao->o = 0x10fb30f0;
			} else if (m & WB_BIT) {
				ao->o = 0x30fb00f0;
			} else if (m & WT_BIT) {
				ao->o = 0x30fb10f0;
			} else {
				return -1;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		case THUMB_REG_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getreg(ao->a[3]);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15) || (m & DOTN_BIT) || (!(m & L_BIT))) {
				return -1;
			}

			ao->o = 0x80fb0000;
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= reg4 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "smusd", X_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x40fb00f0;
			if (m & X_BIT) {
				ao->o |= 1 << 12;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "srs", DB_BIT | FD_BIT | IA_BIT | EA_BIT))) {
		ut32 w = 0;
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_CONSTBANG: {
			ao->a[0][strlen(ao->a[0]) - 1] = '\0';
			w = 1;
		}
			// intentional fallthrough
		case THUMB_CONST: {
			ut32 num = getnum(ao->a[0], &err);
			if (num > 31) {
				return -1;
			}
			if ((m & DB_BIT) || (m & FD_BIT)) {
				ao->o = 0x0de800c0;
			} else {
				ao->o = 0x8de900c0;
			}
			ao->o |= num << 8;
			ao->o |= w << 29;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "ssat", SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_CONST_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut32 num = getnum(ao->a[1], &err) - 1;
			ut8 reg2 = getreg(ao->a[2]);
			ut32 shift = thumb_getshift(ao->a[3], &err);

			if (err || (reg1 > 15) || (reg2 > 15) || (num > 31) || (shift & 0x00001000) || (shift == THUMB_SHIFT_ASR) || ((m & SIXTEEN_BIT) && (shift || num > 15))) {
				return -1;
			}

			if (shift & 0x00002000) {
				shift |= 0x20000000;
				shift &= 0xffffdfff;
			}

			if (m & SIXTEEN_BIT) {
				ao->o = 0x20f30000;
			} else {
				ao->o = 0x00f30000;
			}

			ao->o |= reg1;
			ao->o |= reg2 << 24;
			ao->o |= num << 8;
			ao->o |= shift;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "ssax", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xe0fa00f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "ssub", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & EIGHT_BIT) {
				ao->o = 0xc0fa00f0;
			} else if (m & SIXTEEN_BIT) {
				ao->o = 0xd0fa00f0;
			} else {
				return -1;
			}
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "stc", L_BIT | TWO_BIT))) {
		return thumb_coproc_transfer(ao, m, thumb_selector(ao->a), false);
	} else if ((m = opmask(ao->op, "stm", FD_BIT | DB_BIT | IA_BIT | EA_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		bool wb = false;
		switch (argt) {
		case THUMB_REGBANG_LIST: {
			wb = true;
			ao->a[0][strlen(ao->a[0]) - 1] = '\0';
		}
			// intentional fallthrough
		case THUMB_REG_LIST: {
			ut8 reg = getreg(ao->a[0]);
			st32 list = getreglist(ao->a[1]);
			if ((list <= 0) || ((list & 0x0000a000) != 0)) {
				return -1;
			}

			if ((!(m & DOTW_BIT)) && ((list & 0x0000ff00) == 0) && (!(m & (FD_BIT | DB_BIT))) && wb && (reg < 8)) {
				ao->o = 0x00c0;
				ao->o |= (list & 0x000000ff) << 8;
				ao->o |= reg;
				return 2;
			}

			return thumb_transfer_multiple(ao, false, m & (FD_BIT | DB_BIT), wb, reg, list);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "str", B_BIT | T_BIT | D_BIT | H_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut32 strsel = m & (B_BIT | H_BIT | D_BIT);
		if (!thumb_transfer_valid(ao, m, argt, false)) {
			return -1;
		}
		switch (argt) {
		case THUMB_REG_BRACKREGBRACK:
			if (ao->a[2] == NULL) { // double fallthrough
				ao->a[1][strlen(ao->a[1]) - 1] = '\0';
				ao->a[2] = "0]";
			}
			// intentional fallthrough
		case THUMB_REG_BRACKREG_CONSTBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getregmemstart(ao->a[1]);
			st32 num = getnummemend(ao->a[2], &err);
			if (m & T_BIT) {
				if ((num < 0) || (num > 255)) {
					return -1;
				}
				if (strsel == 0) {
					ao->o = 0x40f8000e;
				} else if (strsel == H_BIT) {
					ao->o = 0x20f8000e;
				} else if (strsel == B_BIT) {
					ao->o = 0x00f8000e;
				} else {
					return -1;
				}
				ao->o |= num << 8;
				return mem_32bit_2reg(ao, m);
			}

			if ((strsel == 0) && (reg2 == 13) && (num >= 0) && (num < 1024) && ((num % 4) == 0) && (reg1 < 8) && (!(m & DOTW_BIT))) {
				ao->o = 0x0090;
				ao->o |= reg1;
				ao->o |= (num >> 2) << 8;
				return 2;
			}

			bool t1form = false;
			if ((strsel == 0) && (num < 128) && (num >= 0) && (num % 4 == 0)) {
				ao->o = 0x0060;
				ao->o |= (num >> 4);
				ao->o |= ((num >> 2) & 0x3) << 14;
				t1form = true;
			}
			if ((strsel == B_BIT) && (num < 32) && (num >= 0)) {
				ao->o = 0x0070;
				ao->o |= (num >> 2);
				ao->o |= (num & 0x3) << 14;
				t1form = true;
			}
			if ((strsel == H_BIT) && (num < 64) && (num >= 0) && (num % 2 == 0)) {
				ao->o = 0x0080;
				ao->o |= (num >> 3);
				ao->o |= ((num >> 1) & 0x3) << 14;
				t1form = true;
			}
			if (t1form) {
				if (mem_16bit_2reg(ao, m)) {
					return 2;
				}
			}

			if ((num > 4095) || (num < -255)) {
				return -1;
			}
			if (num >= 0) {
				if (strsel == 0) {
					ao->o = 0xc0f80000;
				} else if (strsel == B_BIT) {
					ao->o = 0x80f80000;
				} else if (strsel == H_BIT) {
					ao->o = 0xa0f80000;
				} else {
					return -1;
				}
				ao->o |= (num >> 8);
				ao->o |= (num & 0x000000ff) << 8;
				return mem_32bit_2reg(ao, m);
			}
			if (strsel == 0) {
				ao->o = 0x40f8000c;
			} else if (strsel == B_BIT) {
				ao->o = 0x00f8000c;
			} else if (strsel == H_BIT) {
				ao->o = 0x20f8000c;
			} else {
				return -1;
			}
			ao->o |= -num << 8;
			return mem_32bit_2reg(ao, m);
		} break;
		case THUMB_REG_BRACKREGBRACK_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getregmemstartend(ao->a[1]);
			st32 num = getnum(ao->a[2], &err);

			if ((num > 255) || (num < -255)) {
				return -1;
			}

			if (strsel == 0) {
				ao->o = 0x40f80009;
			} else if (strsel == B_BIT) {
				ao->o = 0x00f80009;
			} else if (strsel == H_BIT) {
				ao->o = 0x20f80009;
			} else {
				return -1;
			}

			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 1;
			}
			ao->o |= num << 8;
			ao->o |= reg1 << 4;
			ao->o |= reg2 << 24;
			return 4;
		} break;
		case THUMB_REG_BRACKREG_CONSTBRACKBANG: {
			st32 num = getnummemendbang(ao->a[2], &err);

			if ((num > 255) || (num < -255)) {
				return -1;
			}

			if (strsel == 0) {
				ao->o = 0x40f8000d;
			} else if (strsel == B_BIT) {
				ao->o = 0x00f8000d;
			} else if (strsel == H_BIT) {
				ao->o = 0x20f8000d;
			} else {
				return -1;
			}

			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 1;
			}
			ao->o |= num << 8;
			return mem_32bit_2reg(ao, m);
		} break;
		case THUMB_REG_BRACKREG_REGBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getregmemstart(ao->a[1]);
			ut8 reg3 = getregmemend(ao->a[2]);
			if ((reg1 < 8) && (reg2 < 8) && (reg3 < 8) && (!(m & DOTW_BIT))) {
				if (strsel == 0) {
					ao->o = 0x0050;
				} else if (strsel == B_BIT) {
					ao->o = 0x0054;
				} else if (strsel == H_BIT) {
					ao->o = 0x0052;
				} else {
					return -1;
				}
				ao->o |= reg1 << 8;
				ao->o |= reg2 << 11;
				ao->o |= (reg3 & 0x3) << 14;
				ao->o |= (reg3 >> 2);
				return 2;
			}
			ao->a[2][strlen(ao->a[2]) - 1] = '\0';
			ao->a[3] = "lsl 0]";
		}
			// intentional fallthrough
		case THUMB_REG_BRACKREG_REG_SHIFTBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getregmemstart(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut32 shift = getshiftmemend(ao->a[3]) >> 2;

			if (((shift & 0xffffcfff) != 0) || (reg1 > 15) || (reg2 > 15) || (reg3 > 15)) {
				return -1;
			}

			if (strsel == 0) {
				ao->o = 0x40f80000;
			} else if (strsel == B_BIT) {
				ao->o = 0x00f80000;
			} else if (strsel == H_BIT) {
				ao->o = 0x20f80000;
			} else {
				return -1;
			}

			ao->o |= reg1 << 4;
			ao->o |= reg2 << 24;
			ao->o |= reg3 << 8;
			ao->o |= shift;
			return 4;
		} break;
		case THUMB_REG_REG_BRACKREGBRACK: {
			ao->a[2][strlen(ao->a[2]) - 1] = '\0';
			ao->a[3] = "0]";
		}
			// intentional fallthrough
		case THUMB_REG_REG_BRACKREG_CONSTBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstart(ao->a[2]);
			st32 num = getnummemend(ao->a[3], &err);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (strsel != D_BIT) || (num > 1023) || (num < -1023) || ((num % 4) != 0)) {
				return -1;
			}

			ao->o = 0x40e90000;

			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 31;
			}
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= (num >> 2) << 8;
			return 4;
		} break;
		case THUMB_REG_REG_BRACKREG_CONSTBRACKBANG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstart(ao->a[2]);
			st32 num = getnummemendbang(ao->a[3], &err);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (strsel != D_BIT) || (num > 1023) || (num < -1023) || ((num % 4) != 0)) {
				return -1;
			}

			ao->o = 0x60e90000;

			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 31;
			}
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= (num >> 2) << 8;
			return 4;
		} break;
		case THUMB_REG_REG_BRACKREGBRACK_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstartend(ao->a[2]);
			st32 num = getnum(ao->a[3], &err);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (strsel != D_BIT) || (num > 1023) || (num < -1023) || ((num % 4) != 0)) {
				return -1;
			}

			ao->o = 0x60e80000;

			if (num < 0) {
				num = -num;
			} else {
				ao->o |= 1 << 31;
			}
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= (num >> 2) << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "strex", B_BIT | D_BIT | H_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut32 strsel = m & (B_BIT | H_BIT | D_BIT);
		switch (argt) {
		case THUMB_REG_REG_BRACKREGBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstartend(ao->a[2]);

			if ((strsel == D_BIT) || (reg1 > 15) || (reg2 > 15) || (reg3 > 15)) {
				return -1;
			}
			if (strsel == B_BIT) {
				ao->o = 0xc0e8400f;
				ao->o |= reg1 << 8;
				ao->o |= reg2 << 4;
				ao->o |= reg3 << 24;
				return 4;
			} else if (strsel == H_BIT) {
				ao->o = 0xc0e8500f;
				ao->o |= reg1 << 8;
				ao->o |= reg2 << 4;
				ao->o |= reg3 << 24;
				return 4;
			}

			ao->a[2][strlen(ao->a[2]) - 1] = '\0';
			ao->a[3] = "0]";
		}
			// intentional fallthrough
		case THUMB_REG_REG_BRACKREG_CONSTBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getregmemstart(ao->a[2]);
			st32 num = getnummemend(ao->a[3], &err);

			if ((strsel != 0) || (reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (num < 0) || (num > 1023) || ((num % 4) != 0)) {
				return -1;
			}

			ao->o = 0x40e80000;
			ao->o |= reg1;
			ao->o |= reg2 << 4;
			ao->o |= reg3 << 24;
			ao->o |= (num >> 2) << 8;
			return 4;
		} break;
		case THUMB_REG_REG_REG_BRACKREGBRACK: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getregmemstartend(ao->a[3]);

			if ((strsel != D_BIT) || (reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15)) {
				return -1;
			}

			ao->o = 0xc0e87000;
			ao->o |= reg1 << 8;
			ao->o |= reg2 << 4;
			ao->o |= reg3;
			ao->o |= reg4 << 24;
			return 4;
		} break;
		}
	} else if ((m = opmask(ao->op, "sub", S_BIT | W_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		if ((m & W_BIT) && ((m & S_BIT) || (argt != THUMB_REG_CONST && argt != THUMB_REG_REG_CONST))) {
			return -1;
		}
		switch (argt) {
		case THUMB_REG_CONST: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 num = getnum(ao->a[2], &err);

			if ((reg1 > 15) || (reg2 > 15)) {
				return -1;
			}

			if ((reg1 == 15) && (reg2 == 14) && (num < 256)) {
				ao->o = 0xdef3008f;
				ao->o |= num << 8;
				return 4;
			}
			if (reg2 == 13) {
				if ((reg1 == 13) && (!(m & DOTW_BIT)) && (!(m & W_BIT)) && !(m & S_BIT) && (num < 512) && (num % 4 == 0)) {
					ao->o = 0x80b0;
					ao->o |= (num >> 2) << 8;
					return 2;
				}
				err = false;
				ut32 thnum = getthimmed12(ao->a[2], &err);

				if (!err && (!(m & W_BIT))) {
					ao->o = 0xadf10000;
					ao->o |= thnum;
					ao->o |= reg1;
					if (m & S_BIT) {
						ao->o |= 1 << 28;
					}
					return 4;
				}

				if (num > 4095 || (m & S_BIT)) {
					return -1;
				}

				ao->o = 0xadf20000;
				ao->o |= getthzeroimmed12(num);
				ao->o |= reg1;
				return 4;
			}

			if ((reg1 < 8) && (reg2 < 8) && (!(m & DOTW_BIT)) && (!(m & W_BIT)) && (num < 8)) {
				ao->o = 0x001e;
				ao->o |= reg1 << 8;
				ao->o |= reg2 << 11;
				ao->o |= (num & 0x3) << 14;
				ao->o |= (num >> 2);
				return 2;
			}

			if ((reg1 < 8) && (reg1 == reg2) && (!(m & DOTW_BIT)) && (!(m & W_BIT)) && (num < 256)) {
				ao->o = 0x0038;
				ao->o |= reg1;
				ao->o |= num << 8;
				return 2;
			}

			err = false;
			ut32 thnum = getthimmed12(ao->a[2], &err);

			if (!err && !(m & W_BIT) && reg2 != 15) {
				ao->o = 0xa0f10000;
				ao->o |= thnum;
				return std_32bit_2reg(ao, m, false);
			}

			if (num > 4095 || (m & S_BIT)) {
				return -1;
			}

			ao->o = 0xa0f20000;
			ao->o |= reg1;
			ao->o |= reg2 << 24;
			ao->o |= getthzeroimmed12(num);
			return 4;
		} break;
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT:
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut32 shift = thumb_getshift(ao->a[3], &err);

			if (reg2 == 13) {
				ao->o = 0xadeb0000;
				ao->o |= reg1;
				ao->o |= reg3 << 8;
				ao->o |= shift;
				if (m & S_BIT) {
					ao->o |= 1 << 28;
				}
				return 4;
			}

			if ((shift == 0) && (reg1 < 8) && (reg2 < 8) && (reg3 < 8) && (!(m & DOTW_BIT))) {
				ao->o = 0x001a;
				ao->o |= reg1 << 8;
				ao->o |= reg2 << 11;
				ao->o |= (reg3 & 0x3) << 14;
				ao->o |= (reg3 >> 2);
				return 2;
			}

			ao->o = 0xa0eb0000;
			return std_32bit_3reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "svc", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_CONST: {
			ut32 num = getnum(ao->a[0], &err);
			if (num > 255) {
				return -1;
			}
			ao->o = 0x00df;
			ao->o |= num << 8;
			return 2;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "sxta", B_BIT | H_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ut32 rotation;
			if (!thumb_rotation(ao->a[3], &rotation)) {
				return -1;
			}

			ut64 sufsel = m & (B_BIT | H_BIT | SIXTEEN_BIT);

			if (sufsel == B_BIT) {
				ao->o = 0x40fa80f0;
			} else if (sufsel == (B_BIT | SIXTEEN_BIT)) {
				ao->o = 0x20fa80f0;
			} else if (sufsel == H_BIT) {
				ao->o = 0x00fa80f0;
			} else {
				return -1;
			}

			ao->o |= rotation;
			return std_32bit_3reg(ao, m, false);
		} break;
		}
	} else if ((m = opmask(ao->op, "sxt", B_BIT | H_BIT | SIXTEEN_BIT))) {
		ut64 sufsel = m & (B_BIT | H_BIT | SIXTEEN_BIT);
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			if ((sufsel == B_BIT) || (sufsel == H_BIT)) {
				ao->o = sufsel == B_BIT ? 0x40b2 : 0x00b2;
				if (std_16bit_2reg(ao, m)) {
					return 2;
				}
			}
			ao->a[2] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 rotation;

			if (!thumb_rotation(ao->a[2], &rotation)) {
				return -1;
			}

			if (sufsel == B_BIT) {
				ao->o = 0x4ffa80f0;
			} else if (sufsel == (B_BIT | SIXTEEN_BIT)) {
				ao->o = 0x2ffa80f0;
			} else if (sufsel == H_BIT) {
				ao->o = 0x0ffa80f0;
			} else {
				return -1;
			}

			ao->o |= rotation;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			return 4;
		} break;
		}
	} else if ((m = opmask(ao->op, "tb", B_BIT | H_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (B_BIT | H_BIT);
		switch (argt) {
		case THUMB_BRACKREG_REGBRACK: {
			ut8 reg1 = getregmemstart(ao->a[0]);
			ut8 reg2 = getregmemend(ao->a[1]);

			if ((reg1 > 15) || (reg2 > 15)) {
				return -1;
			}

			if (sufsel == B_BIT) {
				ao->o = 0xd0e800f0;
				ao->o |= reg1 << 24;
				ao->o |= reg2 << 8;
				return 4;
			}
			ao->a[1][strlen(ao->a[1]) - 1] = '\0';
			ao->a[2] = "lsl 1]";
		}
			// intentional fallthrough
		case THUMB_BRACKREG_REG_SHIFTBRACK: {
			ut8 reg1 = getregmemstart(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 shift = getshiftmemend(ao->a[2]);

			if ((reg1 > 15) || (reg2 > 15) || (shift != 0x00004000) || (sufsel != H_BIT)) {
				return -1;
			}

			ao->o = 0xd0e810f0;
			ao->o |= reg1 << 24;
			ao->o |= reg2 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "teq", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg = getreg(ao->a[0]);
			err = false;
			ut32 num = getthimmed12(ao->a[1], &err);

			if (err || (reg > 15)) {
				return -1;
			}

			ao->o = 0x90f0000f;
			ao->o |= reg << 24;
			ao->o |= num;
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->a[2] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			ao->o = 0x90ea000f;
			return std_32bit_2reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "tst", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			err = false;
			ut32 num = getthimmed12(ao->a[1], &err);

			if (err || (reg1 > 15)) {
				return -1;
			}

			ao->o = 0x10f0000f;
			ao->o |= reg1 << 24;
			ao->o |= num;
			return 4;
		} break;
		case THUMB_REG_REG: {
			ao->o = 0x0042;

			if (std_16bit_2reg(ao, m)) {
				return 2;
			}

			ao->a[2] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			ao->o = 0x10ea000f;
			return std_32bit_2reg(ao, m, true);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uadd", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (m & EIGHT_BIT) {
				ao->o = 0x80fa40f0;
			} else if (m & SIXTEEN_BIT) {
				ao->o = 0x90fa40f0;
			} else {
				return -1;
			}

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uasx", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xa0fa40f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "ubfx", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_CONST_CONST: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 lsb = getnum(ao->a[2], &err);
			ut32 widthm1 = getnum(ao->a[3], &err) - 1;

			if ((reg1 > 15) || (reg2 > 15) || (lsb > 31) || ((31 - lsb) < widthm1)) {
				return -1;
			}

			ao->o = 0xc0f30000;
			ao->o |= reg1;
			ao->o |= reg2 << 24;
			ao->o |= (lsb & 0x1c) << 2;
			ao->o |= (lsb & 0x3) << 14;
			ao->o |= widthm1 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "udiv", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xb0fbf0f0;
			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uhadd", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (EIGHT_BIT | SIXTEEN_BIT);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (sufsel == EIGHT_BIT) {
				ao->o = 0x80fa60f0;
			} else if (sufsel == SIXTEEN_BIT) {
				ao->o = 0x90fa60f0;
			} else {
				return -1;
			}

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uhasx", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xa0fa60f0;

			return std_32bit_3reg(ao, m, false);

		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uhsax", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xe0fa60f0;

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uhsub", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (EIGHT_BIT | SIXTEEN_BIT);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (sufsel == EIGHT_BIT) {
				ao->o = 0xc0fa60f0;
			} else if (sufsel == SIXTEEN_BIT) {
				ao->o = 0xd0fa60f0;
			} else {
				return -1;
			}

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "umaal", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getreg(ao->a[3]);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15)) {
				return -1;
			}

			ao->o = 0xe0fb6000;
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= reg4 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "umlal", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getreg(ao->a[3]);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15)) {
				return -1;
			}

			ao->o = 0xe0fb0000;
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= reg4 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "umull", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getreg(ao->a[3]);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15)) {
				return -1;
			}

			ao->o = 0xa0fb0000;
			ao->o |= reg1 << 4;
			ao->o |= reg2;
			ao->o |= reg3 << 24;
			ao->o |= reg4 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uqadd", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (EIGHT_BIT | SIXTEEN_BIT);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (sufsel == EIGHT_BIT) {
				ao->o = 0x80fa50f0;
			} else if (sufsel == SIXTEEN_BIT) {
				ao->o = 0x90fa50f0;
			} else {
				return -1;
			}

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uqasx", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xa0fa50f0;

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uqsax", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xe0fa50f0;

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uqsub", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (EIGHT_BIT | SIXTEEN_BIT);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (sufsel == EIGHT_BIT) {
				ao->o = 0xc0fa50f0;
			} else if (sufsel == SIXTEEN_BIT) {
				ao->o = 0xd0fa50f0;
			} else {
				return -1;
			}

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "usad8", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0x70fb00f0;

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if (opmask(ao->op, "usada8", 0)) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG_REG_REG: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut8 reg3 = getreg(ao->a[2]);
			ut8 reg4 = getreg(ao->a[3]);

			if ((reg1 > 15) || (reg2 > 15) || (reg3 > 15) || (reg4 > 15)) {
				return -1;
			}

			ao->o = 0x70fb0000;
			ao->o |= reg1;
			ao->o |= reg2 << 24;
			ao->o |= reg3 << 8;
			ao->o |= reg4 << 4;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "usat", SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_CONST_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_CONST_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut32 num = getnum(ao->a[1], &err);
			ut8 reg2 = getreg(ao->a[2]);
			ut32 shift = thumb_getshift(ao->a[3], &err);

			if ((reg1 > 15) || (num > 31) || (reg2 > 15) || ((m & SIXTEEN_BIT) && (shift || num > 15)) || ((shift & 0x00001000) != 0) || (shift == THUMB_SHIFT_ASR)) {
				return -1;
			}

			ao->o = m & SIXTEEN_BIT ? 0xa0f30000 : 0x80f30000;
			ao->o |= reg1;
			ao->o |= (num & 0xf) << 8;
			ao->o |= (num >> 4) << 12;
			ao->o |= reg2 << 24;
			ao->o |= (shift & 0x00002000) << 16;
			ao->o |= (shift & 0x0000c070);
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "usax", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->o = 0xe0fa40f0;

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "usub", EIGHT_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (EIGHT_BIT | SIXTEEN_BIT);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			if (sufsel == EIGHT_BIT) {
				ao->o = 0xc0fa40f0;
			} else if (sufsel == SIXTEEN_BIT) {
				ao->o = 0xd0fa40f0;
			} else {
				return -1;
			}

			return std_32bit_3reg(ao, m, false);
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uxta", B_BIT | H_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (B_BIT | H_BIT | SIXTEEN_BIT);
		switch (argt) {
		case THUMB_REG_REG: {
			std_opt_2(ao);
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG: {
			ao->a[3] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			if (ao->a[3] == NULL) { // double fallthrough
				std_opt_3(ao);
			}
		}
			// intentional fallthrough
		case THUMB_REG_REG_REG_SHIFT: {
			ut32 rotation;
			if (!thumb_rotation(ao->a[3], &rotation)) {
				return -1;
			}

			if (sufsel == B_BIT) {
				ao->o = 0x50fa80f0;
			} else if (sufsel == (B_BIT | SIXTEEN_BIT)) {
				ao->o = 0x30fa80f0;
			} else if (sufsel == H_BIT) {
				ao->o = 0x10fa80f0;
			} else {
				return -1;
			}

			ao->o |= rotation;
			return (std_32bit_3reg(ao, m, false));
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "uxt", B_BIT | H_BIT | SIXTEEN_BIT))) {
		ut64 argt = thumb_selector(ao->a);
		ut64 sufsel = m & (B_BIT | H_BIT | SIXTEEN_BIT);
		switch (argt) {
		case THUMB_REG_REG: {
			if ((sufsel == B_BIT) || (sufsel == H_BIT)) {
				if (sufsel == B_BIT) {
					ao->o = 0xc0b2;
				} else {
					ao->o = 0x80b2;
				}
				if (std_16bit_2reg(ao, m)) {
					return 2;
				}
			}
			ao->a[2] = "lsl 0";
		}
			// intentional fallthrough
		case THUMB_REG_REG_SHIFT: {
			ut8 reg1 = getreg(ao->a[0]);
			ut8 reg2 = getreg(ao->a[1]);
			ut32 rotation;

			if (!thumb_rotation(ao->a[2], &rotation)) {
				return -1;
			}

			if (sufsel == B_BIT) {
				ao->o = 0x5ffa80f0;
			} else if (sufsel == (B_BIT | SIXTEEN_BIT)) {
				ao->o = 0x3ffa80f0;
			} else if (sufsel == H_BIT) {
				ao->o = 0x1ffa80f0;
			} else {
				return -1;
			}

			ao->o |= rotation;
			ao->o |= reg1;
			ao->o |= reg2 << 8;
			return 4;
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "wfe", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			if (m & DOTW_BIT) {
				ao->o = 0xaff30280;
				return 4;
			} else {
				ao->o = 0x20bf;
				return 2;
			}
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "wfi", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			if (m & DOTW_BIT) {
				ao->o = 0xaff30380;
				return 4;
			} else {
				ao->o = 0x30bf;
				return 2;
			}
		} break;
		default:
			return -1;
		}
	} else if ((m = opmask(ao->op, "yield", 0))) {
		ut64 argt = thumb_selector(ao->a);
		switch (argt) {
		case THUMB_NONE: {
			if (m & DOTW_BIT) {
				ao->o = 0xaff30180;
				return 4;
			} else {
				ao->o = 0x10bf;
				return 2;
			}
		} break;
		default:
			return -1;
		}
	}
	return 0;
}

static int thumb_assemble(ArmOpcode *ao, ut64 off, const char *str) {
	const int size = thumb_encode(ao, off, str);
	// the qualifiers demand a size
	if ((size == 4 && strstr(ao->op, ".n")) || (size == 2 && strstr(ao->op, ".w"))) {
		return -1;
	}
	return size;
}

typedef enum {
	ARM_PLAIN, ///< no operands
	ARM_DATA, ///< Rd, {Rn,} operand2
	ARM_MOVE, ///< Rd, operand2
	ARM_COMPARE, ///< Rn, operand2
	ARM_SHIFT, ///< Rd, {Rm,} shift by a constant or a register
	ARM_NEGATE, ///< Rd, Rm
	ARM_MOVE_HALF, ///< Rd, 16 bit constant
	ARM_MULTIPLY, ///< Rd, {Rn,} Rm
	ARM_MULTIPLY_LONG, ///< RdLo, RdHi, Rn, Rm
	ARM_MULTIPLY_HALF, ///< Rd, Rn, Rm, Ra
	ARM_REVERSE, ///< Rd, Rm
	ARM_CLEAR_FIELD, ///< Rd, lsb, width
	ARM_INSERT_FIELD, ///< Rd, Rn, lsb, width
	ARM_BRANCH, ///< address
	ARM_BRANCH_REGISTER, ///< Rm
	ARM_BRANCH_EXCHANGE, ///< Rm or the address of Thumb code
	ARM_EXCEPTION, ///< 24 bit constant
	ARM_EXCEPTION_SPLIT, ///< 16 bit constant in two fields, the default is 0
	ARM_LOAD_STORE, ///< Rt, address
	ARM_LOAD_STORE_USER, ///< Rt, address with post-indexing
	ARM_LOAD_STORE_HALF, ///< Rt, address with a small offset
	ARM_LOAD_STORE_DUAL, ///< Rt, {Rt2,} address with a small offset
	ARM_LOAD_EXCLUSIVE, ///< Rt, [Rn]
	ARM_STORE_EXCLUSIVE, ///< Rd, Rt, [Rn]
	ARM_LOAD_STORE_MULTIPLE, ///< Rn{!}, {registers}
	ARM_STACK, ///< {registers}
	ARM_SWAP, ///< Rt, Rt2, [Rn]
	ARM_COPROCESSOR, ///< coprocessor, opc1, Rt, CRn, CRm {, opc2}
	ARM_PROCESSOR_STATE, ///< interrupt flags {, mode}
	ARM_PROCESSOR_MODE, ///< mode
	ARM_ENDIANNESS, ///< le or be
} ArmKind;

#define ARM_SET_FLAGS 0x100000 ///< the S bit of data processing and multiplications

typedef struct {
	const char *name;
	ut32 code; ///< without the condition, instructions which can not have one start with 0xf
	ut8 kind;
	bool flags; ///< the mnemonic can have the suffix "s", old syntax allows it for comparisons
} ArmInstruction;

static const ArmInstruction arm_instructions[] = {
	{ "and", 0x00000000, ARM_DATA, true },
	{ "eor", 0x00200000, ARM_DATA, true },
	{ "sub", 0x00400000, ARM_DATA, true },
	{ "rsb", 0x00600000, ARM_DATA, true },
	{ "add", 0x00800000, ARM_DATA, true },
	{ "adc", 0x00a00000, ARM_DATA, true },
	{ "sbc", 0x00c00000, ARM_DATA, true },
	{ "rsc", 0x00e00000, ARM_DATA, true },
	{ "orr", 0x01800000, ARM_DATA, true },
	{ "bic", 0x01c00000, ARM_DATA, true },
	{ "mov", 0x01a00000, ARM_MOVE, true },
	{ "mvn", 0x01e00000, ARM_MOVE, true },
	{ "tst", 0x01100000, ARM_COMPARE, true },
	{ "teq", 0x01300000, ARM_COMPARE, true },
	{ "cmp", 0x01500000, ARM_COMPARE, true },
	{ "cmn", 0x01700000, ARM_COMPARE, true },
	{ "lsl", 0x01a00000, ARM_SHIFT, true },
	{ "lsr", 0x01a00020, ARM_SHIFT, true },
	{ "asr", 0x01a00040, ARM_SHIFT, true },
	{ "ror", 0x01a00060, ARM_SHIFT, true },
	{ "neg", 0x02700000, ARM_NEGATE }, // rsbs Rd, Rm, 0
	{ "movw", 0x03000000, ARM_MOVE_HALF },
	{ "movt", 0x03400000, ARM_MOVE_HALF },

	{ "mul", 0x00000090, ARM_MULTIPLY, true },
	{ "umull", 0x00800090, ARM_MULTIPLY_LONG, true },
	{ "smull", 0x00c00090, ARM_MULTIPLY_LONG, true },
	{ "smlal", 0x00e00090, ARM_MULTIPLY_LONG, true },
	{ "smlabb", 0x01000080, ARM_MULTIPLY_HALF },
	{ "smlatb", 0x010000a0, ARM_MULTIPLY_HALF },
	{ "smlabt", 0x010000c0, ARM_MULTIPLY_HALF },
	{ "smlatt", 0x010000e0, ARM_MULTIPLY_HALF },
	{ "smlawb", 0x01200080, ARM_MULTIPLY_HALF },
	{ "smlawt", 0x012000c0, ARM_MULTIPLY_HALF },

	{ "clz", 0x016f0f10, ARM_REVERSE },
	{ "rev", 0x06bf0f30, ARM_REVERSE },
	{ "rev16", 0x06bf0fb0, ARM_REVERSE },
	{ "revsh", 0x06ff0fb0, ARM_REVERSE },
	{ "rbit", 0x06ff0f30, ARM_REVERSE },
	{ "bfc", 0x07c0001f, ARM_CLEAR_FIELD },
	{ "bfi", 0x07c00010, ARM_INSERT_FIELD },

	{ "b", 0x0a000000, ARM_BRANCH },
	{ "bl", 0x0b000000, ARM_BRANCH },
	{ "bx", 0x012fff10, ARM_BRANCH_REGISTER },
	{ "bxj", 0x012fff20, ARM_BRANCH_REGISTER },
	{ "blx", 0x012fff30, ARM_BRANCH_EXCHANGE },

	{ "nop", 0x01a00000, ARM_PLAIN }, // mov r0, r0
	{ "svc", 0x0f000000, ARM_EXCEPTION },
	{ "hlt", 0x01000070, ARM_EXCEPTION_SPLIT },
	{ "bkpt", 0x01200070, ARM_EXCEPTION_SPLIT },
	{ "udf", 0x07f000f0, ARM_EXCEPTION_SPLIT },

	{ "str", 0x04000000, ARM_LOAD_STORE },
	{ "ldr", 0x04100000, ARM_LOAD_STORE },
	{ "strb", 0x04400000, ARM_LOAD_STORE },
	{ "ldrb", 0x04500000, ARM_LOAD_STORE },
	{ "strt", 0x04200000, ARM_LOAD_STORE_USER },
	{ "ldrt", 0x04300000, ARM_LOAD_STORE_USER },
	{ "strbt", 0x04600000, ARM_LOAD_STORE_USER },
	{ "ldrbt", 0x04700000, ARM_LOAD_STORE_USER },
	{ "strh", 0x000000b0, ARM_LOAD_STORE_HALF },
	{ "ldrh", 0x001000b0, ARM_LOAD_STORE_HALF },
	{ "ldrsb", 0x001000d0, ARM_LOAD_STORE_HALF },
	{ "ldrsh", 0x001000f0, ARM_LOAD_STORE_HALF },
	{ "ldrd", 0x000000d0, ARM_LOAD_STORE_DUAL },
	{ "strd", 0x000000f0, ARM_LOAD_STORE_DUAL },
	{ "strex", 0x01800f90, ARM_STORE_EXCLUSIVE },
	{ "ldrex", 0x01900f9f, ARM_LOAD_EXCLUSIVE },
	{ "strexb", 0x01c00f90, ARM_STORE_EXCLUSIVE },
	{ "ldrexb", 0x01d00f9f, ARM_LOAD_EXCLUSIVE },
	{ "strexh", 0x01e00f90, ARM_STORE_EXCLUSIVE },
	{ "ldrexh", 0x01f00f9f, ARM_LOAD_EXCLUSIVE },

	{ "push", 0x092d0000, ARM_STACK },
	{ "pop", 0x08bd0000, ARM_STACK },
	{ "stm", 0x08800000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmia", 0x08800000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmea", 0x08800000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmda", 0x08000000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmed", 0x08000000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmdb", 0x09000000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmfd", 0x09000000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmib", 0x09800000, ARM_LOAD_STORE_MULTIPLE },
	{ "stmfa", 0x09800000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldm", 0x08900000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmia", 0x08900000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmfd", 0x08900000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmda", 0x08100000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmfa", 0x08100000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmdb", 0x09100000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmea", 0x09100000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmib", 0x09900000, ARM_LOAD_STORE_MULTIPLE },
	{ "ldmed", 0x09900000, ARM_LOAD_STORE_MULTIPLE },
	{ "swp", 0x01000090, ARM_SWAP },
	{ "swpb", 0x01400090, ARM_SWAP },

	{ "mrc", 0x0e100010, ARM_COPROCESSOR },
	{ "cps", 0xf1020000, ARM_PROCESSOR_MODE },
	{ "cpsie", 0xf1080000, ARM_PROCESSOR_STATE },
	{ "cpsid", 0xf10c0000, ARM_PROCESSOR_STATE },
	{ "setend", 0xf1010000, ARM_ENDIANNESS },
};

#define ARM_ALWAYS 14

/// Get the number of the condition with the given name, or -1
static int arm_condition(const char *name) {
	static const struct {
		char name[3];
		ut8 code;
	} conditions[] = {
		{ "", ARM_ALWAYS }, { "eq", 0 }, { "ne", 1 }, { "cs", 2 }, { "hs", 2 }, { "cc", 3 }, { "lo", 3 },
		{ "mi", 4 }, { "pl", 5 }, { "vs", 6 }, { "vc", 7 }, { "hi", 8 }, { "ls", 9 }, { "ge", 10 },
		{ "lt", 11 }, { "gt", 12 }, { "le", 13 }, { "al", ARM_ALWAYS }
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(conditions); i++) {
		if (!strcmp(name, conditions[i].name)) {
			return conditions[i].code;
		}
	}
	return -1;
}

/// Encode a constant as 8 bits which are rotated to the right by an even number
static bool arm_modified_constant(ut32 value, ut32 *out) {
	for (ut32 rotation = 0; rotation < 16; rotation++) {
		if (value <= 0xff) {
			*out = rotation << 8 | value;
			return true;
		}
		value = value << 2 | value >> 30;
	}
	return false;
}

/// Parse "lsl 5", "lsl r5" or "rrx". The amount 0 is the same for all types and encoded as lsl.
static bool arm_shift(const char *str, bool with_register, ut32 *out) {
	static const char *const types[] = { "lsl", "lsr", "asr", "ror" };
	if (!str) {
		return false;
	}
	if (!strcmp(str, "rrx")) {
		*out = 3 << 5;
		return true;
	}
	for (ut32 type = 0; type < RZ_ARRAY_SIZE(types); type++) {
		if (!rz_str_startswith(str, types[type])) {
			continue;
		}
		const char *amount = rz_str_trim_head_ro(str + 3);
		const int reg = getreg(amount);
		if (reg != -1) {
			*out = reg << 8 | type << 5 | 1 << 4;
			return with_register && reg != 15;
		}
		bool err;
		const ut64 n = getnum(amount, &err);
		if (err || n > (type == 1 || type == 2 ? 32 : 31)) {
			return false;
		}
		*out = n ? (n & 31) << 7 | type << 5 : 0;
		return true;
	}
	return false;
}

/**
 * Parse the flexible second operand: a constant, a constant and its rotation, or a register which can be shifted.
 * If \p move is set a register after a constant and a constant after a register are ignored, rz-gg writes
 * "mov sp, 8, r1", "cmp sp, 9, r7" and "mov r1, fp, 8".
 */
static bool arm_operand2(const char *name, char **args, bool move, ut32 *out) {
	if (!args[0] || (args[1] && args[2])) {
		return false;
	}
	bool err;
	const int reg = getreg(args[0]);
	if (reg != -1) {
		ut32 shift = 0;
		if (args[1] && !arm_shift(args[1], true, &shift) && (!move || (getnum(args[1], &err), err))) {
			return false;
		}
		*out = shift | reg;
		return true;
	}
	ut32 value = getnum(args[0], &err);
	if (err) {
		return false;
	}
	if (args[1] && !(move && getreg(args[1]) != -1)) {
		const ut32 rotation = getnum(args[1], &err);
		if (err || rotation > 30 || value > 0xff) {
			return false;
		}
		if (rotation & 1) {
			RZ_LOG_ERROR("assembler: arm: %s: multiplier argument is not pair\n", name);
			return false;
		}
		*out = 1 << 25 | rotation << 7 | value;
		return true;
	}
	if (!arm_modified_constant(value, out)) {
		RZ_LOG_ERROR("assembler: arm: %s: parameter %d can not be encoded as 8 bits with a rotation\n", name, (st32)value);
		return false;
	}
	*out |= 1 << 25;
	return true;
}

typedef struct {
	int rn;
	int rm; ///< -1 if the offset is a constant
	ut32 offset; ///< constant, or the encoded shift of rm
	bool subtract;
	bool pre; ///< the offset is added before the access
	bool writeback; ///< there is a '!'
} ArmAddress;

/// Parse [Rn], [Rn, offset], [Rn, offset]! or [Rn], offset
static bool arm_address(char **args, ArmAddress *address) {
	*address = (ArmAddress){ .rm = -1, .pre = true };
	if (!args[0]) {
		return false;
	}
	size_t count = 0;
	while (args[count]) {
		count++;
	}
	address->rn = getregmemstartend(args[0]);
	if (address->rn != -1) {
		if (count == 1) {
			return true;
		}
		address->pre = false;
	} else {
		address->rn = getregmemstart(args[0]);
		char *last = args[count - 1];
		if (address->rn == -1 || count == 1) {
			return false;
		}
		if (rz_str_endswith(last, "!")) {
			address->writeback = true;
			last[strlen(last) - 1] = '\0';
		}
		if (!rz_str_endswith(last, "]")) {
			return false;
		}
		last[strlen(last) - 1] = '\0';
	}
	char *offset = args[1];
	bool err;
	const st64 value = getnum(offset, &err);
	if (!err) {
		address->subtract = value < 0;
		address->offset = value < 0 ? -value : value;
		return count == 2;
	}
	if (*offset == '-') {
		address->subtract = true;
		offset++;
	}
	address->rm = getreg(offset);
	if (address->rm == -1 || count > 3) {
		return false;
	}
	return count == 2 || arm_shift(args[2], false, &address->offset);
}

/// Encode the base register, the offset and the mode of an access, which are common to all loads and stores
static bool arm_encode_address(const ArmAddress *address, bool small, ut32 *code) {
	const bool writeback = address->writeback || !address->pre;
	if ((address->rn == 15 && writeback) || address->rm == 15) {
		return false;
	}
	*code |= address->rn << 16;
	*code |= address->subtract ? 0 : 1 << 23;
	*code |= address->pre ? 1 << 24 : 0;
	*code |= address->writeback ? 1 << 21 : 0;
	if (small) {
		if (address->rm != -1) {
			*code |= address->rm;
			return !address->offset;
		}
		*code |= 1 << 22 | (address->offset & 0xf0) << 4 | (address->offset & 0xf);
		return address->offset <= 0xff;
	}
	if (address->rm != -1) {
		*code |= 1 << 25 | address->offset | address->rm;
		return true;
	}
	*code |= address->offset & 0xfff;
	return address->offset <= 0xfff;
}

/// Encode the register operands at the given positions of the instruction. None of them may be the program counter.
static bool arm_registers(char **args, const ut8 *positions, size_t count, ut32 *code) {
	for (size_t i = 0; i < count; i++) {
		const int reg = getreg(args[i]);
		if (reg == -1 || reg == 15) {
			return false;
		}
		*code |= reg << positions[i];
	}
	return !args[count];
}

/// Insert the first operand again if an instruction with three operands was written with two
static void arm_repeat_first(ArmOpcode *ao) {
	for (size_t i = RZ_ARRAY_SIZE(ao->a) - 1; i > 0; i--) {
		ao->a[i] = ao->a[i - 1];
	}
}

/**
 * Get the offset of a branch in bytes. An offset which is not a multiple of the size of an instruction is not an error:
 * the first passes over a program with labels use addresses which are not final, but need the size of the branch.
 */
static bool arm_branch(const char *name, const char *arg, ut64 pc, ut32 *offset) {
	bool err;
	const ut32 target = getnum(arg, &err);
	if (err) {
		return false;
	}
	*offset = target - (ut32)pc - 8;
	const st32 distance = (st32)*offset;
	if (distance >= 0x02000000 || distance < -0x02000000) {
		RZ_LOG_ERROR("assembler: arm: %s: invalid branch address (out of range).\n", name);
		return false;
	}
	return true;
}

/// Encode the operands. The code already has the mnemonic with its suffixes.
static bool arm_encode(const ArmInstruction *insn, ArmOpcode *ao, ut32 cond, ut32 *code) {
	const char *name = insn->name;
	char **a = ao->a;
	bool err = false;
	ut32 value = 0;
	switch ((ArmKind)insn->kind) {
	case ARM_PLAIN:
		return !a[0];
	case ARM_DATA:
		if (!a[2] || getreg(a[1]) == -1 || (getreg(a[2]) == -1 && (getnum(a[2], &err), err))) {
			arm_repeat_first(ao);
		}
		if (getreg(a[0]) == -1 || getreg(a[1]) == -1 || !arm_operand2(name, a + 2, false, &value)) {
			return false;
		}
		*code |= getreg(a[0]) << 12 | getreg(a[1]) << 16 | value;
		return true;
	case ARM_MOVE:
		if (getreg(a[0]) == -1 || !arm_operand2(name, a + 1, true, &value)) {
			return false;
		}
		*code |= getreg(a[0]) << 12 | value;
		return true;
	case ARM_COMPARE:
		if (getreg(a[0]) == -1 || !arm_operand2(name, a + 1, true, &value)) {
			return false;
		}
		*code |= getreg(a[0]) << 16 | value;
		return true;
	case ARM_SHIFT: {
		if (!a[2]) {
			arm_repeat_first(ao);
		}
		const int rd = getreg(a[0]);
		const int rm = getreg(a[1]);
		if (rd == -1 || rm == -1 || !a[2] || a[3]) {
			return false;
		}
		const int rs = getreg(a[2]);
		if (rs != -1) {
			*code |= rs << 8 | 1 << 4;
			if (rd == 15 || rm == 15 || rs == 15) {
				return false;
			}
		} else {
			char shift[128 + 5];
			rz_strf(shift, "%s %s", name, a[2]);
			if (!arm_shift(shift, false, &value)) {
				return false;
			}
			*code = (*code & ~0x60) | value;
		}
		*code |= rd << 12 | rm;
		return true;
	}
	case ARM_NEGATE:
		return arm_registers(a, (const ut8[]){ 12, 16 }, 2, code);
	case ARM_MOVE_HALF: {
		const int rd = getreg(a[0]);
		const ut64 imm = getnum(a[1], &err);
		if (rd == -1 || rd == 15 || err || imm > UT16_MAX || a[2]) {
			return false;
		}
		*code |= rd << 12 | (imm & 0xf000) << 4 | (imm & 0xfff);
		return true;
	}
	case ARM_MULTIPLY:
		if (!a[2]) {
			arm_repeat_first(ao);
		}
		return arm_registers(a, (const ut8[]){ 16, 0, 8 }, 3, code);
	case ARM_MULTIPLY_LONG:
		return arm_registers(a, (const ut8[]){ 12, 16, 0, 8 }, 4, code);
	case ARM_MULTIPLY_HALF:
		return arm_registers(a, (const ut8[]){ 16, 0, 8, 12 }, 4, code);
	case ARM_REVERSE:
		return arm_registers(a, (const ut8[]){ 12, 0 }, 2, code);
	case ARM_CLEAR_FIELD:
	case ARM_INSERT_FIELD: {
		const size_t registers = insn->kind == ARM_INSERT_FIELD ? 2 : 1;
		char *lsb_arg = a[registers];
		if (!lsb_arg || !a[registers + 1] || a[registers + 2]) {
			return false;
		}
		a[registers] = NULL;
		if (!arm_registers(a, (const ut8[]){ 12, 0 }, registers, code)) {
			return false;
		}
		const ut64 lsb = getnum(lsb_arg, &err);
		if (err) {
			return false;
		}
		if (lsb > 0x1f) {
			RZ_LOG_ERROR("assembler: arm: %s: lsb out of bounds\n", name);
			return false;
		}
		const ut64 width = getnum(a[registers + 1], &err);
		if (err) {
			return false;
		}
		if (width < 1 || width > 0x20 - lsb) {
			RZ_LOG_ERROR("assembler: arm: %s: lsb + width out of bounds\n", name);
			return false;
		}
		*code |= (lsb + width - 1) << 16 | lsb << 7;
		return true;
	}
	case ARM_BRANCH:
		if (getreg(a[0]) != -1) {
			RZ_LOG_ERROR("assembler: arm: %s: instruction does not accept a register as argument\n", name);
			return false;
		}
		if (a[1] || !arm_branch(name, a[0], ao->off, &value)) {
			return false;
		}
		*code |= (value >> 2) & 0xffffff;
		return true;
	case ARM_BRANCH_EXCHANGE:
		if (getreg(a[0]) == -1) {
			// Bit 0 of the address can be set as in a pointer to a function
			if (cond != ARM_ALWAYS || a[1] || !arm_branch(name, a[0], ao->off, &value)) {
				return false;
			}
			*code = 0xfa000000 | (value & 2) << 23 | ((value >> 2) & 0xffffff);
			return true;
		}
		return arm_registers(a, (const ut8[]){ 0 }, 1, code);
	case ARM_BRANCH_REGISTER:
		if (getreg(a[0]) == -1 || a[1]) {
			return false;
		}
		*code |= getreg(a[0]);
		return true;
	case ARM_EXCEPTION: {
		const ut64 imm = getnum(a[0], &err);
		if (err || imm > 0xffffff || a[1]) {
			return false;
		}
		*code |= imm;
		return true;
	}
	case ARM_EXCEPTION_SPLIT: {
		const ut64 imm = a[0] ? getnum(a[0], &err) : 0;
		if (err || imm > UT16_MAX || cond != ARM_ALWAYS || (a[0] && a[1])) {
			return false;
		}
		*code |= (imm & 0xfff0) << 4 | (imm & 0xf);
		return true;
	}
	case ARM_LOAD_STORE:
	case ARM_LOAD_STORE_HALF:
	case ARM_LOAD_STORE_USER: {
		const bool word = !(*code & 1 << 22) && insn->kind != ARM_LOAD_STORE_HALF;
		const int rt = getreg(a[0]);
		ArmAddress address;
		if (rt == -1 || (rt == 15 && (!word || insn->kind == ARM_LOAD_STORE_USER)) || !arm_address(a + 1, &address)) {
			return false;
		}
		if (insn->kind == ARM_LOAD_STORE_USER) {
			if (address.pre && (address.writeback || a[2])) {
				return false;
			}
			address.pre = false;
		}
		*code |= rt << 12;
		return arm_encode_address(&address, insn->kind == ARM_LOAD_STORE_HALF, code);
	}
	case ARM_LOAD_STORE_DUAL: {
		// The second register always follows the first one, it can be left out
		const int rt = getreg(a[0]);
		const int rt2 = getreg(a[1]);
		ArmAddress address;
		if (rt == -1 || (rt & 1) || rt == 14 || (rt2 != -1 && rt2 != rt + 1) || !arm_address(a + (rt2 == -1 ? 1 : 2), &address)) {
			return false;
		}
		*code |= rt << 12;
		return arm_encode_address(&address, true, code);
	}
	case ARM_LOAD_EXCLUSIVE:
	case ARM_STORE_EXCLUSIVE:
	case ARM_SWAP: {
		const size_t registers = insn->kind == ARM_LOAD_EXCLUSIVE ? 1 : 2;
		if (getreg(a[0]) == -1 || (registers == 2 && getreg(a[1]) == -1)) {
			return false;
		}
		const int rn = getregmemstartend(a[registers]);
		if (rn == -1 || rn == 15 || a[registers + 1]) {
			return false;
		}
		*code |= rn << 16;
		a[registers] = NULL;
		return arm_registers(a, (const ut8[]){ 12, 0 }, registers, code);
	}
	case ARM_LOAD_STORE_MULTIPLE: {
		int rn = getregmembang(a[0]);
		if (rn != -1) {
			*code |= 1 << 21;
		} else {
			rn = getreg(a[0]);
		}
		const st32 list = getreglist(a[1]);
		if (rn == -1 || rn == 15 || list <= 0 || a[2]) {
			return false;
		}
		*code |= rn << 16 | list;
		return true;
	}
	case ARM_STACK: {
		// rz-gg writes "pop r7" without braces
		const int reg = getreg(a[0]);
		const st32 list = reg != -1 ? 1 << reg : getreglist(a[0]);
		if (list <= 0 || a[1]) {
			return false;
		}
		*code |= list;
		return true;
	}
	case ARM_COPROCESSOR: {
		const int coproc = getcoproc(a[0]);
		const ut64 opc1 = getnum(a[1], &err);
		const int rt = getreg(a[2]);
		const int crn = getcoprocreg(a[3]);
		const int crm = getcoprocreg(a[4]);
		if (coproc == -1 || err || opc1 > 7 || rt == -1 || rt == 15 || crn == -1 || crm == -1) {
			return false;
		}
		const ut64 opc2 = a[5] ? getnum(a[5], &err) : 0;
		if (err || opc2 > 7 || (a[5] && a[6])) {
			return false;
		}
		*code |= coproc << 8 | opc1 << 21 | rt << 12 | crn << 16 | crm | opc2 << 5;
		return true;
	}
	case ARM_PROCESSOR_MODE: {
		const ut64 mode = getnum(a[0], &err);
		if (err || mode > 31 || a[1]) {
			return false;
		}
		*code |= mode;
		return true;
	}
	case ARM_PROCESSOR_STATE: {
		if (!a[0]) {
			return false;
		}
		const st8 flags = iflag(a[0]);
		const ut64 mode = a[1] ? getnum(a[1], &err) : 0;
		if (flags <= 0 || err || mode > 31 || (a[1] && a[2])) {
			return false;
		}
		*code |= flags << 6 | (a[1] ? 1 << 17 : 0) | mode;
		return true;
	}
	case ARM_ENDIANNESS:
		if (!a[0] || a[1] || (strcmp(a[0], "le") && strcmp(a[0], "be"))) {
			return false;
		}
		*code |= !strcmp(a[0], "be") << 9;
		return true;
	}
	return false;
}

static int arm_assemble(ArmOpcode *ao, ut64 off, const char *str) {
	if (rz_str_endswith(ao->op, ".w")) {
		// all instructions of ARM have 32 bits
		ao->op[strlen(ao->op) - 2] = '\0';
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(arm_instructions); i++) {
		const ArmInstruction *insn = &arm_instructions[i];
		if (!rz_str_startswith(ao->op, insn->name)) {
			continue;
		}
		const char *suffix = ao->op + strlen(insn->name);
		ut32 code = insn->code;
		int cond = arm_condition(suffix);
		if (cond == -1 && insn->flags && *suffix == 's') {
			cond = arm_condition(suffix + 1);
			code |= ARM_SET_FLAGS;
		}
		if (cond == -1) {
			continue;
		}
		if (code >> 28) {
			if (suffix[0]) {
				return 0;
			}
		} else {
			code |= (ut32)cond << 28;
		}
		if (!arm_encode(insn, ao, cond, &code)) {
			return 0;
		}
		ao->o = rz_swap_ut32(code);
		return 4;
	}
	return 0;
}

typedef int (*AssembleFunction)(ArmOpcode *, ut64, const char *);
static AssembleFunction assemble[2] = { &arm_assemble, &thumb_assemble };

RZ_IPI ut32 armass_assemble(const char *str, ut64 off, int thumb) {
	int i, j;
	char buf[128];
	ArmOpcode aop = { .off = off };
	for (i = j = 0; i < sizeof(buf) - 1 && str[j]; i++, j++) {
		if (str[j] == '#') {
			i--;
			continue;
		}
		buf[i] = tolower((const ut8)str[j]);
	}
	buf[i] = 0;
	arm_opcode_parse(&aop, buf);
	aop.off = off;
	if (thumb < 0 || thumb > 1) {
		return -1;
	}
	if (assemble[thumb](&aop, off, buf) <= 0) {
		// RZ_LOG_ERROR("armass: Unknown opcode (%s)\n", buf);
		return -1;
	}
	return aop.o;
}
