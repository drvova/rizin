// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Compiled files of all Lua versions and of LuaJIT, valid and damaged ones.
 */

#include <rz_bin.h>
#include <rz_io.h>
#include "librz/bin/format/luac/luac_common.h"
#include "minunit.h"

#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)

/** The file which a test writes */
typedef struct {
	ut8 *data;
	size_t len;
	size_t capacity;
	ut8 minor; ///< minor version of Lua, or 21 for LuaJIT
} Writer;

static void put(Writer *w, const void *data, size_t len) {
	if (w->len + len > w->capacity) {
		w->capacity = (w->len + len) * 2 + 64;
		w->data = realloc(w->data, w->capacity);
	}
	memcpy(w->data + w->len, data, len);
	w->len += len;
}

static void put8(Writer *w, ut8 value) {
	put(w, &value, 1);
}

static void put32(Writer *w, ut32 value) {
	ut8 tmp[4];
	rz_write_le32(tmp, value);
	put(w, tmp, sizeof(tmp));
}

static void put64(Writer *w, ut64 value) {
	ut8 tmp[8];
	rz_write_le64(tmp, value);
	put(w, tmp, sizeof(tmp));
}

static void put_double(Writer *w, double value) {
	ut64 bits;
	memcpy(&bits, &value, sizeof(bits));
	put64(w, bits);
}

static void put_uleb(Writer *w, ut64 value) {
	do {
		put8(w, (value & 0x7f) | (value > 0x7f ? 0x80 : 0));
		value >>= 7;
	} while (value);
}

/** The upper bits come first, Lua 5.4 marks the last byte and 5.5 all others */
static void put_varint(Writer *w, ut64 value) {
	ut8 tmp[10];
	int n = 0;
	do {
		tmp[n++] = value & 0x7f;
		value >>= 7;
	} while (value);
	while (n--) {
		put8(w, tmp[n] | ((n == 0) == (w->minor == 4) ? 0x80 : 0));
	}
}

static void put_int(Writer *w, ut32 value) {
	if (w->minor <= 3) {
		put32(w, value);
	} else {
		put_varint(w, value);
	}
}

static void put_string_n(Writer *w, const char *text, size_t len) {
	switch (w->minor) {
	case 0:
	case 1:
	case 2:
		put64(w, len + 1);
		put(w, text, len + 1);
		break;
	case 3:
		if (len + 1 < 0xff) {
			put8(w, len + 1);
		} else {
			put8(w, 0xff);
			put64(w, len + 1);
		}
		put(w, text, len);
		break;
	case 4:
		put_varint(w, len + 1);
		put(w, text, len);
		break;
	default:
		put_varint(w, len + 1);
		put(w, text, len + 1);
		break;
	}
}

static void put_string(Writer *w, const char *text) {
	put_string_n(w, text, strlen(text));
}

static void put_no_string(Writer *w) {
	if (w->minor <= 2) {
		put64(w, 0);
	} else {
		put_varint(w, 0);
		if (w->minor == 5) {
			put8(w, 0);
		}
	}
}

/** Refers to an earlier string of a Lua 5.5 file, the first one has the number 1 */
static void put_repeated_string(Writer *w, ut32 number) {
	put_varint(w, 0);
	put_varint(w, number);
}

static void put_align(Writer *w) {
	while (w->minor == 5 && w->len % 4) {
		put8(w, 0);
	}
}

static Writer start_lua(ut8 minor) {
	Writer w = { .minor = minor };
	put(&w, "\x1bLua", 4);
	put8(&w, 0x50 | minor);
	if (minor > 0) {
		put8(&w, 0); // format
	}
	if (minor > 2) {
		put(&w, LUAC_DATA, 6);
	} else {
		put8(&w, 1); // little endian
	}
	switch (minor) {
	case 0:
		put(&w, "\x04\x08\x08\x06\x08\x09\x09\x08", 8);
		put_double(&w, 3.14159265358979323846E7);
		break;
	case 1:
		put(&w, "\x04\x08\x04\x08\x00", 5);
		break;
	case 2:
		put(&w, "\x04\x08\x04\x08\x00", 5);
		put(&w, LUAC_DATA, 6);
		break;
	case 3:
		put(&w, "\x04\x08\x04\x08\x08", 5);
		put64(&w, 0x5678);
		put_double(&w, 370.5);
		put8(&w, 1);
		break;
	case 4:
		put(&w, "\x04\x08\x08", 3);
		put64(&w, 0x5678);
		put_double(&w, 370.5);
		put8(&w, 1);
		break;
	default:
		put_varint(&w, 4);
		put32(&w, -0x5678);
		put_varint(&w, 4);
		put32(&w, 0x12345678);
		put_varint(&w, 8);
		put64(&w, -0x5678);
		put_varint(&w, 8);
		put_double(&w, -370.5);
		put_varint(&w, 1);
		break;
	}
	return w;
}

static void put_code(Writer *w, ut32 count) {
	put_int(w, count);
	put_align(w);
	for (ut32 i = 0; i < count; i++) {
		if (w->minor == 0) {
			put64(w, i);
		} else {
			put32(w, i);
		}
	}
}

/** Everything in front of the code. The name is NULL for inner functions. */
static void put_function_start(Writer *w, const char *name, ut32 line) {
	if (w->minor != 2 && w->minor != 5) {
		if (name) {
			put_string(w, name);
		} else {
			put_no_string(w);
		}
	}
	put_int(w, line);
	if (w->minor > 0) {
		put_int(w, line ? line + 5 : 0);
	}
	if (w->minor <= 1) {
		put8(w, name ? 0 : 1); // upvalues
	}
	put(w, "\x01\x00\x07", 3); // parameters, variadic, stack
}

static void put_lines(Writer *w, const ut32 *lines, ut32 count, ut32 first_line) {
	put_int(w, count);
	for (ut32 i = 0; i < count; i++) {
		if (w->minor <= 3) {
			put32(w, lines[i]);
		} else {
			put8(w, (ut8)(lines[i] - (i ? lines[i - 1] : first_line)));
		}
	}
	if (w->minor >= 4) {
		put_varint(w, 0); // absolute lines
	}
}

static void put_local(Writer *w, const char *name) {
	put_string(w, name);
	put_int(w, 1);
	put_int(w, 2);
}

static void put_empty_debug(Writer *w) {
	put_int(w, 0);
	if (w->minor >= 4) {
		put_varint(w, 0);
	}
	put_int(w, 0);
	put_int(w, 0);
}

/** A function with nothing but the given number of inner functions, which have to follow */
static void put_nested_start(Writer *w, ut32 inner) {
	put_function_start(w, NULL, 1);
	put_code(w, 0);
	put_int(w, 0); // constants
	if (w->minor > 2) {
		put_int(w, 0); // upvalues
	}
	put_int(w, inner);
}

static void put_nested_end(Writer *w) {
	if (w->minor == 5) {
		put_no_string(w);
	}
	put_empty_debug(w);
}

static RzBinFile *open_data(RzBin *bin, const Writer *w, size_t len) {
	RzBuffer *buf = rz_buf_new_with_bytes(w->data, len);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "luac";
	opt.filename = "test";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf && bf->o ? bf : NULL;
}

static RzBin *new_bin(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	return bin;
}

static void free_bin(RzBin *bin) {
	RzIO *io = bin->iob.io;
	rz_bin_free(bin);
	rz_io_free(io);
}

static bool test_luac_layout(void) {
	check_offset(LuaProto, size, 16);
	check_offset(LuaProto, proto_name, 32);
	check_offset(LuaProto, line_defined, 44);
	check_offset(LuaProto, nups, 52);
	check_offset(LuaProto, max_stack_size, 55);
	check_offset(LuaProto, code_offset, 56);
	check_offset(LuaProto, const_entries, 80);
	check_offset(LuaProto, upvalue_entries, 104);
	check_offset(LuaProto, proto_entries, 136);
	check_offset(LuaProto, debug_offset, 160);
	check_offset(LuaProto, line_info_entries, 176);
	check_offset(LuaProto, local_var_offset, 192);
	check_offset(LuaProto, dbg_upvalue_entries, 216);
	check_size(LuaProto, 224);
	check_offset(LuaHeaderInfo, is_openwrt, 10);
	check_offset(LuaHeaderInfo, psize, 16);
	check_offset(LuaHeaderInfo, proto_count, 24);
	check_offset(LuaHeaderInfo, src_file_name, 32);
	check_size(LuaHeaderInfo, 40);
	check_offset(LuaConstEntry, data, 8);
	check_offset(LuaConstEntry, data_len, 16);
	check_offset(LuaConstEntry, offset, 24);
	check_offset(LuaConstEntry, voffset, 48);
	check_size(LuaConstEntry, 56);
	check_offset(LuaUpvalueEntry, kind, 2);
	check_offset(LuaUpvalueEntry, offset, 8);
	check_offset(LuaUpvalueEntry, upvalue_name, 24);
	check_offset(LuaUpvalueEntry, name_offset, 40);
	check_size(LuaUpvalueEntry, 48);
	check_offset(LuaLineinfoEntry, offset, 8);
	check_size(LuaLineinfoEntry, 16);
	check_offset(LuaAbsLineinfoEntry, offset, 8);
	check_size(LuaAbsLineinfoEntry, 16);
	check_offset(LuaLocalVarEntry, varname_len, 8);
	check_offset(LuaLocalVarEntry, end_pc, 16);
	check_offset(LuaLocalVarEntry, offset, 24);
	check_offset(LuaLocalVarEntry, var_size, 40);
	check_size(LuaLocalVarEntry, 48);
	check_offset(LuaDbgUpvalueEntry, offset, 16);
	check_size(LuaDbgUpvalueEntry, 24);
	check_offset(LuacBinInfo, proto, 8);
	check_offset(LuacBinInfo, protos_vec, 16);
	check_offset(LuacBinInfo, section_vec, 32);
	check_offset(LuacBinInfo, line_nums_vec, 56);
	check_offset(LuacBinInfo, header, 72);
	check_size(LuacBinInfo, 80);
	mu_end;
}

/** A file with all kinds of elements which the version has */
static Writer full_lua(ut8 minor) {
	Writer w = start_lua(minor);
	const ut32 main_lines[] = { 1, 100, 200, 299 };
	const ut32 inner_lines[] = { 301, 300 };

	put_function_start(&w, "@main.lua", 0);
	if (minor == 0) {
		put_lines(&w, main_lines, 4, 0);
		put_int(&w, 1);
		put_local(&w, "var");
		put_int(&w, 0);
	} else {
		put_code(&w, 4);
	}

	put_int(&w, 7);
	put8(&w, 0); // nil
	put8(&w, 4);
	put_string(&w, "text");
	put8(&w, minor == 3 ? 0x13 : 3); // integer
	if (minor <= 2) {
		put_double(&w, -7);
	} else if (minor <= 4) {
		put64(&w, -7);
	} else {
		put_varint(&w, 6 << 1 | 1);
	}
	put8(&w, minor >= 4 ? 0x13 : 3); // float
	put_double(&w, 1e300);
	put8(&w, minor >= 4 ? 0x13 : 3);
	put_double(&w, 0.5);
	if (minor >= 4) {
		put8(&w, 0x11);
		put8(&w, 0x01);
	} else {
		put(&w, "\x01\x01\x01\x00", 4);
	}

	if (minor > 2) {
		put_int(&w, 1);
		put(&w, "\x01\x05\x03", minor == 3 ? 2 : 3);
	}
	put_int(&w, 1); // inner functions

	put_function_start(&w, NULL, 300);
	if (minor == 0) {
		put_lines(&w, inner_lines, 2, 300);
		put_int(&w, 0);
		put_int(&w, 1);
		put_string(&w, "outer");
		put_int(&w, 0);
		put_int(&w, 0);
		put_code(&w, 2);
		put_code(&w, 4);
		return w;
	}
	put_code(&w, 2);
	put_int(&w, 1);
	if (minor == 5) {
		put8(&w, 4);
		put_repeated_string(&w, 1);
	} else {
		put8(&w, 4);
		put_string(&w, "text");
	}
	if (minor > 2) {
		put_int(&w, 1);
		put(&w, "\x01\x02\x01", minor == 3 ? 2 : 3);
	}
	put_int(&w, 0);
	if (minor == 2) {
		put_int(&w, 1);
		put(&w, "\x01\x02", 2);
		put_no_string(&w);
	} else if (minor == 5) {
		put_string(&w, "@main.lua");
	}
	put_lines(&w, inner_lines, 2, 300);
	put_int(&w, 0);
	put_int(&w, 1);
	put_string(&w, "outer");

	if (minor == 2) {
		put_int(&w, 1);
		put(&w, "\x01\x05", 2);
		put_string(&w, "@main.lua");
	} else if (minor == 5) {
		put_repeated_string(&w, 2);
	}
	put_lines(&w, main_lines, 4, 0);
	put_int(&w, 1);
	put_local(&w, "var");
	if (minor == 1) {
		put_int(&w, 0);
	} else {
		put_int(&w, 1);
		put_string(&w, "_ENV");
	}
	return w;
}

static bool check_constant(const LuaProto *proto, size_t index, ut8 tag, const void *data, int len) {
	const LuaConstEntry *entry = rz_pvector_at(proto->const_entries, index);
	mu_assert_eq(entry->tag, tag, "constant type");
	mu_assert_eq(entry->data_len, len, "constant size");
	if (len) {
		mu_assert_memeq(entry->data, data, len, "constant");
	}
	return true;
}

static bool check_full_lua(ut8 minor) {
	const st64 integer = -7;
	const double huge = 1e300, half = 0.5;
	RzBin *bin = new_bin();
	Writer w = full_lua(minor);
	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "valid file");
	const LuacBinInfo *info = bf->o->bin_obj;
	mu_assert_eq(info->header->minor, minor, "version");
	mu_assert_eq(rz_pvector_len(info->protos_vec), 2, "functions");

	const LuaProto *proto = rz_pvector_at(info->protos_vec, 0);
	mu_assert_streq((char *)proto->proto_name, "@main.lua", "source");
	mu_assert_eq(proto->line_defined, 0, "line");
	mu_assert_eq(proto->num_params, 1, "parameters");
	mu_assert_eq(proto->max_stack_size, 7, "stack");
	mu_assert_eq(proto->code_size, minor ? 16 : 32, "code");
	mu_assert_eq(proto->offset + proto->size - 1, w.len, "end of the main function");
	mu_assert_eq(rz_pvector_len(proto->const_entries), 7, "constants");
	mu_assert_true(check_constant(proto, 0, LUA_VNIL, NULL, 0), "nil");
	mu_assert_true(check_constant(proto, 1, LUA_VSHRSTR, "text", 4), "string");
	mu_assert_true(check_constant(proto, 2, LUA_VNUMINT, &integer, 8), "integer");
	mu_assert_true(check_constant(proto, 3, LUA_VNUMFLT, &huge, 8), "big float");
	mu_assert_true(check_constant(proto, 4, LUA_VNUMFLT, &half, 8), "float");
	mu_assert_true(check_constant(proto, 5, minor >= 4 ? LUA_VTRUE : LUA_VFALSE, "\x01", 1), "true");
	mu_assert_true(check_constant(proto, 6, LUA_VFALSE, "\x00", 1), "false");
	mu_assert_eq(rz_pvector_len(proto->local_var_info_entries), 1, "variables");
	const LuaLocalVarEntry *var = rz_pvector_at(proto->local_var_info_entries, 0);
	mu_assert_streq((char *)var->varname, "var", "variable");
	mu_assert_eq(var->end_pc, 2, "end of the variable");
	mu_assert_eq(rz_pvector_len(proto->upvalue_entries), minor >= 2 ? 1 : 0, "upvalues");
	if (minor >= 2) {
		const LuaUpvalueEntry *up = rz_pvector_at(proto->upvalue_entries, 0);
		mu_assert_streq((char *)up->upvalue_name, "_ENV", "upvalue name");
		mu_assert_eq(up->idx, 5, "upvalue index");
		mu_assert_eq(up->kind, minor >= 4 ? 3 : 0, "upvalue kind");
	}

	const LuaProto *inner = rz_pvector_at(info->protos_vec, 1);
	mu_assert_eq(inner->line_defined, 300, "line of the inner function");
	mu_assert_eq(inner->lastline_defined, minor ? 305 : 0, "last line");
	mu_assert_eq(inner->code_size, minor ? 8 : 16, "code of the inner function");
	if (minor == 0) {
		mu_assert_eq(rz_pvector_len(inner->const_entries), 0, "constants");
	} else {
		mu_assert_true(check_constant(inner, 0, LUA_VSHRSTR, "text", 4), "string of the inner function");
	}
	if (minor == 5) {
		const LuaConstEntry *first = rz_pvector_at(proto->const_entries, 1);
		const LuaConstEntry *repeated = rz_pvector_at(inner->const_entries, 0);
		mu_assert_eq(repeated->voffset, first->voffset, "a repeated string has the address of the first one");
		mu_assert_streq((char *)inner->proto_name, "@main.lua", "source of the inner function");
	}
	if (minor >= 2) {
		const LuaUpvalueEntry *up = rz_pvector_at(inner->upvalue_entries, 0);
		mu_assert_streq((char *)up->upvalue_name, "outer", "upvalue of the inner function");
	} else {
		const LuaDbgUpvalueEntry *up = rz_pvector_at(inner->dbg_upvalue_entries, 0);
		mu_assert_streq((char *)up->upvalue_name, "outer", "upvalue of the inner function");
		mu_assert_eq(inner->nups, 1, "number of upvalues");
	}

	const ut32 lines[] = { 1, 100, 200, 299, 301, 300 };
	mu_assert_eq(rz_pvector_len(info->line_nums_vec), RZ_ARRAY_SIZE(lines), "lines");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(lines); i++) {
		const RzBinSourceLineSample *sample = rz_pvector_at(info->line_nums_vec, i);
		mu_assert_eq(sample->line, lines[i], "line");
	}
	if (minor != 1 && minor != 2) {
		mu_assert_streq(bf->o->info->guid, "main.lua", "source file");
	}
	rz_bin_file_delete(bin, bf);

	// a cut file is either refused or complete enough
	for (size_t len = 0; len < w.len; len++) {
		bf = open_data(bin, &w, len);
		mu_assert_null(bf, "truncated file");
	}
	free(w.data);
	free_bin(bin);
	return true;
}

static bool test_luac_versions(void) {
	for (ut8 minor = 0; minor <= 5; minor++) {
		mu_assert_true(check_full_lua(minor), "Lua version");
	}
	mu_end;
}

static bool test_luac_stripped(void) {
	RzBin *bin = new_bin();
	for (ut8 minor = 0; minor <= 5; minor++) {
		Writer w = start_lua(minor);
		if (minor != 2 && minor != 5) {
			put_no_string(&w);
		}
		put_int(&w, 0);
		if (minor > 0) {
			put_int(&w, 0);
		}
		if (minor <= 1) {
			put8(&w, 0);
		}
		put(&w, "\x00\x02\x03", 3);
		if (minor == 0) {
			put_empty_debug(&w);
			put_int(&w, 0);
			put_int(&w, 0);
			put_code(&w, 1);
		} else {
			put_code(&w, 1);
			put_int(&w, 0);
			if (minor > 2) {
				put_int(&w, 0);
			}
			put_int(&w, 0);
			if (minor == 2) {
				put_int(&w, 0);
			}
			if (minor == 2 || minor == 5) {
				put_no_string(&w);
			}
			put_empty_debug(&w);
		}
		RzBinFile *bf = open_data(bin, &w, w.len);
		mu_assert_notnull(bf, "file without debug information");
		const LuacBinInfo *info = bf->o->bin_obj;
		mu_assert_eq(info->proto->max_stack_size, 3, "stack");
		mu_assert_eq(info->proto->is_vararg, 2, "variadic");
		mu_assert_eq(info->proto->offset + info->proto->size - 1, w.len, "end");
		if (minor != 1 && minor != 2) {
			mu_assert_streq(bf->o->info->guid, "stripped", "source file");
		}
		rz_bin_file_delete(bin, bf);
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

static bool test_luac_long_string(void) {
	const size_t len = 70000;
	char *text = calloc(1, len + 1);
	memset(text, 'x', len);
	RzBin *bin = new_bin();
	for (ut8 minor = 1; minor <= 5; minor++) {
		Writer w = start_lua(minor);
		put_function_start(&w, "@m", 0);
		put_code(&w, 1);
		put_int(&w, 1);
		put8(&w, minor >= 3 ? 0x14 : 4);
		put_string_n(&w, text, len);
		if (minor > 2) {
			put_int(&w, 0);
		}
		put_int(&w, 0);
		if (minor == 2) {
			put_int(&w, 0);
			put_no_string(&w);
		} else if (minor == 5) {
			put_no_string(&w);
		}
		put_empty_debug(&w);
		RzBinFile *bf = open_data(bin, &w, w.len);
		mu_assert_notnull(bf, "string with more than 64 KiB");
		const LuacBinInfo *info = bf->o->bin_obj;
		const LuaConstEntry *entry = rz_pvector_at(info->proto->const_entries, 0);
		mu_assert_eq(entry->data_len, len, "length");
		mu_assert_eq(strlen(entry->data), len, "text");
		rz_bin_file_delete(bin, bf);
		free(w.data);
	}
	free(text);
	free_bin(bin);
	mu_end;
}

/** Lines too far apart for one byte are stored separately since Lua 5.4 */
static bool test_luac_absolute_lines(void) {
	RzBin *bin = new_bin();
	for (ut8 minor = 4; minor <= 5; minor++) {
		Writer w = start_lua(minor);
		put_function_start(&w, "@m", 0);
		put_code(&w, 3);
		put_int(&w, 0);
		put_int(&w, 0);
		put_int(&w, 0);
		if (minor == 5) {
			put_no_string(&w);
		}
		put_int(&w, 4);
		put(&w, "\x01\x80\xff\x80", 4);
		put_varint(&w, 2);
		put_align(&w);
		const ut32 abs_lines[][2] = { { 1, 5000 }, { 3, 200 } };
		for (size_t i = 0; i < 2; i++) {
			if (minor == 4) {
				put_varint(&w, abs_lines[i][0]);
				put_varint(&w, abs_lines[i][1]);
			} else {
				put32(&w, abs_lines[i][0]);
				put32(&w, abs_lines[i][1]);
			}
		}
		put_int(&w, 0);
		put_int(&w, 0);
		RzBinFile *bf = open_data(bin, &w, w.len);
		mu_assert_notnull(bf, "file with absolute lines");
		const LuacBinInfo *info = bf->o->bin_obj;
		const ut32 lines[] = { 1, 5000, 4999, 200 };
		for (size_t i = 0; i < 4; i++) {
			const RzBinSourceLineSample *sample = rz_pvector_at(info->line_nums_vec, i);
			mu_assert_eq(sample->line, lines[i], "line");
			mu_assert_eq(sample->address, i * 4, "address");
		}
		rz_bin_file_delete(bin, bf);
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

/** The lines share the name, a copy for each would take the square of the file size */
static bool test_luac_shared_source(void) {
	RzBin *bin = new_bin();
	const ut32 lines[] = { 1, 2, 3 };
	for (ut8 minor = 1; minor <= 5; minor++) {
		Writer w = start_lua(minor);
		put_function_start(&w, "@m", 0);
		put_code(&w, 3);
		put_int(&w, 0);
		if (minor > 2) {
			put_int(&w, 0);
		}
		put_int(&w, 0);
		if (minor == 2) {
			put_int(&w, 0);
		}
		if (minor == 2 || minor == 5) {
			put_string(&w, "@m");
		}
		put_lines(&w, lines, 3, 0);
		put_int(&w, 0);
		put_int(&w, 0);
		RzBinFile *bf = open_data(bin, &w, w.len);
		mu_assert_notnull(bf, "valid file");
		const LuacBinInfo *info = bf->o->bin_obj;
		mu_assert_eq(rz_pvector_len(info->line_nums_vec), 3, "lines");
		void **it;
		rz_pvector_foreach (info->line_nums_vec, it) {
			const RzBinSourceLineSample *sample = *it;
			mu_assert_streq(sample->file, "@m", "source");
			mu_assert_ptreq(sample->file, info->proto->proto_name, "the name belongs to the function");
		}
		rz_bin_file_delete(bin, bf);
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

/** The number of a repeated string does not fit into 7 bits, integers are between the strings */
static bool test_luac_repeated_strings(void) {
	RzBin *bin = new_bin();
	Writer w = start_lua(5);
	put_function_start(&w, NULL, 0);
	put_code(&w, 0);
	put_int(&w, 402);
	for (int i = 0; i < 200; i++) {
		char text[16];
		put8(&w, 3);
		put_varint(&w, i << 1);
		put8(&w, 4);
		put_string(&w, rz_strf(text, "string%d", i));
	}
	put8(&w, 4);
	put_repeated_string(&w, 200);
	put8(&w, 4);
	put_repeated_string(&w, 3);
	const size_t reference = w.len - 1;
	put_int(&w, 0);
	put_int(&w, 0);
	put_repeated_string(&w, 1);
	put_empty_debug(&w);
	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "file with repeated strings");
	const LuacBinInfo *info = bf->o->bin_obj;
	const LuaConstEntry *entry = rz_pvector_at(info->proto->const_entries, 400);
	mu_assert_streq(entry->data, "string199", "last string");
	entry = rz_pvector_at(info->proto->const_entries, 401);
	mu_assert_streq(entry->data, "string2", "third string");
	mu_assert_streq((char *)info->proto->proto_name, "string0", "name");
	rz_bin_file_delete(bin, bf);

	w.data[reference] = 0;
	bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "constant without a string");
	info = bf->o->bin_obj;
	entry = rz_pvector_at(info->proto->const_entries, 401);
	mu_assert_null(entry->data, "no string");
	rz_bin_file_delete(bin, bf);

	free(w.data);

	w = start_lua(5);
	put_function_start(&w, NULL, 0);
	put_code(&w, 0);
	put_int(&w, 1);
	put8(&w, 4);
	put_repeated_string(&w, 1);
	put_int(&w, 0);
	put_int(&w, 0);
	put_no_string(&w);
	put_empty_debug(&w);
	mu_assert_null(open_data(bin, &w, w.len), "reference to a missing string");
	free(w.data);
	free_bin(bin);
	mu_end;
}

/** A few bytes for each copy of a long string must not use gigabytes */
static bool test_luac_repeated_strings_limit(void) {
	const size_t len = 1 << 20;
	char *text = calloc(1, len + 1);
	memset(text, 'x', len);
	RzBin *bin = new_bin();
	Writer w = start_lua(5);
	put_function_start(&w, NULL, 0);
	put_code(&w, 0);
	put_int(&w, 100000);
	put8(&w, 4);
	put_string_n(&w, text, len);
	for (int i = 1; i < 100000; i++) {
		put8(&w, 4);
		put_repeated_string(&w, 1);
	}
	mu_assert_null(open_data(bin, &w, w.len), "too many repeated strings");
	free(w.data);
	free(text);
	free_bin(bin);
	mu_end;
}

static bool test_luac_nesting(void) {
	RzBin *bin = new_bin();
	for (ut8 minor = 1; minor <= 5; minor++) {
		for (int depth = 200; depth <= 200000; depth *= 1000) {
			Writer w = start_lua(minor);
			for (int i = 1; i < depth; i++) {
				put_nested_start(&w, 1);
			}
			put_nested_start(&w, 0);
			for (int i = 0; i < depth; i++) {
				if (minor == 2) {
					put_int(&w, 0);
					put_no_string(&w);
				}
				put_nested_end(&w);
			}
			RzBinFile *bf = open_data(bin, &w, w.len);
			mu_assert_eq(!!bf, depth == 200, "nested functions");
			if (bf) {
				const LuacBinInfo *info = bf->o->bin_obj;
				mu_assert_eq(rz_pvector_len(info->protos_vec), depth, "functions");
				rz_bin_file_delete(bin, bf);
			}
			free(w.data);
		}
	}
	free_bin(bin);
	mu_end;
}

/** Counts which are bigger than the file */
static bool test_luac_bad_counts(void) {
	RzBin *bin = new_bin();
	const ut32 counts[] = { 0x7fffffff, 0x80000000, 0xffffffff, 0x20000000, 0x40000001 };
	for (ut8 minor = 1; minor <= 5; minor++) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(counts); i++) {
			for (int member = 0; member < 3; member++) {
				Writer w = start_lua(minor);
				put_function_start(&w, "@m", 0);
				if (member == 0) {
					put_int(&w, counts[i]);
				} else {
					put_code(&w, 1);
					put_int(&w, member == 1 ? counts[i] : 0);
				}
				if (member == 2) {
					put_int(&w, minor > 2 ? 0 : counts[i]);
					put_int(&w, counts[i]);
				}
				for (int j = 0; j < 16; j++) {
					put64(&w, 0);
				}
				mu_assert_null(open_data(bin, &w, w.len), "bad count");
				free(w.data);
			}
		}
	}
	free_bin(bin);
	mu_end;
}

static bool test_luac_bad_constant(void) {
	RzBin *bin = new_bin();
	const ut8 types[] = { 0x24, 0x21, 0x31, 0x34, 0x05, 0xff };
	for (ut8 minor = 1; minor <= 5; minor++) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
			Writer w = start_lua(minor);
			put_function_start(&w, "@m", 0);
			put_code(&w, 1);
			put_int(&w, 1);
			put8(&w, types[i]);
			if (minor > 2) {
				put_int(&w, 0);
			}
			put_int(&w, 0);
			if (minor == 2) {
				put_int(&w, 0);
				put_no_string(&w);
			} else if (minor == 5) {
				put_no_string(&w);
			}
			put_empty_debug(&w);
			mu_assert_null(open_data(bin, &w, w.len), "unknown type of a constant");
			free(w.data);
		}
	}
	free_bin(bin);
	mu_end;
}

/** The numbers of the patched Lua 5.1 of OpenWrt have 4 bytes */
static bool test_luac_openwrt(void) {
	RzBin *bin = new_bin();
	Writer w = { .minor = 1 };
	put(&w, "\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04\x00", 13);
	put32(&w, 5);
	put(&w, "@m.w", 5);
	put32(&w, 0);
	put32(&w, 0);
	put(&w, "\x00\x00\x02\x02", 4);
	put_code(&w, 1);
	put_int(&w, 2);
	put8(&w, 9);
	put32(&w, 0x12345);
	put8(&w, 9);
	put32(&w, -2);
	put_int(&w, 0);
	put_empty_debug(&w);
	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "openwrt file");
	char *json = rz_structured_data_to_json(bf->o->structured_data);
	mu_assert_notnull(strstr(json, "\"constants\":[74565,-2]"), "integers");
	free(json);
	rz_bin_file_delete(bin, bf);
	free(w.data);
	free_bin(bin);
	mu_end;
}

/* LuaJIT */

static Writer start_luajit(const char *name) {
	Writer w = { .minor = 21 };
	put(&w, "\x1bLJ\x02", 4);
	put8(&w, name ? LUAJIT_BCDUMP_F_FR2 : LUAJIT_BCDUMP_F_FR2 | LUAJIT_BCDUMP_F_STRIP);
	if (name) {
		put_uleb(&w, strlen(name));
		put(&w, name, strlen(name));
	}
	return w;
}

/** Adds a function with 2 instructions, 1 upvalue and the given objects, numbers and debug information */
static void put_luajit_function(Writer *w, bool stripped, int n_objects, const Writer *objects, int n_numbers, const Writer *numbers, const Writer *debug) {
	Writer f = { .minor = 21 };
	put(&f, "\x00\x01\x05\x01", 4); // flags, parameters, frame size, upvalues
	put_uleb(&f, n_objects);
	put_uleb(&f, n_numbers);
	put_uleb(&f, 2);
	if (!stripped) {
		put_uleb(&f, debug ? debug->len + 2 : 0);
		if (debug) {
			put_uleb(&f, 10); // first line
			put_uleb(&f, 3); // number of lines
		}
	}
	put64(&f, 0x1122334455667788);
	put(&f, "\x01\xc0", 2);
	if (objects) {
		put(&f, objects->data, objects->len);
	}
	if (numbers) {
		put(&f, numbers->data, numbers->len);
	}
	if (debug) {
		put(&f, "\x01\x02", 2); // lines
		put(&f, debug->data, debug->len);
	}
	put_uleb(w, f.len);
	put(w, f.data, f.len);
	free(f.data);
}

static const RzBinString *find_string(RzBinFile *bf, const char *text) {
	void **it;
	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	rz_pvector_foreach (strings, it) {
		const RzBinString *string = *it;
		if (!strcmp(string->string, text)) {
			return string;
		}
	}
	return NULL;
}

static const RzBinSymbol *find_symbol(RzBinFile *bf, const char *suffix) {
	void **it;
	rz_pvector_foreach (bf->o->symbols, it) {
		const RzBinSymbol *symbol = *it;
		if (rz_str_endswith(symbol->name, suffix)) {
			return symbol;
		}
	}
	return NULL;
}

static const RzBinSection *find_section(RzBinFile *bf, const char *suffix) {
	void **it;
	rz_pvector_foreach (bf->o->sections, it) {
		const RzBinSection *section = *it;
		if (rz_str_endswith(section->name, suffix)) {
			return section;
		}
	}
	return NULL;
}

static Writer full_luajit(bool stripped) {
	Writer w = start_luajit(stripped ? NULL : "@j.lua");
	put_luajit_function(&w, stripped, 0, NULL, 0, NULL, NULL);

	Writer objects = { .minor = 21 };
	put_uleb(&objects, 5 + 6);
	put(&objects, "\x1b[31mA", 6); // the escape sequence belongs to the string
	put_uleb(&objects, 0); // child
	put_uleb(&objects, 2); // signed
	put_uleb(&objects, 0xfffffffe);
	put_uleb(&objects, 0xffffffff);
	put_uleb(&objects, 3); // unsigned
	put_uleb(&objects, 0xfffffffe);
	put_uleb(&objects, 0xffffffff);
	put_uleb(&objects, 1); // table
	put_uleb(&objects, 2);
	put_uleb(&objects, 1);
	put_uleb(&objects, 0);
	put_uleb(&objects, 3);
	put_uleb(&objects, 77);
	put_uleb(&objects, 5 + 3);
	put(&objects, "key", 3);
	put_uleb(&objects, 4); // 1.5
	put_uleb(&objects, 0);
	put_uleb(&objects, 0x3ff80000);

	Writer numbers = { .minor = 21 };
	put_uleb(&numbers, 1234 << 1);
	put_uleb(&numbers, 1); // 2.5
	put_uleb(&numbers, 0x40040000);

	Writer debug = { .minor = 21 };
	put(&debug, "upname", 7);
	put(&debug, "\x01\x01\x02", 3); // variable of a loop without a name
	put(&debug, "x\x00\x01\x02", 4);
	put(&debug, "\x02\x01\x02", 3);
	put(&debug, "long_name\x00\x01\x02", 12);
	put8(&debug, 0);
	put_luajit_function(&w, stripped, 5, &objects, 2, &numbers, stripped ? NULL : &debug);
	put8(&w, 0);
	free(objects.data);
	free(numbers.data);
	free(debug.data);
	return w;
}

static bool check_luajit(bool stripped) {
	RzBin *bin = new_bin();
	Writer w = full_luajit(stripped);
	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "luajit file");
	mu_assert_nullable_streq(bf->o->info->guid, stripped ? NULL : "@j.lua", "source");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 2, "entries");
	const RzBinSection *section = find_section(bf, ".code");
	mu_assert_notnull(section, "code section");
	mu_assert_eq(section->size, 8, "code size");
	mu_assert_memeq(w.data + section->paddr, (ut8 *)"\x88\x77\x66\x55\x44\x33\x22\x11", 8, "code");
	mu_assert_notnull(find_symbol(bf, "_kgcconst_-2"), "signed integer");
	mu_assert_notnull(find_symbol(bf, "_kgcconst_18446744073709551614"), "unsigned integer");
	mu_assert_notnull(find_symbol(bf, "_const_1234"), "number");
	mu_assert_notnull(find_symbol(bf, "_const_2.500000"), "float");
	mu_assert_notnull(find_symbol(bf, "_val_77"), "number in a table");
	mu_assert_notnull(find_symbol(bf, "_val_1.500000"), "float in a table");
	for (int i = 0; i < 2; i++) {
		const RzBinString *string = find_string(bf, "\x1b[31mA");
		mu_assert_notnull(string, "constant string");
		mu_assert_eq(string->length, 6, "length");
		mu_assert_notnull(find_string(bf, "key"), "key of a table");
		string = find_string(bf, "long_name");
		mu_assert_eq(!!string, !stripped, "variable after one without a name");
		if (string) {
			mu_assert_eq(string->size, 10, "size with the terminator");
			mu_assert_notnull(find_string(bf, "x"), "first variable");
			string = find_string(bf, "@j.lua");
			mu_assert_notnull(string, "source");
			mu_assert_eq(string->paddr, 6, "offset of the source");
		}
		// the settings of the search changed, so the plugin is asked again
		rz_bin_object_reset_strings(bin, bf, bf->o);
	}
	rz_bin_file_delete(bin, bf);
	for (size_t len = 0; len < w.len; len++) {
		bf = open_data(bin, &w, len);
		if (bf) {
			rz_bin_file_delete(bin, bf);
		}
	}
	free(w.data);
	free_bin(bin);
	return true;
}

static bool test_luajit(void) {
	mu_assert_true(check_luajit(false), "with debug information");
	mu_assert_true(check_luajit(true), "stripped");
	mu_end;
}

/** Offsets above 2 GiB in the virtual address of the source name */
static bool test_luajit_base_address(void) {
	RzBin *bin = new_bin();
	Writer w = full_luajit(false);
	RzBuffer *buf = rz_buf_new_with_bytes(w.data, w.len);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0x100000000, 0, false);
	opt.pluginname = "luac";
	opt.filename = "test";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "luajit file");
	const RzBinString *string = find_string(bf, "@j.lua");
	mu_assert_notnull(string, "source");
	mu_assert_eq(string->vaddr, 0x100000006, "address");
	rz_bin_file_delete(bin, bf);
	free(w.data);
	free_bin(bin);
	mu_end;
}

static bool test_luajit_nesting(void) {
	RzBin *bin = new_bin();
	Writer child = { .minor = 21 };
	put_uleb(&child, 0);
	for (int depth = 200; depth <= 200000; depth *= 1000) {
		Writer w = start_luajit(NULL);
		put_luajit_function(&w, true, 0, NULL, 0, NULL, NULL);
		for (int i = 1; i < depth; i++) {
			put_luajit_function(&w, true, 1, &child, 0, NULL, NULL);
		}
		put8(&w, 0);
		RzBinFile *bf = open_data(bin, &w, w.len);
		if (depth == 200) {
			mu_assert_notnull(bf, "nested functions");
			mu_assert_eq(rz_pvector_len(bf->o->entries), 200, "functions");
			mu_assert_notnull(bf->o->strings, "list of no strings");
		}
		if (bf) {
			rz_bin_file_delete(bin, bf);
		}
		free(w.data);
	}
	free(child.data);
	free_bin(bin);
	mu_end;
}

/** Cut numbers and sizes which do not fit into the file, in an object of a function */
static bool test_luajit_bad_objects(void) {
	static const struct {
		const char *data;
		size_t len;
	} objects[] = {
		{ "\x01\x01\x00\x03\xff", 5 }, // integer in a table
		{ "\x01\x01\x00\x04\x01\xff", 6 }, // float in a table
		{ "\x01\x01\x00\xff\xff\xff\xff\x07", 8 }, // string in a table
		{ "\x01\x00\x01\x02\x04\x01\xff", 7 }, // value of a table
		{ "\x01\xff\xff\xff\xff\x07\x00", 7 }, // size of a table
		{ "\x02\xff", 2 }, // integer
		{ "\x02\x01\xff", 3 },
		{ "\x04\x01\x01\xff", 4 }, // complex
		{ "\x04\xff", 2 },
		{ "\xff\xff\xff\xff\x07", 5 }, // string
		{ "\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01", 10 },
		{ "\x00", 1 }, // missing child
	};
	RzBin *bin = new_bin();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(objects); i++) {
		Writer w = start_luajit(NULL);
		Writer object = { .minor = 21 };
		put(&object, objects[i].data, objects[i].len);
		put_luajit_function(&w, true, 1, &object, 0, NULL, NULL);
		RzBinFile *bf = open_data(bin, &w, w.len);
		mu_assert_notnull(bf, "the part in front of the damage is kept");
		mu_assert_notnull(find_section(bf, ".code"), "code section");
		rz_bin_file_delete(bin, bf);
		free(object.data);
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

static bool test_luajit_bad_header(void) {
	static const struct {
		const char *data;
		size_t len;
	} files[] = {
		{ "\x1bLJ\x02\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01", 15 }, // size of the name
		{ "\x1bLJ\x02\x00\xff\xff\xff\xff\x0f\x01\x01", 12 },
		{ "\x1bLJ\x02\x00\x80\x80\x80\x80\x08zzzz", 14 },
		{ "\x1bLJ\x02\x00\xff", 6 },
		{ "\x1bLJ\x02\x02\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01", 15 }, // size of the function
		{ "\x1bLJ\x02\x02\x00", 6 },
		{ "\x1bLJ\x01\x02\x00\x00", 7 }, // LuaJIT 2.0
		{ "\x1bLJ\x09\x02\x00\x00", 7 },
	};
	RzBin *bin = new_bin();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(files); i++) {
		Writer w = { .minor = 21 };
		put(&w, files[i].data, files[i].len);
		mu_assert_null(open_data(bin, &w, w.len), "damaged header");
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_luac_layout);
	mu_run_test(test_luac_versions);
	mu_run_test(test_luac_stripped);
	mu_run_test(test_luac_long_string);
	mu_run_test(test_luac_absolute_lines);
	mu_run_test(test_luac_shared_source);
	mu_run_test(test_luac_repeated_strings);
	mu_run_test(test_luac_repeated_strings_limit);
	mu_run_test(test_luac_nesting);
	mu_run_test(test_luac_bad_counts);
	mu_run_test(test_luac_bad_constant);
	mu_run_test(test_luac_openwrt);
	mu_run_test(test_luajit);
	mu_run_test(test_luajit_base_address);
	mu_run_test(test_luajit_nesting);
	mu_run_test(test_luajit_bad_objects);
	mu_run_test(test_luajit_bad_header);
	return tests_passed != tests_run;
}

mu_main(all_tests)
