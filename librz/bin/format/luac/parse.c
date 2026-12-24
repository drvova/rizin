// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>

#include "librz/bin/format/luac/luac_common.h"

#define LUAC_MAX_DEPTH      256 ///< nested functions, the compiler itself stops at 200 levels
#define LUAC_COPY_BUDGET    (16ull << 20)
#define LUAC_ABS_LINE_INFO  (-0x80) ///< the line of this instruction is in the absolute line info
#define LUAC_VARINT_LIMIT   (UT64_MAX >> 7)
#define LUAC_INTEGER_LIMIT  9223372036854775808.0
#define LUAC_ALIGN_4(value) (((value) + 3) & ~3ull)

/**
 * \brief A string of a Lua 5.5 file, which later strings can refer to by its number.
 */
typedef struct {
	const ut8 *data; ///< borrowed from the entry it was read for
	int len;
	const LuaConstEntry *entry; ///< the constant, NULL if the string is a name
} LuacSavedString;

typedef struct {
	RzBuffer *buf;
	ut64 offset; ///< position of the next read
	ut64 size;
	ut8 minor;
	ut8 size_t_size;
	ut32 depth;
	LuaHeaderInfo *header;
	RzVector /*<LuacSavedString>*/ saved; ///< only used by Lua 5.5
	ut64 copy_budget; ///< bytes which repeated strings can still take
} LuacReader;

typedef struct {
	ut8 *data; ///< owned by the receiver, NULL if there is no string
	int len;
	const LuaConstEntry *origin; ///< set if this repeats the string of a constant
} LuacString;

static inline ut64 luac_remaining(const LuacReader *r) {
	return r->offset < r->size ? r->size - r->offset : 0;
}

static bool luac_read8(LuacReader *r, ut8 *value) {
	if (!luac_remaining(r) || !rz_buf_read8_at(r->buf, r->offset, value)) {
		return false;
	}
	r->offset++;
	return true;
}

static bool luac_read32(LuacReader *r, ut32 *value) {
	if (luac_remaining(r) < sizeof(ut32) || !rz_buf_read_le32_at(r->buf, r->offset, value)) {
		RZ_LOG_ERROR("file truncated, offset: %" PFMT64u ", data size: %" PFMT64u "\n", r->offset, r->size);
		return false;
	}
	r->offset += sizeof(ut32);
	return true;
}

static bool luac_read64(LuacReader *r, ut64 *value) {
	if (luac_remaining(r) < sizeof(ut64) || !rz_buf_read_le64_at(r->buf, r->offset, value)) {
		return false;
	}
	r->offset += sizeof(ut64);
	return true;
}

static bool luac_read_double(LuacReader *r, double *value) {
	ut64 bits;
	if (!luac_read64(r, &bits)) {
		return false;
	}
	memcpy(value, &bits, sizeof(bits));
	return true;
}

/**
 * \brief Reads an integer of 7 bits per byte, the most significant ones first.
 *
 * Lua 5.4 marks the last byte, Lua 5.5 all the others.
 */
static bool luac_read_varint(LuacReader *r, ut64 *value) {
	const ut8 last = r->minor == 4 ? 0x80 : 0;
	ut64 result = 0;
	ut8 b;
	do {
		if (result > LUAC_VARINT_LIMIT || !luac_read8(r, &b)) {
			return false;
		}
		result = (result << 7) | (b & 0x7f);
	} while ((b & 0x80) != last);
	*value = result;
	return true;
}

/**
 * \brief Reads an `int`: 4 bytes until Lua 5.3, a varint which must not be negative since then.
 */
static bool luac_read_int(LuacReader *r, int *value) {
	if (r->minor <= 3) {
		ut32 tmp;
		if (!luac_read32(r, &tmp)) {
			return false;
		}
		*value = (int)tmp;
		return true;
	}
	ut64 tmp;
	if (!luac_read_varint(r, &tmp) || tmp > ST32_MAX) {
		return false;
	}
	*value = (int)tmp;
	return true;
}

/**
 * \brief Reads the number of elements which follow and take at least \p min_size bytes each.
 */
static bool luac_read_count(LuacReader *r, ut32 min_size, ut32 *count) {
	int value;
	if (!luac_read_int(r, &value)) {
		return false;
	}
	*count = (ut32)value;
	return value >= 0 && *count <= luac_remaining(r) / min_size;
}

/**
 * \brief Reads the size field of a string.
 * \param size Bytes of the string with its terminator, 0 if there is no string
 */
static bool luac_read_string_size(LuacReader *r, ut64 *size) {
	if (r->minor >= 4) {
		return luac_read_varint(r, size);
	}
	if (r->minor == 3) {
		ut8 small;
		if (!luac_read8(r, &small)) {
			return false;
		}
		*size = small;
		if (small != 0xFF) {
			return true;
		}
	}
	if (r->size_t_size != sizeof(ut32)) {
		return luac_read64(r, size);
	}
	ut32 tmp;
	if (!luac_read32(r, &tmp)) {
		return false;
	}
	*size = tmp;
	return true;
}

static bool luac_repeat_string(LuacReader *r, LuacString *str) {
	ut64 number;
	if (!luac_read_varint(r, &number)) {
		return false;
	}
	if (!number) {
		return true;
	}
	if (number > rz_vector_len(&r->saved)) {
		RZ_LOG_ERROR("Invalid string reference %" PFMT64u " at [0x%" PFMT64x "]\n", number, r->offset);
		return false;
	}
	const LuacSavedString *saved = rz_vector_index_ptr(&r->saved, number - 1);
	if ((ut64)saved->len >= r->copy_budget) {
		RZ_LOG_ERROR("Too many repeated strings at [0x%" PFMT64x "]\n", r->offset);
		return false;
	}
	r->copy_budget -= (ut64)saved->len + 1;
	str->data = rz_mem_dup(saved->data, saved->len + 1);
	str->len = saved->len;
	str->origin = saved->entry;
	return str->data != NULL;
}

/**
 * \brief Reads a string.
 * \param entry The constant which the string belongs to, NULL for names
 */
static bool luac_read_string(LuacReader *r, const LuaConstEntry *entry, LuacString *str) {
	*str = (LuacString){ 0 };
	const ut64 start = r->offset;
	ut64 size;
	if (!luac_read_string_size(r, &size)) {
		return false;
	}
	if (!size) {
		return r->minor != 5 || luac_repeat_string(r, str);
	}
	// Lua 5.3 and 5.4 count the terminator, but do not store it
	const bool terminated = r->minor <= 2 || r->minor == 5;
	const ut64 stored = terminated ? size : size - 1;
	if (stored > luac_remaining(r) || size > ST32_MAX) {
		RZ_LOG_ERROR("Truncated String at [0x%" PFMT64x "]\n", start);
		return false;
	}
	const int len = (int)size - 1;
	ut8 *data = malloc((size_t)size);
	if (!data) {
		return false;
	}
	if (len && rz_buf_read_at(r->buf, r->offset, data, len) != len) {
		free(data);
		return false;
	}
	data[len] = 0;
	r->offset += stored;
	if (r->minor == 5) {
		const LuacSavedString saved = { data, len, entry };
		if (!rz_vector_push(&r->saved, (void *)&saved)) {
			free(data);
			return false;
		}
	}
	str->data = data;
	str->len = len;
	return true;
}

static bool luac_read_name(LuacReader *r, ut8 **name, int *len) {
	LuacString str;
	if (!luac_read_string(r, NULL, &str)) {
		return false;
	}
	*name = str.data;
	*len = str.len;
	return true;
}

static bool lua_parse_line_defined(LuaProto *proto, LuacReader *r) {
	int line = 0;
	int last_line = 0;
	if (!luac_read_int(r, &line) || (r->minor > 0 && !luac_read_int(r, &last_line))) {
		return false;
	}
	proto->line_defined = (ut32)line;
	proto->lastline_defined = (ut32)last_line;
	return true;
}

static bool lua_parse_code(LuaProto *proto, LuacReader *r) {
	const ut64 start = r->offset;
	proto->code_offset = start;
	int count;
	if (!luac_read_int(r, &count)) {
		return false;
	}
	if (r->minor == 5) {
		r->offset = LUAC_ALIGN_4(r->offset);
	}
	const ut64 instruction_size = r->minor == 0 ? 8 : 4;
	if (count < 0 || (ut64)count > luac_remaining(r) / instruction_size) {
		RZ_LOG_ERROR("Truncated Code at [0x%" PFMT64x "]\n", start);
		return false;
	}
	proto->code_skipped = r->offset - start;
	proto->code_size = (ut64)count * instruction_size;
	r->offset += proto->code_size;
	return true;
}

static bool luac_const_set_data(LuaConstEntry *entry, const void *data, int len) {
	entry->data = rz_mem_dup(data, len);
	entry->data_len = len;
	return entry->data != NULL;
}

static bool luac_const_set_integer(LuaConstEntry *entry, ut64 value) {
	entry->tag = LUA_VNUMINT;
	return luac_const_set_data(entry, &value, sizeof(value));
}

static bool luac_const_set_float(LuaConstEntry *entry, double value) {
	entry->tag = LUA_VNUMFLT;
	return luac_const_set_data(entry, &value, sizeof(value));
}

/**
 * \brief Reads a number and gives the constant the tag which Lua 5.4 has for its type.
 */
static bool lua_parse_const_number(LuaConstEntry *entry, LuacReader *r) {
	double number;
	ut64 integer;
	// until Lua 5.2 all numbers are floats, 5.3 has the tags the other way around
	const bool is_float = r->minor <= 2 || (entry->tag == LUA_VNUMFLT) == (r->minor >= 4);
	if (!is_float) {
		if (r->minor < 5) {
			return luac_read64(r, &integer) && luac_const_set_integer(entry, integer);
		}
		// the lowest bit is the sign
		return luac_read_varint(r, &integer) &&
			luac_const_set_integer(entry, integer & 1 ? ~(integer >> 1) : integer >> 1);
	}
	if (!luac_read_double(r, &number)) {
		return false;
	}
	if (r->minor <= 2 && number >= -LUAC_INTEGER_LIMIT && number < LUAC_INTEGER_LIMIT && number == trunc(number)) {
		return luac_const_set_integer(entry, (ut64)(st64)number);
	}
	return luac_const_set_float(entry, number);
}

static bool lua_parse_const_string(LuaConstEntry *entry, LuacReader *r) {
	LuacString str;
	if (!luac_read_string(r, entry, &str)) {
		return false;
	}
	entry->data = str.data;
	entry->data_len = str.len;
	if (str.origin) {
		// show the constant which has the characters
		entry->tag = str.origin->tag;
		entry->offset = str.origin->offset;
		entry->prev_offset = str.origin->prev_offset;
		entry->voffset = str.origin->voffset;
		entry->string_start = str.origin->string_start;
	}
	return true;
}

static bool lua_parse_const_data(LuaConstEntry *entry, LuacReader *r) {
	if (!luac_read8(r, &entry->tag)) {
		return false;
	}
	switch (entry->tag) {
	case LUA_VNUMINT:
	case LUA_VNUMFLT:
		return lua_parse_const_number(entry, r);
	case LUA_VSHRSTR:
	case LUA_VLNGSTR:
		return lua_parse_const_string(entry, r);
	case LUA_VFALSE:
	case LUA_VTRUE: {
		ut8 value = entry->tag == LUA_VTRUE;
		if (r->minor <= 3 && !luac_read8(r, &value)) {
			return false;
		}
		value = value ? 1 : 0;
		return luac_const_set_data(entry, &value, 1);
	}
	case LUA_OPENWRT_INT32: {
		ut32 value;
		return luac_read32(r, &value) && luac_const_set_data(entry, &value, sizeof(value));
	}
	case LUA_TNIL:
		return true;
	default:
		RZ_LOG_ERROR("Unknown constant type 0x%02x at [0x%" PFMT64x "]\n", entry->tag, entry->offset);
		return false;
	}
}

static bool lua_parse_consts(LuaProto *proto, LuacReader *r) {
	const ut64 start = r->offset;
	proto->const_offset = r->minor == 0 ? start : start + 1;
	ut32 count;
	if (!luac_read_count(r, 1, &count)) {
		return false;
	}
	const ut64 first = r->offset;
	for (ut32 i = 0; i < count; i++) {
		LuaConstEntry *entry = lua_new_const_entry();
		if (!entry) {
			return false;
		}
		entry->offset = r->offset;
		entry->prev_offset = r->offset - first;
		entry->voffset = K_VADDRESS_BASE(proto->index) + entry->prev_offset;
		entry->string_start = entry->voffset + 2;
		if (!lua_parse_const_data(entry, r) || !rz_pvector_push(proto->const_entries, entry)) {
			lua_free_const_entry(entry);
			return false;
		}
	}
	proto->const_size = r->offset - (start + 1);
	return true;
}

static bool lua_parse_upvalues(LuaProto *proto, LuacReader *r) {
	const ut64 start = r->offset;
	proto->upvalue_offset = start;
	const ut32 entry_size = r->minor <= 3 ? 2 : 3;
	ut32 count;
	if (!luac_read_count(r, entry_size, &count)) {
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		LuaUpvalueEntry *entry = lua_new_upvalue_entry();
		if (!entry) {
			return false;
		}
		entry->offset = r->offset;
		entry->voffset = PROTO_VADDRESS(proto->index) + UPVALUE_OFFSET;
		if (!luac_read8(r, &entry->instack) || !luac_read8(r, &entry->idx) ||
			(r->minor > 3 && !luac_read8(r, &entry->kind)) ||
			!rz_pvector_push(proto->upvalue_entries, entry)) {
			lua_free_upvalue_entry(entry);
			return false;
		}
	}
	proto->upvalue_size = r->offset - start + 1;
	if (r->minor == 2) {
		proto->upvalue_size++; // TODO: check this
	}
	return true;
}

/**
 * \brief Reads the line of each instruction.
 *
 * Since Lua 5.4 a line is stored as the difference to the one before.
 */
static bool lua_parse_line_info(LuaProto *proto, LuacReader *r) {
	const bool is_delta = r->minor >= 4;
	ut32 count;
	if (!luac_read_count(r, is_delta ? 1 : sizeof(ut32), &count)) {
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		LuaLineinfoEntry *entry = lua_new_lineinfo_entry();
		if (!entry) {
			return false;
		}
		bool success;
		if (is_delta) {
			ut8 delta = 0;
			success = luac_read8(r, &delta);
			entry->info_data = (ut32)(st32)(st8)delta;
			entry->offset = PROTO_VADDRESS(proto->index) + (ut64)i * 4;
		} else {
			entry->offset = r->offset;
			success = luac_read32(r, &entry->info_data);
		}
		if (!success || !rz_list_append(proto->line_info_entries, entry)) {
			free(entry);
			return false;
		}
	}
	return true;
}

static bool lua_parse_abs_line_info(LuaProto *proto, LuacReader *r) {
	const bool is_varint = r->minor == 4;
	ut32 count;
	if (!luac_read_count(r, 2, &count)) {
		return false;
	}
	if (count && !is_varint) {
		r->offset = LUAC_ALIGN_4(r->offset);
	}
	for (ut32 i = 0; i < count; i++) {
		LuaAbsLineinfoEntry *entry = lua_new_abs_lineinfo_entry();
		if (!entry) {
			return false;
		}
		entry->offset = r->offset;
		const bool success = is_varint
			? luac_read_int(r, &entry->pc) && luac_read_int(r, &entry->line)
			: luac_read32(r, (ut32 *)&entry->pc) && luac_read32(r, (ut32 *)&entry->line);
		if (!success || !rz_list_append(proto->abs_line_info_entries, entry)) {
			free(entry);
			return false;
		}
	}
	return true;
}

/**
 * \brief Replaces the differences in the line info by the line numbers.
 */
static void lua_resolve_line_info(LuaProto *proto) {
	RzListIter *it;
	RzListIter *abs_it = rz_list_head(proto->abs_line_info_entries);
	LuaLineinfoEntry *entry;
	ut32 line = proto->line_defined;
	rz_list_foreach (proto->line_info_entries, it, entry) {
		if ((st32)entry->info_data != LUAC_ABS_LINE_INFO) {
			line += entry->info_data;
		} else if (abs_it) {
			const LuaAbsLineinfoEntry *abs_entry = rz_list_val(abs_it);
			line = (ut32)abs_entry->line;
			abs_it = rz_list_next(abs_it);
		}
		entry->info_data = line;
	}
}

static bool lua_parse_local_vars(LuaProto *proto, LuacReader *r) {
	ut32 count;
	if (!luac_read_count(r, 3, &count)) {
		return false;
	}
	const ut64 start = r->offset;
	proto->local_var_offset = start;
	for (ut32 i = 0; i < count; i++) {
		LuaLocalVarEntry *entry = lua_new_local_var_entry();
		if (!entry) {
			return false;
		}
		entry->offset = r->offset;
		entry->voffset = VAR_VADDRESS_BASE(proto->index) + (r->offset - start);
		if (!luac_read_name(r, &entry->varname, &entry->varname_len) ||
			!luac_read_int(r, &entry->start_pc) ||
			!luac_read_int(r, &entry->end_pc) ||
			!rz_pvector_push(proto->local_var_info_entries, entry)) {
			lua_free_local_var_entry(entry);
			return false;
		}
		entry->var_size = r->offset - entry->offset;
	}
	proto->local_var_size = r->offset - start;
	return true;
}

/**
 * \brief Reads the names of the upvalues.
 *
 * Lua 5.0 and 5.1 have no other list of upvalues. Names without an upvalue
 * entry are stored separately.
 */
static bool lua_parse_upvalue_names(LuaProto *proto, LuacReader *r) {
	ut32 count;
	if (!luac_read_count(r, 1, &count)) {
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		if (i < rz_pvector_len(proto->upvalue_entries)) {
			LuaUpvalueEntry *entry = rz_pvector_at(proto->upvalue_entries, i);
			entry->name_offset = r->offset;
			if (!luac_read_name(r, &entry->upvalue_name, &entry->name_len)) {
				return false;
			}
			continue;
		}
		LuaDbgUpvalueEntry *entry = lua_new_dbg_upvalue_entry();
		if (!entry) {
			return false;
		}
		entry->offset = r->offset;
		if (!luac_read_name(r, &entry->upvalue_name, &entry->name_len) ||
			!rz_pvector_push(proto->dbg_upvalue_entries, entry)) {
			lua_free_dbg_upvalue_entry(entry);
			return false;
		}
	}
	return true;
}

static bool lua_parse_debug(LuaProto *proto, LuacReader *r) {
	const ut64 start = r->offset;
	proto->debug_offset = start;
	if (!lua_parse_line_info(proto, r)) {
		return false;
	}
	if (r->minor >= 4) {
		if (!lua_parse_abs_line_info(proto, r)) {
			return false;
		}
		lua_resolve_line_info(proto);
	}
	if (!lua_parse_local_vars(proto, r) || !lua_parse_upvalue_names(proto, r)) {
		return false;
	}
	proto->debug_size = r->offset - start + 1;
	return true;
}

static LuaProto *lua_parse_proto(LuacReader *r);

static bool lua_parse_protos(LuaProto *proto, LuacReader *r) {
	const ut64 start = r->offset;
	proto->inner_proto_offset = start;
	ut32 count;
	if (!luac_read_count(r, 1, &count)) {
		return false;
	}
	for (ut32 i = 0; i < count; i++) {
		LuaProto *inner = lua_parse_proto(r);
		if (!inner) {
			return false;
		}
		if (!rz_list_append(proto->proto_entries, inner)) {
			lua_free_proto_entry(inner);
			return false;
		}
	}
	proto->inner_proto_size = r->offset - start;
	return true;
}

/**
 * \brief Reads the members of a function in the order of the Lua version.
 */
static bool lua_parse_proto_members(LuaProto *proto, LuacReader *r) {
	const ut8 minor = r->minor;
	const bool name_first = minor != 2 && minor != 5;
	if (name_first && !luac_read_name(r, &proto->proto_name, &proto->name_size)) {
		return false;
	}
	if (!lua_parse_line_defined(proto, r) ||
		(minor <= 1 && !luac_read8(r, &proto->nups)) ||
		!luac_read8(r, &proto->num_params) ||
		!luac_read8(r, &proto->is_vararg) ||
		!luac_read8(r, &proto->max_stack_size)) {
		return false;
	}
	if (minor == 0) {
		return lua_parse_debug(proto, r) &&
			lua_parse_consts(proto, r) &&
			lua_parse_protos(proto, r) &&
			lua_parse_code(proto, r);
	}
	if (!lua_parse_code(proto, r) || !lua_parse_consts(proto, r)) {
		return false;
	}
	// Lua 5.2 stores the upvalues after the inner functions, 5.1 has none
	if ((minor > 2 && !lua_parse_upvalues(proto, r)) ||
		!lua_parse_protos(proto, r) ||
		(minor == 2 && !lua_parse_upvalues(proto, r))) {
		return false;
	}
	if (!name_first && !luac_read_name(r, &proto->proto_name, &proto->name_size)) {
		return false;
	}
	return lua_parse_debug(proto, r);
}

static LuaProto *lua_parse_proto(LuacReader *r) {
	if (r->depth >= LUAC_MAX_DEPTH) {
		RZ_LOG_ERROR("Too many nested functions at [0x%" PFMT64x "]\n", r->offset);
		return NULL;
	}
	LuaProto *proto = lua_new_proto_entry();
	if (!proto) {
		return NULL;
	}
	proto->index = r->header->proto_count++;
	proto->num_size = r->size_t_size;
	proto->offset = r->offset;

	r->depth++;
	const bool success = lua_parse_proto_members(proto, r);
	r->depth--;
	if (!success) {
		lua_free_proto_entry(proto);
		return NULL;
	}
	proto->size = r->offset - proto->offset + 1;
	return proto;
}

LuaProto *lua_parse_body(RzBuffer *buffer, LuaHeaderInfo *header, ut64 base_offset, ut64 data_size) {
	LuacReader reader = {
		.buf = buffer,
		.offset = base_offset,
		.size = data_size,
		.minor = header->minor,
		.size_t_size = header->is_openwrt || header->size_t_size == sizeof(ut32) ? sizeof(ut32) : sizeof(ut64),
		.header = header,
		.copy_budget = LUAC_COPY_BUDGET,
	};
	rz_vector_init(&reader.saved, sizeof(LuacSavedString), NULL, NULL);
	LuaProto *proto = lua_parse_proto(&reader);
	rz_vector_fini(&reader.saved);
	if (proto && proto->proto_name && header->minor != 2) {
		free(header->src_file_name);
		header->src_file_name = rz_str_dup((const char *)proto->proto_name);
	}
	return proto;
}

static bool lua_check_byte(LuacReader *r, ut8 expected, const char *what) {
	ut8 value;
	if (!luac_read8(r, &value)) {
		return false;
	}
	if (value != expected) {
		RZ_LOG_ERROR("Wrong size of %s\n", what);
	}
	return true;
}

/**
 * \brief Reads the size of a type and skips the test value of this type, which Lua 5.5 stores after it.
 * \param test_offset Offset of the test value
 */
static bool lua_parse_type_size(LuacReader *r, ut8 *type_size, ut64 *test_offset) {
	if (r->minor != 5) {
		return luac_read8(r, type_size);
	}
	int size;
	if (!luac_read_int(r, &size)) {
		return false;
	}
	*type_size = (ut8)size;
	*test_offset = r->offset;
	r->offset += *type_size;
	return luac_remaining(r) > 0;
}

static bool lua_check_integer(ut64 value, ut64 expected) {
	if (value != expected) {
		RZ_LOG_ERROR("Integer format does not match with the expected integer\n");
		return false;
	}
	return true;
}

static bool lua_check_number(RzBuffer *buf, ut64 offset, double expected) {
	double value = 0;
	rz_buf_read_le64_at(buf, offset, (ut64 *)&value);
	if (value != expected) {
		RZ_LOG_ERROR("Number format does not match with the expected number (expected: %f, actual: %f)\n", expected, value);
		return false;
	}
	return true;
}

/**
 * \brief Reads the sizes of the types which the version stores.
 */
static bool lua_parse_type_sizes(LuacReader *r, LuaHeaderInfo *header) {
	const ut8 minor = r->minor;
	ut64 test_offset = 0;
	header->int_size = 4;
	header->integer_size = 4;
	if (minor != 4 && !lua_parse_type_size(r, &header->int_size, &test_offset)) {
		return false;
	}
	if (minor <= 3 && !luac_read8(r, &header->size_t_size)) {
		return false;
	}
	if (!lua_parse_type_size(r, &header->instruction_size, &test_offset)) {
		return false;
	}
	if (minor == 5) {
		ut32 value = 0;
		rz_buf_read_le32_at(r->buf, test_offset, &value);
		if (!lua_check_integer(value, LUAC5_INT_VALIDATION)) {
			return false;
		}
	}
	if (minor == 0 &&
		(!lua_check_byte(r, 6, "SIZE_OP") || !lua_check_byte(r, 8, "SIZE_A") ||
			!lua_check_byte(r, 9, "SIZE_B") || !lua_check_byte(r, 9, "SIZE_C"))) {
		return false;
	}
	if (minor >= 3 && !lua_parse_type_size(r, &header->integer_size, &test_offset)) {
		return false;
	}
	return lua_parse_type_size(r, &header->number_size, &test_offset) &&
		(minor != 5 || lua_check_number(r->buf, test_offset, LUAC5_NUMBER_VALIDATION));
}

/**
 * \brief Reads the test values which follow the sizes.
 */
static bool lua_parse_test_values(LuacReader *r, LuaHeaderInfo *header) {
	switch (r->minor) {
	case 0:
		if (!lua_check_number(r->buf, r->offset, LUAC0_NUMBER_VALIDATION)) {
			return false;
		}
		r->offset += header->number_size;
		return true;
	case 1:
	case 2:
		if (!luac_read8(r, &header->is_number_integral)) {
			return false;
		}
		if (header->is_number_integral > 1) {
			header->is_openwrt = true;
			if (!luac_read8(r, &header->is_number_integral)) {
				return false;
			}
		}
		if (r->minor == 2) {
			r->offset += strlen(LUAC_DATA);
		}
		return true;
	case 3:
	case 4: {
		ut64 value = 0;
		rz_buf_read_le64_at(r->buf, r->offset, &value);
		if (!lua_check_integer(value, LUAC_INT_VALIDATION)) {
			return false;
		}
		r->offset += header->integer_size;
		if (!lua_check_number(r->buf, r->offset, LUAC_NUMBER_VALIDATION)) {
			return false;
		}
		r->offset += header->number_size;
		return true;
	}
	default:
		return true;
	}
}

static bool lua_parse_header_members(LuacReader *r, LuaHeaderInfo *header) {
	const ut8 minor = r->minor;
	if (minor > 0 && !luac_read8(r, &header->format)) {
		return false;
	}
	if (minor > 2) {
		r->offset += strlen(LUAC_DATA);
	} else if (!luac_read8(r, &header->endianness)) {
		return false;
	}
	if (!lua_parse_type_sizes(r, header) || !lua_parse_test_values(r, header)) {
		return false;
	}
	header->psize = r->offset;
	if (minor >= 3) {
		// number of upvalues of the main function
		ut64 upvalues = 0;
		ut8 upvalues_byte = 0;
		return minor == 5 ? luac_read_varint(r, &upvalues) : luac_read8(r, &upvalues_byte);
	}
	return true;
}

/**
 * \brief Reads the header of a compiled Lua file.
 * \return Offset of the main function, 0 on failure
 */
size_t parse_header(const RzBinFile *bf, LuaHeaderInfo *header) {
	LuacReader reader = { .buf = bf->buf, .offset = strlen(LUAC_MAGIC), .size = bf->size };
	ut8 version;
	if (!luac_read8(&reader, &version)) {
		RZ_LOG_ERROR("Truncated Header\n");
		return 0;
	}
	header->major = version >> 4;
	header->minor = version & 0x0F;
	if (header->major != 5) {
		RZ_LOG_ERROR("currently support lua 5.x only\n");
		return 0;
	}
	if (header->minor > 5) {
		RZ_LOG_ERROR("lua 5.%u not support now\n", header->minor);
		return 0;
	}
	reader.minor = header->minor;
	if (!lua_parse_header_members(&reader, header)) {
		return 0;
	}
	if (!luac_remaining(&reader)) {
		RZ_LOG_ERROR("Truncated Header\n");
		return 0;
	}
	return reader.offset;
}

RzBinInfo *lua_parse_bin_info(const RzBinFile *bf, const LuaHeaderInfo *header) {
	/* Common Ret */
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}

	ret->has_va = true;
	ret->file = rz_str_dup(bf->file);
	ret->type = rz_str_newf("Lua %c.%c compiled file", header->major + '0', header->minor + '0');
	ret->bclass = rz_str_dup("Lua compiled file");
	ret->rclass = rz_str_dup("luac");
	ret->arch = rz_str_dup("luac");
	ret->machine = rz_str_newf("Lua %c.%c VM%s", header->major + '0', header->minor + '0', header->is_openwrt ? " (openwrt)" : "");
	ret->os = rz_str_newf("%c.%c", header->major + '0', header->minor + '0');
	ret->cpu = rz_str_newf("%c.%c", header->major + '0', header->minor + '0');
	ret->bits = 32;

	/* official format */
	if (header->format != LUAC_FORMAT) {
		ret->compiler = rz_str_dup("Unofficial Lua Compiler");
		return ret;
	}
	ret->compiler = rz_str_dup("Official Lua Compiler");
	if ((header->minor == 2) || (header->minor == 1))
		return ret;

	/* Check Size */
	// TODO : remove this check and process different compiler options
	if (header->minor == 0) {
		if ((header->instruction_size != sizeof(ut64)) ||
			(header->number_size != sizeof(LUA_NUMBER))) {
			RZ_LOG_ERROR("Size definition does not match with the expected size (minor = 0)\n");
			return ret;
		}
	} else {
		if ((header->instruction_size != sizeof(LUA_INSTRUCTION)) ||
			(header->integer_size != sizeof(LUA_INTEGER)) ||
			(header->number_size != sizeof(LUA_NUMBER))) {
			RZ_LOG_ERROR("Size definition does not match with the expected size\n");
			return ret;
		}
	}

	if (header->minor < 4) {
		if (header->size_t_size != sizeof(size_t)) {
			RZ_LOG_ERROR("Size definition does not match with the expected size\n");
			return ret;
		}
	}

	if (header->minor == 4) {
		if (header->int_size != sizeof(LUA_INT)) {
			RZ_LOG_ERROR("Int size definition does not match with the expected size\n");
			return ret;
		}
	}

	/* put source file info into GUID */
	ret->guid = rz_str_dup(RZ_STR_ISNOTEMPTY(header->src_file_name) ? header->src_file_name + 1 : "stripped");
	return ret;
}
