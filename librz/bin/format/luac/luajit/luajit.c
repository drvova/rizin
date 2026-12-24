// SPDX-FileCopyrightText: 2026 Arya-1-HR
// SPDX-License-Identifier: LGPL-3.0-only

#include "luajit.h"

#define LUAJIT_MAX_DEPTH 256 ///< nested functions, the compiler itself stops at 200 levels
#define LUAJIT_VARNAMES  7 ///< names below are numbers of internal variables

/**
 * \brief The bytes of one function.
 */
typedef struct {
	const ut8 *data;
	ut64 size;
	ut64 pos;
	ut64 base; ///< offset of the data in the file
} LuaJITReader;

static inline ut64 reader_offset(const LuaJITReader *r) {
	return r->base + r->pos;
}

static inline ut64 reader_remaining(const LuaJITReader *r) {
	return r->size - r->pos;
}

static bool reader_u8(LuaJITReader *r, ut8 *value) {
	if (!reader_remaining(r)) {
		return false;
	}
	*value = r->data[r->pos++];
	return true;
}

static bool reader_skip(LuaJITReader *r, ut64 size) {
	if (size > reader_remaining(r)) {
		return false;
	}
	r->pos += size;
	return true;
}

static bool reader_uleb(LuaJITReader *r, ut64 *value) {
	ut64 sum = 0;
	for (ut32 shift = 0; r->pos < r->size; shift += 7) {
		const ut8 byte = r->data[r->pos++];
		const ut64 slice = byte & 0x7f;
		if (shift > 63 || ((slice << shift) >> shift) != slice) {
			break;
		}
		sum |= slice << shift;
		if (byte < 0x80) {
			*value = sum;
			return true;
		}
	}
	check_malformed_ULEB128(-1);
	return false;
}

static bool reader_u32(LuaJITReader *r, ut32 *value) {
	ut64 tmp;
	if (!reader_uleb(r, &tmp)) {
		return false;
	}
	*value = (ut32)tmp;
	return true;
}

/**
 * \brief Reads the number of elements which follow and take at least \p min_size bytes each.
 */
static bool reader_count(LuaJITReader *r, ut32 min_size, int *count) {
	ut64 tmp;
	if (!reader_uleb(r, &tmp) || tmp > ST32_MAX || tmp > reader_remaining(r) / min_size) {
		return false;
	}
	*count = (int)tmp;
	return true;
}

static bool reader_u64_halves(LuaJITReader *r, ut64 *value) {
	ut32 low, high;
	if (!reader_u32(r, &low) || !reader_u32(r, &high)) {
		return false;
	}
	*value = ((ut64)high << 32) | low;
	return true;
}

static char *reader_string(LuaJITReader *r, ut64 len) {
	const ut8 *start = r->data + r->pos;
	return reader_skip(r, len) ? rz_str_ndup((const char *)start, len) : NULL;
}

/**
 * \brief Reads a string up to its terminator.
 */
static char *reader_cstring(LuaJITReader *r) {
	const ut8 *start = r->data + r->pos;
	const ut8 *end = memchr(start, 0, reader_remaining(r));
	if (!end) {
		return NULL;
	}
	r->pos += end - start + 1;
	return rz_str_dup((const char *)start);
}

RZ_IPI RzBinInfo *luajit_header_parser(RzBinFile *bf, LuaJITBinInfo *bin_info, int min) {
	RzBuffer *buf = bf->buf;
	ut8 flag = 0;
	rz_buf_read8_at(buf, LUAJIT_FLAG_OFFSET_AT, &flag);
	bin_info->hdr_flags = flag;
	bin_info->header_end = LUAJIT_FILE_LEN_START;

	if (!IS_FLAG(flag, LUAJIT_BCDUMP_F_STRIP)) {
		ut64 name_len;
		const st64 end_len = rz_buf_uleb128_at(buf, LUAJIT_FILE_LEN_START, &name_len);
		if (check_malformed_ULEB128(end_len)) {
			return NULL;
		}
		/* Header is not fixed size due to (ULEB128) */
		const ut64 name_offset = LUAJIT_FILE_LEN_START + end_len;
		const ut64 size = rz_buf_size(buf);
		if (name_offset > size || name_len > RZ_MIN(size - name_offset, ST32_MAX - 1)) {
			RZ_LOG_ERROR("Truncated luajit header\n");
			return NULL;
		}
		char *name = malloc(name_len + 1);
		if (!name || rz_buf_read_at(buf, name_offset, (ut8 *)name, name_len) != name_len) {
			free(name);
			return NULL;
		}
		name[name_len] = '\0';
		bin_info->file_name = name;
		bin_info->file_name_offset = name_offset;
		bin_info->header_end = name_offset + name_len;
	}

	RzBinInfo *info = RZ_NEW0(RzBinInfo);
	if (!info) {
		return NULL;
	}
	info->file = rz_str_dup(bf->file);
	info->type = rz_str_newf("luajit 2.%d compiled file", min);
	info->bclass = rz_str_dup("luajit compiled file");
	info->rclass = rz_str_dup("luajit");
	info->bits = 32;
	info->lang = "lua";
	info->arch = rz_str_dup("luac");
	info->cpu = rz_str_newf("luajit 2.%d", min);
	info->compiler = rz_str_newf("luajit 2.%d compiler", min);
	info->big_endian = IS_FLAG(flag, LUAJIT_BCDUMP_F_BE);
	if (bin_info->file_name) {
		info->guid = rz_str_dup(bin_info->file_name);
		info->dbg_info |= (RZ_BIN_DBG_LINENUMS | RZ_BIN_DBG_SYMS);
	}
	return info;
}

static LuaJITValue *parse_table_value(LuaJITReader *r) {
	ut32 type;
	if (!reader_u32(r, &type) || type > ST32_MAX) {
		return NULL;
	}
	LuaJITValue *value = luajit_new_val();
	if (!value) {
		return NULL;
	}
	value->offset = reader_offset(r);
	value->type = type;

	const ut64 start = r->pos;
	switch (type) {
	case LUAJIT_TNILL:
	case LUAJIT_TTRUE:
	case LUAJIT_TFALSE:
		value->size = 1;
		return value;
	case LUAJIT_TINT: {
		ut32 number;
		if (reader_u32(r, &number)) {
			value->data = rz_mem_dup(&number, sizeof(number));
		}
		break;
	}
	case LUAJIT_TFLT: {
		ut64 number;
		if (reader_u64_halves(r, &number)) {
			value->data = rz_mem_dup(&number, sizeof(number));
		}
		break;
	}
	default:
		value->data = reader_string(r, type - LUAJIT_TSTR);
		break;
	}
	if (!value->data) {
		luajit_value_free(value);
		return NULL;
	}
	value->size = r->pos - start;
	return value;
}

static bool parse_table_values(LuaJITReader *r, LuaJITTable *table) {
	for (int i = 0; i < table->narray; i++) {
		const ut64 start = r->pos;
		LuaJITValue *value = parse_table_value(r);
		if (!value) {
			return false;
		}
		// the size of the type is only counted for the array part
		table->size += (value->offset - r->base - start) + value->size;
		rz_list_append(table->array_items, value);
	}
	for (int i = 0; i < table->nhash; i++) {
		LuaJITValue *key = parse_table_value(r);
		if (!key) {
			return false;
		}
		table->size += key->size;
		rz_list_append(table->hash_keys, key);
		LuaJITValue *value = parse_table_value(r);
		if (!value) {
			return false;
		}
		table->size += value->size;
		rz_list_append(table->hash_values, value);
	}
	return true;
}

static bool parse_table(LuaJITReader *r, LuaJITProto *proto, LuaJITKgcObj *kgc_obj) {
	LuaJITTable *table = luajit_new_table();
	if (!table) {
		return false;
	}
	const ut64 start = r->pos;
	table->offset = reader_offset(r);
	bool success = reader_count(r, 1, &table->narray) && reader_count(r, 2, &table->nhash);
	if (success) {
		table->size = r->pos - start;
		success = parse_table_values(r, table);
	}
	if (!success) {
		luajit_table_free(table);
		return false;
	}
	kgc_obj->size += table->size;
	rz_list_append(proto->table, table);
	return true;
}

/**
 * \brief Makes the function which was parsed last a child of \p proto.
 */
static bool adopt_child(LuaJITProto *proto, RzList /*<LuaJITProto *>*/ *finished) {
	LuaJITProto *child = rz_list_pop(finished);
	if (!child) {
		return false;
	}
	if (child->depth + 1 > LUAJIT_MAX_DEPTH) {
		RZ_LOG_ERROR("Too many nested functions at [0x%" PFMT64x "]\n", proto->start_offset);
		luajit_proto_entry_free(child);
		return false;
	}
	proto->depth = RZ_MAX(proto->depth, child->depth + 1);
	rz_list_append(proto->proto_entries, child);
	return true;
}

static bool parse_kgc_data(LuaJITReader *r, LuaJITProto *proto, RzList /*<LuaJITProto *>*/ *finished, LuaJITKgcObj *kgc_obj) {
	const ut64 start = r->pos;
	switch ((int)kgc_obj->type) {
	case LUAJIT_KGCCHILD:
		return adopt_child(proto, finished);
	case LUAJIT_KGCTABLE:
		return parse_table(r, proto, kgc_obj);
	case LUAJIT_KGCINT:
	case LUAJIT_KGCUINT: {
		ut64 number;
		if (!reader_u64_halves(r, &number)) {
			return false;
		}
		kgc_obj->data = rz_mem_dup(&number, sizeof(number));
		break;
	}
	case LUAJIT_KGCCMPLX: {
		ut64 parts[2];
		if (!reader_u64_halves(r, &parts[0]) || !reader_u64_halves(r, &parts[1])) {
			return false;
		}
		memcpy(&kgc_obj->cmplx, parts, sizeof(parts));
		kgc_obj->size += r->pos - start;
		return true;
	}
	default:
		kgc_obj->data = reader_string(r, (int)kgc_obj->type - LUAJIT_KGCSTR);
		break;
	}
	kgc_obj->size += r->pos - start;
	return kgc_obj->data != NULL;
}

static bool parse_kgc_objects(LuaJITReader *r, LuaJITProto *proto, RzList /*<LuaJITProto *>*/ *finished) {
	for (int i = 0; i < proto->k_const; i++) {
		LuaJITKgcObj *kgc_obj = luajit_kgc_obj_new();
		if (!kgc_obj) {
			return false;
		}
		const ut64 start = r->pos;
		kgc_obj->offset = reader_offset(r);
		ut32 type;
		if (!reader_u32(r, &type) || type > ST32_MAX) {
			luajit_kgc_obj_free(kgc_obj);
			return false;
		}
		kgc_obj->type = type;
		kgc_obj->size = r->pos - start;
		if (!parse_kgc_data(r, proto, finished, kgc_obj)) {
			luajit_kgc_obj_free(kgc_obj);
			return false;
		}
		rz_list_append(proto->kgc_obj, kgc_obj);
	}
	return true;
}

static bool parse_constant_entries(LuaJITReader *r, LuaJITProto *proto) {
	for (int i = 0; i < proto->num_const; i++) {
		const ut64 start = r->pos;
		// the lowest bit tells if the upper half of a double follows
		ut64 low;
		ut32 high = 0;
		if (!reader_uleb(r, &low) || ((low & 1) && !reader_u32(r, &high))) {
			return false;
		}
		LuaJITConstEntry *constant = luajit_new_constant();
		if (!constant) {
			return false;
		}
		constant->offset = r->base + start;
		constant->size = r->pos - start;
		if (low & 1) {
			const ut64 bits = ((ut64)high << 32) | (ut32)(low >> 1);
			constant->type = LUAJIT_TFLT;
			memcpy(&constant->val.flt_val, &bits, sizeof(bits));
		} else {
			constant->type = LUAJIT_TINT;
			constant->val.int_val = (st32)(ut32)(low >> 1);
		}
		rz_list_append(proto->constant_entries, constant);
	}
	return true;
}

static bool parse_upvalue_names(LuaJITReader *r, LuaJITProto *proto) {
	for (int i = 0; i < proto->num_up_val; i++) {
		const ut64 start = r->pos;
		char *name = reader_cstring(r);
		if (!name) {
			return false;
		}
		LuaJITUpValue *up_val = luajit_new_upvalue();
		if (!up_val) {
			free(name);
			return false;
		}
		up_val->uv_name = name;
		up_val->offset = r->base + start;
		up_val->size = r->pos - start;
		rz_list_append(proto->up_val_info, up_val);
	}
	return true;
}

static bool parse_local_vars(LuaJITReader *r, LuaJITProto *proto) {
	while (reader_remaining(r) && r->data[r->pos]) {
		const ut64 start = r->pos;
		char *name = NULL;
		if (r->data[r->pos] < LUAJIT_VARNAMES) {
			r->pos++;
		} else if (!(name = reader_cstring(r))) {
			return false;
		}
		const ut64 name_len = r->pos - start;
		ut32 start_pc, active;
		if (!reader_u32(r, &start_pc) || !reader_u32(r, &active)) {
			free(name);
			return false;
		}
		if (!name) {
			// for example the state of a loop, it has no name in the source
			continue;
		}
		LuaJITLocalVar *local_var = luajit_new_localvar();
		if (!local_var) {
			free(name);
			return false;
		}
		local_var->varname = name;
		local_var->varname_len = (int)name_len;
		local_var->offset = r->base + start;
		local_var->start_pc = (int)start_pc;
		local_var->size = r->pos - start;
		rz_list_append(proto->local_var_entry, local_var);
	}
	return true;
}

static bool parse_debug_info(LuaJITReader *r, LuaJITProto *proto) {
	proto->debug_info_offset = reader_offset(r);
	if (!proto->hdr_dbg->dbg_len) {
		return true;
	}
	const ut32 lines = (ut32)proto->hdr_dbg->lines_covered;
	const ut32 width = lines < 256 ? 1 : (lines < 65536 ? 2 : 4);
	const ut64 line_info_size = (ut64)proto->num_istr_cnt * width;
	if (!reader_skip(r, line_info_size)) {
		return false;
	}
	proto->dbg_info_size = (int)line_info_size;
	return parse_upvalue_names(r, proto) && parse_local_vars(r, proto);
}

static bool parse_proto_header(LuaJITReader *r, LuaJITProto *proto, bool stripped) {
	const ut64 start = r->pos;
	ut8 flags, params, frame_size, upvalues;
	if (!reader_u8(r, &flags) || !reader_u8(r, &params) || !reader_u8(r, &frame_size) || !reader_u8(r, &upvalues) ||
		!reader_count(r, 1, &proto->k_const) || !reader_count(r, 1, &proto->num_const) ||
		!reader_count(r, 4, &proto->num_istr_cnt)) {
		return false;
	}
	proto->num_up_val = upvalues;

	const ut64 debug_start = r->pos;
	proto->hdr_dbg->offset = reader_offset(r);
	if (!stripped) {
		ut32 first_line = 0, lines = 0;
		if (!reader_uleb(r, &proto->hdr_dbg->dbg_len) ||
			(proto->hdr_dbg->dbg_len && (!reader_u32(r, &first_line) || !reader_u32(r, &lines)))) {
			return false;
		}
		proto->hdr_dbg->first_line = (int)first_line;
		proto->hdr_dbg->lines_covered = (int)lines;
		proto->hdr_dbg->size = r->pos - debug_start;
	}
	proto->hdr_size += r->pos - start;
	return true;
}

static bool parse_proto_body(LuaJITReader *r, LuaJITProto *proto, RzList /*<LuaJITProto *>*/ *finished) {
	if (proto->num_istr_cnt > 0) {
		proto->instr_offset = reader_offset(r);
		if (!reader_skip(r, (ut64)proto->num_istr_cnt * 4)) {
			proto->num_istr_cnt = 0;
			return false;
		}
	}
	if (proto->num_up_val > 0) {
		proto->up_val_entry_offset = reader_offset(r);
		if (!reader_skip(r, (ut64)proto->num_up_val * 2)) {
			proto->num_up_val = 0;
			return false;
		}
	}
	return parse_kgc_objects(r, proto, finished) &&
		parse_constant_entries(r, proto) &&
		parse_debug_info(r, proto);
}

/**
 * \brief Parses one function.
 * \param offset Offset of its size
 * \param size Bytes without the size
 * \param finished Functions which are waiting for their parent
 *
 * The part of a damaged function in front of the damage is kept.
 */
static LuaJITProto *parse_proto(RzBuffer *buf, ut64 offset, ut32 size_len, ut64 size, bool stripped, RzList /*<LuaJITProto *>*/ *finished) {
	LuaJITProto *proto = luajit_new_proto();
	ut8 *data = malloc(size);
	if (!proto || !data || rz_buf_read_at(buf, offset + size_len, data, size) != size) {
		goto fail;
	}
	LuaJITReader reader = { .data = data, .size = size, .base = offset + size_len };
	proto->start_offset = offset;
	proto->end_offset = reader.base + size;
	proto->size = size;
	proto->hdr_size = size_len;
	if (!parse_proto_header(&reader, proto, stripped)) {
		goto fail;
	}
	if (!parse_proto_body(&reader, proto, finished)) {
		RZ_LOG_ERROR("Damaged luajit function at [0x%" PFMT64x "]\n", offset);
	}
	free(data);
	return proto;

fail:
	free(data);
	luajit_proto_entry_free(proto);
	return NULL;
}

/**
 * \brief Parses all functions. A function is stored after its children, the main function is the last one.
 * \return The main function, functions without a parent are added to it
 */
RZ_IPI RZ_OWN LuaJITProto *luajit_parse_protos(RzBuffer *buf, ut64 offset, bool stripped) {
	RzList /*<LuaJITProto *>*/ *finished = rz_list_newf((RzListFree)luajit_proto_entry_free);
	if (!finished) {
		return NULL;
	}
	const ut64 buf_size = rz_buf_size(buf);
	// the last byte is the end marker
	while (offset < buf_size && (buf_size - offset > 1 || rz_list_empty(finished))) {
		ut64 size;
		const st64 size_len = rz_buf_uleb128_at(buf, offset, &size);
		if (check_malformed_ULEB128(size_len)) {
			goto fail;
		}
		if (!size) {
			break;
		}
		if (size > ST32_MAX || size > buf_size - offset - size_len) {
			goto fail;
		}
		LuaJITProto *proto = parse_proto(buf, offset, size_len, size, stripped, finished);
		if (!proto) {
			goto fail;
		}
		if (!rz_list_append(finished, proto)) {
			luajit_proto_entry_free(proto);
			goto fail;
		}
		offset = proto->end_offset;
	}
	if (rz_list_empty(finished)) {
		goto fail;
	}
	LuaJITProto *main_proto = rz_list_pop(finished);
	rz_list_join(main_proto->proto_entries, finished);
	rz_list_free(finished);
	return main_proto;

fail:
	rz_list_free(finished);
	return NULL;
}
