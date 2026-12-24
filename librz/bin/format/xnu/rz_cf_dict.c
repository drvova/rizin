// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2023 Siguza <siguza@siguza.net>
// SPDX-FileCopyrightText: 2019 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <stdlib.h>
#include <rz_util.h>
#include <rz_list.h>

#include <yxml.h>
#include "rz_cf_dict.h"

#define XMLBUFSIZE     4096
#define READ_CHUNK_LEN 4096

/// Limit of the memory for copies of elements which IDREF refers to. Nested references grow exponentially.
#define MAX_CLONED_SIZE  0x10000000
#define CLONED_NODE_SIZE 64
/// Limit of the depth of these copies, which are handled recursively. A chain of references can nest them very deeply.
#define MAX_CLONED_DEPTH 1024

typedef enum {
	RZ_CF_STATE_ROOT,
	RZ_CF_STATE_IN_DICT,
	RZ_CF_STATE_IN_ARRAY,
	RZ_CF_STATE_IN_KEY,
	RZ_CF_STATE_IN_SCALAR,
	RZ_CF_STATE_IN_IGNORE,
	RZ_CF_STATE_IN_ATTR_ID,
	RZ_CF_STATE_IN_ATTR_IDREF
} RzCFParsePhase;

typedef enum {
	RZ_CF_ID_STATE_NONE,
	RZ_CF_ID_STATE_SET,
	RZ_CF_ID_STATE_REF,
} RzCFIDState;

typedef struct rz_cf_parse_state {
	RzCFParsePhase phase;
	RzCFIDState idstate;
	ut32 id;
	char *key; ///< the last key of a dict without a value yet
	RzCFValueType value_type;
	RzCFValueDict *dict;
	RzCFValueArray *array;
} RzCFParseState;

typedef struct rz_cf_parser {
	yxml_t xml;
	int options;
	RzList /*<RzCFParseState *>*/ *stack; ///< the open elements, the first state is above of the root element
	HtUP /*<ut64, RzCFValue *>*/ *ids; ///< borrowed values by ID, NULL without RZ_CF_OPTION_SUPPORT_IDREF
	RzList /*<RzCFValue *>*/ *orphans; ///< values without a dict or array to add them to, `ids` may refer to them
	RzStrBuf content; ///< text of the current element or attribute
	ut64 cloned_size;
	RzCFValueDict *result;
} RzCFParser;

static RzCFParseState *rz_cf_parse_state_new(RzCFParsePhase phase);
static void rz_cf_parse_state_free(RzCFParseState *state);

static RzCFKeyValue *rz_cf_key_value_new(char *key, RzCFValue *value);
static void rz_cf_key_value_free(RzCFKeyValue *key_value);

static RzCFValueDict *rz_cf_value_dict_new(void);
static void rz_cf_value_dict_add(RzCFValueDict *dict, RzCFKeyValue *key_value);
static void rz_cf_value_dict_print(RzCFValueDict *dict);

static RzCFValueArray *rz_cf_value_array_new(void);
static void rz_cf_value_array_free(RzCFValueArray *array);
static void rz_cf_value_array_add(RzCFValueArray *array, RzCFValue *value);
static void rz_cf_value_array_print(RzCFValueArray *dict);

static RzCFValueString *rz_cf_value_string_new(char *string);
static void rz_cf_value_string_free(RzCFValueString *string);
static void rz_cf_value_string_print(RzCFValueString *string);

static RzCFValueInteger *rz_cf_value_integer_new(char *string);
static void rz_cf_value_integer_free(RzCFValueInteger *integer);
static void rz_cf_value_integer_print(RzCFValueInteger *integer);

static RzCFValueData *rz_cf_value_data_new(char *string);
static void rz_cf_value_data_free(RzCFValueData *data);
static void rz_cf_value_data_print(RzCFValueData *data);

static RzCFValueNULL *rz_cf_value_null_new(void);
static void rz_cf_value_null_free(RzCFValueNULL *null);
static void rz_cf_value_null_print(RzCFValueNULL *null);

static RzCFValueBool *rz_cf_value_bool_new(bool value);
static void rz_cf_value_bool_free(RzCFValueBool *bool_value);
static void rz_cf_value_bool_print(RzCFValueBool *bool_value);

static RzCFValue *rz_cf_value_clone(RzCFParser *parser, RzCFValue *value, ut32 depth);
static void rz_cf_value_free(RzCFValue *value);

static RzCFParseState *parser_push(RzCFParser *parser, RzCFParsePhase phase) {
	RzCFParseState *state = rz_cf_parse_state_new(phase);
	if (!state) {
		return NULL;
	}
	if (!rz_list_push(parser->stack, state)) {
		rz_cf_parse_state_free(state);
		return NULL;
	}
	return state;
}

static bool parser_push_scalar(RzCFParser *parser, RzCFValueType type) {
	RzCFParseState *state = parser_push(parser, RZ_CF_STATE_IN_SCALAR);
	if (!state) {
		return false;
	}
	state->value_type = type;
	return true;
}

/**
 * \brief Take the text of the current element, NULL if it has none
 */
static RZ_OWN char *parser_take_content(RzCFParser *parser) {
	return rz_strbuf_length(&parser->content) ? rz_strbuf_drain_nofree(&parser->content) : NULL;
}

static bool parser_element_start(RzCFParser *parser) {
	RzCFParseState *parent = rz_list_last_val(parser->stack);
	const char *elem = parser->xml.elem;
	// text before the element, usually only whitespace
	rz_strbuf_fini(&parser->content);

	if (!strcmp(elem, "dict")) {
		RzCFParseState *state = parser_push(parser, RZ_CF_STATE_IN_DICT);
		return state && (state->dict = rz_cf_value_dict_new());
	} else if (!strcmp(elem, "array")) {
		RzCFParseState *state = parser_push(parser, RZ_CF_STATE_IN_ARRAY);
		return state && (state->array = rz_cf_value_array_new());
	} else if (!strcmp(elem, "key") && parent->phase == RZ_CF_STATE_IN_DICT) {
		return parser_push(parser, RZ_CF_STATE_IN_KEY);
	} else if (!strcmp(elem, "string")) {
		return parser_push_scalar(parser, RZ_CF_STRING);
	} else if (!strcmp(elem, "integer")) {
		return parser_push_scalar(parser, RZ_CF_INTEGER);
	} else if (!strcmp(elem, "data")) {
		if (parser->options & RZ_CF_OPTION_SKIP_NSDATA) {
			return parser_push(parser, RZ_CF_STATE_IN_IGNORE);
		}
		return parser_push_scalar(parser, RZ_CF_DATA);
	} else if (!strcmp(elem, "true")) {
		return parser_push_scalar(parser, RZ_CF_TRUE);
	} else if (!strcmp(elem, "false")) {
		return parser_push_scalar(parser, RZ_CF_FALSE);
	}

	RZ_LOG_ERROR("Missing next state for elem: %s phase: %d\n", elem, parent->phase);
	// Each element needs a state, because its end removes one. Elements above of the root dict, like plist, are transparent.
	return parser_push(parser, parent->phase == RZ_CF_STATE_ROOT ? RZ_CF_STATE_ROOT : RZ_CF_STATE_IN_IGNORE);
}

static RzCFValue *parser_resolve_idref(RzCFParser *parser, RzCFParseState *state) {
	RzCFValue *value = ht_up_find(parser->ids, state->id, NULL);
	if (!value) {
		RZ_LOG_ERROR("Missing value for IDREF %" PFMT32u "\n", state->id);
		return NULL;
	}
	if (state->phase == RZ_CF_STATE_IN_DICT && !rz_list_empty(state->dict->pairs)) {
		RZ_LOG_ERROR("Dict with IDREF already has elements\n");
		return NULL;
	} else if (state->phase == RZ_CF_STATE_IN_ARRAY && !rz_list_empty(state->array->values)) {
		RZ_LOG_ERROR("Array with IDREF already has elements\n");
		return NULL;
	} else if (state->phase == RZ_CF_STATE_IN_SCALAR && rz_strbuf_length(&parser->content)) {
		RZ_LOG_ERROR("Element with IDREF already has content\n");
		return NULL;
	}
	return rz_cf_value_clone(parser, value, 0);
}

static RzCFValue *parser_scalar_value(RzCFParser *parser, RzCFValueType type) {
	if (type == RZ_CF_TRUE || type == RZ_CF_FALSE) {
		return (RzCFValue *)rz_cf_value_bool_new(type == RZ_CF_TRUE);
	}
	char *content = parser_take_content(parser);
	if (!content) {
		return (RzCFValue *)rz_cf_value_null_new();
	}
	RzCFValue *value = NULL;
	switch (type) {
	case RZ_CF_STRING:
		value = (RzCFValue *)rz_cf_value_string_new(content);
		if (value) {
			// owned by the value
			content = NULL;
		}
		break;
	case RZ_CF_INTEGER:
		value = (RzCFValue *)rz_cf_value_integer_new(content);
		break;
	case RZ_CF_DATA:
		value = (RzCFValue *)rz_cf_value_data_new(content);
		break;
	default:
		break;
	}
	free(content);
	return value;
}

/**
 * \brief Take the value of the element which \p state belongs to, NULL on failure and for ignored elements
 */
static RZ_OWN RzCFValue *parser_take_value(RzCFParser *parser, RzCFParseState *state) {
	RzCFValue *value = NULL;
	switch (state->phase) {
	case RZ_CF_STATE_IN_DICT:
		value = (RzCFValue *)state->dict;
		state->dict = NULL;
		break;
	case RZ_CF_STATE_IN_ARRAY:
		value = (RzCFValue *)state->array;
		state->array = NULL;
		break;
	case RZ_CF_STATE_IN_SCALAR:
		value = parser_scalar_value(parser, state->value_type);
		break;
	default:
		break;
	}
	if (parser->ids && state->idstate == RZ_CF_ID_STATE_SET) {
		if (value) {
			ht_up_update(parser->ids, state->id, value);
		} else {
			RZ_LOG_WARN("Missing value for ID %" PFMT32u "\n", state->id);
		}
	}
	return value;
}

static bool parser_add_to_dict(RzCFParseState *parent, RZ_OWN RzCFValue *value, bool is_ignored) {
	char *key = parent->key;
	parent->key = NULL;
	if (!value) {
		if (!is_ignored) {
			RZ_LOG_ERROR("Missing value for key %s\n", rz_str_get(key));
		}
		free(key);
		return is_ignored;
	}
	if (!key) {
		RZ_LOG_ERROR("Value without a key\n");
		rz_cf_value_free(value);
		return false;
	}
	RzCFKeyValue *key_value = rz_cf_key_value_new(key, value);
	if (!key_value) {
		free(key);
		rz_cf_value_free(value);
		return false;
	}
	rz_cf_value_dict_add(parent->dict, key_value);
	return true;
}

static bool parser_add_to_array(RzCFParseState *parent, RZ_OWN RzCFValue *value, bool is_ignored) {
	if (!value) {
		if (!is_ignored) {
			RZ_LOG_ERROR("Missing value for array\n");
		}
		return is_ignored;
	}
	rz_cf_value_array_add(parent->array, value);
	return true;
}

static bool parser_close_element(RzCFParser *parser, RzCFParseState *state, RzCFParseState *parent) {
	if (parent->phase == RZ_CF_STATE_ROOT) {
		if (state->phase == RZ_CF_STATE_ROOT) {
			return true;
		}
		if (state->phase != RZ_CF_STATE_IN_DICT) {
			RZ_LOG_ERROR("Root element is not a dict\n");
			return false;
		}
		parser->result = state->dict;
		state->dict = NULL;
		return true;
	}

	if (state->phase == RZ_CF_STATE_IN_KEY) {
		char *key = parser_take_content(parser);
		if (!key) {
			RZ_LOG_ERROR("NULL key is not supported\n");
			return false;
		}
		free(parent->key);
		parent->key = key;
		return true;
	}

	RzCFValue *value;
	if (parser->ids && state->idstate == RZ_CF_ID_STATE_REF) {
		value = parser_resolve_idref(parser, state);
		if (!value) {
			return false;
		}
	} else {
		value = parser_take_value(parser, state);
	}

	const bool is_ignored = state->phase == RZ_CF_STATE_IN_IGNORE;
	switch (parent->phase) {
	case RZ_CF_STATE_IN_DICT:
		return parser_add_to_dict(parent, value, is_ignored);
	case RZ_CF_STATE_IN_ARRAY:
		return parser_add_to_array(parent, value, is_ignored);
	default:
		if (value) {
			rz_list_push(parser->orphans, value);
		}
		return true;
	}
}

static bool parser_element_end(RzCFParser *parser) {
	RzCFParseState *state = rz_list_pop(parser->stack);
	RzCFParseState *parent = rz_list_last_val(parser->stack);
	const bool ok = state && parent && parser_close_element(parser, state, parent);
	rz_cf_parse_state_free(state);
	rz_strbuf_fini(&parser->content);
	return ok;
}

static bool parser_attribute_start(RzCFParser *parser) {
	RzCFParseState *state = rz_list_last_val(parser->stack);
	if (!parser->ids || (state->phase != RZ_CF_STATE_IN_DICT && state->phase != RZ_CF_STATE_IN_ARRAY && state->phase != RZ_CF_STATE_IN_SCALAR)) {
		return true;
	}
	RzCFParsePhase phase;
	if (!strcmp(parser->xml.attr, "ID")) {
		phase = RZ_CF_STATE_IN_ATTR_ID;
	} else if (!strcmp(parser->xml.attr, "IDREF")) {
		phase = RZ_CF_STATE_IN_ATTR_IDREF;
	} else {
		return true;
	}
	if (state->idstate != RZ_CF_ID_STATE_NONE) {
		RZ_LOG_ERROR("Cannot have ID and IDREF on the same element");
		return false;
	}
	return parser_push(parser, phase);
}

static bool is_id_attribute(RzCFParseState *state) {
	return state->phase == RZ_CF_STATE_IN_ATTR_ID || state->phase == RZ_CF_STATE_IN_ATTR_IDREF;
}

static void parser_attribute_end(RzCFParser *parser) {
	if (!is_id_attribute(rz_list_last_val(parser->stack))) {
		return;
	}
	RzCFParseState *state = rz_list_pop(parser->stack);
	RzCFParseState *element = rz_list_last_val(parser->stack);
	element->id = (ut32)rz_num_get(NULL, rz_strbuf_get(&parser->content));
	element->idstate = state->phase == RZ_CF_STATE_IN_ATTR_ID ? RZ_CF_ID_STATE_SET : RZ_CF_ID_STATE_REF;
	rz_strbuf_fini(&parser->content);
	rz_cf_parse_state_free(state);
}

static bool parser_handle_token(RzCFParser *parser, yxml_ret_t token) {
	switch (token) {
	case YXML_ELEMSTART:
		return parser_element_start(parser);
	case YXML_ELEMEND:
		return parser_element_end(parser);
	case YXML_CONTENT: {
		RzCFParseState *state = rz_list_last_val(parser->stack);
		return state->phase == RZ_CF_STATE_IN_IGNORE || rz_strbuf_append(&parser->content, parser->xml.data);
	}
	case YXML_ATTRSTART:
		return parser_attribute_start(parser);
	case YXML_ATTRVAL:
		return !is_id_attribute(rz_list_last_val(parser->stack)) || rz_strbuf_append(&parser->content, parser->xml.data);
	case YXML_ATTREND:
		parser_attribute_end(parser);
		return true;
	default:
		return true;
	}
}

static bool parser_init(RzCFParser *parser, void *xml_buf, int options) {
	yxml_init(&parser->xml, xml_buf, XMLBUFSIZE);
	parser->options = options;
	parser->stack = rz_list_newf((RzListFree)rz_cf_parse_state_free);
	parser->orphans = rz_list_newf((RzListFree)rz_cf_value_free);
	rz_strbuf_init(&parser->content);
	if (options & RZ_CF_OPTION_SUPPORT_IDREF) {
		parser->ids = ht_up_new(NULL, NULL);
		if (!parser->ids) {
			return false;
		}
	}
	return parser->stack && parser->orphans && parser_push(parser, RZ_CF_STATE_ROOT);
}

static void parser_fini(RzCFParser *parser) {
	rz_list_free(parser->stack);
	rz_list_free(parser->orphans);
	ht_up_free(parser->ids);
	rz_strbuf_fini(&parser->content);
}

/**
 * \brief Parse the text at \p offset until the root dict is complete
 * \return false if the text is malformed
 */
static bool parser_run(RzCFParser *parser, RzBuffer *file_buf, ut64 offset, ut64 size) {
	ut8 chunk[READ_CHUNK_LEN];
	for (ut64 done = 0; done < size;) {
		const st64 len = rz_buf_read_at(file_buf, offset + done, chunk, RZ_MIN(size - done, sizeof(chunk)));
		if (len <= 0) {
			return true;
		}
		for (st64 i = 0; i < len; i++) {
			if (!chunk[i]) {
				return true;
			}
			const yxml_ret_t token = yxml_parse(&parser->xml, chunk[i]);
			if (token < 0) {
				RZ_LOG_ERROR("Parsing error at :%" PRIu32 ":%" PRIu64 " byte offset %" PRIu64 "\n",
					parser->xml.line, parser->xml.byte, parser->xml.total);
				return false;
			}
			if (!parser_handle_token(parser, token)) {
				return false;
			}
			if (parser->result) {
				return true;
			}
		}
		done += len;
	}
	return true;
}

/**
 * \brief Parse a property list in XML, like the info of the kexts in a kernelcache
 * \param file_buf Buffer with the text
 * \param offset Offset of the text in \p file_buf
 * \param size Maximum size of the text, which ends earlier at a zero byte or at the end of the root dict
 * \param options Flags RZ_CF_OPTION_*
 * \return The root dict to be freed with rz_cf_value_dict_free(), or NULL if there is no complete one
 *
 * Values whose type is not supported and data that is skipped are left out of the result together with their key.
 */
RZ_API RzCFValueDict *rz_cf_value_dict_parse(RzBuffer *file_buf, ut64 offset, ut64 size, int options) {
	void *xml_buf = malloc(XMLBUFSIZE);
	if (!xml_buf) {
		return NULL;
	}

	RzCFParser parser = { 0 };
	if (parser_init(&parser, xml_buf, options) && parser_run(&parser, file_buf, offset, size)) {
		if (yxml_eof(&parser.xml) < 0) {
			RZ_LOG_ERROR("Invalid xml\n");
		}
	}

	parser_fini(&parser);
	free(xml_buf);
	return parser.result;
}

static RzCFParseState *rz_cf_parse_state_new(RzCFParsePhase phase) {
	RzCFParseState *state = RZ_NEW0(RzCFParseState);
	if (state) {
		state->phase = phase;
	}
	return state;
}

static void rz_cf_parse_state_free(RzCFParseState *state) {
	if (!state) {
		return;
	}
	free(state->key);
	if (state->dict) {
		rz_cf_value_dict_free(state->dict);
	}
	rz_cf_value_array_free(state->array);
	free(state);
}

static RzCFKeyValue *rz_cf_key_value_new(char *key, RzCFValue *value) {
	RzCFKeyValue *key_value = RZ_NEW0(RzCFKeyValue);
	if (!key_value) {
		return NULL;
	}

	key_value->key = key;
	key_value->value = value;

	return key_value;
}

static void rz_cf_key_value_free(RzCFKeyValue *key_value) {
	if (!key_value) {
		return;
	}

	if (key_value->key) {
		RZ_FREE(key_value->key);
	}
	if (key_value->value) {
		rz_cf_value_free(key_value->value);
		key_value->value = NULL;
	}

	RZ_FREE(key_value);
}

static RzCFValueDict *rz_cf_value_dict_new(void) {
	RzCFValueDict *dict = RZ_NEW0(RzCFValueDict);
	if (!dict) {
		return NULL;
	}

	dict->type = RZ_CF_DICT;
	dict->pairs = rz_list_newf((RzListFree)&rz_cf_key_value_free);
	if (!dict->pairs) {
		free(dict);
		return NULL;
	}

	return dict;
}

RZ_API void rz_cf_value_dict_free(RzCFValueDict *dict) {
	rz_return_if_fail(dict);

	if (dict->pairs) {
		rz_list_free(dict->pairs);
		dict->pairs = NULL;
	}
	dict->type = RZ_CF_INVALID;
	RZ_FREE(dict);
}

static void rz_cf_value_dict_add(RzCFValueDict *dict, RzCFKeyValue *key_value) {
	rz_list_push(dict->pairs, key_value);
}

static void rz_cf_value_dict_print(RzCFValueDict *dict) {
	RzListIter *iter;
	RzCFKeyValue *key_value;
	int length = rz_list_length(dict->pairs);
	int i = 0;
	printf("{");
	rz_list_foreach (dict->pairs, iter, key_value) {
		printf("\"%s\":", key_value->key);
		rz_cf_value_print(key_value->value);
		if (i++ < length - 1) {
			printf(",");
		}
	}
	printf("}");
}

static RzCFValueArray *rz_cf_value_array_new(void) {
	RzCFValueArray *array = RZ_NEW0(RzCFValueArray);
	if (!array) {
		return NULL;
	}

	array->type = RZ_CF_ARRAY;
	array->values = rz_list_newf((RzListFree)&rz_cf_value_free);
	if (!array->values) {
		free(array);
		return NULL;
	}

	return array;
}

static void rz_cf_value_array_free(RzCFValueArray *array) {
	if (!array) {
		return;
	}

	if (array->values) {
		rz_list_free(array->values);
		array->values = NULL;
	}

	array->type = RZ_CF_INVALID;
	RZ_FREE(array);
}

static void rz_cf_value_array_add(RzCFValueArray *array, RzCFValue *value) {
	rz_list_push(array->values, value);
}

static void rz_cf_value_array_print(RzCFValueArray *array) {
	RzListIter *iter;
	RzCFValue *value;
	int length = rz_list_length(array->values);
	int i = 0;
	printf("[");
	rz_list_foreach (array->values, iter, value) {
		rz_cf_value_print(value);
		if (i++ < length - 1) {
			printf(",");
		}
	}
	printf("]");
}

static RzCFValueString *rz_cf_value_string_new(char *string) {
	RzCFValueString *value_string = RZ_NEW0(RzCFValueString);
	if (!value_string) {
		return NULL;
	}

	value_string->type = RZ_CF_STRING;
	value_string->value = string;

	return value_string;
}

static void rz_cf_value_string_free(RzCFValueString *string) {
	if (!string) {
		return;
	}

	if (string->value) {
		RZ_FREE(string->value);
	}

	string->type = RZ_CF_INVALID;
	RZ_FREE(string);
}

static void rz_cf_value_string_print(RzCFValueString *string) {
	char *escaped = rz_str_dup(string->value);
	escaped = rz_str_replace(escaped, "\"", "\\\"", 1);
	printf("\"%s\"", escaped);
	RZ_FREE(escaped);
}

static RzCFValueInteger *rz_cf_value_integer_new(char *string) {
	RzCFValueInteger *integer = RZ_NEW0(RzCFValueInteger);
	if (!integer) {
		return NULL;
	}

	integer->type = RZ_CF_INTEGER;
	integer->value = rz_num_get(NULL, string);

	return integer;
}

static void rz_cf_value_integer_free(RzCFValueInteger *integer) {
	if (!integer) {
		return;
	}

	integer->type = RZ_CF_INVALID;
	RZ_FREE(integer);
}

static void rz_cf_value_integer_print(RzCFValueInteger *integer) {
	printf("%" PFMT64u, integer->value);
}

static RzCFValueData *rz_cf_value_data_new(char *string) {
	RzCFValueData *data = RZ_NEW0(RzCFValueData);
	if (!data) {
		return NULL;
	}

	const size_t len = strlen(string);
	// rz_base64_decode() writes up to 3 bytes for the last, partial group
	ut8 *out = calloc(sizeof(ut8), len / 4 * 3 + 3);
	if (!out) {
		RZ_FREE(data);
		return NULL;
	}
	st64 out_len = rz_base64_decode(out, string, len);
	if (out_len < 0) {
		free(out);
		RZ_FREE(data);
		return NULL;
	}

	data->type = RZ_CF_DATA;
	data->value = rz_buf_new_with_pointers(out, out_len, true);

	return data;
}

static void rz_cf_value_data_free(RzCFValueData *data) {
	if (!data) {
		return;
	}

	data->type = RZ_CF_INVALID;
	if (data->value) {
		rz_buf_free(data->value);
		data->value = NULL;
	}

	RZ_FREE(data);
}

static void rz_cf_value_data_print(RzCFValueData *data) {
	printf("\"...\"");
}

static RzCFValueNULL *rz_cf_value_null_new(void) {
	RzCFValueNULL *null = RZ_NEW0(RzCFValueNULL);
	if (!null) {
		return NULL;
	}

	null->type = RZ_CF_NULL;

	return null;
}

static void rz_cf_value_null_free(RzCFValueNULL *null) {
	if (!null) {
		return;
	}

	null->type = RZ_CF_INVALID;
	RZ_FREE(null);
}

static void rz_cf_value_null_print(RzCFValueNULL *null) {
	printf("null");
}

static RzCFValueBool *rz_cf_value_bool_new(bool value) {
	RzCFValueBool *bool_value = RZ_NEW0(RzCFValueBool);
	if (!bool_value) {
		return NULL;
	}

	bool_value->type = value ? RZ_CF_TRUE : RZ_CF_FALSE;
	return bool_value;
}

static void rz_cf_value_bool_free(RzCFValueBool *bool_value) {
	if (bool_value) {
		bool_value->type = RZ_CF_INVALID;
		RZ_FREE(bool_value);
	}
}

static void rz_cf_value_bool_print(RzCFValueBool *bool_value) {
	if (bool_value->type == RZ_CF_TRUE) {
		printf("true");
	} else {
		printf("false");
	}
}

static bool clone_pairs(RzCFParser *parser, RzCFValueDict *copy, RzCFValueDict *dict, ut32 depth) {
	RzListIter *iter;
	RzCFKeyValue *item;
	rz_list_foreach (dict->pairs, iter, item) {
		RzCFValue *value = rz_cf_value_clone(parser, item->value, depth + 1);
		if (!value) {
			return false;
		}
		char *key = rz_str_dup(item->key);
		RzCFKeyValue *pair = rz_cf_key_value_new(key, value);
		if (!pair) {
			free(key);
			rz_cf_value_free(value);
			return false;
		}
		rz_cf_value_dict_add(copy, pair);
	}
	return true;
}

static bool clone_items(RzCFParser *parser, RzCFValueArray *copy, RzCFValueArray *array, ut32 depth) {
	RzListIter *iter;
	RzCFValue *item;
	rz_list_foreach (array->values, iter, item) {
		RzCFValue *value = rz_cf_value_clone(parser, item, depth + 1);
		if (!value) {
			return false;
		}
		rz_cf_value_array_add(copy, value);
	}
	return true;
}

/**
 * \param depth Number of the copied dicts and arrays which contain \p value
 * \return a copy of \p value, or NULL if it is nested too deeply or the copies of the whole text need too much memory
 */
static RzCFValue *rz_cf_value_clone(RzCFParser *parser, RzCFValue *value, ut32 depth) {
	if (depth > MAX_CLONED_DEPTH) {
		RZ_LOG_ERROR("The elements with an IDREF are nested too deeply\n");
		return NULL;
	}
	ut64 size = CLONED_NODE_SIZE;
	if (value->type == RZ_CF_STRING) {
		size += strlen(((RzCFValueString *)value)->value);
	} else if (value->type == RZ_CF_DATA) {
		size += rz_buf_size(((RzCFValueData *)value)->value);
	}
	if (size > MAX_CLONED_SIZE - parser->cloned_size) {
		RZ_LOG_ERROR("The elements with an IDREF are too large\n");
		return NULL;
	}
	parser->cloned_size += size;

	switch (value->type) {
	case RZ_CF_DICT: {
		RzCFValueDict *dict = rz_cf_value_dict_new();
		if (dict && !clone_pairs(parser, dict, (RzCFValueDict *)value, depth)) {
			rz_cf_value_dict_free(dict);
			return NULL;
		}
		return (RzCFValue *)dict;
	}
	case RZ_CF_ARRAY: {
		RzCFValueArray *array = rz_cf_value_array_new();
		if (array && !clone_items(parser, array, (RzCFValueArray *)value, depth)) {
			rz_cf_value_array_free(array);
			return NULL;
		}
		return (RzCFValue *)array;
	}
	case RZ_CF_STRING: {
		char *text = rz_str_dup(((RzCFValueString *)value)->value);
		RzCFValueString *string = text ? rz_cf_value_string_new(text) : NULL;
		if (!string) {
			free(text);
		}
		return (RzCFValue *)string;
	}
	case RZ_CF_INTEGER: {
		RzCFValueInteger *integer = RZ_NEW0(RzCFValueInteger);
		if (integer) {
			integer->type = RZ_CF_INTEGER;
			integer->value = ((RzCFValueInteger *)value)->value;
		}
		return (RzCFValue *)integer;
	}
	case RZ_CF_DATA: {
		RzCFValueData *data = RZ_NEW0(RzCFValueData);
		if (!data) {
			return NULL;
		}
		data->type = RZ_CF_DATA;
		data->value = rz_buf_new_with_buf(((RzCFValueData *)value)->value);
		if (!data->value) {
			free(data);
			return NULL;
		}
		return (RzCFValue *)data;
	}
	case RZ_CF_NULL:
		return (RzCFValue *)rz_cf_value_null_new();
	case RZ_CF_TRUE:
	case RZ_CF_FALSE:
		return (RzCFValue *)rz_cf_value_bool_new(value->type == RZ_CF_TRUE);
	default:
		return NULL;
	}
}

static void rz_cf_value_free(RzCFValue *value) {
	if (!value) {
		return;
	}

	switch (value->type) {
	case RZ_CF_DICT:
		rz_cf_value_dict_free((RzCFValueDict *)value);
		break;
	case RZ_CF_ARRAY:
		rz_cf_value_array_free((RzCFValueArray *)value);
		break;
	case RZ_CF_STRING:
		rz_cf_value_string_free((RzCFValueString *)value);
		break;
	case RZ_CF_INTEGER:
		rz_cf_value_integer_free((RzCFValueInteger *)value);
		break;
	case RZ_CF_DATA:
		rz_cf_value_data_free((RzCFValueData *)value);
		break;
	case RZ_CF_NULL:
		rz_cf_value_null_free((RzCFValueNULL *)value);
		break;
	case RZ_CF_TRUE:
	case RZ_CF_FALSE:
		rz_cf_value_bool_free((RzCFValueBool *)value);
		break;
	default:
		break;
	}
}

RZ_API void rz_cf_value_print(RzCFValue *value) {
	if (!value) {
		return;
	}

	switch (value->type) {
	case RZ_CF_DICT:
		rz_cf_value_dict_print((RzCFValueDict *)value);
		break;
	case RZ_CF_ARRAY:
		rz_cf_value_array_print((RzCFValueArray *)value);
		break;
	case RZ_CF_STRING:
		rz_cf_value_string_print((RzCFValueString *)value);
		break;
	case RZ_CF_INTEGER:
		rz_cf_value_integer_print((RzCFValueInteger *)value);
		break;
	case RZ_CF_DATA:
		rz_cf_value_data_print((RzCFValueData *)value);
		break;
	case RZ_CF_NULL:
		rz_cf_value_null_print((RzCFValueNULL *)value);
		break;
	case RZ_CF_TRUE:
	case RZ_CF_FALSE:
		rz_cf_value_bool_print((RzCFValueBool *)value);
		break;
	default:
		break;
	}
}
