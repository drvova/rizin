// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 Tardy
// SPDX-FileCopyrightText: 2016-2020 l0stb1t
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_io.h>
#include <rz_bin.h>
#include "marshal.h"
#include "pyc_magic.h"

#define PYC_MAX_DEPTH    2000 ///< nested objects, same limit as in CPython
#define PYC_NAMES_BUDGET (64ull << 20) ///< bytes for all names of the functions
#define PYC_LISTS_BUDGET (1ull << 20) ///< elements of the lists of all functions
#define PYC_LONG_SHIFT   15 ///< bits per digit of a long

/**
 * \brief How a code object is stored in the version of the file.
 */
typedef struct {
	bool v10_to_12; ///< 1.0.1 - 1.2
	bool v13_to_22; ///< 1.3b1 - 2.2a1
	bool v11_to_14; ///< 1.0.1 - 1.4
	bool v15_to_22; ///< 1.5a1 - 2.2a1
	bool v13_to_20; ///< 1.3b1 - 2.0b1
	bool v311_to_latest; ///< 3.11a1 - latest
	bool has_posonlyargcount; ///< 3.8.0a4 - latest
	bool has_kwonlyargcount;
	bool has_short_complex; ///< the parts of a complex number have an 8 bit size
} PycCodeLayout;

/**
 * All objects belong to `pyc->objects`, the pointers between them are borrowed.
 * So a reference is the same object as the one it refers to.
 */
typedef struct {
	RzBinPycObj *pyc;
	RzBuffer *buf;
	ut64 offset; ///< position of the next read
	ut64 size;
	ut32 depth;
	PycCodeLayout layout;
	pyc_object *none;
	pyc_object *empty_tuple;
	ut64 names_budget; ///< bytes which names of functions can still take
	ut64 lists_budget; ///< elements which lists of functions can still have
} PycReader;

static bool get_object(PycReader *r, pyc_object **object);

static inline ut64 pyc_remaining(const PycReader *r) {
	return r->offset < r->size ? r->size - r->offset : 0;
}

static bool pyc_read8(PycReader *r, ut8 *value) {
	if (!rz_buf_read8_at(r->buf, r->offset, value)) {
		return false;
	}
	r->offset++;
	return true;
}

static bool pyc_read16(PycReader *r, ut16 *value) {
	if (!rz_buf_read_le16_at(r->buf, r->offset, value)) {
		return false;
	}
	r->offset += sizeof(*value);
	return true;
}

static bool pyc_read32(PycReader *r, ut32 *value) {
	if (!rz_buf_read_le32_at(r->buf, r->offset, value)) {
		return false;
	}
	r->offset += sizeof(*value);
	return true;
}

static bool pyc_read64(PycReader *r, ut64 *value) {
	if (!rz_buf_read_le64_at(r->buf, r->offset, value)) {
		return false;
	}
	r->offset += sizeof(*value);
	return true;
}

static bool pyc_read_double(PycReader *r, double *value) {
	ut64 bits;
	if (!pyc_read64(r, &bits)) {
		return false;
	}
	memcpy(value, &bits, sizeof(bits));
	return true;
}

/**
 * \brief Reads the number of elements which follow and take at least one byte each.
 */
static bool pyc_read_size(PycReader *r, ut32 *size, const char *what) {
	if (!pyc_read32(r, size)) {
		return false;
	}
	if (*size > ST32_MAX || *size > pyc_remaining(r)) {
		RZ_LOG_ERROR("bad marshal data (%s size out of range)\n", what);
		return false;
	}
	return true;
}

static char *pyc_read_bytes(PycReader *r, ut32 size) {
	if (size > pyc_remaining(r)) {
		return NULL;
	}
	char *ret = malloc((size_t)size + 1);
	if (!ret) {
		return NULL;
	}
	if (size && rz_buf_read_at(r->buf, r->offset, (ut8 *)ret, size) != size) {
		free(ret);
		return NULL;
	}
	ret[size] = '\0';
	r->offset += size;
	return ret;
}

static bool is_list_type(pyc_marshal_type type) {
	switch (type) {
	case TYPE_SMALL_TUPLE:
	case TYPE_TUPLE:
	case TYPE_LIST:
	case TYPE_SET:
	case TYPE_FROZENSET:
	case TYPE_DICT:
	case TYPE_SLICE:
		return true;
	default:
		return false;
	}
}

static bool is_code_type(pyc_marshal_type type) {
	return type == TYPE_CODE_v0 || type == TYPE_CODE_v1;
}

static bool is_string_type(pyc_marshal_type type) {
	switch (type) {
	case TYPE_ASCII:
	case TYPE_STRING:
	case TYPE_INTERNED:
	case TYPE_STRINGREF:
	case TYPE_UNICODE:
		return true;
	default:
		return false;
	}
}

/**
 * \brief Frees one object, but not the objects which it points to.
 */
static void free_object_data(pyc_marshal_type type, void *data) {
	if (is_list_type(type)) {
		rz_pvector_free(data);
	} else if (type != TYPE_STRINGREF) { // it shares the text of the interned string
		free(data);
	}
}

RZ_IPI void pyc_object_free(RZ_NULLABLE pyc_object *object) {
	if (!object) {
		return;
	}
	free_object_data(object->type, object->data);
	free(object);
}

/**
 * \brief Creates an object which takes the ownership of \p data, even on failure.
 */
static pyc_object *new_object(PycReader *r, pyc_marshal_type type, RZ_OWN void *data) {
	if (!data) {
		return NULL;
	}
	pyc_object *ret = RZ_NEW0(pyc_object);
	if (!ret) {
		free_object_data(type, data);
		return NULL;
	}
	ret->type = type;
	ret->data = data;
	if (!rz_pvector_push(r->pyc->objects, ret)) {
		pyc_object_free(ret);
		return NULL;
	}
	return ret;
}

static pyc_object *get_int_object(PycReader *r) {
	ut32 value;
	return pyc_read32(r, &value) ? new_object(r, TYPE_INT, rz_str_newf("%d", (st32)value)) : NULL;
}

static pyc_object *get_int64_object(PycReader *r) {
	ut64 value;
	return pyc_read64(r, &value) ? new_object(r, TYPE_INT64, rz_str_newf("%" PFMT64d, (st64)value)) : NULL;
}

/**
 * \brief Reads a number of any size, which is stored in digits of 15 bits.
 */
static pyc_object *get_long_object(PycReader *r) {
	ut32 value;
	if (!pyc_read32(r, &value)) {
		return NULL;
	}
	const bool negative = value > ST32_MAX;
	const ut64 count = negative ? -(ut64)(st64)(st32)value : value;
	if (!count) {
		return new_object(r, TYPE_LONG, rz_str_dup("0x0"));
	}
	if (count > pyc_remaining(r) / sizeof(ut16)) {
		RZ_LOG_ERROR("bad marshal data (long size out of range)\n");
		return NULL;
	}
	const ut64 max_hex_digits = (count * PYC_LONG_SHIFT + 3) / 4;
	const ut64 prefix_size = negative ? 3 : 2;
	char *text = malloc(prefix_size + max_hex_digits + 1);
	if (!text) {
		return NULL;
	}
	// the lowest digit comes first, so the text is written from its end
	char *first_hex = text + prefix_size;
	char *hex = first_hex + max_hex_digits;
	*hex = '\0';
	ut32 bits = 0;
	ut32 bits_count = 0;
	for (ut64 i = 0; i < count; i++) {
		ut16 digit;
		if (!pyc_read16(r, &digit)) {
			free(text);
			return NULL;
		}
		bits |= (ut32)(digit & 0x7fff) << bits_count;
		for (bits_count += PYC_LONG_SHIFT; bits_count >= 4; bits_count -= 4) {
			*--hex = "0123456789abcdef"[bits & 0xf];
			bits >>= 4;
		}
	}
	if (bits) {
		*--hex = "0123456789abcdef"[bits & 0xf];
	}
	const size_t hex_size = first_hex + max_hex_digits + 1 - hex;
	memmove(first_hex, hex, hex_size);
	memcpy(text, negative ? "-0x" : "0x", prefix_size);
	return new_object(r, TYPE_LONG, text);
}

static pyc_object *get_stringref_object(PycReader *r) {
	ut32 n;
	if (!pyc_read32(r, &n)) {
		return NULL;
	}
	if (n >= rz_pvector_len(r->pyc->interned_table)) {
		RZ_LOG_ERROR("bad marshal data (string ref out of range)\n");
		return NULL;
	}
	const pyc_object *interned = rz_pvector_at(r->pyc->interned_table, n);
	pyc_object *ret = new_object(r, TYPE_STRINGREF, interned->data);
	if (ret) {
		ret->size = interned->size;
	}
	return ret;
}

/**
 * \brief Reads a float which is stored as text.
 */
static pyc_object *get_float_object(PycReader *r) {
	ut8 size;
	return pyc_read8(r, &size) ? new_object(r, TYPE_FLOAT, pyc_read_bytes(r, size)) : NULL;
}

static pyc_object *get_binary_float_object(PycReader *r) {
	double value;
	return pyc_read_double(r, &value) ? new_object(r, TYPE_FLOAT, rz_str_newf("%.15g", value)) : NULL;
}

static char *get_complex_part(PycReader *r) {
	if (r->layout.has_short_complex) {
		ut8 size;
		return pyc_read8(r, &size) ? pyc_read_bytes(r, size) : NULL;
	}
	ut32 size;
	return pyc_read32(r, &size) ? pyc_read_bytes(r, size) : NULL;
}

/**
 * \brief Reads a complex number which is stored as text.
 */
static pyc_object *get_complex_object(PycReader *r) {
	pyc_object *ret = NULL;
	char *real = get_complex_part(r);
	char *imaginary = real ? get_complex_part(r) : NULL;
	if (imaginary) {
		ret = new_object(r, TYPE_COMPLEX, rz_str_newf("%s+%sj", real, imaginary));
	}
	free(real);
	free(imaginary);
	return ret;
}

static pyc_object *get_binary_complex_object(PycReader *r) {
	double real, imaginary;
	if (!pyc_read_double(r, &real) || !pyc_read_double(r, &imaginary)) {
		return NULL;
	}
	return new_object(r, TYPE_BINARY_COMPLEX, rz_str_newf("%.15g+%.15gj", real, imaginary));
}

static bool add_string_to_cache(RzBinPycObj *pyc, ut64 addr, const pyc_object *object, ut32 length, RzStrEnc type) {
	if (!object->size) {
		return true;
	}
	RzBinString *string = RZ_NEW0(RzBinString);
	if (!string) {
		return false;
	}
	string->paddr = string->vaddr = addr;
	string->size = object->size;
	string->length = length;
	string->type = type;
	string->string = rz_str_dup(object->data);
	if (!string->string || !rz_pvector_push(pyc->strings_cache, string)) {
		rz_bin_string_free(string);
		return false;
	}
	return true;
}

static pyc_object *get_bytes_object(PycReader *r, pyc_marshal_type type, ut32 size) {
	pyc_object *ret = new_object(r, type, pyc_read_bytes(r, size));
	if (ret) {
		ret->size = size;
	}
	return ret;
}

static pyc_object *get_string_object(PycReader *r) {
	ut32 size;
	return pyc_read_size(r, &size, "string") ? get_bytes_object(r, TYPE_STRING, size) : NULL;
}

static pyc_object *get_interned_object(PycReader *r) {
	ut32 size;
	if (!pyc_read_size(r, &size, "string")) {
		return NULL;
	}
	pyc_object *ret = get_bytes_object(r, TYPE_INTERNED, size);
	return ret && rz_pvector_push(r->pyc->interned_table, ret) ? ret : NULL;
}

static pyc_object *get_unicode_object(PycReader *r) {
	ut32 size;
	if (!pyc_read_size(r, &size, "unicode")) {
		return NULL;
	}
	const ut64 addr = r->offset;
	pyc_object *ret = get_bytes_object(r, TYPE_UNICODE, size);
	if (!ret || !add_string_to_cache(r->pyc, addr, ret, (ut32)rz_utf8_strlen(ret->data), RZ_STRING_ENC_UTF8)) {
		return NULL;
	}
	return ret;
}

static pyc_object *get_ascii_object_generic(PycReader *r, ut32 size) {
	const ut64 addr = r->offset;
	pyc_object *ret = get_bytes_object(r, TYPE_ASCII, size);
	if (!ret || !add_string_to_cache(r->pyc, addr, ret, size, RZ_STRING_ENC_8BIT)) {
		return NULL;
	}
	return ret;
}

static pyc_object *get_ascii_object(PycReader *r) {
	ut32 size;
	return pyc_read_size(r, &size, "string") ? get_ascii_object_generic(r, size) : NULL;
}

static pyc_object *get_short_ascii_object(PycReader *r) {
	ut8 size;
	return pyc_read8(r, &size) ? get_ascii_object_generic(r, size) : NULL;
}

static pyc_object *get_array_object_generic(PycReader *r, pyc_marshal_type type, ut32 size) {
	RzPVector *list = rz_pvector_new(NULL);
	pyc_object *ret = new_object(r, type, list);
	if (!ret) {
		return NULL;
	}
	for (ut32 i = 0; i < size; i++) {
		pyc_object *element;
		if (!get_object(r, &element) || !element || !rz_pvector_push(list, element)) {
			return NULL;
		}
	}
	return ret;
}

static pyc_object *get_small_tuple_object(PycReader *r) {
	ut8 size;
	return pyc_read8(r, &size) ? get_array_object_generic(r, TYPE_SMALL_TUPLE, size) : NULL;
}

static pyc_object *get_array_object(PycReader *r, pyc_marshal_type type, const char *what) {
	ut32 size;
	return pyc_read_size(r, &size, what) ? get_array_object_generic(r, type, size) : NULL;
}

/**
 * \brief Reads keys and values up to a null object.
 */
static pyc_object *get_dict_object(PycReader *r) {
	RzPVector *list = rz_pvector_new(NULL);
	pyc_object *ret = new_object(r, TYPE_DICT, list);
	if (!ret) {
		return NULL;
	}
	for (;;) {
		pyc_object *object;
		if (!get_object(r, &object)) {
			return NULL;
		}
		if (!object) {
			return ret;
		}
		if (!rz_pvector_push(list, object)) {
			return NULL;
		}
	}
}

static pyc_object *get_ref_object(PycReader *r) {
	ut32 index;
	if (!pyc_read32(r, &index)) {
		return NULL;
	}
	if (index >= rz_pvector_len(r->pyc->refs)) {
		RZ_LOG_ERROR("bad marshal data (object ref out of range)\n");
		return NULL;
	}
	return rz_pvector_at(r->pyc->refs, index);
}

/**
 * \brief Counts the elements of a list which is read for a function.
 *
 * Many functions can refer to the same list, only such files reach the limit.
 */
static bool take_list(PycReader *r, const RzPVector /*<pyc_object *>*/ *list) {
	const size_t length = rz_pvector_len(list);
	if (length > r->lists_budget) {
		RZ_LOG_ERROR("Lists of the code objects are too long\n");
		return false;
	}
	r->lists_budget -= length;
	return true;
}

/**
 * \brief Splits the names of all variables of a function by their kind (>= 3.11.0).
 */
static bool extract_variables_from_localsplus(PycReader *r, pyc_code_object *cobj) {
	const pyc_object *names = cobj->localsplusnames;
	const pyc_object *kinds = cobj->localspluskinds;
	if (!names || !is_list_type(names->type) || !kinds || kinds->type != TYPE_STRING ||
		!take_list(r, names->data)) {
		return false;
	}
	cobj->varnames = new_object(r, names->type, rz_pvector_new(NULL));
	cobj->freevars = new_object(r, names->type, rz_pvector_new(NULL));
	cobj->cellvars = new_object(r, names->type, rz_pvector_new(NULL));
	if (!cobj->varnames || !cobj->freevars || !cobj->cellvars) {
		return false;
	}
	const ut8 *kinds_data = kinds->data;
	const RzPVector *all_names = names->data;
	const size_t count = RZ_MIN(rz_pvector_len(all_names), kinds->size);
	for (size_t i = 0; i < count; i++) {
		pyc_object *name = rz_pvector_at(all_names, i);
		const ut8 kind = kinds_data[i];
		if (kind & RZ_PYC_CO_FAST_LOCAL) {
			rz_pvector_push(cobj->varnames->data, name);
		}
		if (kind & RZ_PYC_CO_FAST_CELL) {
			rz_pvector_push(cobj->cellvars->data, name);
		}
		if (kind & RZ_PYC_CO_FAST_FREE) {
			rz_pvector_push(cobj->freevars->data, name);
		}
	}
	return true;
}

/**
 * \brief Returns \p object if it is a list of names, an empty one otherwise.
 *
 * Users of the code objects read the lists without looking at the types.
 * \return NULL if the lists of all code objects are too long
 */
static pyc_object *check_names(PycReader *r, pyc_object *object) {
	if (!object || !is_list_type(object->type)) {
		return r->empty_tuple;
	}
	const RzPVector *names = object->data;
	if (!take_list(r, names)) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (names, it) {
		const pyc_object *name = *it;
		if (!is_string_type(name->type)) {
			return r->empty_tuple;
		}
	}
	return object;
}

static pyc_object *check_name(PycReader *r, pyc_object *object) {
	return object && is_string_type(object->type) ? object : new_object(r, TYPE_UNKNOWN, rz_str_dup("?"));
}

static bool pyc_read_count(PycReader *r, bool is_short, ut32 *value) {
	if (!is_short) {
		return pyc_read32(r, value);
	}
	ut16 tmp;
	if (!pyc_read16(r, &tmp)) {
		return false;
	}
	*value = tmp;
	return true;
}

/**
 * \brief Reads the numbers in front of the objects of a code object.
 */
static bool get_code_header(PycReader *r, pyc_code_object *cobj) {
	const PycCodeLayout *l = &r->layout;
	return (l->v10_to_12 || pyc_read_count(r, l->v13_to_22, &cobj->argcount)) &&
		(!l->has_posonlyargcount || pyc_read32(r, &cobj->posonlyargcount)) &&
		(!l->has_kwonlyargcount || pyc_read32(r, &cobj->kwonlyargcount)) &&
		(l->v10_to_12 || l->v311_to_latest || pyc_read_count(r, l->v13_to_22, &cobj->nlocals)) &&
		(l->v10_to_12 || l->v11_to_14 || pyc_read_count(r, l->v15_to_22, &cobj->stacksize)) &&
		(l->v10_to_12 || pyc_read_count(r, l->v13_to_22, &cobj->flags));
}

static ut64 get_code_start(const PycReader *r) {
	return r->offset + 5; // 1 from get_object() and 4 from get_string_object()
}

static bool get_code_members(PycReader *r, pyc_code_object *cobj) {
	const PycCodeLayout *l = &r->layout;
	if (!get_code_header(r, cobj)) {
		return false;
	}
	cobj->start_offset = get_code_start(r);
	if (!get_object(r, &cobj->code)) {
		return false;
	}
	cobj->end_offset = r->offset;
	if (!get_object(r, &cobj->consts) || !get_object(r, &cobj->names)) {
		return false;
	}
	if (l->v311_to_latest) {
		if (!get_object(r, &cobj->localsplusnames) || !get_object(r, &cobj->localspluskinds)) {
			return false;
		}
	} else if (!l->v10_to_12) {
		if (!get_object(r, &cobj->varnames) ||
			(!l->v13_to_20 && (!get_object(r, &cobj->freevars) || !get_object(r, &cobj->cellvars)))) {
			return false;
		}
	}
	return get_object(r, &cobj->filename) &&
		get_object(r, &cobj->name) &&
		(!l->v311_to_latest || get_object(r, &cobj->qualname)) &&
		(l->v11_to_14 || pyc_read_count(r, l->v15_to_22, &cobj->firstlineno)) &&
		(l->v11_to_14 || get_object(r, &cobj->lnotab)) &&
		(!l->v311_to_latest || (get_object(r, &cobj->exceptiontable) && extract_variables_from_localsplus(r, cobj)));
}

static pyc_object *get_code_object(PycReader *r, pyc_marshal_type type) {
	pyc_code_object *cobj = RZ_NEW0(pyc_code_object);
	pyc_object *ret = new_object(r, type, cobj);
	if (!ret || !get_code_members(r, cobj)) {
		return NULL;
	}
	if (!cobj->consts || !is_list_type(cobj->consts->type)) {
		cobj->consts = r->empty_tuple;
	}
	cobj->names = check_names(r, cobj->names);
	cobj->varnames = check_names(r, cobj->varnames);
	cobj->freevars = check_names(r, cobj->freevars);
	cobj->cellvars = check_names(r, cobj->cellvars);
	cobj->filename = check_name(r, cobj->filename);
	cobj->name = check_name(r, cobj->name);
	const bool is_complete = cobj->names && cobj->varnames && cobj->freevars && cobj->cellvars &&
		cobj->filename && cobj->name;
	return is_complete ? ret : NULL;
}

static pyc_object *get_object_of_type(PycReader *r, ut8 type) {
	switch (type) {
	case TYPE_TRUE:
		return new_object(r, TYPE_TRUE, rz_str_dup("True"));
	case TYPE_FALSE:
		return new_object(r, TYPE_FALSE, rz_str_dup("False"));
	case TYPE_NONE:
		return r->none;
	case TYPE_STOPITER:
		return new_object(r, TYPE_STOPITER, rz_str_dup("StopIteration"));
	case TYPE_ELLIPSIS:
		return new_object(r, TYPE_ELLIPSIS, rz_str_dup("Ellipsis"));
	case TYPE_REF:
		return get_ref_object(r);
	case TYPE_SMALL_TUPLE:
		return get_small_tuple_object(r);
	case TYPE_TUPLE:
		return get_array_object(r, TYPE_TUPLE, "tuple");
	case TYPE_LIST:
		return get_array_object(r, TYPE_LIST, "list");
	case TYPE_FROZENSET:
	case TYPE_SET:
		return get_array_object(r, TYPE_SET, "set");
	case TYPE_SLICE:
		return get_array_object_generic(r, TYPE_SLICE, 3); // start, stop, step
	case TYPE_DICT:
		return get_dict_object(r);
	case TYPE_CODE_v0:
	case TYPE_CODE_v1:
		return get_code_object(r, type);
	case TYPE_STRING:
		return get_string_object(r);
	case TYPE_INTERNED:
		return get_interned_object(r);
	case TYPE_STRINGREF:
		return get_stringref_object(r);
	case TYPE_UNICODE:
		return get_unicode_object(r);
	case TYPE_ASCII:
	case TYPE_ASCII_INTERNED:
		return get_ascii_object(r);
	case TYPE_SHORT_ASCII:
	case TYPE_SHORT_ASCII_INTERNED:
		return get_short_ascii_object(r);
	case TYPE_INT:
		return get_int_object(r);
	case TYPE_INT64:
		return get_int64_object(r);
	case TYPE_LONG:
		return get_long_object(r);
	case TYPE_FLOAT:
		return get_float_object(r);
	case TYPE_BINARY_FLOAT:
		return get_binary_float_object(r);
	case TYPE_COMPLEX:
		return get_complex_object(r);
	case TYPE_BINARY_COMPLEX:
		return get_binary_complex_object(r);
	default:
		RZ_LOG_ERROR("Undefined type in get_object (0x%x)\n", type);
		return NULL;
	}
}

/**
 * \brief Reads the next object.
 * \param object Is set to NULL for the null object, which ends a dictionary
 * \return false if the data is damaged
 */
static bool get_object(PycReader *r, pyc_object **object) {
	RzPVector *refs = r->pyc->refs;
	*object = NULL;
	ut8 code;
	if (!pyc_read8(r, &code)) {
		return false;
	}
	const ut8 type = code & ~FLAG_REF;
	const bool is_referenced = code & FLAG_REF;
	const size_t ref_index = rz_pvector_len(refs);
	if (is_referenced) {
		// inside of the object itself the reference is None
		if (!rz_pvector_push(refs, r->none)) {
			return false;
		}
	}
	if (type == TYPE_NULL) {
		return true;
	}
	if (r->depth >= PYC_MAX_DEPTH) {
		RZ_LOG_ERROR("bad marshal data (too many nested objects)\n");
		return false;
	}
	r->depth++;
	*object = get_object_of_type(r, type);
	r->depth--;
	if (!*object) {
		return false;
	}
	if (is_referenced && type != TYPE_REF) {
		rz_pvector_set(refs, ref_index, *object);
	}
	return true;
}

static bool init_reader(PycReader *r, RzBinPycObj *pyc, RzBuffer *buffer, ut32 magic) {
	pyc->magic_int = magic;
	const ut32 magic_low = magic & 0xffff;
	bool error = false;
	*r = (PycReader){
		.pyc = pyc,
		.buf = buffer,
		.offset = rz_buf_tell(buffer),
		.size = rz_buf_size(buffer),
		.names_budget = PYC_NAMES_BUDGET,
		.lists_budget = RZ_MAX(PYC_LISTS_BUDGET, rz_buf_size(buffer)),
		.layout = {
			.v10_to_12 = magic_int_within(magic, 39170, 16679, &error),
			.v13_to_22 = magic_int_within(magic, 11913, 60718, &error),
			.v11_to_14 = magic_int_within(magic, 39170, 20117, &error),
			.v15_to_22 = magic_int_within(magic, 20121, 60718, &error),
			.v13_to_20 = magic_int_within(magic, 11913, 50824, &error),
			.v311_to_latest = magic_int_within(magic, 3495, 3627, &error),
			.has_posonlyargcount = magic_int_within(magic, 3410, 3627, &error),
			.has_short_complex = magic_low <= 62061,
		},
	};
	r->layout.has_kwonlyargcount = magic_low > 3020 && magic_low < 20121 && !r->layout.v11_to_14;
	return !error;
}

/**
 * \brief Returns the offset of the instructions of the code object at the cursor of the buffer.
 */
ut64 get_code_object_addr(RzBinPycObj *pyc, RzBuffer *buffer, ut32 magic) {
	PycReader reader;
	pyc_code_object cobj = { 0 };
	return init_reader(&reader, pyc, buffer, magic) && get_code_header(&reader, &cobj) ? get_code_start(&reader) : 0;
}

static RzBinSection *new_code_section(const pyc_code_object *cobj, const char *name, ut64 size) {
	RzBinSection *section = RZ_NEW0(RzBinSection);
	if (!section) {
		return NULL;
	}
	section->name = rz_str_dup(name);
	section->paddr = section->vaddr = cobj->start_offset;
	section->size = section->vsize = size;
	return section;
}

static RzBinSymbol *new_code_symbol(const pyc_code_object *cobj, const char *name, ut64 size, ut32 ordinal) {
	RzBinSymbol *symbol = RZ_NEW0(RzBinSymbol);
	if (!symbol) {
		return NULL;
	}
	symbol->name = rz_str_dup(name);
	symbol->type = RZ_BIN_TYPE_FUNC_STR;
	symbol->paddr = symbol->vaddr = cobj->start_offset;
	symbol->size = size;
	symbol->ordinal = ordinal;
	return symbol;
}

/**
 * \brief Adds a section and a symbol for a code object and the ones in its constants.
 * \param prefix Name of the code object around this one
 */
static bool extract_sections_symbols(PycReader *r, const pyc_object *obj, RzPVector /*<RzBinSection *>*/ *sections, RzPVector /*<RzBinSymbol *>*/ *symbols, RzList /*<pyc_code_object *>*/ *cobjs, RZ_NULLABLE const char *prefix) {
	if (!obj || !is_code_type(obj->type)) {
		return false;
	}
	pyc_code_object *cobj = obj->data;
	// a code object can be referenced more than once
	if (cobj->is_listed || !is_string_type(cobj->name->type)) {
		return false;
	}
	cobj->is_listed = true;
	const ut64 name_size = (prefix ? strlen(prefix) + 1 : 0) + strlen(cobj->name->data) + 1;
	if (name_size > r->names_budget) {
		RZ_LOG_ERROR("Names of the code objects are too long\n");
		return false;
	}
	r->names_budget -= name_size;

	char *name = rz_str_newf("%s%s%s", rz_str_get(prefix), prefix ? "." : "", (const char *)cobj->name->data);
	if (!name || !rz_list_append(cobjs, cobj)) {
		free(name);
		return false;
	}
	const ut64 size = cobj->end_offset > cobj->start_offset ? cobj->end_offset - cobj->start_offset : 0;
	RzBinSection *section = new_code_section(cobj, name, size);
	if (section && !rz_pvector_push(sections, section)) {
		rz_bin_section_free(section);
	}
	RzBinSymbol *symbol = new_code_symbol(cobj, name, size, r->pyc->symbols_ordinal++);
	if (symbol && !rz_pvector_push(symbols, symbol)) {
		rz_bin_symbol_free(symbol);
	}
	const RzPVector *constants = cobj->consts->data;
	if (!take_list(r, constants)) {
		free(name);
		return true;
	}
	void **it;
	rz_pvector_foreach (constants, it) {
		extract_sections_symbols(r, *it, sections, symbols, cobjs, name);
	}
	free(name);
	return true;
}

/**
 * \brief Parses the object at the cursor of the buffer and lists its code objects.
 *
 * The code objects belong to \p pyc.
 */
bool get_sections_symbols_from_code_objects(RzBinPycObj *pyc, RzBuffer *buffer, RzPVector /*<RzBinSection *>*/ *sections, RzPVector /*<RzBinSymbol *>*/ *symbols, RzList /*<pyc_code_object *>*/ *cobjs, ut32 magic) {
	PycReader reader;
	if (!init_reader(&reader, pyc, buffer, magic)) {
		return false;
	}
	reader.none = new_object(&reader, TYPE_NONE, rz_str_dup("None"));
	reader.empty_tuple = new_object(&reader, TYPE_TUPLE, rz_pvector_new(NULL));
	pyc_object *root;
	return reader.none && reader.empty_tuple &&
		get_object(&reader, &root) &&
		extract_sections_symbols(&reader, root, sections, symbols, cobjs, NULL);
}
