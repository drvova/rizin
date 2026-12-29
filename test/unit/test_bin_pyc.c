// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Compiled files of all kinds of Python versions, valid and damaged ones.
 */

#include <rz_bin.h>
#include <rz_io.h>
#include "librz/bin/format/pyc/pyc.h"
#include "minunit.h"

#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)

#define PYC_1_0  0x00999902
#define PYC_1_2  0x0a0d4127
#define PYC_1_4  0x0a0d0767
#define PYC_1_5  0x0a0d4e99
#define PYC_2_0  0x0a0dc67b
#define PYC_2_2  0x0a0ded2d
#define PYC_2_7  0x0a0df303
#define PYC_3_6  0x0a0d0d33
#define PYC_3_8  0x0a0d0d55
#define PYC_3_14 0x0a0d0e2b

/** The file which a test writes */
typedef struct {
	ut8 *data;
	size_t len;
	size_t capacity;
	ut32 magic;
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

static void put16(Writer *w, ut16 value) {
	ut8 tmp[2];
	rz_write_le16(tmp, value);
	put(w, tmp, sizeof(tmp));
}

static void put32(Writer *w, ut32 value) {
	ut8 tmp[4];
	rz_write_le32(tmp, value);
	put(w, tmp, sizeof(tmp));
}

static void put_sized(Writer *w, char type, const char *data, size_t len) {
	put8(w, type);
	put32(w, len);
	put(w, data, len);
}

static void put_text(Writer *w, char type, const char *text) {
	put_sized(w, type, text, strlen(text));
}

static void put_number(Writer *w, char type, ut32 value) {
	put8(w, type);
	put32(w, value);
}

static bool is_16_bit(ut32 magic) {
	return magic == PYC_1_4 || magic == PYC_1_5 || magic == PYC_2_0 || magic == PYC_2_2;
}

static size_t header_size(ut32 magic) {
	return magic == PYC_3_6 ? 12 : magic == PYC_3_8 || magic == PYC_3_14 ? 16
									     : 8;
}

static Writer start(ut32 magic) {
	Writer w = { .magic = magic };
	put32(&w, magic);
	while (w.len < header_size(magic)) {
		put8(&w, 0);
	}
	return w;
}

/** Everything in front of the instructions, the numbers are 1, 2, 3 ... */
static void put_code_start(Writer *w, char type) {
	put8(w, type);
	int count;
	switch (w->magic) {
	case PYC_1_0:
	case PYC_1_2: count = 0; break;
	case PYC_1_4: count = 3; break;
	case PYC_3_6: count = 5; break;
	case PYC_3_8: count = 6; break;
	case PYC_3_14: count = 5; break;
	default: count = 4; break;
	}
	for (int i = 1; i <= count; i++) {
		if (is_16_bit(w->magic)) {
			put16(w, i);
		} else {
			put32(w, i);
		}
	}
	put_sized(w, 's', "\x64\x00\x53\x00", 4);
}

/** Everything behind the constants. The function has the variables a and b, b belongs to an outer function. */
static void put_code_end(Writer *w, char name_type, const char *name) {
	const bool is_old = w->magic == PYC_1_0 || w->magic == PYC_1_2;
	put_number(w, '(', 1);
	put_text(w, 's', "print");
	if (w->magic == PYC_3_14) {
		put(w, "\x29\x03", 2);
		put(w, "\x7a\x01"
		       "a"
		       "\x7a\x01"
		       "b"
		       "\x7a\x01"
		       "c",
			9);
		put_sized(w, 's', "\x20\x80\x60", 3);
	} else if (!is_old) {
		put_number(w, '(', 1);
		put_text(w, 's', "a");
		if (w->magic != PYC_1_4 && w->magic != PYC_1_5 && w->magic != PYC_2_0) {
			put_number(w, '(', 1);
			put_text(w, 's', "b");
			put_number(w, '(', 0);
		}
	}
	put_text(w, 's', "file.py");
	if (name_type == 'R') {
		put_number(w, 'R', atoi(name));
	} else {
		put_text(w, name_type, name);
	}
	if (w->magic == PYC_3_14) {
		put_text(w, 's', "qualified");
	}
	if (is_old || w->magic == PYC_1_4) {
		return;
	}
	if (is_16_bit(w->magic)) {
		put16(w, 7);
	} else {
		put32(w, 7);
	}
	put_sized(w, 's', "\x01\x02", 2);
	if (w->magic == PYC_3_14) {
		put_text(w, 's', "exceptions");
	}
}

static RzBinFile *open_data(RzBin *bin, const Writer *w, size_t len) {
	RzBuffer *buf = rz_buf_new_with_bytes(w->data, len);
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "pyc";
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

static const RzList *code_objects(RzBinFile *bf) {
	const RzBinPycObj *pyc = bf->o->bin_obj;
	return rz_list_get_n(pyc->shared, 0);
}

/** Opens a file with one function which has the given constants */
static RzBinFile *open_constants(RzBin *bin, ut32 magic, ut32 count, const void *data, size_t len) {
	Writer w = start(magic);
	put_code_start(&w, 'c');
	put_number(&w, '(', count);
	put(&w, data, len);
	put_code_end(&w, 's', "main");
	RzBinFile *bf = open_data(bin, &w, w.len);
	free(w.data);
	return bf;
}

static const RzPVector *constants(RzBinFile *bf) {
	const pyc_code_object *cobj = rz_list_get_n(code_objects(bf), 0);
	return cobj ? cobj->consts->data : NULL;
}

static bool test_pyc_layout(void) {
	check_offset(struct pyc_version, version, 8);
	check_offset(struct pyc_version, revision, 16);
	check_size(struct pyc_version, 24);
	check_offset(pyc_object, size, 4);
	check_offset(pyc_object, data, 8);
	check_size(pyc_object, 16);
	check_offset(pyc_code_object, flags, 20);
	check_offset(pyc_code_object, code, 24);
	check_offset(pyc_code_object, name, 80);
	check_offset(pyc_code_object, firstlineno, 88);
	check_offset(pyc_code_object, lnotab, 96);
	check_offset(pyc_code_object, start_offset, 104);
	check_offset(pyc_code_object, end_offset, 112);
	check_offset(pyc_code_object, localsplusnames, 120);
	check_offset(pyc_code_object, exceptiontable, 144);
	check_offset(pyc_code_object, is_listed, 152);
	check_size(pyc_code_object, 160);
	check_offset(RzBinPycObj, version, 8);
	check_offset(RzBinPycObj, interned_table, 32);
	check_offset(RzBinPycObj, shared, 64);
	check_offset(RzBinPycObj, refs, 72);
	check_offset(RzBinPycObj, magic_int, 80);
	check_offset(RzBinPycObj, symbols_ordinal, 84);
	check_offset(RzBinPycObj, objects, 88);
	check_size(RzBinPycObj, 96);
	mu_end;
}

static bool check_names(const pyc_object *object, const char *first, const char *second) {
	const RzPVector *names = object->data;
	mu_assert_eq(rz_pvector_len(names), !!first + !!second, "number of names");
	if (first) {
		mu_assert_streq(((pyc_object *)rz_pvector_at(names, 0))->data, first, "name");
	}
	if (second) {
		mu_assert_streq(((pyc_object *)rz_pvector_at(names, 1))->data, second, "name");
	}
	return true;
}

/** \param fill Value of the bytes of the header behind the magic number */
static bool check_version(ut32 magic, ut8 fill) {
	RzBin *bin = new_bin();
	const bool is_old = magic == PYC_1_0 || magic == PYC_1_2;
	const bool has_cells = magic == PYC_2_2 || magic == PYC_2_7 || magic == PYC_3_6 || magic == PYC_3_8;
	Writer w = start(magic);
	memset(w.data + 4, fill, w.len - 4);
	put_code_start(&w, 'c');
	const size_t code_end = w.len;
	put_number(&w, '(', 3);
	put_text(&w, 's', "text");
	put_code_start(&w, 'c');
	const size_t inner_end = w.len;
	put_number(&w, '(', 0);
	put_code_end(&w, 's', "inner");
	put8(&w, 'N');
	put_code_end(&w, 's', "main");

	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "valid file");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 1, "entries");
	mu_assert_eq(((RzBinAddr *)rz_pvector_at(bf->o->entries, 0))->paddr, code_end - 4, "entry");
	mu_assert_eq(bf->o->info->bits, magic >= PYC_3_6 && magic <= PYC_3_14 && !is_16_bit(magic) && magic != PYC_2_7 && magic != PYC_1_2 ? 8 : 16, "bits");

	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
	const RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_streq(section->name, "main", "section");
	mu_assert_eq(section->paddr, code_end - 4, "offset");
	mu_assert_eq(section->size, 4, "size");
	section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_streq(section->name, "main.inner", "section");
	mu_assert_eq(section->paddr, inner_end - 4, "offset");

	mu_assert_eq(rz_pvector_len(bf->o->symbols), 2, "symbols");
	const RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 1);
	mu_assert_streq(symbol->name, "main.inner", "symbol");
	mu_assert_eq(symbol->paddr, inner_end - 4, "address");
	mu_assert_eq(symbol->ordinal, 1, "ordinal");

	const RzList *cobjs = code_objects(bf);
	mu_assert_eq(rz_list_length(cobjs), 2, "code objects");
	const pyc_code_object *cobj = rz_list_get_n(cobjs, 0);
	mu_assert_streq(cobj->name->data, "main", "name");
	mu_assert_streq(cobj->filename->data, "file.py", "file");
	mu_assert_true(check_names(cobj->names, "print", NULL), "names");
	if (magic == PYC_3_14) {
		mu_assert_true(check_names(cobj->varnames, "a", "c"), "variables");
		mu_assert_true(check_names(cobj->freevars, "b", NULL), "free variables");
		mu_assert_true(check_names(cobj->cellvars, "c", NULL), "cells");
	} else {
		// the disassembler reads the lists of all versions
		mu_assert_true(check_names(cobj->varnames, is_old ? NULL : "a", NULL), "variables");
		mu_assert_true(check_names(cobj->freevars, has_cells ? "b" : NULL, NULL), "free variables");
		mu_assert_true(check_names(cobj->cellvars, NULL, NULL), "cells");
	}
	mu_assert_eq(rz_pvector_len(cobj->consts->data), 3, "constants");
	mu_assert_eq(cobj->argcount, is_old ? 0 : 1, "arguments");
	mu_assert_eq(cobj->posonlyargcount, magic == PYC_3_8 || magic == PYC_3_14 ? 2 : 0, "positional arguments");
	mu_assert_eq(cobj->kwonlyargcount, magic == PYC_3_8 || magic == PYC_3_14 ? 3 : magic == PYC_3_6 ? 2
													: 0,
		"keyword arguments");
	mu_assert_eq(cobj->firstlineno, is_old || magic == PYC_1_4 ? 0 : 7, "line");
	rz_bin_file_delete(bin, bf);

	for (size_t len = 0; len < w.len; len++) {
		bf = open_data(bin, &w, len);
		if (bf) {
			mu_assert_eq(rz_pvector_len(bf->o->symbols), 0, "truncated file");
			rz_bin_file_delete(bin, bf);
		}
	}
	free(w.data);
	free_bin(bin);
	return true;
}

static bool test_pyc_versions(void) {
	const ut32 versions[] = { PYC_1_0, PYC_1_2, PYC_1_4, PYC_1_5, PYC_2_0, PYC_2_2, PYC_2_7, PYC_3_6, PYC_3_8, PYC_3_14 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(versions); i++) {
		mu_assert_true(check_version(versions[i], 0), "version");
		// time stamps and sizes which look like the start of a code object
		mu_assert_true(check_version(versions[i], 'c'), "version");
		mu_assert_true(check_version(versions[i], 'c' | 0x80), "version");
	}
	mu_end;
}

static bool test_pyc_header_size(void) {
	const struct {
		ut32 magic;
		ut64 size;
	} versions[] = {
		{ 0x00949494, 8 },
		{ PYC_1_4, 8 },
		{ PYC_2_7, 8 },
		{ 0x0a0d0c76, 8 }, // 3.3a0
		{ 0x0a0d0c80, 8 },
		{ 0x0a0d0c8a, 12 }, // 3.3a1 adds the size of the source
		{ PYC_3_6, 12 },
		{ 0x0a0d0d3f, 12 }, // 3.7a2
		{ 0x0a0d0d40, 16 }, // 3.7a4 adds the flags of PEP 552
		{ PYC_3_14, 16 },
	};
	RzBin *bin = new_bin();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(versions); i++) {
		Writer w = start(versions[i].magic);
		RzBinFile *bf = open_data(bin, &w, w.len);
		mu_assert_notnull(bf, "file");
		mu_assert_eq(((const RzBinPycObj *)bf->o->bin_obj)->code_start_offset, versions[i].size, "size of the header");
		rz_bin_file_delete(bin, bf);
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

static bool check_constant(const RzPVector *list, ut32 index, pyc_marshal_type type, const char *text) {
	const pyc_object *object = rz_pvector_at(list, index);
	mu_assert_notnull(object, "constant");
	mu_assert_eq(object->type, type, "type of the constant");
	if (text) {
		mu_assert_streq(object->data, text, "text of the constant");
	}
	return true;
}

static bool test_pyc_constants(void) {
	RzBin *bin = new_bin();
	Writer w = { 0 };
	ut32 count = 0;
	put(&w, "NTF.S", 5);
	count += 5;
	put_number(&w, 'i', -5);
	put_number(&w, 'I', 0xfffffffe);
	put32(&w, 0xffffffff);
	put_number(&w, 'l', 0);
	put_number(&w, 'l', 3); // 0x1234 | 0x7fff << 15 | 1 << 30
	put16(&w, 0x1234);
	put16(&w, 0x7fff);
	put16(&w, 1);
	put_number(&w, 'l', -1);
	put16(&w, 0x10);
	count += 5;
	put(&w, "f\x03"
		"1.5",
		5);
	put(&w, "g\x00\x00\x00\x00\x00\x00\x04\x40", 9);
	put(&w, "y\x00\x00\x00\x00\x00\x00\x04\x40\x00\x00\x00\x00\x00\x00\xf0\xbf", 17);
	put(&w, "x\x01"
		"3"
		"\x01"
		"4",
		5);
	count += 4;
	put_text(&w, 'u', "\xc3\xa4");
	put_text(&w, 'a', "ascii");
	put_text(&w, 'A', "ascii_interned");
	put(&w, "z\x01"
		"s",
		3);
	put(&w, "Z\x02"
		"si",
		4);
	put_text(&w, 't', "interned");
	put_number(&w, 'R', 0);
	put_text(&w, 'u', "");
	count += 8;
	put_number(&w, '[', 1);
	put8(&w, 'N');
	put_number(&w, '<', 2);
	put(&w, "TF", 2);
	put_number(&w, '>', 0);
	put(&w, "{NT0", 4);
	put(&w, "{0", 2);
	put(&w, ":NNT", 4);
	put(&w, ")\x02NN", 4);
	count += 7;

	RzBinFile *bf = open_constants(bin, PYC_3_14, count, w.data, w.len);
	mu_assert_notnull(bf, "valid file");
	const RzPVector *list = constants(bf);
	mu_assert_notnull(list, "constants");
	mu_assert_eq(rz_pvector_len(list), count, "number of constants");
	mu_assert_true(check_constant(list, 0, TYPE_NONE, "None"), "none");
	mu_assert_true(check_constant(list, 1, TYPE_TRUE, "True"), "true");
	mu_assert_true(check_constant(list, 2, TYPE_FALSE, "False"), "false");
	mu_assert_true(check_constant(list, 3, TYPE_ELLIPSIS, "Ellipsis"), "ellipsis");
	mu_assert_true(check_constant(list, 4, TYPE_STOPITER, "StopIteration"), "stop iteration");
	mu_assert_true(check_constant(list, 5, TYPE_INT, "-5"), "int");
	mu_assert_true(check_constant(list, 6, TYPE_INT64, "-2"), "int64");
	mu_assert_true(check_constant(list, 7, TYPE_LONG, "0x0"), "long");
	mu_assert_true(check_constant(list, 8, TYPE_LONG, "0x0007fff9234"), "long");
	mu_assert_true(check_constant(list, 9, TYPE_LONG, "-0x010"), "long");
	mu_assert_true(check_constant(list, 10, TYPE_FLOAT, "1.5"), "float");
	mu_assert_true(check_constant(list, 11, TYPE_FLOAT, "2.5"), "float");
	mu_assert_true(check_constant(list, 12, TYPE_BINARY_COMPLEX, "2.5+-1j"), "complex");
	mu_assert_true(check_constant(list, 13, TYPE_COMPLEX, "3+4j"), "complex");
	mu_assert_true(check_constant(list, 14, TYPE_UNICODE, "\xc3\xa4"), "unicode");
	mu_assert_true(check_constant(list, 15, TYPE_ASCII, "ascii"), "ascii");
	mu_assert_true(check_constant(list, 17, TYPE_ASCII, "s"), "short ascii");
	mu_assert_true(check_constant(list, 19, TYPE_INTERNED, "interned"), "interned");
	mu_assert_true(check_constant(list, 20, TYPE_STRINGREF, "interned"), "reference to an interned string");
	mu_assert_true(check_constant(list, 22, TYPE_LIST, NULL), "list");
	mu_assert_true(check_constant(list, 23, TYPE_SET, NULL), "set");
	mu_assert_true(check_constant(list, 25, TYPE_DICT, NULL), "dictionary");
	const pyc_object *dict = rz_pvector_at(list, 25);
	mu_assert_eq(rz_pvector_len(dict->data), 2, "key and value");
	mu_assert_true(check_constant(list, 27, TYPE_SLICE, NULL), "slice");
	mu_assert_true(check_constant(list, 28, TYPE_SMALL_TUPLE, NULL), "tuple");

	for (int i = 0; i < 2; i++) {
		const RzPVector *strings = rz_bin_object_get_strings(bf->o);
		mu_assert_eq(rz_pvector_len(strings), 5 + 3, "strings");
		const RzBinString *string = rz_pvector_at(strings, 0);
		mu_assert_streq(string->string, "\xc3\xa4", "string");
		mu_assert_eq(string->size, 2, "bytes");
		mu_assert_eq(string->length, 1, "characters");
		string = rz_pvector_at(strings, 4);
		mu_assert_streq(string->string, "si", "string");
		// the settings of the search changed, so the plugin is asked again
		rz_bin_object_reset_strings(bin, bf, bf->o);
	}
	rz_bin_file_delete(bin, bf);

	// the size of the parts of a complex number has 4 bytes in Python 2.7
	bf = open_constants(bin, PYC_2_7, 1, "x\x01\x00\x00\x00"
					     "3"
					     "\x01\x00\x00\x00"
					     "4",
		11);
	mu_assert_notnull(bf, "valid file");
	mu_assert_true(check_constant(constants(bf), 0, TYPE_COMPLEX, "3+4j"), "complex");
	rz_bin_file_delete(bin, bf);
	free(w.data);
	free_bin(bin);
	mu_end;
}

static bool test_pyc_references(void) {
	RzBin *bin = new_bin();
	// the objects 0 and 1 are a list with a dictionary, 2 is a long, 3 a tuple which refers to itself
	const char data[] = "\xdb\x02\x00\x00\x00"
			    "\xfbNT0N"
			    "r\x00\x00\x00\x00"
			    "r\x01\x00\x00\x00"
			    "\xec\x01\x00\x00\x00\x05\x00"
			    "r\x02\x00\x00\x00"
			    "\xa9\x01r\x03\x00\x00\x00"
			    "\xce"
			    "r\x04\x00\x00\x00";
	RzBinFile *bf = open_constants(bin, PYC_3_14, 8, data, sizeof(data) - 1);
	mu_assert_notnull(bf, "valid file");
	const RzPVector *list = constants(bf);
	mu_assert_notnull(list, "constants");
	mu_assert_true(check_constant(list, 1, TYPE_LIST, NULL), "reference to a list");
	mu_assert_eq(rz_pvector_len(((pyc_object *)rz_pvector_at(list, 1))->data), 2, "elements");
	mu_assert_true(check_constant(list, 2, TYPE_DICT, NULL), "reference to a dictionary");
	mu_assert_true(check_constant(list, 4, TYPE_LONG, "0x005"), "reference to a long");
	const pyc_object *tuple = rz_pvector_at(list, 5);
	mu_assert_true(check_constant(tuple->data, 0, TYPE_NONE, "None"), "reference to the object around it");
	mu_assert_true(check_constant(list, 7, TYPE_NONE, "None"), "reference to none");
	rz_bin_file_delete(bin, bf);

	bf = open_constants(bin, PYC_3_14, 1, "r\x01\x00\x00\x00", 5);
	mu_assert_notnull(bf, "file");
	mu_assert_eq(rz_list_length(code_objects(bf)), 0, "bad reference");
	rz_bin_file_delete(bin, bf);
	bf = open_constants(bin, PYC_2_7, 1, "R\x00\x00\x00\x00", 5);
	mu_assert_notnull(bf, "file");
	mu_assert_eq(rz_list_length(code_objects(bf)), 0, "bad reference to an interned string");
	rz_bin_file_delete(bin, bf);
	free_bin(bin);
	mu_end;
}

/** Python 2 stores a name which was used before as a number */
static bool test_pyc_interned_name(void) {
	RzBin *bin = new_bin();
	Writer w = start(PYC_2_7);
	put_code_start(&w, 'c');
	put_number(&w, '(', 3);
	put_text(&w, 't', "other");
	put_text(&w, 't', "function");
	put_code_start(&w, 'c');
	put_number(&w, '(', 0);
	put_code_end(&w, 'R', "1");
	put_code_end(&w, 't', "<module>");
	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "valid file");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 2, "symbols");
	mu_assert_streq(((RzBinSymbol *)rz_pvector_at(bf->o->symbols, 1))->name, "<module>.function", "name");
	mu_assert_notnull(bf->o->strings, "list of no strings");
	rz_bin_file_delete(bin, bf);
	free(w.data);
	free_bin(bin);
	mu_end;
}

/** The members of a code object have the wrong type */
static bool test_pyc_bad_members(void) {
	static const char *members[] = {
		"N", "T", "0", "i\x05\x00\x00\x00", "s\x01\x00\x00\x00x", ")\x01T", "[\x01\x00\x00\x00{N0", ")\x00"
	};
	static const size_t sizes[] = { 1, 1, 1, 5, 6, 3, 8, 2 };
	RzBin *bin = new_bin();
	const ut32 versions[] = { PYC_2_7, PYC_3_14 };
	for (size_t v = 0; v < 2; v++) {
		const int count = v ? 11 : 9;
		for (int bad = 0; bad < count; bad++) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(members); i++) {
				static const char types_2[] = "s(((((ss_s";
				static const char types_3[] = "s(((sss_ss";
				const char *types = v ? types_3 : types_2;
				Writer w = start(versions[v]);
				put8(&w, 'c');
				for (int j = 0; j < (v ? 5 : 4); j++) {
					put32(&w, 0);
				}
				for (int j = 0, member = 0; types[j]; j++) {
					if (types[j] == '_') {
						put32(&w, 7);
						continue;
					}
					if (member++ == bad) {
						put(&w, members[i], sizes[i]);
					} else if (types[j] == '(') {
						put(&w, ")\x02z\x01vz\x01w", 8);
					} else {
						put_text(&w, 's', "ab");
					}
				}
				RzBinFile *bf = open_data(bin, &w, w.len);
				if (bf) {
					RzListIter *iter;
					const pyc_code_object *cobj;
					rz_list_foreach (code_objects(bf), iter, cobj) {
						mu_assert_notnull(cobj->consts->data, "constants");
						mu_assert_true(rz_pvector_len(cobj->names->data) <= 2, "names");
						mu_assert_true(rz_pvector_len(cobj->varnames->data) <= 2, "variables");
						mu_assert_true(rz_pvector_len(cobj->freevars->data) <= 2, "free variables");
						mu_assert_true(rz_pvector_len(cobj->cellvars->data) <= 2, "cells");
						mu_assert_true(strlen(cobj->filename->data) <= 2, "file");
						mu_assert_true(strlen(cobj->name->data) <= 2, "name");
					}
					rz_bin_file_delete(bin, bf);
				}
				free(w.data);
			}
		}
	}
	free_bin(bin);
	mu_end;
}

static bool test_pyc_bad_sizes(void) {
	static const struct {
		const char *data;
		size_t len;
	} constants[] = {
		{ "s\xff\xff\xff\x7f", 5 },
		{ "s\xfe\xff\xff\x7f", 5 },
		{ "u\xff\xff\xff\x7f", 5 },
		{ "t\xff\xff\xff\x7f", 5 },
		{ "t\xff\x00\x00\x00", 5 },
		{ "a\xff\xff\xff\xff", 5 },
		{ "l\xff\xff\xff\x7f", 5 },
		{ "l\x00\x00\x00\x80", 5 },
		{ "l\x01\x00\x00\x80", 5 },
		{ "l\xff\x00\x00\x00", 5 },
		{ "x\xff\xff\xff\xff", 5 },
		{ "x\xfe\xff\xff\xff", 5 },
		{ "x\x01\x00\x00\x00zz\xff\xff\xff\x7f", 9 },
		{ "(\xff\xff\xff\x7f", 5 },
		{ "[\xff\xff\xff\xff", 5 },
		{ "<\x00\x00\x00\x80", 5 },
		{ "{NNN", 4 },
		{ "?", 1 },
		{ "#", 1 },
	};
	RzBin *bin = new_bin();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(constants) * 2; i++) {
		Writer w = start(i < RZ_ARRAY_SIZE(constants) ? PYC_2_7 : PYC_3_14);
		put_code_start(&w, 'c');
		put_number(&w, '(', 1);
		put(&w, constants[i % RZ_ARRAY_SIZE(constants)].data, constants[i % RZ_ARRAY_SIZE(constants)].len);
		RzBinFile *bf = open_data(bin, &w, w.len);
		mu_assert_notnull(bf, "file");
		mu_assert_eq(rz_list_length(code_objects(bf)), 0, "damaged constant");
		rz_bin_file_delete(bin, bf);
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

static bool test_pyc_nesting(void) {
	RzBin *bin = new_bin();
	for (int depth = 1000; depth <= 1000000; depth *= 1000) {
		Writer w = { 0 };
		for (int i = 0; i < depth; i++) {
			put(&w, ")\x01", 2);
		}
		put8(&w, 'N');
		RzBinFile *bf = open_constants(bin, PYC_3_14, 1, w.data, w.len);
		mu_assert_notnull(bf, "file");
		mu_assert_eq(rz_list_length(code_objects(bf)), depth == 1000, "nested tuples");
		rz_bin_file_delete(bin, bf);
		free(w.data);
	}
	free_bin(bin);
	mu_end;
}

/** Each level refers twice to the level below, so there are 2^40 ways to the last one */
static bool test_pyc_repeated_code(void) {
	const int levels = 40;
	RzBin *bin = new_bin();
	Writer w = start(PYC_3_14);
	for (int i = 0; i < levels; i++) {
		put_code_start(&w, (char)('c' | 0x80));
		put_number(&w, '(', i == levels - 1 ? 0 : 2);
	}
	for (int i = levels - 1; i >= 0; i--) {
		if (i < levels - 1) {
			put_number(&w, 'r', i + 1);
		}
		put_code_end(&w, 's', "f");
	}
	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "file");
	mu_assert_eq(rz_list_length(code_objects(bf)), levels, "code objects");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), levels, "symbols");
	rz_bin_file_delete(bin, bf);
	free(w.data);
	free_bin(bin);
	mu_end;
}

/** The names of inner functions contain the ones around them */
static bool test_pyc_long_names(void) {
	const size_t len = 1 << 20;
	const int levels = 200;
	char *name = calloc(1, len + 1);
	memset(name, 'n', len);
	RzBin *bin = new_bin();
	Writer w = start(PYC_3_14);
	for (int i = 0; i < levels; i++) {
		put_code_start(&w, 'c');
		put_number(&w, '(', i == levels - 1 ? 0 : 1);
	}
	for (int i = levels - 1; i >= 0; i--) {
		put_code_end(&w, 's', i ? "f" : name);
	}
	RzBinFile *bf = open_data(bin, &w, w.len);
	mu_assert_notnull(bf, "file");
	const size_t count = rz_pvector_len(bf->o->symbols);
	mu_assert_true(count > 32 && count < 100, "functions within the limit");
	rz_bin_file_delete(bin, bf);
	free(w.data);
	free(name);
	free_bin(bin);
	mu_end;
}

/** The bytes behind the end of a file are no code object */
static bool test_pyc_header_only(void) {
	RzBin *bin = new_bin();
	Writer w = start(PYC_2_7);
	RzBuffer *buf = rz_buf_new_with_bytes(w.data, w.len);
	rz_buf_set_overflow_byte(buf, 'c');
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "pyc";
	opt.filename = "test";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(bf, "file");
	const RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->paddr, 0, "no entry");
	rz_bin_file_delete(bin, bf);
	free(w.data);
	free_bin(bin);
	mu_end;
}

/** Functions which refer to the same long list must not take the square of the file size */
static bool test_pyc_shared_lists(void) {
	const ut32 names = 20000;
	const ut32 versions[] = { PYC_3_8, PYC_3_14 };
	RzBin *bin = new_bin();
	for (size_t v = 0; v < RZ_ARRAY_SIZE(versions); v++) {
		for (ut32 functions = 10; functions <= 200; functions += 190) {
			Writer w = start(versions[v]);
			put_code_start(&w, 'c');
			put_number(&w, '(', functions + 3);
			put(&w, "\xfa\x01n", 3); // the objects 0 to 2: a name, a list of names and their kinds
			put_number(&w, '(' | 0x80, names);
			for (ut32 i = 0; i < names; i++) {
				put_number(&w, 'r', 0);
			}
			put_number(&w, 's' | 0x80, names);
			for (ut32 i = 0; i < names; i++) {
				put8(&w, RZ_PYC_CO_FAST_LOCAL);
			}
			for (ut32 i = 0; i < functions; i++) {
				put_code_start(&w, 'c');
				put_number(&w, '(', 0);
				put_number(&w, '(', 0);
				put_number(&w, 'r', 1);
				if (versions[v] == PYC_3_14) {
					put_number(&w, 'r', 2);
				} else {
					put_number(&w, '(', 0);
					put_number(&w, '(', 0);
				}
				put_text(&w, 's', "file.py");
				put_text(&w, 's', "f");
				if (versions[v] == PYC_3_14) {
					put_text(&w, 's', "f");
				}
				put32(&w, 1);
				put_text(&w, 's', "");
				if (versions[v] == PYC_3_14) {
					put_text(&w, 's', "");
				}
			}
			put_code_end(&w, 's', "main");
			RzBinFile *bf = open_data(bin, &w, w.len);
			mu_assert_notnull(bf, "file");
			const bool is_valid = functions == 10;
			mu_assert_eq(rz_list_length(code_objects(bf)), is_valid ? functions + 1 : 0, "functions within the limit");
			if (is_valid) {
				const pyc_code_object *cobj = rz_list_get_n(code_objects(bf), functions);
				mu_assert_eq(rz_pvector_len(cobj->varnames->data), names, "variables");
			}
			rz_bin_file_delete(bin, bf);
			free(w.data);
		}
	}
	free_bin(bin);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_pyc_layout);
	mu_run_test(test_pyc_versions);
	mu_run_test(test_pyc_header_size);
	mu_run_test(test_pyc_constants);
	mu_run_test(test_pyc_references);
	mu_run_test(test_pyc_interned_name);
	mu_run_test(test_pyc_bad_members);
	mu_run_test(test_pyc_bad_sizes);
	mu_run_test(test_pyc_nesting);
	mu_run_test(test_pyc_repeated_code);
	mu_run_test(test_pyc_long_names);
	mu_run_test(test_pyc_header_only);
	mu_run_test(test_pyc_shared_lists);
	return tests_passed != tests_run;
}

mu_main(all_tests)
