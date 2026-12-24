// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../../librz/bin/format/dex/dex.h"
#include "minunit.h"
#include "dex_builder.h"

#define PUBLIC_STATIC (ACCESS_FLAG_PUBLIC | ACCESS_FLAG_STATIC)

/// Class LFoo; which extends LBase; and uses methods of LLib; and Lorg/lib/Api;
typedef struct {
	DexBuilder d;
	ut32 type_int, type_void, type_foo, type_base, type_lib, type_api;
	ut32 proto_void, proto_int;
	ut32 code_init, code_main;
	ut32 class_foo;
} Sample;

static void init_types(Sample *s) {
	DexBuilder *d = &s->d;
	dex_begin(d);
	s->type_int = dex_type(d, "I");
	s->type_void = dex_type(d, "V");
	s->type_foo = dex_type(d, "LFoo;");
	s->type_base = dex_type(d, "LBase;");
	s->type_lib = dex_type(d, "LLib;");
	s->type_api = dex_type(d, "Lorg/lib/Api;");
	s->proto_void = dex_proto(d, s->type_void, 0);
	const ut16 parameters[] = { s->type_int, s->type_foo };
	s->proto_int = dex_proto(d, s->type_int, dex_type_list(d, 2, parameters));
}

static void init_sample(Sample *s) {
	DexBuilder *d = &s->d;
	init_types(s);
	const ut32 count = dex_string(d, "count");
	const ut32 init = dex_string(d, "<init>");
	const ut32 main = dex_string(d, "main");
	const ut32 run = dex_string(d, "run");
	dex_field(d, s->type_foo, s->type_int, count);
	dex_field(d, s->type_foo, s->type_foo, run);
	dex_field(d, s->type_lib, s->type_int, count);
	dex_method(d, s->type_foo, s->proto_void, init);
	dex_method(d, s->type_foo, s->proto_int, main);
	dex_method(d, s->type_foo, s->proto_void, run);
	dex_method(d, s->type_lib, s->proto_int, run);
	dex_method(d, s->type_api, s->proto_void, run);
	s->code_init = dex_code(d, 1);
	s->code_main = dex_code(d, 3);
	const ut32 data = dex_uleb(d, 1);
	dex_uleb(d, 1);
	dex_uleb(d, 2);
	dex_uleb(d, 1);
	// static and instance field
	dex_uleb(d, 0);
	dex_uleb(d, PUBLIC_STATIC);
	dex_uleb(d, 1);
	dex_uleb(d, ACCESS_FLAG_PRIVATE);
	// direct methods, the index of the second one is relative
	dex_uleb(d, 0);
	dex_uleb(d, ACCESS_FLAG_PUBLIC | ACCESS_FLAG_CONSTRUCTOR);
	dex_uleb(d, s->code_init);
	dex_uleb(d, 1);
	dex_uleb(d, PUBLIC_STATIC);
	dex_uleb(d, s->code_main);
	// virtual method without code
	dex_uleb(d, 2);
	dex_uleb(d, ACCESS_FLAG_PUBLIC | ACCESS_FLAG_ABSTRACT);
	dex_uleb(d, 0);
	const ut16 interfaces[] = { s->type_lib };
	s->class_foo = dex_class(d, s->type_foo, ACCESS_FLAG_PUBLIC, s->type_base, dex_type_list(d, 1, interfaces), data);
}

typedef struct {
	RzBin *bin;
	RzBinFile *bf;
} Opened;

static bool open_buffer(Opened *o, RzBuffer *buf, const char *plugin) {
	o->bin = rz_bin_new();
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "sample";
	o->bf = rz_bin_open_buf(o->bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(o->bf, "open");
	mu_assert_notnull(o->bf->o, "object");
	mu_assert_streq(o->bf->o->plugin->name, plugin, "plugin");
	return true;
}

static RzBinDex *parse(DexBuilder *d) {
	RzBuffer *buf = dex_finish(d);
	Sdb *sdb = sdb_new0();
	RzBinDex *dex = rz_bin_dex_new(buf, 0, sdb);
	sdb_free(sdb);
	rz_buf_free(buf);
	return dex;
}

static bool test_dex_layout(void) {
#if __linux__ && UINTPTR_MAX == UINT64_MAX
#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)
	check_offset(DexString, data, 16);
	check_size(DexString, 24);
	check_offset(DexProtoId, type_list_size, 8);
	check_offset(DexProtoId, type_list, 16);
	check_offset(DexProtoId, offset, 24);
	check_size(DexProtoId, 32);
	check_offset(DexFieldId, name_idx, 4);
	check_offset(DexFieldId, offset, 8);
	check_size(DexFieldId, 16);
	check_offset(DexMethodId, name_idx, 4);
	check_offset(DexMethodId, code_offset, 16);
	check_offset(DexMethodId, code_size, 24);
	check_size(DexMethodId, 32);
	check_offset(DexEncodedField, access_flags, 16);
	check_size(DexEncodedField, 24);
	check_offset(DexEncodedMethod, registers_size, 24);
	check_offset(DexEncodedMethod, tries_size, 30);
	check_offset(DexEncodedMethod, debug_info_offset, 32);
	check_offset(DexEncodedMethod, code_size, 36);
	check_offset(DexEncodedMethod, code_offset, 40);
	check_size(DexEncodedMethod, 48);
	check_offset(DexClassDef, access_flags, 4);
	check_offset(DexClassDef, superclass_idx, 8);
	check_offset(DexClassDef, interfaces_offset, 12);
	check_offset(DexClassDef, static_values_offset, 28);
	check_offset(DexClassDef, offset, 32);
	check_offset(DexClassDef, n_interfaces, 40);
	check_offset(DexClassDef, interfaces, 48);
	check_offset(DexClassDef, static_fields, 56);
	check_offset(DexClassDef, virtual_methods, 80);
	check_size(DexClassDef, 88);
	check_offset(RzBinDex, magic, 8);
	check_offset(RzBinDex, version, 12);
	check_offset(RzBinDex, checksum, 16);
	check_offset(RzBinDex, checksum_offset, 24);
	check_offset(RzBinDex, signature, 32);
	check_offset(RzBinDex, signature_offset, 56);
	check_offset(RzBinDex, file_size, 64);
	check_offset(RzBinDex, map_offset, 84);
	check_offset(RzBinDex, string_ids_size, 88);
	check_offset(RzBinDex, class_defs_offset, 132);
	check_offset(RzBinDex, data_offset, 140);
	check_offset(RzBinDex, strings, 144);
	check_offset(RzBinDex, class_defs, 176);
	check_offset(RzBinDex, types, 184);
	check_offset(RzBinDex, relocs_offset, 192);
	check_offset(RzBinDex, relocs_size, 200);
	check_offset(RzBinDex, relocs_code, 208);
	check_offset(RzBinDex, relocs_buffer, 216);
	check_size(RzBinDex, 224);
#endif
	mu_end;
}

static bool test_dex_records(void) {
	Sample s;
	init_sample(&s);
	RzBinDex *dex = parse(&s.d);
	mu_assert_notnull(dex, "parse");
	mu_assert_eq(rz_pvector_len(dex->strings), 10, "strings");
	mu_assert_eq(rz_pvector_len(dex->class_defs), 1, "classes");
	DexClassDef *c = rz_pvector_at(dex->class_defs, 0);
	mu_assert_eq(c->n_interfaces, 1, "interfaces");
	mu_assert_eq(c->interfaces[0], s.type_lib, "interface");
	mu_assert_eq(c->offset, s.class_foo, "offset of the class");
	mu_assert_eq(rz_list_length(c->direct_methods), 2, "direct methods");
	DexEncodedMethod *m = rz_list_get_n(c->direct_methods, 1);
	mu_assert_eq(m->method_idx, 1, "relative index");
	mu_assert_eq(m->registers_size, 1, "registers");
	mu_assert_eq(m->ins_size, 2, "ins");
	mu_assert_eq(m->outs_size, 3, "outs");
	mu_assert_eq(m->code_size, 6, "code size");
	mu_assert_eq(m->code_offset, s.code_main + 16, "code offset");
	m = rz_list_get_n(c->virtual_methods, 0);
	mu_assert_eq(m->code_offset, RZ_DEX_RELOC_ADDRESS, "target of a method without code");

	mu_assert_streq_free(rz_bin_dex_resolve_method_by_idx(dex, 1), "LFoo;->main(ILFoo;)I", "method");
	mu_assert_streq_free(rz_bin_dex_resolve_field_by_idx(dex, 0), "LFoo;->count I", "field");
	mu_assert_streq_free(rz_bin_dex_resolve_proto_by_idx(dex, 1), "(ILFoo;)I", "prototype");
	mu_assert_streq_free(rz_bin_dex_resolve_class_by_idx(dex, s.type_api), "Lorg/lib/Api;", "class");
	mu_assert_streq_free(rz_bin_dex_resolve_type_id_by_idx(dex, 0), "I", "type");
	mu_assert_streq_free(rz_bin_dex_version(dex), "Android 3.2 (API level 13 and earlier)", "version");
	mu_assert_null(rz_bin_dex_resolve_method_by_idx(dex, 5), "method behind the table");
	mu_assert_null(rz_bin_dex_resolve_field_by_idx(dex, 3), "field behind the table");
	mu_assert_null(rz_bin_dex_resolve_proto_by_idx(dex, 2), "prototype behind the table");
	mu_assert_null(rz_bin_dex_resolve_string_by_idx(dex, 10), "string behind the table");
	mu_assert_null(rz_bin_dex_resolve_type_id_by_idx(dex, 6), "type behind the table");
	mu_assert_eq(rz_bin_dex_resolve_method_offset_by_idx(dex, 0), RZ_DEX_VIRT_ADDRESS + s.code_init + 16, "code address");
	mu_assert_eq(rz_bin_dex_resolve_method_offset_by_idx(dex, 4), RZ_DEX_RELOC_ADDRESS + 4, "target");
	mu_assert_eq(rz_bin_dex_resolve_method_offset_by_idx(dex, 5), UT64_MAX, "address behind the table");
	mu_assert_eq(rz_bin_dex_resolve_string_offset_by_idx(dex, 0), RZ_DEX_VIRT_ADDRESS + DEX_DATA, "string address");
	mu_assert_eq(rz_bin_dex_resolve_type_id_offset_by_idx(dex, 6), UT64_MAX, "type address behind the table");

	RzBinHash hash = { 0 };
	rz_bin_dex_checksum(dex, &hash);
	mu_assert_streq(hash.type, "adler32", "checksum");
	mu_assert_eq(rz_read_le32(hash.buf), 0x11223344, "value of the checksum");
	rz_bin_dex_sha1(dex, &hash);
	mu_assert_eq(hash.len, 20, "digest length");
	mu_assert_eq(hash.addr, 12, "digest offset");
	mu_assert_eq(hash.buf[19], 19, "digest");

	RzList *fields = rz_bin_dex_fields(dex);
	mu_assert_eq(rz_list_length(fields), 2, "fields");
	rz_list_free(fields);
	mu_assert_streq_free(rz_bin_dex_access_flags_readable(0x3ffff),
		"public private protected static final synchronized bridge native interface abstract "
		"strict synthetic annotation enum module constructor synchronized",
		"flags without varargs");
	mu_assert_null(rz_bin_dex_access_flags_readable(ACCESS_FLAG_VARARGS), "only varargs");
	rz_bin_dex_free(dex);
	rz_bin_dex_free(NULL);
	mu_end;
}

static bool test_dex_plugin(void) {
	Sample s;
	Opened o;
	init_sample(&s);
	if (!open_buffer(&o, dex_finish(&s.d), "dex")) {
		return false;
	}
	RzBinObject *obj = o.bf->o;
	mu_assert_streq(obj->info->arch, "dalvik", "arch");
	mu_assert_streq(obj->info->sum[1].type, "sha1", "digest");

	mu_assert_eq(rz_pvector_len(obj->classes), 1, "classes");
	RzBinClass *c = rz_pvector_at(obj->classes, 0);
	mu_assert_streq(c->name, "Foo", "class");
	mu_assert_streq(c->super, "Base", "superclass");
	mu_assert_eq(rz_list_length(c->methods), 3, "methods");
	mu_assert_eq(rz_list_length(c->fields), 2, "fields");
	RzBinClassField *f = rz_list_get_n(c->fields, 0);
	mu_assert_streq(f->name, "count", "field");
	mu_assert_streq(f->type, "int", "type of the field");
	mu_assert_streq(f->visibility_str, "public static", "flags of the field");

	mu_assert_eq(rz_pvector_len(obj->symbols), 8, "symbols");
	RzBinSymbol *sym = rz_pvector_at(obj->symbols, 3);
	mu_assert_streq(sym->name, "main", "symbol");
	mu_assert_streq(sym->dname, "int main(int, Foo)", "demangled symbol");
	mu_assert_eq(sym->paddr, s.code_main + 16, "address");
	mu_assert_eq(sym->size, 6, "size");
	sym = rz_pvector_at(obj->symbols, 5);
	mu_assert_streq(sym->classname, "Lib", "class of an imported field");
	mu_assert_true(sym->is_imported, "imported");
	mu_assert_eq(sym->vaddr, UT64_MAX, "address of an imported field");
	sym = rz_pvector_at(obj->symbols, 7);
	mu_assert_streq(sym->libname, "org.lib.Api", "library");
	mu_assert_eq(sym->vaddr, RZ_DEX_RELOC_ADDRESS + 4, "address of an imported method");

	mu_assert_eq(rz_pvector_len(obj->imports), 3, "imports");
	RzBinImport *import = rz_pvector_at(obj->imports, 1);
	mu_assert_streq(import->name, "run(ILFoo;)I", "import");
	mu_assert_streq(import->type, "FUNC", "type of the import");
	mu_assert_eq(import->ordinal, 1, "ordinal");
	mu_assert_eq(rz_pvector_len(obj->libs), 2, "libraries");
	mu_assert_streq(rz_pvector_at(obj->libs, 0), "LLib;", "library without package");
	mu_assert_streq(rz_pvector_at(obj->libs, 1), "Lorg/lib/*;", "library of a package");

	mu_assert_eq(rz_pvector_len(obj->entries), 1, "entry points");
	mu_assert_eq(((RzBinAddr *)rz_pvector_at(obj->entries, 0))->paddr, s.code_main + 16, "entry point");
	mu_assert_eq(obj->binsym[RZ_BIN_SPECIAL_SYMBOL_MAIN]->vaddr, RZ_DEX_VIRT_ADDRESS + s.code_main + 16, "main");
	mu_assert_eq(obj->binsym[RZ_BIN_SPECIAL_SYMBOL_INIT]->paddr, s.code_init + 16, "init");

	mu_assert_eq(rz_pvector_len(obj->sections), 3, "sections");
	mu_assert_eq(rz_pvector_len(obj->maps), 3, "maps");
	RzBinMap *map = rz_pvector_at(obj->maps, 2);
	mu_assert_streq(map->vfile_name, RZ_DEX_RELOC_TARGETS, "virtual file");
	mu_assert_eq(map->psize, 6, "size of the targets");
	mu_assert_eq(rz_pvector_len(obj->vfiles), 1, "virtual files");
	ut8 code[2] = { 0 };
	rz_buf_read_at(((RzBinVirtualFile *)rz_pvector_at(obj->vfiles, 0))->buf, 4, code, sizeof(code));
	mu_assert_memeq(code, (const ut8 *)"\x0e\x00", 2, "return-void");

	RzStructuredData *structure = obj->plugin->bin_structure(o.bf);
	mu_assert_notnull(structure, "structure");
	char *json = rz_structured_data_to_json(structure);
	mu_assert_strcontains(json, "\"type_list\":[0,2]", "prototype");
	mu_assert_strcontains(json, "\"interfaces\":[4]", "interfaces");
	mu_assert_strcontains(json, "\"relocs_size\":6", "targets");
	free(json);
	rz_structured_data_free(structure);
	rz_bin_free(o.bin);
	mu_end;
}

static bool test_dex_multibyte_strings(void) {
	Sample s;
	init_types(&s);
	// the size is the number of UTF-16 code units
	const ut32 accents = dex_string_n(&s.d, "\xc3\xa9t\xc3\xa9", 5, 3);
	const ut32 surrogates = dex_string_n(&s.d, "a\xed\xa0\xbd\xed\xb8\x80z", 8, 4);
	const ut32 with_nul = dex_string_n(&s.d, "x\xc0\x80y", 4, 3);
	const ut32 empty = dex_string(&s.d, "");
	const ut32 early_end = dex_string_n(&s.d, "ab", 2, 3);
	dex_string(&s.d, "end");
	RzBinDex *dex = parse(&s.d);
	mu_assert_notnull(dex, "parse");
	mu_assert_streq_free(rz_bin_dex_resolve_string_by_idx(dex, accents), "\xc3\xa9t\xc3\xa9", "two bytes each");
	mu_assert_streq_free(rz_bin_dex_resolve_string_by_idx(dex, surrogates), "a\xed\xa0\xbd\xed\xb8\x80z", "three bytes each");
	mu_assert_streq_free(rz_bin_dex_resolve_string_by_idx(dex, with_nul), "x\xc0\x80y", "encoded NUL");
	mu_assert_streq_free(rz_bin_dex_resolve_string_by_idx(dex, empty), "", "empty");
	mu_assert_streq_free(rz_bin_dex_resolve_string_by_idx(dex, early_end), "ab", "terminator before the end");
	mu_assert_eq(((DexString *)rz_pvector_at(dex->strings, accents))->size, 5, "size in bytes");
	RzPVector *strings = rz_bin_dex_strings(dex);
	mu_assert_eq(rz_pvector_len(strings), rz_pvector_len(dex->strings), "strings");
	mu_assert_eq(((RzBinString *)rz_pvector_at(strings, surrogates))->size, 8, "size of a string");
	rz_pvector_free(strings);
	rz_bin_dex_free(dex);
	mu_end;
}

static bool test_dex_inherited_method(void) {
	Sample s;
	DexBuilder *d = &s.d;
	init_types(&s);
	const ut32 run = dex_string(d, "run");
	const ut32 code = dex_code(d, 2);
	const ut32 base_run = dex_method(d, s.type_base, s.proto_void, run);
	const ut32 foo_run = dex_method(d, s.type_foo, s.proto_void, run);
	const ut32 lib_run = dex_method(d, s.type_lib, s.proto_void, run);
	ut32 data = 0;
	for (ut32 i = 0; i < 4; i++) {
		const ut32 at = dex_uleb(d, i == 3);
		data = i ? data : at;
	}
	dex_uleb(d, base_run);
	dex_uleb(d, ACCESS_FLAG_PUBLIC);
	dex_uleb(d, code);
	dex_class(d, s.type_base, 0, s.type_api, 0, data);
	dex_class(d, s.type_foo, 0, s.type_base, 0, 0);
	RzBinDex *dex = parse(d);
	mu_assert_notnull(dex, "parse");
	const ut64 address = RZ_DEX_VIRT_ADDRESS + code + 16;
	mu_assert_eq(rz_bin_dex_resolve_method_offset_by_idx(dex, base_run), address, "method with code");
	mu_assert_eq(rz_bin_dex_resolve_method_offset_by_idx(dex, foo_run), address, "inherited method");
	mu_assert_eq(((DexMethodId *)rz_pvector_at(dex->method_ids, foo_run))->code_size, 4, "size of the inherited method");
	mu_assert_eq(rz_bin_dex_resolve_method_offset_by_idx(dex, lib_run), RZ_DEX_RELOC_ADDRESS, "method of another class");
	rz_bin_dex_free(dex);
	mu_end;
}

static bool test_dex_structure_without_relocs(void) {
	Sample s;
	Opened o;
	init_types(&s);
	if (!open_buffer(&o, dex_finish(&s.d), "dex")) {
		return false;
	}
	RzStructuredData *structure = o.bf->o->plugin->bin_structure(o.bf);
	mu_assert_notnull(structure, "structure");
	char *json = rz_structured_data_to_json(structure);
	mu_assert_strcontains(json, "\"class_defs_detail\":[]", "classes");
	mu_assert_null(strstr(json, "relocs_detail"), "no targets");
	free(json);
	rz_structured_data_free(structure);
	rz_bin_free(o.bin);
	mu_end;
}

static bool test_dex_endless_class_data(void) {
	// a number of members which does not fit into the file
	for (ut32 list = 0; list < 4; list++) {
		Sample s;
		init_types(&s);
		const ut32 data = s.d.end;
		for (ut32 i = 0; i < 4; i++) {
			dex_uleb(&s.d, i == list ? 0x7fffffffffff : 0);
		}
		dex_class(&s.d, s.type_foo, 0, s.type_base, 0, data);
		mu_assert_null(parse(&s.d), "endless list");
	}
	mu_end;
}

static bool test_dex_huge_tables(void) {
	Sample s;
	const ut32 sizes[] = { 56, 64, 72, 80, 88, 96 };
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		for (ut32 shift = 0; shift < 3; shift++) {
			init_sample(&s);
			RzBuffer *buf = dex_finish(&s.d);
			// the size of the table in bytes is not more than 32 with 32 bits
			rz_buf_write_le32_at(buf, sizes[i], (UT32_MAX >> (shift + 1)) + 2);
			Sdb *sdb = sdb_new0();
			mu_assert_null(rz_bin_dex_new(buf, 0, sdb), "table behind the end");
			sdb_free(sdb);
			rz_buf_free(buf);
		}
	}
	init_sample(&s);
	s.d.end = RZ_ROUND(s.d.end, 4);
	rz_write_le32(s.d.raw + s.d.end, 0x40000000);
	rz_write_le32(s.d.raw + DEX_PROTO_IDS + 8, s.d.end);
	s.d.end += 4;
	mu_assert_null(parse(&s.d), "parameters behind the end");
	init_sample(&s);
	s.d.end = RZ_ROUND(s.d.end, 4);
	rz_write_le32(s.d.raw + s.d.end, 0x40000000);
	rz_write_le32(s.d.raw + DEX_CLASS_DEFS + 12, s.d.end);
	s.d.end += 4;
	mu_assert_null(parse(&s.d), "interfaces behind the end");
	mu_end;
}

static bool test_dex_shared_strings(void) {
	Sample s;
	init_types(&s);
	const ut32 at = s.d.end;
	char text[2000];
	memset(text, 'a', sizeof(text));
	dex_string_n(&s.d, text, sizeof(text), sizeof(text));
	dex_string(&s.d, "end");
	for (ut32 i = 0; i < 4; i++) {
		rz_write_le32(s.d.raw + DEX_STRING_IDS + 4 * s.d.n_strings++, at);
	}
	RzBinDex *dex = parse(&s.d);
	mu_assert_notnull(dex, "a few references to the same string");
	rz_bin_dex_free(dex);
	for (ut32 i = 0; i < 30; i++) {
		rz_write_le32(s.d.raw + DEX_STRING_IDS + 4 * s.d.n_strings++, at);
	}
	mu_assert_null(parse(&s.d), "copies with more than the size of the file");
	mu_end;
}

static bool test_dex_invalid_indices(void) {
	Sample s;
	Opened o;
	init_sample(&s);
	DexBuilder *d = &s.d;
	rz_write_le32(d->raw + DEX_FIELD_IDS + 4, UT32_MAX);
	rz_write_le16(d->raw + DEX_FIELD_IDS + 8, UT16_MAX);
	rz_write_le32(d->raw + DEX_METHOD_IDS + 4, UT32_MAX);
	rz_write_le16(d->raw + DEX_METHOD_IDS + 10, UT16_MAX);
	rz_write_le16(d->raw + DEX_CLASS_DEFS, UT16_MAX);
	rz_write_le16(d->raw + DEX_CLASS_DEFS + 8, UT16_MAX);
	if (!open_buffer(&o, dex_finish(d), "dex")) {
		return false;
	}
	RzBinDex *dex = o.bf->o->bin_obj;
	mu_assert_null(rz_bin_dex_resolve_method_by_idx(dex, 0), "method without name");
	mu_assert_null(rz_bin_dex_resolve_method_by_idx(dex, 1), "method without prototype");
	mu_assert_null(rz_bin_dex_resolve_field_by_idx(dex, 0), "field without name");
	mu_assert_null(rz_bin_dex_resolve_field_by_idx(dex, 1), "field without class");
	rz_bin_free(o.bin);
	mu_end;
}

static bool test_dex_truncated(void) {
	Sample s;
	init_sample(&s);
	RzBuffer *full = dex_finish(&s.d);
	Sdb *sdb = sdb_new0();
	for (ut32 size = 0; size <= s.d.end; size++) {
		RzBuffer *buf = rz_buf_new_slice(full, 0, size);
		rz_bin_dex_free(rz_bin_dex_new(buf, 0, sdb));
		rz_buf_free(buf);
	}
	sdb_free(sdb);
	rz_buf_free(full);
	mu_end;
}

static bool test_dex_gap(void) {
	Sample s;
	init_sample(&s);
	rz_buf_free(dex_finish(&s.d));
	Sdb *sdb = sdb_new0();
	// without the second value of an entry of each table, and without a gap
	const struct {
		ut32 at, size;
	} gaps[] = { { DEX_TYPE_IDS + 4, 4 }, { DEX_PROTO_IDS + 4, 4 }, { DEX_FIELD_IDS + 2, 2 }, { DEX_METHOD_IDS + 2, 2 }, { DEX_CLASS_DEFS + 4, 4 }, { 0, 0 } };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(gaps); i++) {
		RzBuffer *buf = rz_buf_new_sparse(0);
		const ut32 end = gaps[i].at + gaps[i].size;
		rz_buf_write_at(buf, 0, s.d.raw, gaps[i].at);
		rz_buf_write_at(buf, end, s.d.raw + end, s.d.end - end);
		RzBinDex *dex = rz_bin_dex_new(buf, 0, sdb);
		mu_assert_eq(dex != NULL, !gaps[i].size, "file with a gap");
		rz_bin_dex_free(dex);
		rz_buf_free(buf);
	}
	sdb_free(sdb);
	mu_end;
}

static bool test_art(void) {
	ut8 raw[0x100] = "art\n009";
	const ut32 values[] = { 0x70000000, 0x9000, 0x40, 0x20, 0xcafe, 0x71000000, 0x71001000, 0x71002000, 0x71003000, 0xfffff000, 0x70000100, 1 };
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		rz_write_le32(raw + 8 + 4 * i, values[i]);
	}
	Opened o;
	if (!open_buffer(&o, rz_buf_new_with_bytes(raw, sizeof(raw)), "art")) {
		return false;
	}
	RzBinObject *obj = o.bf->o;
	mu_assert_streq(obj->info->bclass, "009", "version");
	mu_assert_true(obj->info->has_pie, "pie");
	mu_assert_eq(rz_pvector_len(obj->sections), 4, "sections");
	RzBinSection *section = rz_pvector_at(obj->sections, 2);
	mu_assert_streq(section->name, "oat", "section");
	mu_assert_eq(section->vaddr, 0x71000000, "address");
	mu_assert_eq(section->size, 0x3000, "size");
	Sdb *kv = obj->plugin->get_sdb(o.bf);
	mu_assert_streq(sdb_const_get(kv, "art.version"), "009", "version in the database");
	mu_assert_streq(sdb_const_get(kv, "patch_delta"), "0xfffff000", "delta");
	mu_assert_eq(obj->plugin->baddr(o.bf), 0x70000000, "base address");
	// the plugin has to release the names as well
	rz_pvector_free(obj->plugin->sections(o.bf));
	rz_bin_free(o.bin);

	if (!open_buffer(&o, rz_buf_new_with_bytes(raw, 8), "art")) {
		return false;
	}
	mu_assert_null(sdb_const_get(o.bf->o->plugin->get_sdb(o.bf), "art.version"), "header behind the end");
	rz_bin_free(o.bin);
	mu_end;
}

int all_tests() {
	mu_run_test(test_dex_layout);
	mu_run_test(test_dex_records);
	mu_run_test(test_dex_plugin);
	mu_run_test(test_dex_multibyte_strings);
	mu_run_test(test_dex_inherited_method);
	mu_run_test(test_dex_structure_without_relocs);
	mu_run_test(test_dex_endless_class_data);
	mu_run_test(test_dex_huge_tables);
	mu_run_test(test_dex_shared_strings);
	mu_run_test(test_dex_invalid_indices);
	mu_run_test(test_dex_truncated);
	mu_run_test(test_dex_gap);
	mu_run_test(test_art);
	return tests_passed != tests_run;
}

mu_main(all_tests)
