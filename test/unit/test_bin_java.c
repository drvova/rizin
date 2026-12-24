// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../../librz/bin/format/java/class_bin.h"
#include "minunit.h"

/// Writes class files, the constants are numbered from 1.
typedef struct {
	RzStrBuf *sb;
	ut16 n_constants;
} JavaBuilder;

static void be8(JavaBuilder *b, ut8 value) {
	rz_strbuf_append_n(b->sb, (const char *)&value, 1);
}

static void be16(JavaBuilder *b, ut16 value) {
	ut8 raw[2];
	rz_write_be16(raw, value);
	rz_strbuf_append_n(b->sb, (const char *)raw, sizeof(raw));
}

static void be32(JavaBuilder *b, ut32 value) {
	ut8 raw[4];
	rz_write_be32(raw, value);
	rz_strbuf_append_n(b->sb, (const char *)raw, sizeof(raw));
}

static void java_begin(JavaBuilder *b, ut16 major) {
	b->sb = rz_strbuf_new("");
	b->n_constants = 0;
	be32(b, 0xcafebabe);
	be16(b, 3);
	be16(b, major);
	be16(b, 0);
}

static ut16 constant(JavaBuilder *b, ut8 tag) {
	be8(b, tag);
	return ++b->n_constants;
}

static ut16 utf8_n(JavaBuilder *b, const char *text, ut16 len) {
	const ut16 index = constant(b, CONSTANT_POOL_UTF8);
	be16(b, len);
	rz_strbuf_append_n(b->sb, text, len);
	return index;
}

static ut16 utf8(JavaBuilder *b, const char *text) {
	return utf8_n(b, text, strlen(text));
}

static ut16 ref1(JavaBuilder *b, ut8 tag, ut16 arg) {
	const ut16 index = constant(b, tag);
	be16(b, arg);
	return index;
}

static ut16 ref2(JavaBuilder *b, ut8 tag, ut16 arg0, ut16 arg1) {
	const ut16 index = constant(b, tag);
	be16(b, arg0);
	be16(b, arg1);
	return index;
}

static ut16 class_ref(JavaBuilder *b, const char *name) {
	return ref1(b, CONSTANT_POOL_CLASS, utf8(b, name));
}

static void java_header(JavaBuilder *b, ut16 flags, ut16 this_class, ut16 super_class) {
	be16(b, flags);
	be16(b, this_class);
	be16(b, super_class);
}

/// A field or a method, which is followed by its \p n_attributes attributes.
static void member(JavaBuilder *b, ut16 flags, ut16 name, ut16 descriptor, ut16 n_attributes) {
	be16(b, flags);
	be16(b, name);
	be16(b, descriptor);
	be16(b, n_attributes);
}

static void attribute(JavaBuilder *b, ut16 name, ut32 length) {
	be16(b, name);
	be32(b, length);
}

/// Code attribute with one byte of code, which is followed by its \p n_attributes attributes.
static void code(JavaBuilder *b, ut16 name, ut32 size_of_attributes, ut16 n_attributes) {
	attribute(b, name, 13 + size_of_attributes);
	be16(b, 1);
	be16(b, 2);
	be32(b, 1);
	be8(b, 0xb1);
	be16(b, 0);
	be16(b, n_attributes);
}

static RzBuffer *java_finish(JavaBuilder *b) {
	size_t size = 0;
	ut8 *raw = rz_strbuf_getbin(b->sb, &size);
	rz_write_be16(raw + 8, b->n_constants + 1);
	RzBuffer *buf = rz_buf_new_with_bytes(raw, size);
	rz_strbuf_free(b->sb);
	return buf;
}

static RzBinJavaClass *parse(JavaBuilder *b) {
	RzBuffer *buf = java_finish(b);
	Sdb *sdb = sdb_new0();
	RzBinJavaClass *java = rz_bin_java_class_new(buf, 0, sdb);
	sdb_free(sdb);
	rz_buf_free(buf);
	return java;
}

typedef struct {
	RzBin *bin;
	RzBinFile *bf;
} Opened;

static bool open_buffer(Opened *o, RzBuffer *buf) {
	o->bin = rz_bin_new();
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "sample";
	o->bf = rz_bin_open_buf(o->bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(o->bf, "open");
	mu_assert_notnull(o->bf->o, "object");
	mu_assert_streq(o->bf->o->plugin->name, "java", "plugin");
	return true;
}

/// Print with \p print to a new string.
static char *text_of(RzBinJavaClass *java, void (*print)(RzBinJavaClass *, RzStrBuf *)) {
	RzStrBuf *sb = rz_strbuf_new("");
	print(java, sb);
	return rz_strbuf_drain(sb);
}

static char *json_of(RzBinJavaClass *java) {
	PJ *j = pj_new();
	rz_bin_java_class_as_json(java, j);
	return pj_drain(j);
}

/// Class org/Foo with a field, a constructor, main, and an import of org/lib/Api.
static RzBuffer *sample(void) {
	JavaBuilder b;
	java_begin(&b, 52);
	const ut16 foo = class_ref(&b, "org/Foo"); // 1, 2
	const ut16 object = class_ref(&b, "java/lang/Object"); // 3, 4
	const ut16 runnable = class_ref(&b, "java/lang/Runnable"); // 5, 6
	const ut16 count = utf8(&b, "count"); // 7
	const ut16 type_int = utf8(&b, "I"); // 8
	const ut16 init = utf8(&b, "<init>"); // 9
	const ut16 no_args = utf8(&b, "()V"); // 10
	const ut16 main = utf8(&b, "main"); // 11
	const ut16 main_type = utf8(&b, "([Ljava/lang/String;)V"); // 12
	const ut16 name_code = utf8(&b, "Code"); // 13
	const ut16 name_lines = utf8(&b, "LineNumberTable"); // 14
	const ut16 name_source = utf8(&b, "SourceFile"); // 15
	const ut16 source = utf8(&b, "Foo.java"); // 16
	const ut16 api = class_ref(&b, "org/lib/Api"); // 17, 18
	const ut16 call = utf8(&b, "call"); // 19
	const ut16 nat = ref2(&b, CONSTANT_POOL_NAMEANDTYPE, call, no_args); // 20
	ref2(&b, CONSTANT_POOL_METHODREF, api, nat); // 21
	ref1(&b, CONSTANT_POOL_STRING, source); // 22
	constant(&b, CONSTANT_POOL_LONG); // 23, 24
	be32(&b, 1);
	be32(&b, 2);
	b.n_constants++;
	constant(&b, CONSTANT_POOL_FLOAT); // 25
	be32(&b, 0x3fc00000);
	constant(&b, CONSTANT_POOL_METHODHANDLE); // 26
	be8(&b, 6);
	be16(&b, 21);
	java_header(&b, ACCESS_FLAG_PUBLIC | ACCESS_FLAG_SUPER, foo, object);
	be16(&b, 1);
	be16(&b, runnable);
	be16(&b, 1);
	member(&b, FIELD_ACCESS_FLAG_PRIVATE, count, type_int, 0);
	be16(&b, 2);
	member(&b, METHOD_ACCESS_FLAG_PUBLIC, init, no_args, 1);
	code(&b, name_code, 12, 1);
	attribute(&b, name_lines, 6);
	be16(&b, 1);
	be16(&b, 0);
	be16(&b, 7);
	member(&b, METHOD_ACCESS_FLAG_PUBLIC | METHOD_ACCESS_FLAG_STATIC, main, main_type, 1);
	code(&b, name_code, 0, 0);
	be16(&b, 1);
	attribute(&b, name_source, 2);
	be16(&b, source);
	return java_finish(&b);
}

static bool test_java_layout(void) {
#if __linux__ && UINTPTR_MAX == UINT64_MAX
#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)
	check_offset(ConstPool, tag, 8);
	check_offset(ConstPool, size, 12);
	check_offset(ConstPool, buffer, 16);
	check_size(ConstPool, 24);
	check_offset(Interface, index, 8);
	check_size(Interface, 16);
	check_offset(Field, access_flags, 8);
	check_offset(Field, attributes, 16);
	check_size(Field, 24);
	check_offset(Method, attributes_count, 14);
	check_offset(Method, attributes, 16);
	check_size(Method, 24);
	check_offset(Attribute, type, 8);
	check_offset(Attribute, attribute_name_index, 12);
	check_offset(Attribute, attribute_length, 16);
	check_offset(Attribute, info, 24);
	check_size(Attribute, 32);
	check_offset(AttributeCode, code_length, 4);
	check_offset(AttributeCode, code_offset, 8);
	check_offset(AttributeCode, exceptions, 16);
	check_offset(AttributeCode, attributes_count, 24);
	check_offset(AttributeCode, attributes, 32);
	check_size(AttributeCode, 40);
	check_offset(AttributeLineNumberTable, table, 8);
	check_size(LineNumberTable, 4);
	check_size(ExceptionTable, 8);
	check_size(LocalVariableTable, 10);
	check_size(LocalVariableTypeTable, 10);
	check_size(ModuleRequire, 6);
	check_offset(ModuleExport, to_indices, 8);
	check_size(ModuleExport, 16);
	check_size(ModuleOpen, 16);
	check_offset(ModuleProvide, with_indices, 8);
	check_offset(AttributeModule, requires, 8);
	check_offset(AttributeModule, exports, 24);
	check_offset(AttributeModule, opens, 40);
	check_offset(AttributeModule, uses_index, 56);
	check_offset(AttributeModule, provides, 72);
	check_size(AttributeModule, 80);
	check_offset(RzBinJavaClass, minor_version, 4);
	check_offset(RzBinJavaClass, constant_pool_count, 8);
	check_offset(RzBinJavaClass, constant_pool, 16);
	check_offset(RzBinJavaClass, access_flags, 24);
	check_offset(RzBinJavaClass, interfaces_count, 30);
	check_offset(RzBinJavaClass, interfaces, 32);
	check_offset(RzBinJavaClass, fields, 48);
	check_offset(RzBinJavaClass, methods, 64);
	check_offset(RzBinJavaClass, attributes, 80);
	check_offset(RzBinJavaClass, constant_pool_offset, 88);
	check_offset(RzBinJavaClass, class_end_offset, 128);
	check_size(RzBinJavaClass, 136);
#endif
	mu_end;
}

static bool test_java_print(void) {
	RzBuffer *buf = sample();
	Sdb *sdb = sdb_new0();
	RzBinJavaClass *java = rz_bin_java_class_new(buf, 0x100, sdb);
	mu_assert_notnull(java, "parse");
	mu_assert_eq(java->constant_pool_offset, 0x10a, "base address");
	mu_assert_eq(java->class_end_offset, 0x100 + rz_buf_size(buf), "end");
	mu_assert_eq(sdb_num_get(sdb, "java_class.magic"), 0xcafebabe, "magic");
	mu_assert_eq(sdb_num_get(sdb, "java_class.minor_version"), 3, "minor version");
	mu_assert_eq(sdb_num_get(sdb, "java_class.major_version"), 52, "major version");
	mu_assert_eq(sdb_num_get(sdb, "java_class.size"), rz_buf_size(buf), "size");
	mu_assert_streq(sdb_const_get(sdb, "java_class.constant_pool_1"), "org/Foo", "constant");
	rz_buf_free(buf);
	sdb_free(sdb);

	mu_assert_streq_free(rz_bin_java_class_version(java), "Java SE 1.8", "version");
	mu_assert_streq(rz_bin_java_class_language(java), "java", "language");
	mu_assert_eq(rz_bin_java_class_debug_info(java), RZ_BIN_DBG_LINENUMS | RZ_BIN_DBG_SYMS, "debug info");
	mu_assert_streq_free(rz_bin_java_class_const_pool_resolve_index(java, 21), "Lorg/lib/Api;.call()V", "method");
	mu_assert_streq_free(rz_bin_java_class_const_pool_resolve_index(java, 22), "\"Foo.java\"", "string");
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, 0), "constant 0");
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, 27), "constant behind the pool");
	mu_assert_streq_free(text_of(java, rz_bin_java_class_as_text),
		"Version: (52.3) Java SE 1.8\n"
		"Flags: (0x0021) public super\n"
		"Class: (#2) Lorg/Foo;\n"
		"Super: (#4) Ljava/lang/Object;\n"
		"Constant pool: 27\n"
		"   #1 = Utf8                org/Foo\n"
		"   #2 = Class               #1             // org.Foo\n"
		"   #3 = Utf8                java/lang/Object\n"
		"   #4 = Class               #3             // Object\n"
		"   #5 = Utf8                java/lang/Runnable\n"
		"   #6 = Class               #5             // java.lang.Runnable\n"
		"   #7 = Utf8                count\n"
		"   #8 = Utf8                I\n"
		"   #9 = Utf8                <init>\n"
		"  #10 = Utf8                ()V\n"
		"  #11 = Utf8                main\n"
		"  #12 = Utf8                ([Ljava/lang/String;)V\n"
		"  #13 = Utf8                Code\n"
		"  #14 = Utf8                LineNumberTable\n"
		"  #15 = Utf8                SourceFile\n"
		"  #16 = Utf8                Foo.java\n"
		"  #17 = Utf8                org/lib/Api\n"
		"  #18 = Class               #17            // org.lib.Api\n"
		"  #19 = Utf8                call\n"
		"  #20 = NameAndType         #19:#10        // void call()\n"
		"  #21 = Methodref           #18:#20        // void org.lib.Api.call()\n"
		"  #22 = String              #16            // \"Foo.java\"\n"
		"  #23 = Long                0x100000002\n"
		"  #24 = Zero                (null)\n"
		"  #25 = Float                  1.5f\n"
		"  #26 = MethodHandle        6:#21\n"
		"Interfaces: 1\n"
		"   #0 = #5     java.lang.Runnable\n"
		"Methods: 2\n"
		"  public <init>()V;\n"
		"    name: <init>\n"
		"    descriptor: ()V\n"
		"    flags: (0x0001) public\n"
		"    attributes: 1\n"
		"      #0  = #13    size: 25    Code\n"
		"  public static main([Ljava/lang/String;)V;\n"
		"    name: main\n"
		"    descriptor: ([Ljava/lang/String;)V\n"
		"    flags: (0x0009) public static\n"
		"    attributes: 1\n"
		"      #0  = #13    size: 13    Code\n"
		"Fields: 1\n"
		"  private countI;\n"
		"    name: count\n"
		"    descriptor: I\n"
		"    flags: (0x0002) private\n"
		"    attributes: 0\n"
		"Attributes: 1\n"
		"  #0  = #15    size: 2     SourceFile\n",
		"text");
	mu_assert_streq_free(text_of(java, rz_bin_java_class_as_source_code),
		"import org.Foo;\n"
		"import java.lang.Object;\n"
		"import java.lang.Runnable;\n"
		"import org.lib.Api;\n"
		"\n"
		"class public org.Foo implements java/lang/Runnable {\n"
		"  public void <init>();\n"
		"  public static void main(String[]);\n"
		"\n"
		"  private count I\n"
		"}\n",
		"source code");
	char *json = json_of(java);
	mu_assert_strcontains(json, "{\"version\":{\"minor\":3,\"major\":52,\"version\":\"Java SE 1.8\"},\"constant_pool_count\":27,", "version");
	mu_assert_strcontains(json, "{\"index\":21,\"tag_n\":10,\"tag_s\":\"Methodref\",\"value\":\"#18:#20\",\"resolved\":\"Lorg/lib/Api;.call()V\"}", "constant");
	mu_assert_strcontains(json, "\"name_n\":6,\"name_s\":\"java.lang.Runnable\"}]", "interface");
	free(json);
	rz_bin_java_class_free(java);
	rz_bin_java_class_free(NULL);
	mu_end;
}

static bool test_java_plugin(void) {
	Opened o;
	RzBuffer *buf = sample();
	const ut64 size = rz_buf_size(buf);
	if (!open_buffer(&o, buf)) {
		return false;
	}
	RzBinObject *obj = o.bf->o;
	mu_assert_streq(obj->info->arch, "java", "arch");
	mu_assert_streq(obj->info->bclass, "Java SE 1.8", "version");
	mu_assert_true(obj->info->big_endian, "endianness");

	mu_assert_eq(rz_pvector_len(obj->classes), 1, "classes");
	RzBinClass *c = rz_pvector_at(obj->classes, 0);
	mu_assert_streq(c->name, "org.Foo", "class");
	mu_assert_streq(c->super, "Object", "superclass");
	mu_assert_streq(c->visibility_str, "public", "flags of the class");
	mu_assert_eq(rz_list_length(c->methods), 2, "methods");
	RzBinClassField *f = rz_list_get_n(c->fields, 0);
	mu_assert_streq(f->name, "count", "field");
	mu_assert_streq(f->type, "int", "type of the field");

	mu_assert_eq(rz_pvector_len(obj->symbols), 4, "symbols");
	RzBinSymbol *sym = rz_pvector_at(obj->symbols, 1);
	mu_assert_streq(sym->name, "org.Foo.main", "symbol");
	mu_assert_streq(sym->dname, "void main(String[])", "demangled symbol");
	mu_assert_eq(sym->method_flags, RZ_BIN_METH_PUBLIC | RZ_BIN_METH_STATIC, "flags of the symbol");
	const ut64 address = sym->paddr;
	sym = rz_pvector_at(obj->symbols, 3);
	mu_assert_streq(sym->libname, "org.lib.Api", "library");
	mu_assert_streq(sym->type, "METH", "type of the import");

	mu_assert_eq(rz_pvector_len(obj->imports), 2, "imports");
	RzBinImport *import = rz_pvector_at(obj->imports, 0);
	mu_assert_streq(import->name, "call", "import");
	mu_assert_streq(import->descriptor, "()V", "descriptor");
	import = rz_pvector_at(obj->imports, 1);
	mu_assert_streq(import->name, "*", "import of an interface");
	mu_assert_streq(import->libname, "java.lang.Runnable", "library of the interface");
	mu_assert_eq(rz_pvector_len(obj->libs), 4, "libraries");
	mu_assert_eq(rz_pvector_len(obj->entries), 2, "entry points");
	mu_assert_eq(obj->binsym[RZ_BIN_SPECIAL_SYMBOL_MAIN]->paddr, address, "main");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_strings(obj)), 15, "strings");

	const char *names[] = { "class.constant_pool", "class.interfaces", "class.fields.count.attr", "class.fields", "class.methods",
		"class.methods.<init>.attr", "class.methods.<init>.attr.0.code", "class.methods.main.attr", "class.methods.main.attr.0.code", "class.attr" };
	mu_assert_eq(rz_pvector_len(obj->sections), RZ_ARRAY_SIZE(names), "sections");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		RzBinSection *section = rz_pvector_at(obj->sections, i);
		mu_assert_streq(section->name, names[i], "section");
		mu_assert_true(section->paddr + section->size <= size, "end of the section");
	}
	mu_assert_streq_free(obj->plugin->enrich_asm(o.bf, "invokestatic constant_pool.21", 29), "invokestatic Lorg/lib/Api;.call()V", "constant in an instruction");
	mu_assert_null(obj->plugin->enrich_asm(o.bf, "return", 6), "instruction without constant");
	rz_bin_free(o.bin);
	mu_end;
}

/// Class without members, whose constants are written already.
static RzBinJavaClass *parse_constants(JavaBuilder *b, ut16 this_class, ut16 super_class) {
	java_header(b, ACCESS_FLAG_SUPER, this_class, super_class);
	for (ut32 i = 0; i < 20; i++) {
		be16(b, 0);
	}
	return parse(b);
}

static bool test_java_truncated_pool(void) {
	JavaBuilder b;
	java_begin(&b, 52);
	utf8(&b, "first");
	constant(&b, CONSTANT_POOL_UTF8);
	be16(&b, 100);
	be32(&b, 0);
	mu_assert_null(parse(&b), "constant behind the end");
	mu_end;
}

static bool test_java_unresolvable_constants(void) {
	JavaBuilder b;
	java_begin(&b, 52);
	const ut16 empty = utf8(&b, "");
	const ut16 no_name = ref1(&b, CONSTANT_POOL_CLASS, 0);
	const ut16 empty_name = ref1(&b, CONSTANT_POOL_CLASS, empty);
	const ut16 behind = ref1(&b, CONSTANT_POOL_CLASS, 1000);
	const ut16 string = ref1(&b, CONSTANT_POOL_STRING, empty);
	RzBinJavaClass *java = parse_constants(&b, empty_name, empty_name);
	mu_assert_notnull(java, "parse");
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, no_name), "class without name");
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, empty_name), "class with an empty name");
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, behind), "name behind the pool");
	mu_assert_streq_free(rz_bin_java_class_const_pool_resolve_index(java, string), "\"(null)\"", "empty string");
	mu_assert_null(rz_bin_java_class_super(java), "superclass without name");
	mu_assert_streq_free(text_of(java, rz_bin_java_class_as_source_code), "class L(null); {\n}\n", "source code");
	free(json_of(java));
	free(text_of(java, rz_bin_java_class_as_text));
	rz_bin_java_class_free(java);
	mu_end;
}

static bool test_java_cyclic_constants(void) {
	JavaBuilder b;
	java_begin(&b, 52);
	const ut16 self = ref1(&b, CONSTANT_POOL_CLASS, 1);
	const ut16 pair = ref2(&b, CONSTANT_POOL_NAMEANDTYPE, 3, 3);
	ref2(&b, CONSTANT_POOL_NAMEANDTYPE, pair, pair);
	const ut16 string = ref1(&b, CONSTANT_POOL_STRING, 4);
	// each constant has two references to the previous one
	ut16 last = utf8(&b, "x");
	for (ut32 i = 0; i < 40; i++) {
		last = ref2(&b, CONSTANT_POOL_NAMEANDTYPE, last, last);
	}
	RzBinJavaClass *java = parse_constants(&b, self, self);
	mu_assert_notnull(java, "parse");
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, self), "class");
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, pair), "pair");
	free(rz_bin_java_class_const_pool_resolve_index(java, string));
	mu_assert_null(rz_bin_java_class_const_pool_resolve_index(java, last), "deep constant");
	mu_assert_streq_free(rz_bin_java_class_const_pool_resolve_index(java, string + 3), "x.x.x.x", "constant with two levels");
	free(json_of(java));
	rz_bin_java_class_free(java);
	mu_end;
}

/// Start of a class with one method, whose attribute has the name \p attribute_name (constant 1).
static void begin_method(JavaBuilder *b, const char *attribute_name) {
	java_begin(b, 52);
	utf8(b, attribute_name);
	class_ref(b, "Foo");
	utf8(b, "run");
	utf8(b, "()V");
	java_header(b, ACCESS_FLAG_PUBLIC, 3, 3);
	be16(b, 0);
	be16(b, 0);
	be16(b, 1);
	member(b, METHOD_ACCESS_FLAG_PUBLIC, 4, 5, 1);
}

static bool test_java_nested_code(void) {
	JavaBuilder b;
	begin_method(&b, "Code");
	for (ut32 i = 0; i < 300000; i++) {
		code(&b, 1, 0, 1);
	}
	for (ut32 i = 0; i < 20; i++) {
		be16(&b, 0);
	}
	RzBinJavaClass *java = parse(&b);
	mu_assert_notnull(java, "parse");
	AttributeCode *ac = java->methods[0]->attributes[0]->info;
	mu_assert_eq(ac->attributes[0]->type, ATTRIBUTE_TYPE_UNKNOWN, "code inside of code");
	rz_bin_java_class_free(java);
	mu_end;
}

/// Class with one attribute, whose content is \p words.
static RzBinJavaClass *parse_attribute(const char *name, const ut16 *words, size_t n_words, ut32 length) {
	JavaBuilder b;
	java_begin(&b, 53);
	utf8(&b, name);
	class_ref(&b, "Foo");
	java_header(&b, ACCESS_FLAG_MODULE, 3, 3);
	be16(&b, 0);
	be16(&b, 0);
	be16(&b, 0);
	be16(&b, 1);
	attribute(&b, 1, length);
	for (size_t i = 0; i < n_words; i++) {
		be16(&b, words[i]);
	}
	return parse(&b);
}

static bool test_java_attributes(void) {
	const ut16 module[] = { 1, 2, 3, 1, 4, 5, 6, 1, 7, 8, 2, 9, 10, 1, 11, 12, 1, 13, 2, 14, 15, 1, 16, 2, 17, 18 };
	RzBinJavaClass *java = parse_attribute("Module", module, RZ_ARRAY_SIZE(module), sizeof(module));
	mu_assert_notnull(java, "module");
	mu_assert_eq(java->attributes[0]->type, ATTRIBUTE_TYPE_MODULE, "type of the module");
	AttributeModule *am = java->attributes[0]->info;
	mu_assert_eq(am->requires[0].version_index, 6, "requires");
	mu_assert_eq(am->exports[0].to_indices[1], 10, "exports");
	mu_assert_eq(am->opens[0].to_indices[0], 13, "opens");
	mu_assert_eq(am->uses_index[1], 15, "uses");
	mu_assert_eq(am->provides[0].with_indices[1], 18, "provides");
	rz_bin_java_class_free(java);
	// a list which is cut is released, and the attribute is unknown
	for (size_t i = 0; i < RZ_ARRAY_SIZE(module); i++) {
		java = parse_attribute("Module", module, i, sizeof(module));
		mu_assert_notnull(java, "module which is cut");
		mu_assert_eq(java->attributes[0]->type, ATTRIBUTE_TYPE_UNKNOWN, "type of a module which is cut");
		rz_bin_java_class_free(java);
	}
	const ut16 variables[] = { 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
	const char *names[] = { "LocalVariableTypeTable", "LocalVariableTable", "ModulePackages", "ModuleMainClass", "ConstantValue" };
	const AttributeType types[] = { ATTRIBUTE_TYPE_LOCALVARIABLETYPETABLE, ATTRIBUTE_TYPE_LOCALVARIABLETABLE,
		ATTRIBUTE_TYPE_MODULEPACKAGES, ATTRIBUTE_TYPE_MODULEMAINCLASS, ATTRIBUTE_TYPE_CONSTANTVALUE };
	const ut32 sizes[] = { 22, 22, 6, 2, 2 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		java = parse_attribute(names[i], variables, sizes[i] / 2, sizes[i]);
		mu_assert_notnull(java, names[i]);
		mu_assert_eq(java->attributes[0]->type, types[i], names[i]);
		rz_bin_java_class_free(java);
	}
	mu_end;
}

static bool test_java_source_debug_extension(void) {
	const ut16 text[] = { 0x5a5a, 0x5a5a };
	RzBinJavaClass *java = parse_attribute("SourceDebugExtension", text, 2, 4);
	mu_assert_notnull(java, "parse");
	RzPVector *strings = rz_bin_java_class_strings(java);
	mu_assert_eq(rz_pvector_len(strings), 3, "strings");
	mu_assert_streq(((RzBinString *)rz_pvector_at(strings, 2))->string, "ZZZZ", "extension");
	rz_pvector_free(strings);
	rz_bin_java_class_free(java);
	// one byte less than the size of the attribute, and an attribute without text
	const ut32 sizes[] = { 5, 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		java = parse_attribute("SourceDebugExtension", text, 2, sizes[i]);
		mu_assert_notnull(java, "parse");
		strings = rz_bin_java_class_strings(java);
		mu_assert_eq(rz_pvector_len(strings), 2, "strings without extension");
		rz_pvector_free(strings);
		rz_bin_java_class_free(java);
	}
	mu_end;
}

static bool test_java_section_names(void) {
	// equal names which are too long for a section, and names with the suffix of a duplicate
	JavaBuilder b;
	java_begin(&b, 52);
	class_ref(&b, "Foo");
	char text[600];
	memset(text, 'a', sizeof(text));
	const ut16 names[] = { utf8_n(&b, text, sizeof(text)), utf8(&b, "x"), utf8(&b, "x_0"), utf8(&b, "SourceFile") };
	const ut16 order[] = { names[0], names[0], names[1], names[2], names[1], names[1] };
	java_header(&b, ACCESS_FLAG_PUBLIC, 2, 2);
	be16(&b, 0);
	be16(&b, RZ_ARRAY_SIZE(order));
	for (size_t i = 0; i < RZ_ARRAY_SIZE(order); i++) {
		member(&b, FIELD_ACCESS_FLAG_PUBLIC, order[i], names[1], 0);
	}
	be16(&b, RZ_ARRAY_SIZE(order));
	for (size_t i = 0; i < RZ_ARRAY_SIZE(order); i++) {
		member(&b, METHOD_ACCESS_FLAG_PUBLIC, order[i], names[1], 1);
		attribute(&b, names[3], 2);
		be16(&b, 1);
	}
	be16(&b, 0);
	RzBinJavaClass *java = parse(&b);
	mu_assert_notnull(java, "parse");
	RzPVector *sections = rz_bin_java_class_as_sections(java);
	mu_assert_eq(rz_pvector_len(sections), 3 + 2 * RZ_ARRAY_SIZE(order), "sections");
	const char *suffixes[] = { "", "_0", "", "", "_1", "_2" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(order); i++) {
		const char *name = i < 2 ? "" : i == 3 ? "x_0"
						       : "x";
		char *expected = rz_str_newf("class.fields.%.*s%s%s.attr", i < 2 ? 470 : 0, text, name, suffixes[i]);
		RzBinSection *section = rz_pvector_at(sections, 1 + i);
		mu_assert_streq(section->name, expected, "field");
		free(expected);
	}
	RzBinSection *section = rz_pvector_at(sections, 3 + RZ_ARRAY_SIZE(order));
	mu_assert_eq(strlen(section->name), strlen("class.methods..attr") + 470, "method");
	section = rz_pvector_at(sections, 4 + RZ_ARRAY_SIZE(order));
	mu_assert_eq(strlen(section->name), strlen("class.methods._1.attr") + 470, "second method");
	rz_pvector_free(sections);
	rz_bin_java_class_free(java);
	mu_end;
}

static bool test_java_attribute_count(void) {
	// the attributes of the field do not fit into the file
	JavaBuilder b;
	java_begin(&b, 52);
	class_ref(&b, "Foo");
	java_header(&b, ACCESS_FLAG_PUBLIC, 2, 2);
	be16(&b, 0);
	be16(&b, 2);
	member(&b, FIELD_ACCESS_FLAG_PUBLIC, 1, 1, UT16_MAX);
	for (ut32 i = 0; i < 20; i++) {
		be16(&b, 0);
	}
	RzBinJavaClass *java = parse(&b);
	mu_assert_notnull(java, "parse");
	mu_assert_null(java->fields[0], "field with too many attributes");
	rz_bin_java_class_free(java);
	mu_end;
}

static bool test_java_truncated(void) {
	RzBuffer *full = sample();
	const ut64 size = rz_buf_size(full);
	Sdb *sdb = sdb_new0();
	for (ut64 i = 0; i <= size; i++) {
		RzBuffer *buf = rz_buf_new_slice(full, 0, i);
		RzBinJavaClass *java = rz_bin_java_class_new(buf, 0, sdb);
		rz_buf_free(buf);
		if (!java) {
			continue;
		}
		free(text_of(java, rz_bin_java_class_as_text));
		free(text_of(java, rz_bin_java_class_as_source_code));
		free(json_of(java));
		rz_pvector_free(rz_bin_java_class_as_sections(java));
		rz_pvector_free(rz_bin_java_class_as_classes(java));
		rz_pvector_free(rz_bin_java_class_const_pool_as_imports(java));
		rz_bin_java_class_free(java);
	}
	sdb_free(sdb);
	rz_buf_free(full);
	mu_end;
}

static bool test_java_gap(void) {
	JavaBuilder b;
	java_begin(&b, 52);
	class_ref(&b, "Foo");
	const ut64 flags = rz_strbuf_length(b.sb);
	java_header(&b, ACCESS_FLAG_PUBLIC, 2, 2);
	for (ut32 i = 0; i < 4; i++) {
		be16(&b, 0);
	}
	RzBuffer *full = java_finish(&b);
	ut8 raw[64];
	const st64 size = rz_buf_read(full, raw, sizeof(raw));
	rz_buf_free(full);
	Sdb *sdb = sdb_new0();
	for (ut64 gap = 0; gap <= 2; gap += 2) {
		// a sparse buffer without the value between the flags and the superclass
		RzBuffer *buf = rz_buf_new_sparse(0);
		rz_buf_write_at(buf, 0, raw, flags + 2);
		rz_buf_write_at(buf, flags + 2 + gap, raw + flags + 2 + gap, size - flags - 2 - gap);
		RzBinJavaClass *java = rz_bin_java_class_new(buf, 0, sdb);
		mu_assert_eq(java != NULL, gap == 0, "class with a gap");
		rz_bin_java_class_free(java);
		rz_buf_free(buf);
	}
	sdb_free(sdb);
	mu_end;
}

int all_tests() {
	mu_run_test(test_java_layout);
	mu_run_test(test_java_print);
	mu_run_test(test_java_plugin);
	mu_run_test(test_java_truncated_pool);
	mu_run_test(test_java_unresolvable_constants);
	mu_run_test(test_java_cyclic_constants);
	mu_run_test(test_java_nested_code);
	mu_run_test(test_java_attributes);
	mu_run_test(test_java_source_debug_extension);
	mu_run_test(test_java_section_names);
	mu_run_test(test_java_attribute_count);
	mu_run_test(test_java_truncated);
	mu_run_test(test_java_gap);
	return tests_passed != tests_run;
}

mu_main(all_tests)
