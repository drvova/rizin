// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../../librz/bin/format/mach0/mach0_specs.h"
#include "minunit.h"
#include "macho_builder.h"

RZ_API RzPVector *parse_classes(RzBinFile *bf, objc_cache_opt_info *oi);
RZ_API RzPVector *parse_classes_64(RzBinFile *bf, objc_cache_opt_info *oi);
RZ_API void get_class_t(ut32 p, RzBinFile *bf, RzBuffer *buf, RzBinClass *klass, bool dupe, RzSkipList *relocs, objc_cache_opt_info *oi);
RZ_API void get_class_t_64(ut64 p, RzBinFile *bf, RzBuffer *buf, RzBinClass *klass, bool dupe, RzSkipList *relocs, objc_cache_opt_info *oi);

#define FILE_SIZE  0x6000
#define CLASSLIST  0x800
#define CATLIST    0x900
#define DATA       0x1000
#define DATA_SIZE  0x4000
#define META       (DATA + 0x100)
#define RO         (DATA + 0x200)
#define META_RO    (DATA + 0x300)
#define METHODS    (DATA + 0x400)
#define PROTOCOLS  (DATA + 0x500)
#define PROTOCOL1  (DATA + 0x600)
#define PROTOCOL2  (DATA + 0x700)
#define METHODS1   (DATA + 0x800)
#define METHODS2   (DATA + 0x900)
#define IVARS      (DATA + 0xa00)
#define PROPERTIES (DATA + 0xb00)
#define SUPER      (DATA + 0xc00)
#define SUPER_RO   (DATA + 0xd00)
#define CATEGORY   (DATA + 0xe00)
#define OFFSETS    (DATA + 0xf00)
#define STRINGS    (DATA + 0x2000)
#define CODE       (DATA + 0x3000)

typedef struct {
	MachoBuilder m;
	ut8 raw[FILE_SIZE];
	ut32 next_string;
} Image;

static ut64 va(Image *img, ut32 off) {
	return img->m.base + off;
}

static ut64 text(Image *img, const char *s) {
	const ut32 at = img->next_string;
	img->next_string += strlen(s) + 1;
	return macho_wstr(&img->m, at, s);
}

static void write_pointers(Image *img, ut32 at, size_t n, const ut64 *values) {
	for (size_t i = 0; i < n; i++) {
		at = macho_wptr(&img->m, at, values[i]);
	}
}
#define pointers(img, at, ...) write_pointers(img, at, RZ_ARRAY_SIZE(((ut64[]){ __VA_ARGS__ })), (ut64[]){ __VA_ARGS__ })

static void class_ro(Image *img, ut32 at, bool meta, ut64 name, ut64 methods, ut64 protocols, ut64 ivars, ut64 properties) {
	macho_w32(&img->m, at, meta ? 1 : 0);
	pointers(img, at + (img->m.bits == 64 ? 16 : 12), 0, name, methods, protocols, ivars, 0, properties);
}

static void method_list(Image *img, ut32 at, ut32 count) {
	macho_w32(&img->m, at, 3 * img->m.bits / 8);
	macho_w32(&img->m, at + 4, count);
}

static void method(Image *img, ut32 list, ut32 index, const char *name, ut32 code) {
	const ut32 at = list + 8 + index * 3 * img->m.bits / 8;
	pointers(img, at, text(img, name), text(img, "v16@0:8"), va(img, code));
}

// One class `Foo` with a method, two protocols, ivars and a property, and one category of it
static void init_image(Image *img, int bits, bool big_endian, const char *class_name) {
	memset(img, 0, sizeof(*img));
	const ut32 ptr = bits / 8;
	img->m.raw = img->raw;
	img->m.bits = bits;
	img->m.big_endian = big_endian;
	img->m.base = bits == 64 ? 0x100000000ULL : 0x10000;
	img->next_string = STRINGS;
	macho_begin(&img->m, 0, bits == 64 ? (big_endian ? CPU_TYPE_POWERPC64 : CPU_TYPE_X86_64) : (big_endian ? CPU_TYPE_POWERPC : CPU_TYPE_X86), MH_EXECUTE, 3, FILE_SIZE);
	macho_section(&img->m, "__DATA", "__objc_classlist", CLASSLIST, ptr);
	macho_section(&img->m, "__DATA", "__objc_catlist", CATLIST, ptr);
	macho_section(&img->m, "__DATA", "__data", DATA, DATA_SIZE);

	pointers(img, CLASSLIST, va(img, DATA));
	pointers(img, CATLIST, va(img, CATEGORY));

	pointers(img, DATA, va(img, META), va(img, SUPER), 0, 0, va(img, RO));
	pointers(img, META, 0, va(img, SUPER), 0, 0, va(img, META_RO));
	const ut64 name = text(img, class_name);
	class_ro(img, RO, false, name, va(img, METHODS), va(img, PROTOCOLS), va(img, IVARS), va(img, PROPERTIES));
	class_ro(img, META_RO, true, name, 0, 0, 0, 0);

	pointers(img, SUPER, 0, 0, 0, 0, va(img, SUPER_RO));
	class_ro(img, SUPER_RO, false, text(img, "Base"), 0, 0, 0, 0);

	method_list(img, METHODS, 1);
	method(img, METHODS, 0, "run", CODE);

	pointers(img, PROTOCOLS, 2, va(img, PROTOCOL1), va(img, PROTOCOL2));
	pointers(img, PROTOCOL1, 0, text(img, "First"), 0, va(img, METHODS1), 0);
	pointers(img, PROTOCOL2, 0, text(img, "Second"), 0, 0, va(img, METHODS2));
	method_list(img, METHODS1, 1);
	method(img, METHODS1, 0, "one", CODE + 0x10);
	method_list(img, METHODS2, 1);
	method(img, METHODS2, 0, "two", CODE + 0x20);

	const ut32 ivar_size = 3 * ptr + 8;
	macho_w32(&img->m, IVARS, ivar_size);
	macho_w32(&img->m, IVARS + 4, 2);
	macho_wptr(&img->m, OFFSETS, 0x20);
	macho_wptr(&img->m, OFFSETS + ptr, 0x18);
	pointers(img, IVARS + 8, va(img, OFFSETS), text(img, "_big"), text(img, "q"));
	pointers(img, IVARS + 8 + ivar_size, va(img, OFFSETS + ptr), text(img, "_small"), text(img, "i"));

	macho_w32(&img->m, PROPERTIES, 2 * ptr);
	macho_w32(&img->m, PROPERTIES + 4, 1);
	pointers(img, PROPERTIES + 8, text(img, "size"), text(img, "Tq,N"));

	pointers(img, CATEGORY, text(img, "Extra"), va(img, DATA), va(img, METHODS1), va(img, METHODS2), 0, 0);
}

typedef struct {
	RzBin *bin;
	RzBinFile *bf;
	RzPVector *classes;
} Parsed;

static bool parse_image(Parsed *p, Image *img) {
	RzBuffer *buf = rz_buf_new_with_bytes(img->raw, sizeof(img->raw));
	p->bin = rz_bin_new();
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "objc";
	p->bf = rz_bin_open_buf(p->bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_notnull(p->bf, "open");
	mu_assert_notnull(p->bf->o, "object");
	p->classes = img->m.bits == 64 ? parse_classes_64(p->bf, NULL) : parse_classes(p->bf, NULL);
	return true;
}

static void parsed_fini(Parsed *p) {
	rz_pvector_free(p->classes);
	rz_bin_free(p->bin);
}

static char *class_to_text(RzBinClass *c) {
	RzStrBuf sb;
	rz_strbuf_initf(&sb, "%s<%s @0x%" PFMT64x, c->name, rz_str_get(c->super), c->addr);
	RzListIter *it;
	RzBinSymbol *sym;
	rz_list_foreach (c->methods, it, sym) {
		rz_strbuf_appendf(&sb, "\n%s %s.%s %s 0x%" PFMT64x, sym->type, rz_str_get(sym->classname), rz_str_get(sym->name), rz_str_get(sym->rtype), sym->vaddr);
	}
	RzBinClassField *field;
	rz_list_foreach (c->fields, it, field) {
		rz_strbuf_appendf(&sb, "\n%s: %s 0x%" PFMT64x, rz_str_get(field->name), rz_str_get(field->type), field->paddr);
	}
	return rz_strbuf_drain_nofree(&sb);
}

static bool check_class(int bits, bool big_endian) {
	Image img;
	Parsed p;
	init_image(&img, bits, big_endian, "Foo");
	if (!parse_image(&p, &img)) {
		return false;
	}
	mu_assert_notnull(p.classes, "classes");
	mu_assert_eq(rz_pvector_len(p.classes), 2, "a category and a class");
	const ut64 base = img.m.base;
	char *expect = rz_str_newf("Foo(Extra)< @0x%" PFMT64x
				   "\nMETH Foo(Extra).one v 0x%" PFMT64x
				   "\nFUNC Foo(Extra).two v 0x%" PFMT64x,
		base + CATEGORY, base + CODE + 0x10, base + CODE + 0x20);
	mu_assert_streq_free(class_to_text(rz_pvector_at(p.classes, 0)), expect, "category");
	free(expect);
	expect = rz_str_newf("Foo< @0x%" PFMT64x
			     "\nMETH Foo.run v 0x%" PFMT64x
			     "\nMETH Foo::(protocol)First.one v 0x%" PFMT64x
			     "\nFUNC Foo::(protocol)Second.two v 0x%" PFMT64x
			     "\nisa: struct objc_class * 0xffffffffffffffff"
			     "\nFoo::(ivar)_small: i 0x18"
			     "\nFoo::(ivar)_big: q 0x20"
			     "\nFoo::(property)size:  0xffffffffffffffff",
		base + META, base + CODE, base + CODE + 0x10, base + CODE + 0x20);
	mu_assert_streq_free(class_to_text(rz_pvector_at(p.classes, 1)), expect, "class");
	free(expect);
	parsed_fini(&p);
	return true;
}

bool test_objc_class(void) {
	if (!check_class(64, false) || !check_class(64, true) || !check_class(32, false) || !check_class(32, true)) {
		return false;
	}
	mu_end;
}

static bool check_class_name(const char *mangled, const char *expect) {
	for (int bits = 32; bits <= 64; bits += 32) {
		Image img;
		Parsed p;
		init_image(&img, bits, false, mangled);
		if (!parse_image(&p, &img)) {
			return false;
		}
		mu_assert_eq(rz_pvector_len(p.classes), 2, "a category and a class");
		mu_assert_streq(((RzBinClass *)rz_pvector_at(p.classes, 1))->name, expect, mangled);
		parsed_fini(&p);
	}
	return true;
}

bool test_objc_swift_class_name(void) {
	const char *names[][2] = {
		{ "_TtC3App4View", "App.View" },
		{ "_TtCC3App4View5Inner", "App.View" },
		{ "_TtC3AppP33_0123456789ABCDEF0123456789ABCDEF4View", "App.View" },
		{ "_TtC3App", "_TtC3App" },
		{ "_TtC", "_TtC" },
		{ "_TtC0", "_TtC0" },
		{ "_TtC2ab", "_TtC2ab" },
		// lengths beyond the end of the name
		{ "_TtC12aaaaaaaaaaa", "_TtC12aaaaaaaaaaa" },
		{ "_TtC1aP999999999", "_TtC1aP999999999" },
		{ "_TtC1aP3ab", "_TtC1aP3ab" },
		{ "_TtC1a10bbbbbbbbb", "_TtC1a10bbbbbbbbb" },
		// lengths which do not fit in an int
		{ "_TtC2147483648a1b", "_TtC2147483648a1b" },
		{ "_TtC4294967295a1b", "_TtC4294967295a1b" },
		{ "_TtC1aP4294967290b", "_TtC1aP4294967290b" },
		{ "_TtC1a4294967295b", "_TtC1a4294967295b" },
		{ "_TtC99999999999999999999999a1b", "_TtC99999999999999999999999a1b" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		if (!check_class_name(names[i][0], names[i][1])) {
			return false;
		}
	}
	mu_end;
}

static bool check_superclass(int bits, const char *expect, bool own_superclass) {
	Image img;
	Parsed p;
	init_image(&img, bits, false, "Foo");
	if (own_superclass) {
		// the class is its own metaclass and superclass
		pointers(&img, DATA, va(&img, DATA), va(&img, DATA), 0, 0, va(&img, RO));
	}
	if (!parse_image(&p, &img)) {
		return false;
	}
	RzBinClass *c = RZ_NEW0(RzBinClass);
	c->methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
	c->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
	// without relocations the superclass is read from the image, for the class and for its metaclass
	if (bits == 64) {
		get_class_t_64(va(&img, DATA), p.bf, p.bf->buf, c, false, NULL, NULL);
	} else {
		get_class_t(va(&img, DATA), p.bf, p.bf->buf, c, false, NULL, NULL);
	}
	mu_assert_streq(c->name, "Foo", "name");
	mu_assert_streq(c->super, expect, "superclass");
	rz_bin_class_free(c);
	parsed_fini(&p);
	return true;
}

bool test_objc_superclass(void) {
	if (!check_superclass(32, "Base", false) || !check_superclass(64, "Base", false) || !check_superclass(64, "Foo", true)) {
		return false;
	}
	mu_end;
}

bool test_objc_far_ivars(void) {
	Image img;
	Parsed p;
	init_image(&img, 64, false, "Foo");
	macho_wptr(&img.m, OFFSETS, 0x100000018ULL);
	macho_wptr(&img.m, OFFSETS + 8, 0x18);
	if (!parse_image(&p, &img)) {
		return false;
	}
	RzBinClass *c = rz_pvector_at(p.classes, 1);
	mu_assert_eq(((RzBinClassField *)rz_list_get_n(c->fields, 1))->paddr, 0x18, "small offset first");
	mu_assert_eq(((RzBinClassField *)rz_list_get_n(c->fields, 2))->paddr, 0x100000018ULL, "large offset last");
	parsed_fini(&p);
	mu_end;
}

bool test_objc_truncated_classlist(void) {
	Image img;
	Parsed p;
	init_image(&img, 64, false, "Foo");
	// a second class behind the end of the file
	ut32 sections = 32 + 72;
	rz_write_le64(img.raw + sections + 32 + 8, 16);
	rz_write_le32(img.raw + sections + 32 + 16, FILE_SIZE - 8);
	rz_write_le64(img.raw + FILE_SIZE - 8, img.m.base + DATA);
	if (!parse_image(&p, &img)) {
		return false;
	}
	mu_assert_null(p.classes, "rejected");
	parsed_fini(&p);

	// 12 bytes: one class and a half
	init_image(&img, 64, false, "Foo");
	rz_write_le64(img.raw + sections + 32 + 8, 12);
	if (!parse_image(&p, &img)) {
		return false;
	}
	mu_assert_eq(rz_pvector_len(p.classes), 2, "the incomplete pointer is ignored");
	parsed_fini(&p);
	mu_end;
}

bool test_objc_classlist_behind_patched_file(void) {
	Image img;
	Parsed p;
	init_image(&img, 64, false, "Foo");
	if (!parse_image(&p, &img)) {
		return false;
	}
	RzBinObject *object = p.bf->o;
	if (!object->vfiles) {
		object->vfiles = rz_pvector_new((RzPVectorFree)rz_bin_virtual_file_free);
	}
	// reads behind the end of this buffer do not fail
	RzBinVirtualFile *patched = RZ_NEW0(RzBinVirtualFile);
	patched->buf = rz_buf_new_sparse_overlay(p.bf->buf, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	patched->buf_owned = true;
	patched->name = rz_str_dup("patched");
	rz_pvector_push(object->vfiles, patched);
	RzPVector *classes = parse_classes_64(p.bf, NULL);
	mu_assert_eq(rz_pvector_len(classes), 2, "a category and a class");
	rz_pvector_free(classes);
	rz_pvector_free(p.classes);
	p.classes = NULL;

	const ut32 sections = 32 + 72;
	for (size_t i = 0; i < 2; i++) {
		// the list of the classes, then the one of the categories
		rz_buf_write_le64_at(p.bf->buf, sections + 80 * i + 32 + 8, 0x10000);
		RzBinObject fresh = *object;
		Sdb *sdb = sdb_new0();
		mu_assert_true(object->plugin->load_buffer(p.bf, &fresh, p.bf->buf, sdb), "load");
		p.bf->o = &fresh;
		classes = parse_classes_64(p.bf, NULL);
		if (i == 0) {
			mu_assert_null(classes, "the list is not in the file");
		} else {
			mu_assert_eq(rz_pvector_len(classes), 1, "only the class");
		}
		rz_pvector_free(classes);
		object->plugin->destroy(p.bf);
		p.bf->o = object;
		sdb_free(sdb);
		rz_buf_write_le64_at(p.bf->buf, sections + 80 * i + 32 + 8, 8);
	}
	parsed_fini(&p);
	mu_end;
}

bool test_objc_cycles(void) {
	Image img;
	Parsed p;
	init_image(&img, 64, false, "Foo");
	// the class is its own metaclass and superclass
	pointers(&img, DATA, va(&img, DATA), va(&img, DATA), 0, 0, va(&img, RO));
	// a method list and a protocol which refer to themselves, and an endless number of entries
	rz_write_le32(img.raw + METHODS + 4, 0x7fffffff);
	rz_write_le32(img.raw + IVARS + 4, UT32_MAX);
	rz_write_le32(img.raw + PROPERTIES + 4, UT32_MAX);
	rz_write_le64(img.raw + PROTOCOLS, UT64_MAX);
	pointers(&img, PROTOCOL1, va(&img, PROTOCOL1), text(&img, "Self"), va(&img, PROTOCOLS), va(&img, METHODS1), va(&img, METHODS1));
	if (!parse_image(&p, &img)) {
		return false;
	}
	mu_assert_eq(rz_pvector_len(p.classes), 2, "a category and a class");
	RzBinClass *c = rz_pvector_at(p.classes, 1);
	mu_assert_streq(c->name, "Foo", "name");
	parsed_fini(&p);
	mu_end;
}

bool test_objc_relative_methods(void) {
	Image img;
	Parsed p;
	init_image(&img, 64, false, "Foo");
	macho_w32(&img.m, METHODS, 0x80000000 | 12);
	macho_w32(&img.m, METHODS + 4, 2);
	const ut64 selector = text(&img, "small");
	macho_wptr(&img.m, OFFSETS + 0x20, selector);
	const ut64 types = text(&img, "@16@0:8");
	const ut32 at = METHODS + 8;
	macho_w32(&img.m, at, OFFSETS + 0x20 - at);
	macho_w32(&img.m, at + 4, types - va(&img, at + 4));
	macho_w32(&img.m, at + 8, CODE + 0x30 - (at + 8));
	// the pointer is before the list
	macho_wptr(&img.m, METHODS - 0x20, text(&img, "before"));
	macho_w32(&img.m, at + 12, METHODS - 0x20 - (at + 12));
	macho_w32(&img.m, at + 16, types - va(&img, at + 16));
	// before the image
	macho_w32(&img.m, at + 20, (ut32)-0x2000);
	if (!parse_image(&p, &img)) {
		return false;
	}
	RzBinClass *c = rz_pvector_at(p.classes, 1);
	RzBinSymbol *first = rz_list_get_n(c->methods, 0);
	RzBinSymbol *second = rz_list_get_n(c->methods, 1);
	mu_assert_streq(first->name, "small", "selector");
	mu_assert_streq(first->rtype, "@", "type");
	mu_assert_eq(first->vaddr, va(&img, CODE + 0x30), "implementation");
	mu_assert_streq(second->name, "before", "negative offset of the selector");
	mu_assert_eq(second->vaddr, va(&img, at + 20) - 0x2000, "negative offset");
	parsed_fini(&p);
	mu_end;
}

bool test_objc_sections_not_loaded(void) {
	Image img;
	Parsed p;
	init_image(&img, 64, false, "Foo");
	if (!parse_image(&p, &img)) {
		return false;
	}
	// an object whose sections were not requested before the classes
	RzBinObject *object = p.bf->o;
	RzBinObject fresh = *object;
	Sdb *sdb = sdb_new0();
	mu_assert_true(object->plugin->load_buffer(p.bf, &fresh, p.bf->buf, sdb), "load");
	p.bf->o = &fresh;
	RzPVector *classes = parse_classes_64(p.bf, NULL);
	mu_assert_notnull(classes, "classes");
	mu_assert_eq(rz_pvector_len(classes), rz_pvector_len(p.classes), "a category and a class");
	rz_pvector_free(classes);
	object->plugin->destroy(p.bf);
	p.bf->o = object;
	sdb_free(sdb);
	parsed_fini(&p);
	mu_end;
}

int all_tests() {
	mu_run_test(test_objc_class);
	mu_run_test(test_objc_swift_class_name);
	mu_run_test(test_objc_superclass);
	mu_run_test(test_objc_far_ivars);
	mu_run_test(test_objc_truncated_classlist);
	mu_run_test(test_objc_classlist_behind_patched_file);
	mu_run_test(test_objc_cycles);
	mu_run_test(test_objc_relative_methods);
	mu_run_test(test_objc_sections_not_loaded);
	return tests_passed != tests_run;
}

mu_main(all_tests)
