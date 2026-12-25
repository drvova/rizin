// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Tests the search for vtables and the recovery of classes from RTTI on crafted memory.
 */

#include <rz_analysis.h>
#include <rz_bin.h>
#include <rz_core.h>
#include "librz/arch/analysis_private.h"
#include "minunit.h"

#define TEXT_ADDR 0x1000
#define TEXT_SIZE 0x1000
#define DATA_ADDR 0x10000
#define DATA_SIZE 0x4000

/**
 * An analysis of 64 bit x86 code with the sections .text and .data.rel.ro, which are mapped and
 * writable. The memory after them is not mapped.
 */
typedef struct {
	RzAnalysis *analysis;
	RzCore *core; ///< Only the members which rz_arch uses are set.
	RzIO *io;
	RzBin *bin;
	RzBinFile file;
	RzBinObject object;
	RzCons *cons;
	bool big_endian;
} Fixture;

/** Demangles nothing but the prefixes, because the real demanglers are optional. */
static char *demangle_mock(RzBin *bin, const char *language, const char *mangled) {
	if (!strcmp(language, "cxx") && rz_str_startswith(mangled, "_Z")) {
		return rz_str_dup(mangled + 2);
	}
	if (!strcmp(language, "msvc") && rz_str_startswith(mangled, ".?AV")) {
		return rz_str_newf("class %.*s", (int)strlen(mangled) - 6, mangled + 4);
	}
	return NULL;
}

static RzBinSection *add_section(Fixture *f, const char *name, ut64 vaddr, ut64 vsize, ut32 perm) {
	RzBinSection *section = RZ_NEW0(RzBinSection);
	section->name = rz_str_dup(name);
	section->vaddr = vaddr;
	section->vsize = vsize;
	section->perm = perm;
	rz_pvector_push(f->object.sections, section);
	return section;
}

static void section_free(void *ptr) {
	RzBinSection *section = ptr;
	free(section->name);
	free(section);
}

static RzBinSymbol *add_symbol(Fixture *f, const char *name, const char *dname, ut64 vaddr) {
	RzBinSymbol *symbol = RZ_NEW0(RzBinSymbol);
	symbol->name = rz_str_dup(name);
	symbol->dname = rz_str_dup(dname);
	symbol->vaddr = vaddr;
	rz_pvector_push(f->object.symbols, symbol);
	return symbol;
}

static void symbol_free(void *ptr) {
	RzBinSymbol *symbol = ptr;
	free(symbol->name);
	free(symbol->dname);
	free(symbol);
}

static void map(Fixture *f, ut64 addr, ut64 size) {
	char *uri = rz_str_newf("malloc://%" PFMT64u, size);
	RzIOMap *map = NULL;
	rz_io_open_at(f->io, uri, RZ_PERM_RW, 0644, addr, &map);
	free(uri);
}

static void fixture_init(Fixture *f) {
	memset(f, 0, sizeof(*f));
	f->io = rz_io_new();
	f->io->va = true;
	f->io->ff = true;
	f->io->Oxff = 0xff;
	map(f, TEXT_ADDR, TEXT_SIZE);
	map(f, DATA_ADDR, DATA_SIZE);

	f->bin = rz_bin_new();
	f->bin->cur = &f->file;
	f->file.o = &f->object;
	f->object.sections = rz_pvector_new(section_free);
	f->object.symbols = rz_pvector_new(symbol_free);
	f->object.classes = rz_pvector_new(NULL);
	add_section(f, ".text", TEXT_ADDR, TEXT_SIZE, RZ_PERM_RX);
	add_section(f, ".data.rel.ro", DATA_ADDR, DATA_SIZE, RZ_PERM_RW);

	f->analysis = rz_analysis_new(NULL);
	rz_analysis_use(f->analysis, "x86");
	rz_analysis_set_bits(f->analysis, 64);
	rz_io_bind(f->io, &f->analysis->iob);
	rz_bin_bind(f->bin, &f->analysis->binb);
	f->analysis->binb.demangle = demangle_mock;
	f->core = RZ_NEW0(RzCore);
	f->core->analysis = f->analysis;
	f->core->flags = rz_flag_new();
	rz_flag_bind(f->core->flags, &f->analysis->flb);
	f->analysis->core = f->core;
	f->analysis->coreb.core = f->core;
	f->cons = rz_cons_new();
}

static void fixture_fini(Fixture *f) {
	rz_cons_free(f->cons);
	rz_analysis_free(f->analysis);
	rz_flag_free(f->core->flags);
	free(f->core);
	f->bin->cur = NULL;
	rz_bin_free(f->bin);
	rz_pvector_free(f->object.sections);
	rz_pvector_free(f->object.symbols);
	rz_pvector_free(f->object.classes);
	rz_io_free(f->io);
}

static void put(Fixture *f, ut64 addr, ut64 value, int bits) {
	ut8 buf[8];
	rz_write_ble(buf, value, f->big_endian, bits);
	rz_io_write_at(f->io, addr, buf, bits / 8);
}

static void put_str(Fixture *f, ut64 addr, const char *str) {
	rz_io_write_at(f->io, addr, (const ut8 *)str, strlen(str) + 1);
}

/** The output since the last call. */
static char *take_output(Fixture *f) {
	const char *buf = rz_cons_get_buffer(f->cons);
	char *output = rz_str_dup(buf ? buf : "");
	rz_cons_reset(f->cons);
	return output;
}

/** The names of the base classes, separated by commas. */
static char *base_names(Fixture *f, const char *class_name) {
	RzStrBuf *sb = rz_strbuf_new(NULL);
	RzVector *bases = rz_analysis_class_base_get_all(f->analysis, class_name);
	RzAnalysisBaseClass *base;
	rz_vector_foreach (bases, base) {
		rz_strbuf_appendf(sb, "%s%s", rz_strbuf_length(sb) ? "," : "", base->class_name);
	}
	rz_vector_free(bases);
	return rz_strbuf_drain(sb);
}

static RzAnalysisFunction *add_function(Fixture *f, const char *name, ut64 addr, ut64 size) {
	RzAnalysisFunction *fcn = rz_analysis_create_function(f->analysis, name, addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *block = rz_analysis_create_block(f->analysis, addr, size);
	rz_analysis_function_add_block(fcn, block);
	rz_analysis_block_unref(block);
	return fcn;
}

/* ---- vtables ---- */

/** Writes a vtable for the Itanium ABI with two methods and returns its address. */
static ut64 put_itanium_vtable(Fixture *f, ut64 addr, ut64 rtti) {
	put(f, addr, 0, 64);
	put(f, addr + 8, rtti, 64);
	put(f, addr + 16, TEXT_ADDR + 0x10, 64);
	put(f, addr + 24, TEXT_ADDR + 0x20, 64);
	return addr + 16;
}

static bool test_rtti_vtable_search(void) {
	Fixture f;
	fixture_init(&f);
	ut64 first = put_itanium_vtable(&f, DATA_ADDR + 0x100, 0);
	ut64 second = put_itanium_vtable(&f, DATA_ADDR + 0x200, DATA_ADDR);
	put_itanium_vtable(&f, DATA_ADDR + 0x300, 0x8000); // RTTI is not in a data section
	add_function(&f, "first", TEXT_ADDR + 0x10, 4);

	RVTableContext context;
	mu_assert_true(rz_analysis_vtable_begin(f.analysis, &context), "begin");
	mu_assert_eq(context.word_size, 8, "word size");
	RzList *vtables = rz_analysis_vtable_search(&context);
	mu_assert_notnull(vtables, "vtables");
	mu_assert_eq(rz_list_length(vtables), 2, "number of vtables");
	RVTableInfo *vtable = rz_list_get_n(vtables, 0);
	mu_assert_eq(vtable->saddr, first, "first vtable");
	mu_assert_eq(rz_analysis_vtable_info_get_size(&context, vtable), 16, "size");
	vtable = rz_list_get_n(vtables, 1);
	mu_assert_eq(vtable->saddr, second, "second vtable");
	RVTableMethodInfo *method = rz_vector_index_ptr(&vtable->methods, 1);
	mu_assert_eq(method->addr, TEXT_ADDR + 0x20, "method address");
	mu_assert_eq(method->vtable_offset, 8, "method offset");
	rz_list_free(vtables);

	rz_analysis_list_vtables(f.analysis, RZ_OUTPUT_MODE_JSON, f.cons);
	mu_assert_streq_free(take_output(&f),
		"[{\"offset\":65808,\"methods\":[{\"offset\":4112,\"name\":\"first\"},{\"offset\":4128,\"name\":\"No Name found\"}]},"
		"{\"offset\":66064,\"methods\":[{\"offset\":4112,\"name\":\"first\"},{\"offset\":4128,\"name\":\"No Name found\"}]}]\n",
		"json");
	rz_analysis_xrefs_set(f.analysis, TEXT_ADDR, first + 8, RZ_ANALYSIS_XREF_TYPE_DATA);
	vtable = rz_analysis_vtable_parse_at(&context, first);
	mu_assert_eq(rz_vector_len(&vtable->methods), 1, "a reference ends the vtable");
	rz_analysis_vtable_info_free(vtable);
	fixture_fini(&f);
	mu_end;
}

static bool test_rtti_vtable_search_sections(void) {
	Fixture f;
	fixture_init(&f);
	ut64 addr = put_itanium_vtable(&f, DATA_ADDR + 0x100, DATA_ADDR + 0x800);
	put(&f, DATA_ADDR + 0x800, DATA_ADDR, 64);
	put(&f, DATA_ADDR + 0x808, DATA_ADDR + 0x1000, 64);
	put(&f, DATA_ADDR + 0x810, DATA_ADDR + 0x3000, 64); // in the section without a name, so this is no base
	put_str(&f, DATA_ADDR + 0x1000, "3Foo");
	RzBinSection *section = rz_pvector_pop(f.object.sections);
	add_section(&f, ".rodata", DATA_ADDR, 4, RZ_PERM_R);
	add_section(&f, NULL, DATA_ADDR + 0x3000, 0x10, RZ_PERM_R);
	rz_pvector_push(f.object.sections, section);

	RVTableContext context;
	rz_analysis_vtable_begin(f.analysis, &context);
	RzList *vtables = rz_analysis_vtable_search(&context);
	mu_assert_notnull(vtables, "a section smaller than a pointer does not end the search");
	mu_assert_eq(((RVTableInfo *)rz_list_get_n(vtables, 0))->saddr, addr, "vtable");
	rz_list_free(vtables);
	rz_analysis_rtti_print_at_vtable(f.analysis, addr, RZ_OUTPUT_MODE_JSON, f.cons);
	mu_assert_streq_free(take_output(&f),
		"[{\"type\":\"__class_type_info\",\"found_at\":67584,\"class_vtable\":65808,\"ref_to_type_class\":65536,"
		"\"ref_to_type_name\":69632,\"name\":\"3Foo\",\"name_unique\":true}]\n",
		"type_info");
	fixture_fini(&f);
	mu_end;
}

static bool test_rtti_unsupported_word_size(void) {
	Fixture f;
	fixture_init(&f);
	put_itanium_vtable(&f, DATA_ADDR + 0x100, 0);
	mu_assert_true(rz_analysis_set_bits(f.analysis, 27), "set bits");
	RVTableContext context;
	mu_assert_false(rz_analysis_vtable_begin(f.analysis, &context), "begin");

	rz_analysis_list_vtables(f.analysis, RZ_OUTPUT_MODE_STANDARD, f.cons);
	mu_assert_streq_free(take_output(&f), "", "list");
	rz_analysis_list_vtables(f.analysis, RZ_OUTPUT_MODE_JSON, f.cons);
	mu_assert_streq_free(take_output(&f), "[]\n", "list as json");
	for (int abi = RZ_ANALYSIS_CPP_ABI_ITANIUM; abi <= RZ_ANALYSIS_CPP_ABI_MSVC; abi++) {
		f.analysis->cpp_abi = abi;
		rz_analysis_rtti_print_at_vtable(f.analysis, DATA_ADDR + 0x110, RZ_OUTPUT_MODE_JSON, f.cons);
		mu_assert_streq_free(take_output(&f), "[]\n", "print");
		rz_analysis_rtti_print_all(f.analysis, RZ_OUTPUT_MODE_JSON, f.cons);
		mu_assert_streq_free(take_output(&f), "[]\n", "print all");
		rz_analysis_rtti_recover_all(f.analysis);
	}
	f.analysis->cpp_abi = RZ_ANALYSIS_CPP_ABI_ITANIUM;
	mu_assert_streq_free(rz_analysis_rtti_demangle_class_name(f.analysis, "3Foo"), "3Foo", "demangle");
	fixture_fini(&f);
	mu_end;
}

static bool test_rtti_without_plugin(void) {
	Fixture f;
	fixture_init(&f);
	RzAnalysisPlugin *plugin = f.analysis->cur;
	f.analysis->cur = NULL;
	RVTableContext context;
	mu_assert_true(rz_analysis_vtable_begin(f.analysis, &context), "begin");
	mu_assert_eq(context.word_size, 8, "word size");
	f.analysis->cur = plugin;
	fixture_fini(&f);
	mu_end;
}

/** Leaves a pattern in the stack which the next function uses. */
static bool fill_stack(RVTableContext *context, ut64 addr, ut64 *value) {
	volatile ut8 bytes[2048];
	for (size_t i = 0; i < sizeof(bytes); i++) {
		bytes[i] = 0x5a;
	}
	return true;
}

/** Reads a pointer with buffers in the stack which fill_stack() has written to. */
static bool read_in_stack(RVTableContext *context, ut64 addr, ut64 *value) {
	volatile ut8 bytes[256];
	bytes[0] = 0;
	bool ret = context->read_addr(context->analysis, addr, value);
	return ret && !bytes[0];
}

static bool test_rtti_partial_read(void) {
	Fixture f;
	fixture_init(&f);
	f.io->ff = false;
	put(&f, DATA_ADDR + DATA_SIZE - 4, 0x11223344, 32);
	RVTableContext context;
	rz_analysis_vtable_begin(f.analysis, &context);
	ut64 value = 0;
	bool (*volatile steps[])(RVTableContext *, ut64, ut64 *) = { fill_stack, read_in_stack }; // not inlined
	for (size_t i = 0; i < RZ_ARRAY_SIZE(steps); i++) {
		mu_assert_true(steps[i](&context, DATA_ADDR + DATA_SIZE - 4, &value), "read");
	}
	mu_assert_eq(value, 0x11223344, "unmapped bytes are 0");
	fixture_fini(&f);
	mu_end;
}

/* ---- Itanium ABI ---- */

static void check_itanium_vmi(Fixture *f) {
	// A type_info with two base classes, whose flags are words of 32 bits
	ut64 bases[] = { DATA_ADDR + 0x800, DATA_ADDR + 0x840 };
	put_str(f, DATA_ADDR + 0x1000, "4Base");
	put_str(f, DATA_ADDR + 0x1010, "5Other");
	put_str(f, DATA_ADDR + 0x1020, "7Derived");
	for (size_t i = 0; i < 2; i++) {
		put(f, bases[i], DATA_ADDR, 64);
		put(f, bases[i] + 8, DATA_ADDR + 0x1000 + i * 0x10, 64);
		put_itanium_vtable(f, DATA_ADDR + 0x100 + i * 0x40, bases[i]);
	}
	ut64 info = DATA_ADDR + 0x880;
	put(f, info, DATA_ADDR, 64);
	put(f, info + 8, DATA_ADDR + 0x1020, 64);
	put(f, info + 16, 3, 32);
	put(f, info + 20, 2, 32);
	for (size_t i = 0; i < 2; i++) {
		put(f, info + 24 + i * 16, bases[i], 64);
		put(f, info + 32 + i * 16, 2 + i * 0x800, 64);
	}
	put_itanium_vtable(f, DATA_ADDR + 0x180, info);
}

static bool test_rtti_itanium_vmi(bool big_endian, bool with_flag) {
	Fixture f;
	fixture_init(&f);
	f.big_endian = big_endian;
	f.analysis->big_endian = big_endian;
	check_itanium_vmi(&f);
	if (with_flag) {
		rz_flag_set(f.core->flags, "reloc.__vmi_class_type_info", DATA_ADDR + 0x880, 8);
	}
	rz_analysis_rtti_print_at_vtable(f.analysis, DATA_ADDR + 0x190, RZ_OUTPUT_MODE_JSON, f.cons);
	mu_assert_streq_free(take_output(&f),
		"[{\"type\":\"__vmi_class_type_info\",\"found_at\":67712,\"class_vtable\":65936,\"ref_to_type_class\":65536,"
		"\"ref_to_type_name\":69664,\"name\":\"7Derived\",\"name_unique\":true,\"flags\":3,\"base_classes\":["
		"{\"type_desc_addr\":67584,\"flags\":2},{\"type_desc_addr\":67648,\"flags\":2050}]}]\n",
		"json");
	rz_analysis_rtti_recover_all(f.analysis);
	mu_assert_streq_free(base_names(&f, "7Derived"), "4Base,5Other", "bases");
	mu_assert_streq_free(base_names(&f, "4Base"), "", "bases of a base");
	RzVector *vtables = rz_analysis_class_vtable_get_all(f.analysis, "7Derived");
	mu_assert_eq(rz_vector_len(vtables), 1, "number of vtables");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vtables, 0))->size, 16, "vtable size");
	rz_vector_free(vtables);
	fixture_fini(&f);
	mu_end;
}

static bool test_rtti_itanium_si(void) {
	Fixture f;
	fixture_init(&f);
	put_str(&f, DATA_ADDR + 0x1000, "4Base");
	put_str(&f, DATA_ADDR + 0x1020, "7Derived");
	put(&f, DATA_ADDR + 0x800, DATA_ADDR, 64);
	put(&f, DATA_ADDR + 0x808, DATA_ADDR + 0x1000, 64);
	put(&f, DATA_ADDR + 0x840, DATA_ADDR, 64);
	put(&f, DATA_ADDR + 0x848, (DATA_ADDR + 0x1020) | (1ULL << 63), 64);
	put(&f, DATA_ADDR + 0x850, DATA_ADDR + 0x800, 64);
	put_itanium_vtable(&f, DATA_ADDR + 0x100, DATA_ADDR + 0x800);
	put_itanium_vtable(&f, DATA_ADDR + 0x140, DATA_ADDR + 0x840);
	RzAnalysisFunction *fcn = add_function(&f, "7Derived", TEXT_ADDR + 0x10, 4);
	mu_assert_notnull(fcn, "function");

	rz_analysis_rtti_print_all(f.analysis, RZ_OUTPUT_MODE_STANDARD, f.cons);
	mu_assert_streq_free(take_output(&f),
		"Type Info at 0x00010800:\n"
		"  Type Info type: __class_type_info\n"
		"  Belongs to class vtable: 0x00010110\n"
		"  Reference to RTTI's type class: 0x00010000\n"
		"  Reference to type's name: 0x00011000\n"
		"  Type Name: 4Base\n"
		"  Name unique: true\n"
		"\n"
		"Type Info at 0x00010840:\n"
		"  Type Info type: __si_class_type_info\n"
		"  Belongs to class vtable: 0x00010150\n"
		"  Reference to RTTI's type class: 0x00010000\n"
		"  Reference to type's name: 0x00011020\n"
		"  Type Name: 7Derived\n"
		"  Name unique: false\n"
		"  Reference to parent's type info: 0x00010800\n"
		"\n",
		"text");
	rz_analysis_rtti_recover_all(f.analysis);
	mu_assert_streq_free(base_names(&f, "7Derived"), "4Base", "bases");
	RzAnalysisMethod method;
	mu_assert_eq(rz_analysis_class_method_get_by_addr(f.analysis, "7Derived", TEXT_ADDR + 0x10, &method), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "method");
	mu_assert_eq(method.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "a method with the name of the class");
	rz_analysis_class_method_fini(&method);
	mu_assert_eq(rz_analysis_class_method_get_by_addr(f.analysis, "7Derived", TEXT_ADDR + 0x20, &method), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "method");
	mu_assert_eq(method.method_type, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL, "method type");
	mu_assert_streq(method.real_name, "virtual_8", "method name");
	rz_analysis_class_method_fini(&method);
	fixture_fini(&f);
	mu_end;
}

/* ---- MSVC ABI ---- */

#define MSVC_CLASS_SIZE 0x100

/**
 * Writes a class for the MSVC ABI with 64 bits at \p addr: a vtable with one method, the RTTI and
 * the code reference which makes the vtable valid.
 * \param base Address of the class which it inherits from or 0
 */
static void put_msvc_class(Fixture *f, ut64 addr, const char *name, ut64 base) {
	ut64 locator = addr + 0x20, type = addr + 0x40, hierarchy = addr + 0x90, array = addr + 0xa0;
	put(f, addr, locator, 64);
	put(f, addr + 8, TEXT_ADDR + 0x10, 64);
	put(f, locator, 1, 32);
	put(f, locator + 12, type - DATA_ADDR, 32);
	put(f, locator + 16, hierarchy - DATA_ADDR, 32);
	put(f, locator + 20, locator - DATA_ADDR, 32);
	put(f, type, DATA_ADDR, 64);
	put_str(f, type + 16, name);
	put(f, hierarchy + 8, base ? 2 : 1, 32);
	put(f, hierarchy + 12, array - DATA_ADDR, 32);
	put(f, array, array + 0x10 - DATA_ADDR, 32);
	put(f, array + 4, array + 0x30 - DATA_ADDR, 32);
	put(f, array + 0x10, type - DATA_ADDR, 32);
	put(f, array + 0x30, base + 0x40 - DATA_ADDR, 32);
	put(f, array + 0x38, 0x18, 32);
}

static bool test_rtti_msvc(void) {
	Fixture f;
	fixture_init(&f);
	f.analysis->cpp_abi = RZ_ANALYSIS_CPP_ABI_MSVC;
	ut64 derived = DATA_ADDR + 0x100, base = DATA_ADDR + 0x200;
	put_msvc_class(&f, derived, ".?AVDerived@@", base);
	put_msvc_class(&f, base, ".?AVBase@@", 0);
	rz_analysis_rtti_print_at_vtable(f.analysis, derived + 8, RZ_OUTPUT_MODE_JSON, f.cons);
	mu_assert_streq_free(take_output(&f),
		"[{\"complete_object_locator\":{\"signature\":1,\"vftable_offset\":0,\"cd_offset\":0,\"type_desc_addr\":320,"
		"\"class_desc_addr\":400,\"object_base\":288},\"type_desc\":{\"vtable_addr\":65536,\"spare\":0,\"name\":\".?AVDerived@@\"},"
		"\"class_hierarchy_desc\":{\"signature\":0,\"attributes\":0,\"num_base_classes\":2,\"base_class_array_addr\":416},"
		"\"base_classes\":[{\"desc\":{\"type_desc_addr\":320,\"num_contained_bases\":0,\"where\":{\"mdisp\":0,\"pdisp\":0,\"vdisp\":0},"
		"\"attributes\":0},\"type_desc\":{\"vtable_addr\":65536,\"spare\":0,\"name\":\".?AVDerived@@\"}},"
		"{\"desc\":{\"type_desc_addr\":576,\"num_contained_bases\":0,\"where\":{\"mdisp\":24,\"pdisp\":0,\"vdisp\":0},\"attributes\":0},"
		"\"type_desc\":{\"vtable_addr\":65536,\"spare\":0,\"name\":\".?AVBase@@\"}}]}]\n",
		"json");

	RVTableContext context;
	rz_analysis_vtable_begin(f.analysis, &context);
	RzList *vtables = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
	rz_list_append(vtables, rz_analysis_vtable_parse_at(&context, derived + 8));
	rz_list_append(vtables, rz_analysis_vtable_parse_at(&context, base + 8));
	rz_analysis_class_create(f.analysis, "Base");
	rz_analysis_rtti_msvc_recover_all(&context, vtables);
	rz_list_free(vtables);
	mu_assert_streq_free(base_names(&f, "Derived"), "Base_1", "a class name which is taken gets a number");
	RzAnalysisBaseClass info;
	mu_assert_eq(rz_analysis_class_base_get(f.analysis, "Derived", "0", &info), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "base");
	mu_assert_eq(info.offset, 0x18, "offset of the base");
	rz_analysis_class_base_fini(&info);
	mu_assert_true(rz_analysis_class_method_exists_by_addr(f.analysis, "Base.1", TEXT_ADDR + 0x10), "method of the base");
	fixture_fini(&f);
	mu_end;
}

/** A name without an end must not be read forever. */
static bool test_rtti_msvc_unterminated_name(void) {
	Fixture f;
	fixture_init(&f);
	RVTableContext context;
	rz_analysis_vtable_begin(f.analysis, &context);
	ut64 addr = DATA_ADDR + DATA_SIZE - 0x10 - 0x80;
	for (ut64 i = 0; i < 0x80; i++) {
		put(&f, addr + 0x10 + i, 'A', 8);
	}
	for (int ff = 0; ff < 2; ff++) {
		f.io->ff = ff;
		f.io->Oxff = 'A';
		rz_analysis_rtti_msvc_print_type_descriptor(&context, addr, 'j', f.cons);
		mu_assert_streq_free(take_output(&f), "", "no type descriptor");
	}
	put(&f, DATA_ADDR + DATA_SIZE - 1, 0, 8);
	rz_analysis_rtti_msvc_print_type_descriptor(&context, addr, 'j', f.cons);
	char *output = take_output(&f);
	mu_assert_eq(rz_str_char_count(output, 'A'), 0x7f, "a name of several blocks");
	free(output);
	fixture_fini(&f);
	mu_end;
}

/** Every class is the base of the previous one. */
static bool test_rtti_msvc_deep_inheritance(void) {
	const size_t count = 50000;
	const ut64 start = 0x1000000;
	Fixture f;
	fixture_init(&f);
	map(&f, start, count * MSVC_CLASS_SIZE);
	ut8 *image = calloc(count, MSVC_CLASS_SIZE);
	mu_assert_notnull(image, "image");
	RVTableContext context;
	rz_analysis_vtable_begin(f.analysis, &context);
	RzList *vtables = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
	for (size_t i = 0; i < count; i++) {
		// The same layout as in put_msvc_class(), but written at once
		ut8 *class = image + i * MSVC_CLASS_SIZE;
		ut32 offset = i * MSVC_CLASS_SIZE;
		bool has_base = i + 1 < count;
		rz_write_le64(class, start + offset + 0x20);
		rz_write_le32(class + 0x2c, offset + 0x40);
		rz_write_le32(class + 0x30, offset + 0x90);
		rz_write_le32(class + 0x34, offset + 0x20);
		snprintf((char *)class + 0x50, 0x20, ".?AVC%zu@@", i);
		rz_write_le32(class + 0x98, has_base ? 1 : 0);
		rz_write_le32(class + 0x9c, offset + 0xa0);
		rz_write_le32(class + 0xa0, offset + 0xb0);
		rz_write_le32(class + 0xb0, offset + MSVC_CLASS_SIZE + 0x40);
		RVTableInfo *vtable = RZ_NEW0(RVTableInfo);
		vtable->saddr = start + offset + 8;
		rz_vector_init(&vtable->methods, sizeof(RVTableMethodInfo), NULL, NULL);
		rz_list_append(vtables, vtable);
	}
	rz_io_write_at(f.io, start, image, count * MSVC_CLASS_SIZE);
	free(image);
	rz_analysis_rtti_msvc_recover_all(&context, vtables);
	rz_list_free(vtables);
	mu_assert_streq_free(base_names(&f, "C0"), "C1", "first class");
	mu_assert_streq_free(base_names(&f, "C49998"), "C49999", "last derived class");
	fixture_fini(&f);
	mu_end;
}

/* ---- Classes without RTTI ---- */

static bool test_rtti_no_rtti(void) {
	Fixture f;
	fixture_init(&f);
	ut64 addr = put_itanium_vtable(&f, DATA_ADDR + 0x100, 0);
	rz_analysis_class_create(f.analysis, "Foo");
	RzAnalysisMethod method = { .name = "ctor", .real_name = "Foo", .addr = TEXT_ADDR + 0x100, .vtable_offset = -1 };
	rz_analysis_class_method_set(f.analysis, "Foo", &method);
	add_function(&f, "constructor", TEXT_ADDR + 0x100, 0x40);
	// A function between them, which calls itself very often
	add_function(&f, "helper", TEXT_ADDR + 0x200, 0x400);
	rz_analysis_xrefs_set(f.analysis, TEXT_ADDR + 0x204, addr, RZ_ANALYSIS_XREF_TYPE_DATA);
	for (ut64 i = 0; i < 0x3f0; i++) {
		rz_analysis_xrefs_set(f.analysis, TEXT_ADDR + 0x208 + i, TEXT_ADDR + 0x200, RZ_ANALYSIS_XREF_TYPE_CALL);
	}
	add_function(&f, "wrapper", TEXT_ADDR + 0x700, 0x10);
	add_function(&f, "outer_wrapper", TEXT_ADDR + 0x720, 0x10);
	rz_analysis_xrefs_set(f.analysis, TEXT_ADDR + 0x704, TEXT_ADDR + 0x200, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(f.analysis, TEXT_ADDR + 0x724, TEXT_ADDR + 0x700, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(f.analysis, TEXT_ADDR + 0x104, TEXT_ADDR + 0x720, RZ_ANALYSIS_XREF_TYPE_CALL);

	// The members of the core are not needed
	f.analysis->core = NULL;
	RVTableContext context;
	rz_analysis_vtable_begin(f.analysis, &context);
	RzList *vtables = rz_analysis_vtable_search(&context);
	rz_analysis_no_rtti_analysis(&context, vtables);
	rz_list_free(vtables);
	RzVector *class_vtables = rz_analysis_class_vtable_get_all(f.analysis, "Foo");
	mu_assert_eq(rz_vector_len(class_vtables), 1, "number of vtables");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(class_vtables, 0))->addr, addr, "vtable address");
	rz_vector_free(class_vtables);
	mu_assert_true(rz_analysis_class_method_exists(f.analysis, "Foo", "virtual_8"), "virtual method");
	fixture_fini(&f);
	mu_end;
}

/** A function of a project can have no name. */
static bool test_rtti_function_without_name(void) {
	for (int abi = RZ_ANALYSIS_CPP_ABI_ITANIUM; abi <= RZ_ANALYSIS_CPP_ABI_MSVC; abi++) {
		Fixture f;
		fixture_init(&f);
		f.analysis->cpp_abi = abi;
		RzAnalysisFunction *fcn = add_function(&f, "function", TEXT_ADDR + 0x10, 4);
		char *name = fcn->name;
		fcn->name = NULL;
		put_str(&f, DATA_ADDR + 0x1000, "3Foo");
		put(&f, DATA_ADDR + 0x808, DATA_ADDR + 0x1000, 64);
		ut64 itanium = put_itanium_vtable(&f, DATA_ADDR + 0x100, DATA_ADDR + 0x800);
		put_msvc_class(&f, DATA_ADDR + 0x200, ".?AVBar@@", 0);
		ut64 msvc = DATA_ADDR + 0x208;
		RVTableContext context;
		rz_analysis_vtable_begin(f.analysis, &context);
		RzList *vtables = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
		rz_list_append(vtables, rz_analysis_vtable_parse_at(&context, abi == RZ_ANALYSIS_CPP_ABI_MSVC ? msvc : itanium));
		const char *class_name = "3Foo";
		if (abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
			class_name = "Bar";
			rz_analysis_rtti_msvc_recover_all(&context, vtables);
		} else {
			rz_analysis_rtti_itanium_recover_all(&context, vtables);
		}
		mu_assert_true(rz_analysis_class_method_exists(f.analysis, class_name, "virtual_0"), "method");

		rz_analysis_xrefs_set(f.analysis, TEXT_ADDR + 0x10, itanium, RZ_ANALYSIS_XREF_TYPE_DATA);
		rz_analysis_xrefs_set(f.analysis, TEXT_ADDR + 0x10, msvc, RZ_ANALYSIS_XREF_TYPE_DATA);
		rz_analysis_no_rtti_analysis(&context, vtables);
		rz_list_free(vtables);
		fcn->name = name;
		fixture_fini(&f);
	}
	mu_end;
}

/* ---- Objective-C and Swift ---- */

static bool test_rtti_objc(void) {
	Fixture f;
	fixture_init(&f);
	add_symbol(&f, NULL, NULL, DATA_ADDR);
	add_symbol(&f, "_OBJC_METACLASS_$_Child", NULL, DATA_ADDR + 0x100);
	add_symbol(&f, "_OBJC_METACLASS_$_Parent", NULL, DATA_ADDR + 0x200);
	put(&f, DATA_ADDR + 0x108, DATA_ADDR + 0x200, 64);
	rz_analysis_class_create(f.analysis, "Child");
	rz_analysis_class_create(f.analysis, "Parent");
	f.object.lang = RZ_BIN_LANGUAGE_OBJC | RZ_BIN_LANGUAGE_BLOCKS;
	rz_analysis_rtti_recover_all(f.analysis);
	mu_assert_streq_free(base_names(&f, "Child"), "Parent", "bases");
	mu_assert_streq_free(base_names(&f, "Parent"), "", "bases");
	// A superclass whose name is not known
	put(&f, DATA_ADDR + 0x208, DATA_ADDR, 64);
	rz_analysis_rtti_objc(f.analysis);
	mu_assert_streq_free(base_names(&f, "Parent"), "", "bases");
	f.bin->cur = NULL;
	rz_analysis_rtti_objc(f.analysis);
	fixture_fini(&f);
	mu_end;
}

static bool test_rtti_swift(void) {
	Fixture f;
	fixture_init(&f);
	RzBinClassField fields[] = {
		{ .name = "field", .vaddr = DATA_ADDR },
		{ .name = "type metadata for Child", .vaddr = DATA_ADDR + 0x100 },
		{ .name = "type metadata for Parent", .vaddr = DATA_ADDR + 0x200 },
	};
	RzBinClass child = { .name = "Child", .fields = rz_list_new() };
	RzBinClass parent = { .name = "Parent", .fields = rz_list_new() };
	rz_list_append(child.fields, NULL);
	rz_list_append(child.fields, &fields[0]);
	rz_list_append(child.fields, &fields[1]);
	rz_list_append(parent.fields, &fields[2]);
	rz_pvector_push(f.object.classes, &child);
	rz_pvector_push(f.object.classes, NULL);
	rz_pvector_push(f.object.classes, &parent);
	put(&f, DATA_ADDR + 0x108, DATA_ADDR + 0x200, 64);
	rz_analysis_class_create(f.analysis, "Child");
	rz_analysis_class_create(f.analysis, "Parent");
	RzAnalysisMethod methods[] = {
		{ .name = "a_init", .real_name = "a", .addr = TEXT_ADDR },
		{ .name = "a_allocating_init", .real_name = "b", .addr = TEXT_ADDR + 1 },
		{ .name = "a_deinit", .real_name = "c", .addr = TEXT_ADDR + 2 },
		{ .name = "a_deallocating_deinit", .real_name = "d", .addr = TEXT_ADDR + 3 },
	};
	const RzAnalysisMethodType types[] = {
		RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR,
		RZ_ANALYSIS_CLASS_METHOD_DEFAULT,
		RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR,
		RZ_ANALYSIS_CLASS_METHOD_DEFAULT,
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(methods); i++) {
		rz_analysis_class_method_set(f.analysis, "Child", &methods[i]);
	}
	f.object.lang = RZ_BIN_LANGUAGE_SWIFT | RZ_BIN_LANGUAGE_BLOCKS;
	rz_analysis_rtti_recover_all(f.analysis);
	mu_assert_streq_free(base_names(&f, "Child"), "Parent", "bases");
	mu_assert_streq_free(base_names(&f, "Parent"), "", "bases");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(methods); i++) {
		RzAnalysisMethod method;
		mu_assert_eq(rz_analysis_class_method_get(f.analysis, "Child", methods[i].name, &method), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "method");
		mu_assert_eq(method.method_type, types[i], methods[i].name);
		rz_analysis_class_method_fini(&method);
	}
	rz_list_free(child.fields);
	rz_list_free(parent.fields);
	fixture_fini(&f);
	mu_end;
}

/* ---- D ---- */

/** Writes a ClassInfo with a vtable of three slots and an object initializer. */
static void put_dlang_class(Fixture *f, ut64 addr, const char *name, ut64 name_length, ut64 base) {
	ut64 vtable = addr + 0x100, init = addr + 0x140, name_addr = addr + 0x180;
	put(f, addr, DATA_ADDR, 64);
	ut64 *fields = (ut64[]){ 0x10, init, name_length, name_addr, 3, vtable, 0, 0, base, TEXT_ADDR + 0x80 };
	for (size_t i = 0; i < 10; i++) {
		put(f, addr + 16 + i * 8, fields[i], 64);
	}
	put(f, vtable, addr, 64);
	put(f, vtable + 8, TEXT_ADDR + 0x10, 64);
	put(f, init, vtable, 64);
	put_str(f, name_addr, name);
}

static bool test_rtti_dlang(void) {
	Fixture f;
	fixture_init(&f);
	f.object.lang = RZ_BIN_LANGUAGE_DLANG;
	ut64 base = DATA_ADDR + 0x400, derived = DATA_ADDR + 0x800, module = DATA_ADDR + 0xc00;
	put_dlang_class(&f, base, "mod.Base", 8, 0);
	put_dlang_class(&f, derived, "mod.Derived", 11, base);
	// ModuleInfo with a constructor, no imports and one class
	put(&f, module, 0x800 | 0x400 | 0x8, 32);
	put(&f, module + 24, 1, 64);
	put(&f, module + 32, derived, 64);
	put(&f, DATA_ADDR + 0x3008, module, 64);
	add_section(&f, "minfo", DATA_ADDR + 0x3000, 0x14, RZ_PERM_R);
	add_symbol(&f, "add", "add(int, int)", TEXT_ADDR + 0x10);

	rz_analysis_rtti_recover_all(f.analysis);
	mu_assert_true(rz_analysis_class_exists(f.analysis, "mod.Derived"), "class of the module");
	mu_assert_streq_free(base_names(&f, "mod.Derived"), "mod_Base", "bases");
	RzAnalysisMethod method;
	mu_assert_eq(rz_analysis_class_method_get_by_addr(f.analysis, "mod.Base", TEXT_ADDR + 0x10, &method), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "method");
	mu_assert_streq(method.real_name, "add(int, int)", "method name");
	mu_assert_eq(method.vtable_offset, 8, "method offset");
	rz_analysis_class_method_fini(&method);
	mu_assert_eq(rz_analysis_class_method_get_by_addr(f.analysis, "mod.Base", TEXT_ADDR + 0x80, &method), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "destructor");
	mu_assert_eq(method.method_type, RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR, "type of the destructor");
	rz_analysis_class_method_fini(&method);
	fixture_fini(&f);
	mu_end;
}

/** The size of a section comes from the file and can be larger than what is mapped. */
static bool test_rtti_dlang_invalid_section_size(void) {
	Fixture f;
	fixture_init(&f);
	RzBinSection *data = rz_pvector_at(f.object.sections, 1);
	data->vsize = 1ULL << 40;
	RzBinSection *modules = add_section(&f, "minfo", UT64_MAX - 0xf, 0x10, RZ_PERM_R);
	rz_analysis_rtti_dlang(f.analysis); // ends at the end of the address space
	modules->vaddr = DATA_ADDR + 0x3000;
	modules->vsize = 1ULL << 48;
	rz_analysis_rtti_dlang(f.analysis);
	// A name of 4 GiB, which would need as much memory
	put_dlang_class(&f, DATA_ADDR + 0x400, "Large", 1ULL << 32, 0);
	add_symbol(&f, "Large7__ClassZ", NULL, DATA_ADDR + 0x400);
	rz_analysis_rtti_dlang(f.analysis);
	mu_assert_false(rz_analysis_class_exists(f.analysis, "Large"), "no class");
	fixture_fini(&f);
	mu_end;
}

/* ---- Rust ---- */

static bool test_rtti_rust(void) {
	Fixture f;
	fixture_init(&f);
	f.object.lang = RZ_BIN_LANGUAGE_RUST;
	add_section(&f, NULL, DATA_ADDR + 0x3000, 0x100, RZ_PERM_R);
	ut64 vtable = DATA_ADDR + 0x100;
	ut64 *slots = (ut64[]){ TEXT_ADDR, 0x10, 8, TEXT_ADDR + 0x10, 0, TEXT_ADDR + 0x20, 3 };
	for (size_t i = 0; i < 7; i++) {
		put(&f, vtable + i * 8, slots[i], 64);
	}
	add_symbol(&f, "a", "<app::Dog<u8> as app::Pet>::say::h0123456789abcdef", TEXT_ADDR + 0x10);
	add_symbol(&f, "b", "<app::Dog<u8> as app::Pet>::name", TEXT_ADDR + 0x20);
	rz_analysis_rtti_recover_all(f.analysis);
	const char *name = "impl app::Dog<u8> as app::Pet";
	mu_assert_true(rz_analysis_class_exists(f.analysis, name), "class");
	RzVector *vtables = rz_analysis_class_vtable_get_all(f.analysis, name);
	mu_assert_eq(rz_vector_len(vtables), 1, "number of vtables");
	RzAnalysisVTable *info = rz_vector_index_ptr(vtables, 0);
	mu_assert_eq(info->addr, vtable, "vtable");
	mu_assert_eq(info->size, 0x30, "size of the vtable");
	rz_vector_free(vtables);
	RzAnalysisMethod method;
	mu_assert_eq(rz_analysis_class_method_get(f.analysis, name, "say", &method), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "method without its hash");
	mu_assert_eq(method.vtable_offset, 0x18, "method offset");
	rz_analysis_class_method_fini(&method);

	RzBinSection *data = rz_pvector_at(f.object.sections, 1);
	data->vsize = 1ULL << 48; // more than what is mapped
	rz_analysis_rtti_rust(f.analysis);
	fixture_fini(&f);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rtti_vtable_search);
	mu_run_test(test_rtti_vtable_search_sections);
	mu_run_test(test_rtti_unsupported_word_size);
	mu_run_test(test_rtti_without_plugin);
	mu_run_test(test_rtti_partial_read);
	mu_run_test_named(test_rtti_itanium_vmi, "test_rtti_itanium_vmi", false, false);
	mu_run_test_named(test_rtti_itanium_vmi, "test_rtti_itanium_vmi with a flag", false, true);
	mu_run_test_named(test_rtti_itanium_vmi, "test_rtti_itanium_vmi in big endian", true, false);
	mu_run_test_named(test_rtti_itanium_vmi, "test_rtti_itanium_vmi in big endian with a flag", true, true);
	mu_run_test(test_rtti_itanium_si);
	mu_run_test(test_rtti_msvc);
	mu_run_test(test_rtti_msvc_unterminated_name);
	mu_run_test(test_rtti_msvc_deep_inheritance);
	mu_run_test(test_rtti_no_rtti);
	mu_run_test(test_rtti_function_without_name);
	mu_run_test(test_rtti_objc);
	mu_run_test(test_rtti_swift);
	mu_run_test(test_rtti_dlang);
	mu_run_test(test_rtti_dlang_invalid_section_size);
	mu_run_test(test_rtti_rust);
	return tests_run != tests_passed;
}

mu_main(all_tests)
