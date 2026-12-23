// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_demangler.h>
#include <rz_util.h>
#include "minunit.h"

#define JAVA_SYMBOL   "Fake([BCDFIJSZ)Ltest/class/name;"
#define PASCAL_SYMBOL "EXAMPLE$_$SUMOFSQUARES$LONGINT$$LONGINT"

bool test_demangler_layout(void) {
	mu_assert_eq(sizeof(RzDemanglerFlag), sizeof(int), "RzDemanglerFlag size");
	mu_assert_eq(rz_offsetof(RzDemanglerPlugin, language), 0, "language");
	mu_assert_eq(rz_offsetof(RzDemanglerPlugin, author), sizeof(void *), "author");
	mu_assert_eq(rz_offsetof(RzDemanglerPlugin, license), 2 * sizeof(void *), "license");
	mu_assert_eq(rz_offsetof(RzDemanglerPlugin, demangle), 3 * sizeof(void *), "demangle");
	mu_assert_eq(sizeof(RzDemanglerPlugin), 4 * sizeof(void *), "RzDemanglerPlugin size");
	mu_assert_eq(rz_offsetof(RzDemangler, flags), 0, "flags");
	mu_assert_eq(rz_offsetof(RzDemangler, plugins), sizeof(void *), "plugins");
	mu_assert_eq(sizeof(RzDemangler), 2 * sizeof(void *), "RzDemangler size");
	mu_end;
}

bool test_demangler_languages(void) {
	const struct {
		char *(*demangle)(const char *symbol, RzDemanglerFlag flags);
		const char *language;
		const char *author;
		const char *symbol;
		const char *expected;
	} cases[] = {
		{ rz_demangler_java, "java", "deroad", JAVA_SYMBOL, "test.class.name Fake(byte[], char, double, float, int, long, short, boolean)" },
		{ rz_demangler_msvc, "msvc", "inisider", "?foo@@YAHH@Z", "int __cdecl foo(int)" },
		{ rz_demangler_objc, "objc", "pancake", "_OBJC_CLASS_$_Foo", "class Foo" },
		{ rz_demangler_pascal, "pascal", "deroad", PASCAL_SYMBOL, "unit example sumofsquares(longint)longint" },
		{ rz_demangler_cxx, "c++", "billow", "_ZN3foo3barEi", "foo::bar(int)" },
		{ rz_demangler_rust, "rust", "Dhruv Maroo/RizinOrg", "_ZN3foo3bar17h05af221e174051e9E", "foo::bar::h05af221e174051e9" },
		{ rz_demangler_dlang, "dlang", "historicattle", "_D3foo3barFiZv", "void foo.bar(int)" },
		{ rz_demangler_swift, "swift", "deroad", "$s3foo3baryyF", "foo.bar() -> ()" },
	};
	RzDemangler *dem = rz_demangler_new();
	mu_assert_notnull(dem, "demangler");
	mu_assert_eq(rz_list_length(dem->plugins), RZ_ARRAY_SIZE(cases), "all plugins are tested");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char *output = cases[i].demangle(cases[i].symbol, RZ_DEMANGLER_FLAG_BASE);
		mu_assert_streq_free(output, cases[i].expected, "function of the language");

		const RzDemanglerPlugin *plugin = rz_demangler_plugin_get(dem, cases[i].language);
		mu_assert_ptreq(plugin, rz_list_get_n(dem->plugins, i), "plugins are in the configured order");
		mu_assert_streq(plugin->language, cases[i].language, "language");
		mu_assert_streq(plugin->author, cases[i].author, "author");
		mu_assert_streq(plugin->license, "LGPL3", "license");
		output = plugin->demangle(cases[i].symbol, RZ_DEMANGLER_FLAG_BASE);
		mu_assert_streq_free(output, cases[i].expected, "method of the plugin");

		output = NULL;
		mu_assert_true(rz_demangler_resolve(dem, cases[i].symbol, cases[i].language, &output), "resolve");
		mu_assert_streq_free(output, cases[i].expected, "resolved symbol");
	}
	mu_assert_null(rz_demangler_java(NULL, RZ_DEMANGLER_FLAG_BASE), "no symbol");
	rz_demangler_free(dem);
	mu_end;
}

bool test_demangler_resolve(void) {
	RzDemangler *dem = rz_demangler_new();
	char *output = "unchanged";
	mu_assert_false(rz_demangler_resolve(dem, JAVA_SYMBOL, "klingon", &output), "unknown language");
	mu_assert_streq(output, "unchanged", "no output");
	mu_assert_null(rz_demangler_plugin_get(dem, "klingon"), "unknown language");
	mu_assert_true(rz_demangler_resolve(dem, NULL, "java", &output), "no symbol");
	mu_assert_null(output, "no output");
	output = "unchanged";
	mu_assert_true(rz_demangler_resolve(dem, "", "klingon", &output), "empty symbol");
	mu_assert_null(output, "no output");
	output = "unchanged";
	mu_assert_true(rz_demangler_resolve(dem, "main", "c++", &output), "not mangled");
	mu_assert_null(output, "no output");

	mu_assert_eq(rz_demangler_get_flags(dem), RZ_DEMANGLER_FLAG_BASE, "default flags");
	rz_demangler_set_flags(dem, RZ_DEMANGLER_FLAG_SIMPLIFY);
	mu_assert_eq(rz_demangler_get_flags(dem), RZ_DEMANGLER_FLAG_SIMPLIFY, "changed flags");
	mu_assert_true(rz_demangler_resolve(dem, "makeConcat(Ljava/lang/String;)Ljava/lang/String;", "java", &output), "resolve");
	mu_assert_streq_free(output, "String makeConcat(String)", "simplified");

	rz_demangler_free(dem);
	rz_demangler_free(NULL);
	mu_end;
}

static char *upper_case(const char *symbol, RzDemanglerFlag flags) {
	char *result = rz_str_dup(symbol);
	rz_str_case(result, true);
	return result;
}

typedef struct {
	const RzDemanglerPlugin *last;
	RzDemanglerFlag flags;
	int count;
	int limit;
} Visited;

static bool visit(const RzDemanglerPlugin *plugin, RzDemanglerFlag flags, void *data) {
	Visited *visited = data;
	visited->last = plugin;
	visited->flags = flags;
	return ++visited->count != visited->limit;
}

bool test_demangler_plugins(void) {
	RzDemangler *dem = rz_demangler_new();
	rz_demangler_set_flags(dem, RZ_DEMANGLER_FLAG_SIMPLIFY);
	const int count = rz_list_length(dem->plugins);
	RzDemanglerPlugin upper = { .language = "upper", .author = "me", .license = "LGPL3", .demangle = upper_case };
	RzDemanglerPlugin java = { .language = "java", .author = "me", .license = "LGPL3", .demangle = upper_case };

	mu_assert_false(rz_demangler_plugin_del(dem, &upper), "not added yet");
	mu_assert_true(rz_demangler_plugin_add(dem, &upper), "new language");
	mu_assert_eq(rz_list_length(dem->plugins), count + 1, "one more plugin");
	mu_assert_true(rz_demangler_plugin_add(dem, &java), "known language");
	mu_assert_eq(rz_list_length(dem->plugins), count + 1, "the old plugin is replaced");
	mu_assert_ptreq(rz_demangler_plugin_get(dem, "java"), &java, "the new plugin is found");
	char *output = NULL;
	mu_assert_true(rz_demangler_resolve(dem, "text", "java", &output), "resolve");
	mu_assert_streq_free(output, "TEXT", "output of the new plugin");

	Visited visited = { 0 };
	rz_demangler_plugin_iterate(dem, visit, &visited);
	mu_assert_eq(visited.count, count + 1, "all plugins are visited");
	mu_assert_ptreq(visited.last, &java, "the new plugin is the last one");
	mu_assert_eq(visited.flags, RZ_DEMANGLER_FLAG_SIMPLIFY, "flags");
	visited = (Visited){ .limit = 2 };
	rz_demangler_plugin_iterate(dem, visit, &visited);
	mu_assert_eq(visited.count, 2, "stopped by the callback");

	mu_assert_true(rz_demangler_plugin_del(dem, &java), "delete");
	mu_assert_false(rz_demangler_plugin_del(dem, &java), "deleted already");
	mu_assert_null(rz_demangler_plugin_get(dem, "java"), "the old plugin is not restored");
	mu_assert_eq(rz_list_length(dem->plugins), count, "one plugin less");
	rz_demangler_free(dem);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_demangler_layout);
	mu_run_test(test_demangler_languages);
	mu_run_test(test_demangler_resolve);
	mu_run_test(test_demangler_plugins);
	return tests_passed != tests_run;
}

mu_main(all_tests)
