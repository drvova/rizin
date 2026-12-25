// SPDX-FileCopyrightText: 2020 xvilka
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "minunit.h"

bool test_rz_analysis_xrefs_count() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	mu_assert_eq(rz_analysis_xrefs_count(analysis), 0, "xrefs count");

	rz_analysis_xrefs_set(analysis, 0x1337, 42, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_xrefs_set(analysis, 0x1337, 43, RZ_ANALYSIS_XREF_TYPE_CODE);
	rz_analysis_xrefs_set(analysis, 1234, 43, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(analysis, 12345, 43, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(analysis, 4321, 4242, RZ_ANALYSIS_XREF_TYPE_CALL);

	mu_assert_eq(rz_analysis_xrefs_count(analysis), 5, "xrefs count");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_xrefs_type() {
	const RzAnalysisXRefType types[] = {
		RZ_ANALYSIS_XREF_TYPE_NULL, RZ_ANALYSIS_XREF_TYPE_CODE, RZ_ANALYSIS_XREF_TYPE_CALL,
		RZ_ANALYSIS_XREF_TYPE_DATA, RZ_ANALYSIS_XREF_TYPE_STRING, RZ_ANALYSIS_XREF_TYPE_MEM_WRITE
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
		mu_assert_eq(rz_analysis_xrefs_type((char)types[i]), types[i], "type of character");
	}
	mu_assert_eq(rz_analysis_xrefs_type('x'), RZ_ANALYSIS_XREF_TYPE_NULL, "unknown character");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_analysis_xrefs_count);
	mu_run_test(test_rz_analysis_xrefs_type);
	return tests_passed != tests_run;
}

mu_main(all_tests)