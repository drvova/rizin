// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <tree_sitter/api.h>
#include "minunit.h"

// The Odin version relies on this layout, see librz/type/odin/tree_sitter.odin
// and abi.odin.
static bool test_type_tree_sitter_layout(void) {
	mu_assert_eq(sizeof(((TSNode *)0)->context), 4 * sizeof(ut32), "TSNode.context");
	mu_assert_eq(offsetof(TSNode, id), 16, "TSNode.id");
	mu_assert_eq(offsetof(TSNode, tree), 16 + sizeof(void *), "TSNode.tree");
	mu_assert_eq(sizeof(TSNode), 16 + 2 * sizeof(void *), "TSNode");

	// Older versions of the library have a smaller context
	mu_assert_eq(offsetof(TSTreeCursor, tree), 0, "TSTreeCursor.tree");
	mu_assert_eq(offsetof(TSTreeCursor, id), sizeof(void *), "TSTreeCursor.id");
	mu_assert_eq(offsetof(TSTreeCursor, context), 2 * sizeof(void *), "TSTreeCursor.context");
	mu_assert_true(sizeof(((TSTreeCursor *)0)->context) <= 3 * sizeof(ut32), "TSTreeCursor.context");
	mu_end;
}

int all_tests() {
	mu_run_test(test_type_tree_sitter_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
