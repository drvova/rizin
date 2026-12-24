// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Checks the layout of libqnxr_t, which librz/debug/odin/plugin_qnx.odin mirrors. This is a separate
 * test because its headers can't be used together with the ones of rzgdb.
 */

#include <rz_debug.h>
#include <rz_socket.h>
#include <rz_util.h>
#include <libqnxr.h>
#include "minunit.h"

static bool test_qnx_layout(void) {
#if UINTPTR_MAX == UINT64_MAX
	mu_assert_eq(offsetof(libqnxr_t, recv), 1376, "recv");
	mu_assert_eq(offsetof(libqnxr_t, data_len), 2432, "data_len");
	mu_assert_eq(offsetof(libqnxr_t, notify_type), 2476, "notify_type");
	mu_assert_eq(offsetof(libqnxr_t, signal), 2484, "signal");
	mu_assert_eq(offsetof(libqnxr_t, inferior_ptid), 2488, "inferior_ptid");
	mu_assert_eq(sizeof(libqnxr_t), 2512, "size of libqnxr_t");
#endif
	mu_assert_eq(offsetof(ptid_t, tid), 8, "tid");
	mu_assert_eq(sizeof(ptid_t), 16, "size of ptid_t");
	mu_assert_eq(X86_32, 1, "X86_32");
	mu_assert_eq(ARM_32, 2, "ARM_32");
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_qnx_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
