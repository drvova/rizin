// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Checks the layout of libqnxr_t, which librz/io/odin/abi_debug.odin mirrors. This is a separate test
 * because its headers can't be used together with the ones of rzgdb.
 */

#include <rz_io.h>
#include <rz_socket.h>
#include <rz_util.h>
#include <libqnxr.h>
#include "minunit.h"

static bool test_qnx_layout(void) {
#if UINTPTR_MAX == UINT64_MAX
	mu_assert_eq(offsetof(libqnxr_t, sock), 40, "sock");
	mu_assert_eq(offsetof(libqnxr_t, host), 48, "host");
	mu_assert_eq(offsetof(libqnxr_t, tran), 320, "tran");
	mu_assert_eq(offsetof(libqnxr_t, recv), 1376, "recv");
	mu_assert_eq(offsetof(libqnxr_t, data_len), 2432, "data_len");
	mu_assert_eq(offsetof(libqnxr_t, inferior_ptid), 2488, "inferior_ptid");
	mu_assert_eq(sizeof(libqnxr_t), 2512, "size of libqnxr_t");
#endif
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_qnx_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
