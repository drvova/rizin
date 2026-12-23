// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Checks the layouts which librz/io/odin/abi_debug.odin mirrors of the libraries for debuggers, and
 * the code of the dmp plugin that only runs if the debug plugin has changed its state.
 */

#include <rz_core.h>
#include <rz_debug.h>
#include <rz_io.h>
#include <libgdbr.h>
#include <winkd.h>
#include <transport.h>
#include "librz/bin/format/dmp/dmp_specs.h"
#include "minunit.h"

#if __linux__ && UINTPTR_MAX == UINT64_MAX

static bool test_core_layout(void) {
	mu_assert_eq(offsetof(RzCore, dbg), 1288, "RzCore.dbg");
	mu_assert_eq(offsetof(RzDebug, cur), 560, "RzDebug.cur");
	mu_assert_eq(offsetof(RzDebugPlugin, pids), 112, "RzDebugPlugin.pids");
	mu_assert_eq(offsetof(RzDebugPid, pid), 0, "RzDebugPid.pid");
	mu_assert_eq(offsetof(RzDebugPid, path), 24, "RzDebugPid.path");
	mu_end;
}

static bool test_gdb_layout(void) {
	mu_assert_eq(offsetof(libgdbr_t, read_max), 32, "read_max");
	mu_assert_eq(offsetof(libgdbr_t, data), 64, "data");
	mu_assert_eq(offsetof(libgdbr_t, data_len), 72, "data_len");
	mu_assert_eq(offsetof(libgdbr_t, pid), 100, "pid");
	mu_assert_eq(offsetof(libgdbr_t, tid), 104, "tid");
	mu_assert_eq(offsetof(libgdbr_t, page_size), 108, "page_size");
	mu_assert_eq(offsetof(libgdbr_t, stub_features), 116, "stub_features");
	mu_assert_eq(offsetof(libgdbr_t, num_retries), 192, "num_retries");
	mu_assert_eq(offsetof(libgdbr_t, no_ack), 200, "no_ack");
	mu_assert_eq(offsetof(libgdbr_t, get_baddr), 203, "get_baddr");
	mu_assert_eq(offsetof(libgdbr_t, stop_reason), 208, "stop_reason");
	mu_assert_eq(sizeof(libgdbr_t), 360, "size of libgdbr_t");
	mu_assert_eq(offsetof(libgdbr_stub_features_t, ReverseContinue), 40, "ReverseContinue");
	mu_assert_eq(offsetof(libgdbr_stub_features_t, ReverseStep), 41, "ReverseStep");
	mu_assert_eq(offsetof(libgdbr_stub_features_t, multiprocess), 50, "multiprocess");
	mu_assert_eq(sizeof(libgdbr_stub_features_t), 72, "size of libgdbr_stub_features_t");
	mu_assert_eq(offsetof(libgdbr_stop_reason_t, reason), 8, "reason");
	mu_assert_eq(offsetof(libgdbr_stop_reason_t, is_valid), 18, "is_valid");
	mu_assert_eq(offsetof(libgdbr_stop_reason_t, thread.tid), 64, "thread.tid");
	mu_end;
}

static bool test_winkd_layout(void) {
	mu_assert_eq(offsetof(WindProc, dir_base_table), 24, "dir_base_table");
	mu_assert_eq(sizeof(WindProc), 64, "size of WindProc");
	mu_assert_eq(sizeof(WindThread), 24, "size of WindThread");
	mu_assert_eq(offsetof(WindCtx, read_at_physical), 8, "read_at_physical");
	mu_assert_eq(offsetof(WindCtx, read_at_kernel_virtual), 16, "read_at_kernel_virtual");
	mu_assert_eq(offsetof(WindCtx, write_at_physical), 24, "write_at_physical");
	mu_assert_eq(offsetof(WindCtx, user), 32, "user");
	mu_assert_eq(offsetof(WindCtx, target), 72, "target");
	mu_assert_eq(sizeof(WindCtx), 160, "size of WindCtx");
	mu_assert_eq(offsetof(KdCtx, windctx), 0, "windctx of KdCtx");
	mu_assert_eq(offsetof(DmpCtx, windctx), 0, "windctx of DmpCtx");
	mu_assert_eq(offsetof(DmpCtx, type), 160, "type");
	mu_assert_eq(offsetof(DmpCtx, target), 168, "target");
	mu_assert_eq(offsetof(DmpCtx, kernelDirectoryTable), 176, "kernelDirectoryTable");
	mu_assert_eq(offsetof(DmpCtx, backend), 184, "backend");
	mu_assert_eq(offsetof(DmpCtx, KiProcessorBlock), 192, "KiProcessorBlock");
	mu_assert_eq(offsetof(DmpCtx, context), 264, "context");
	mu_assert_eq(sizeof(DmpCtx), 288, "size of DmpCtx");
	mu_assert_eq(offsetof(io_backend_t, open), 32, "open");
	mu_assert_eq(offsetof(io_backend_t, close), 40, "close");
	mu_end;
}

/// The backend has its own offset
static bool test_dmp_backend_offset(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open_nomap(io, "dmp://malloc://0x100", RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_desc_write_at(desc, 0x10, (const ut8 *)"backend", 7), 7, "write");
	ut8 buf[7] = { 0 };
	mu_assert_eq(rz_io_desc_read_at(desc, 0, buf, sizeof(buf)), sizeof(buf), "read the start");
	mu_assert_memeq(buf, (const ut8 *)"\0\0\0\0\0\0", sizeof(buf), "bytes at the start");
	mu_assert_eq(rz_io_desc_read_at(desc, 0x10, buf, sizeof(buf)), sizeof(buf), "read");
	mu_assert_memeq(buf, (const ut8 *)"backend", sizeof(buf), "written bytes");
	rz_io_free(io);
	mu_end;
}

/// The debug plugin selects physical memory. It is mapped, so the plugin accesses it through rz_io.
static bool test_dmp_physical(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open_at(io, "dmp://malloc://0x100", RZ_PERM_RW, 0, 0x1000, NULL);
	mu_assert_notnull(desc, "open");
	DmpCtx *dmp = desc->data;
	dmp->type = DMP_DUMPTYPE_FULL;
	dmp->target = TARGET_PHYSICAL;
	mu_assert_eq(rz_io_desc_write_at(desc, 0x1010, (const ut8 *)"physical", 8), 8, "write");
	ut8 buf[8] = { 0 };
	mu_assert_eq(rz_io_desc_read_at(desc, 0x1010, buf, sizeof(buf)), sizeof(buf), "read");
	mu_assert_memeq(buf, (const ut8 *)"physical", sizeof(buf), "written bytes");
	mu_assert_eq(dmp->target, TARGET_PHYSICAL, "the target is restored");
	mu_assert_eq(rz_io_desc_write_at(desc, 0x5000, (const ut8 *)"physical", 8), 0, "write to unmapped memory");
	rz_io_free(io);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_core_layout);
	mu_run_test(test_gdb_layout);
	mu_run_test(test_winkd_layout);
	mu_run_test(test_dmp_backend_offset);
	mu_run_test(test_dmp_physical);
	return tests_passed != tests_run;
}

#else

static bool all_tests(void) {
	return tests_passed != tests_run;
}

#endif

mu_main(all_tests)
