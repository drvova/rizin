// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Checks the layouts which librz/debug/odin/plugin_gdb.odin, windows_abi.odin and windows_symbols.odin
 * and librz/core/odin/remote_gdb.odin mirror of rzgdb, rzwinkd and rz_bin.
 */

#include <rz_core.h>
#include <rz_debug.h>
#include <libgdbr.h>
#include <winkd.h>
#include <kd.h>
#include <bin/pdb/pdb_downloader.h>
#include "librz/bin/format/dmp/dmp64.h"
#include "librz/bin/format/mdmp/mdmp_windefs.h"
#include "librz/bin/format/pe/pe64.h"
#include "minunit.h"

#if __linux__ && UINTPTR_MAX == UINT64_MAX

#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)

static bool test_gdb_layout(void) {
	check_offset(libgdbr_t, sock, 48);
	check_offset(libgdbr_t, connected, 56);
	check_offset(libgdbr_t, data, 64);
	check_offset(libgdbr_t, data_len, 72);
	check_offset(libgdbr_t, registers, 88);
	check_offset(libgdbr_t, pid, 100);
	check_offset(libgdbr_t, tid, 104);
	check_offset(libgdbr_t, stub_features, 116);
	check_offset(libgdbr_t, server_debug, 202);
	check_offset(libgdbr_t, get_baddr, 203);
	check_offset(libgdbr_t, stop_reason, 208);
	check_offset(libgdbr_t, target.regprofile, 320);
	check_offset(libgdbr_t, target.valid, 336);
	check_offset(libgdbr_t, target.described, 337);
	check_size(libgdbr_t, 360);
	check_offset(gdb_reg_t, offset, 32);
	check_offset(gdb_reg_t, size, 40);
	check_size(gdb_reg_t, 48);
	check_offset(libgdbr_stub_features_t, multiprocess, 50);
	check_size(libgdbr_stub_features_t, 72);
	check_offset(libgdbr_stop_reason_t, signum, 0);
	check_offset(libgdbr_stop_reason_t, reason, 8);
	check_offset(libgdbr_stop_reason_t, is_valid, 18);
	check_offset(libgdbr_stop_reason_t, thread.present, 56);
	check_offset(libgdbr_stop_reason_t, thread.pid, 60);
	check_offset(libgdbr_stop_reason_t, thread.tid, 64);
	check_size(libgdbr_stop_reason_t, 96);
	mu_end;
}

static bool test_winkd_layout(void) {
	check_offset(WindProc, eprocess, 0);
	check_offset(WindProc, uniqueid, 8);
	check_offset(WindProc, vadroot, 16);
	check_offset(WindProc, dir_base_table, 24);
	check_offset(WindProc, peb, 32);
	check_offset(WindProc, name, 40);
	check_size(WindProc, 64);
	check_offset(WindThread, uniqueid, 0);
	check_offset(WindThread, runnable, 4);
	check_offset(WindThread, status, 5);
	check_offset(WindThread, ethread, 8);
	check_offset(WindThread, entrypoint, 16);
	check_size(WindThread, 24);
	check_offset(WindModule, name, 0);
	check_offset(WindModule, addr, 8);
	check_offset(WindModule, size, 16);
	check_offset(WindModule, timestamp, 20);
	check_size(WindModule, 24);
	check_offset(WindMap, file, 0);
	check_offset(WindMap, start, 8);
	check_offset(WindMap, end, 16);
	check_offset(WindMap, perm, 24);
	check_size(WindMap, 32);
	check_offset(Profile, build, 0);
	check_offset(Profile, sp, 4);
	check_offset(Profile, bits, 8);
	check_offset(Profile, flags, 12);
	check_offset(Profile, f, 16);
	check_size(Profile, 76);
	check_offset(WindCtx, profile, 0);
	check_offset(WindCtx, read_at_kernel_virtual, 16);
	check_offset(WindCtx, user, 32);
	check_offset(WindCtx, KdDebuggerDataBlock, 40);
	check_offset(WindCtx, PsLoadedModuleList, 48);
	check_offset(WindCtx, PsActiveProcessHead, 56);
	check_offset(WindCtx, is_64bit, 64);
	check_offset(WindCtx, is_pae, 65);
	check_offset(WindCtx, is_arm, 66);
	check_offset(WindCtx, target, 72);
	check_offset(WindCtx, target_thread, 136);
	check_size(WindCtx, 160);
	check_offset(KdCtx, windctx, 0);
	check_offset(KdCtx, syncd, 176);
	check_offset(KdCtx, plist_cache, 192);
	check_offset(KdCtx, tlist_cache, 200);
	check_offset(KdCtx, kernel_module, 216);
	check_offset(KdCtx, context_cache_valid, 252);
	check_size(KdCtx, 264);
	check_offset(DmpCtx, windctx, 0);
	check_offset(DmpCtx, type, 160);
	check_offset(DmpCtx, target, 168);
	check_offset(DmpCtx, kernelDirectoryTable, 176);
	check_offset(DmpCtx, backend, 184);
	check_offset(DmpCtx, KiProcessorBlock, 192);
	check_offset(DmpCtx, kprcb_context_offset, 248);
	check_offset(DmpCtx, kthread_switch_frame_offset, 252);
	check_offset(DmpCtx, kthread_process_offset, 256);
	check_offset(DmpCtx, context, 264);
	check_offset(DmpCtx, context_sz, 272);
	check_offset(DmpCtx, bf, 280);
	check_size(DmpCtx, 288);
	check_offset(kd_packet_t, type, 4);
	check_offset(kd_packet_t, length, 6);
	check_offset(kd_packet_t, id, 8);
	check_offset(kd_packet_t, checksum, 12);
	check_offset(kd_packet_t, data, 16);
	check_offset(kd_stc_64, state, 0);
	check_offset(kd_stc_64, cpu, 6);
	check_offset(kd_stc_64, kthread, 16);
	check_offset(kd_stc_64, pc, 24);
	check_offset(kd_stc_64, exception.code, 32);
	check_offset(kd_stc_64, exception.flags, 36);
	check_offset(kd_stc_64, exception.ex_addr, 48);
	mu_assert_eq(E_ThreadListHead, 5, "E_ThreadListHead");
	mu_assert_eq(ET_ApcProcess, 10, "ET_ApcProcess");
	mu_assert_eq(C_UniqueThread, 14, "C_UniqueThread");
	mu_assert_eq(O_Max, 15, "O_Max");
	mu_assert_eq(K_OffsetKThreadApcProcess, 0x2a0, "K_OffsetKThreadApcProcess");
	mu_end;
}

static bool test_dmp_layout(void) {
	check_offset(dmp64_header, MinorVersion, 12);
	check_offset(dmp64_header, DirectoryTableBase, 16);
	check_offset(dmp64_header, PsLoadedModuleList, 32);
	check_offset(dmp64_header, PsActiveProcessHead, 40);
	check_offset(dmp64_header, MachineImageType, 48);
	check_offset(dmp64_header, NumberProcessors, 52);
	check_offset(dmp64_header, KdDebuggerDataBlock, 128);
	check_offset(dmp64_header, DumpType, 3992);
	check_offset(dmp64_triage, ServicePackBuild, 0);
	check_offset(dmp64_triage, ProcessOffset, 32);
	check_offset(dmp64_triage, ThreadOffset, 36);
	check_offset(dmp64_triage, CallStackOffset, 40);
	check_offset(dmp64_triage, SizeOfCallStack, 44);
	check_offset(dmp64_triage, TopOfStack, 72);
	check_offset(dmp_driver_desc, file, 0);
	check_offset(dmp_driver_desc, size, 8);
	check_offset(dmp_driver_desc, timestamp, 12);
	check_offset(dmp_driver_desc, base, 16);
	check_size(dmp_driver_desc, 24);
	check_offset(struct rz_bin_dmp64_obj_t, header, 0);
	check_offset(struct rz_bin_dmp64_obj_t, triage64_header, 16);
	check_offset(struct rz_bin_dmp64_obj_t, drivers, 64);
	check_offset(SPDBOptions, symbol_server, 0);
	check_offset(SPDBOptions, symbol_store_path, 8);
	check_offset(SPDBOptions, extract, 16);
	check_size(SPDBOptions, 24);
	check_offset(SPDBDownloaderOpt, symbol_server, 0);
	check_offset(SPDBDownloaderOpt, dbg_file, 8);
	check_offset(SPDBDownloaderOpt, guid, 16);
	check_offset(SPDBDownloaderOpt, symbol_store_path, 24);
	check_offset(SPDBDownloaderOpt, extract, 32);
	check_size(SPDBDownloaderOpt, 40);
	check_offset(PE64_RUNTIME_FUNCTION, BeginAddress, 0);
	check_offset(PE64_RUNTIME_FUNCTION, EndAddress, 4);
	check_offset(PE64_RUNTIME_FUNCTION, UnwindData, 8);
	check_size(PE64_RUNTIME_FUNCTION, 12);
	mu_end;
}

static bool test_context_layout(void) {
	check_offset(struct context_type_i386, dr0, 4);
	check_offset(struct context_type_i386, float_save.register_area, 56);
	check_offset(struct context_type_i386, float_save.spare_0, 136);
	check_offset(struct context_type_i386, seg_gs, 140);
	check_offset(struct context_type_i386, edi, 156);
	check_offset(struct context_type_i386, eax, 176);
	check_offset(struct context_type_i386, ebp, 180);
	check_offset(struct context_type_i386, seg_ss, 200);
	check_offset(struct context_type_i386, extended_registers, 204);
	check_size(struct context_type_i386, 716);
	check_offset(struct context_type_amd64, context_flags, 48);
	check_offset(struct context_type_amd64, mx_csr, 52);
	check_offset(struct context_type_amd64, seg_cs, 56);
	check_offset(struct context_type_amd64, e_flags, 68);
	check_offset(struct context_type_amd64, dr0, 72);
	check_offset(struct context_type_amd64, rax, 120);
	check_offset(struct context_type_amd64, rsp, 152);
	check_offset(struct context_type_amd64, r8, 184);
	check_offset(struct context_type_amd64, rip, 248);
	check_size(struct context_type_amd64, 1232);
	check_offset(struct context_type_arm, context_flags, 0);
	check_offset(struct context_type_arm, r0, 4);
	check_offset(struct context_type_arm, sp, 56);
	check_offset(struct context_type_arm, pc, 64);
	check_offset(struct context_type_arm, cpsr, 68);
	check_offset(struct context_type_arm, fpscr, 72);
	check_offset(struct context_type_arm, q, 80);
	check_offset(struct context_type_arm, bvr, 336);
	check_offset(struct context_type_arm, bcr, 368);
	check_offset(struct context_type_arm, wvr, 400);
	check_offset(struct context_type_arm, wcr, 404);
	check_size(struct context_type_arm, 416);
	check_offset(struct context_type_arm64, ContextFlags, 0);
	check_offset(struct context_type_arm64, Cpsr, 4);
	check_offset(struct context_type_arm64, Fp, 240);
	check_offset(struct context_type_arm64, Lr, 248);
	check_offset(struct context_type_arm64, Sp, 256);
	check_offset(struct context_type_arm64, Pc, 264);
	check_offset(struct context_type_arm64, V, 272);
	check_offset(struct context_type_arm64, Fpcr, 784);
	check_offset(struct context_type_arm64, Fpsr, 788);
	check_offset(struct context_type_arm64, Bcr, 792);
	check_offset(struct context_type_arm64, Bvr, 824);
	check_offset(struct context_type_arm64, Wcr, 888);
	check_offset(struct context_type_arm64, Wvr, 896);
	check_size(struct context_type_arm64, 912);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_gdb_layout);
	mu_run_test(test_winkd_layout);
	mu_run_test(test_dmp_layout);
	mu_run_test(test_context_layout);
	return tests_passed != tests_run;
}

#else

static bool all_tests(void) {
	return tests_passed != tests_run;
}

#endif

mu_main(all_tests)
