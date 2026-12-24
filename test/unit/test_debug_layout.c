// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_debug.h>
#include <rz_core.h>
#include <rz_esil/rz_esil.h>
#include <rz_drx.h>
#include "minunit.h"

/**
 * librz/debug/odin/abi.odin mirrors these structures and has the same numbers.
 */
static bool test_debug_layout(void) {
#if __linux__ && (__x86_64__ || __aarch64__)
	// RzIOBind has two members less in a build without ptrace()
	const size_t without_ptrace = HAVE_PTRACE ? 0 : 2 * sizeof(void *);
	// Event_Process_Finished
	mu_assert_eq(sizeof(RzEventDebugProcessFinished), 4, "RzEventDebugProcessFinished");
	// Debug_Frame
	mu_assert_eq(offsetof(RzDebugFrame, bp), 24, "RzDebugFrame.bp");
	mu_assert_eq(sizeof(RzDebugFrame), 32, "RzDebugFrame");
	// Debug_Reason
	mu_assert_eq(offsetof(RzDebugReason, addr), 32, "RzDebugReason.addr");
	mu_assert_eq(offsetof(RzDebugReason, sig_source), 48, "RzDebugReason.sig_source");
	mu_assert_eq(sizeof(RzDebugReason), 56, "RzDebugReason");
	// Debug_Map
	mu_assert_eq(offsetof(RzDebugMap, file), 40, "RzDebugMap.file");
	mu_assert_eq(offsetof(RzDebugMap, shared), 56, "RzDebugMap.shared");
	mu_assert_eq(sizeof(RzDebugMap), 64, "RzDebugMap");
	// Debug_Signal
	mu_assert_eq(offsetof(RzDebugSignal, handler), 8, "RzDebugSignal.handler");
	mu_assert_eq(sizeof(RzDebugSignal), 16, "RzDebugSignal");
	// Debug_Descriptor
	mu_assert_eq(offsetof(RzDebugDesc, off), 24, "RzDebugDesc.off");
	mu_assert_eq(sizeof(RzDebugDesc), 32, "RzDebugDesc");
	// Debug_Snap
	mu_assert_eq(offsetof(RzDebugSnap, perm), 40, "RzDebugSnap.perm");
	mu_assert_eq(offsetof(RzDebugSnap, shared), 48, "RzDebugSnap.shared");
	mu_assert_eq(sizeof(RzDebugSnap), 56, "RzDebugSnap");
	// Register_Change
	mu_assert_eq(offsetof(RzDebugChangeReg, data), 8, "RzDebugChangeReg.data");
	mu_assert_eq(sizeof(RzDebugChangeReg), 16, "RzDebugChangeReg");
	// Memory_Change
	mu_assert_eq(offsetof(RzDebugChangeMem, data), 4, "RzDebugChangeMem.data");
	mu_assert_eq(sizeof(RzDebugChangeMem), 8, "RzDebugChangeMem");
	// Debug_Checkpoint
	mu_assert_eq(offsetof(RzDebugCheckpoint, snaps), 112, "RzDebugCheckpoint.snaps");
	mu_assert_eq(sizeof(RzDebugCheckpoint), 120, "RzDebugCheckpoint");
	// Debug_Session
	mu_assert_eq(offsetof(RzDebugSession, registers), 32, "RzDebugSession.registers");
	mu_assert_eq(offsetof(RzDebugSession, bp), 48, "RzDebugSession.bp");
	mu_assert_eq(sizeof(RzDebugSession), 56, "RzDebugSession");
	// Session_Header
	mu_assert_eq(offsetof(RSessionHeader, difflist_len), 12, "RSessionHeader.difflist_len");
	mu_assert_eq(sizeof(RSessionHeader), 16, "RSessionHeader");
	// Diff_Entry
	mu_assert_eq(offsetof(RzDiffEntry, pages_len), 4, "RzDiffEntry.pages_len");
	mu_assert_eq(sizeof(RzDiffEntry), 8, "RzDiffEntry");
	// Snap_Entry
	mu_assert_eq(offsetof(RSnapEntry, perm), 24, "RSnapEntry.perm");
	mu_assert_eq(sizeof(RSnapEntry), 32, "RSnapEntry");
	// Debug_Trace
	mu_assert_eq(offsetof(RzDebugTrace, ht), 24, "RzDebugTrace.ht");
	mu_assert_eq(sizeof(RzDebugTrace), 32, "RzDebugTrace");
	// Debug_Tracepoint
	mu_assert_eq(offsetof(RzDebugTracepoint, times), 28, "RzDebugTracepoint.times");
	mu_assert_eq(offsetof(RzDebugTracepoint, stamp), 32, "RzDebugTracepoint.stamp");
	mu_assert_eq(sizeof(RzDebugTracepoint), 40, "RzDebugTracepoint");
	// Debug
	mu_assert_eq(offsetof(RzDebug, tid), 24, "RzDebug.tid");
	mu_assert_eq(offsetof(RzDebug, btdepth), 64, "RzDebug.btdepth");
	mu_assert_eq(offsetof(RzDebug, trace_aftersyscall), 88, "RzDebug.trace_aftersyscall");
	mu_assert_eq(offsetof(RzDebug, consbreak), 120, "RzDebug.consbreak");
	mu_assert_eq(offsetof(RzDebug, trace), 200, "RzDebug.trace");
	mu_assert_eq(offsetof(RzDebug, snap_path), 248, "RzDebug.snap_path");
	mu_assert_eq(offsetof(RzDebug, plugins), 576 - without_ptrace, "RzDebug.plugins");
	mu_assert_eq(offsetof(RzDebug, maps), 616 - without_ptrace, "RzDebug.maps");
	mu_assert_eq(offsetof(RzDebug, corebind), 664 - without_ptrace, "RzDebug.corebind");
	mu_assert_eq(offsetof(RzDebug, glibc_version), 908 - without_ptrace, "RzDebug.glibc_version");
	mu_assert_eq(offsetof(RzDebug, cons), 944 - without_ptrace, "RzDebug.cons");
	mu_assert_eq(sizeof(RzDebug), 952 - without_ptrace, "RzDebug");
	// Debug_Descriptor_Plugin
	mu_assert_eq(offsetof(RzDebugDescPlugin, dup), 40, "RzDebugDescPlugin.dup");
	mu_assert_eq(offsetof(RzDebugDescPlugin, list), 48, "RzDebugDescPlugin.list");
	mu_assert_eq(sizeof(RzDebugDescPlugin), 56, "RzDebugDescPlugin");
	// Debug_Info
	mu_assert_eq(offsetof(RzDebugInfo, exe), 24, "RzDebugInfo.exe");
	mu_assert_eq(offsetof(RzDebugInfo, lib), 64, "RzDebugInfo.lib");
	mu_assert_eq(offsetof(RzDebugInfo, kernel_stack), 80, "RzDebugInfo.kernel_stack");
	mu_assert_eq(sizeof(RzDebugInfo), 88, "RzDebugInfo");
	// Debug_Plugin
	mu_assert_eq(offsetof(RzDebugPlugin, arch), 40, "RzDebugPlugin.arch");
	mu_assert_eq(offsetof(RzDebugPlugin, detach), 88, "RzDebugPlugin.detach");
	mu_assert_eq(offsetof(RzDebugPlugin, step_over), 136, "RzDebugPlugin.step_over");
	mu_assert_eq(offsetof(RzDebugPlugin, contsc), 184, "RzDebugPlugin.contsc");
	mu_assert_eq(offsetof(RzDebugPlugin, reg_profile), 232, "RzDebugPlugin.reg_profile");
	mu_assert_eq(offsetof(RzDebugPlugin, map_protect), 280, "RzDebugPlugin.map_protect");
	mu_assert_eq(offsetof(RzDebugPlugin, desc), 296, "RzDebugPlugin.desc");
	mu_assert_eq(sizeof(RzDebugPlugin), 352, "RzDebugPlugin");
	// Debug_Process
	mu_assert_eq(offsetof(RzDebugPid, path), 24, "RzDebugPid.path");
	mu_assert_eq(offsetof(RzDebugPid, tls), 48, "RzDebugPid.tls");
	mu_assert_eq(sizeof(RzDebugPid), 56, "RzDebugPid");
	// Backtrace
	mu_assert_eq(offsetof(RzBacktrace, flagdesc), 40, "RzBacktrace.flagdesc");
	mu_assert_eq(offsetof(RzBacktrace, flagdesc2), 48, "RzBacktrace.flagdesc2");
	mu_assert_eq(sizeof(RzBacktrace), 56, "RzBacktrace");
	// Esil_Watchpoint
	mu_assert_eq(offsetof(RzDebugEsilWatchpoint, expr), 8, "RzDebugEsilWatchpoint.expr");
	mu_assert_eq(sizeof(RzDebugEsilWatchpoint), 16, "RzDebugEsilWatchpoint");
	// Debug_List_Info
	mu_assert_eq(offsetof(RzDbgListInfo, extra), 48, "RzDbgListInfo.extra");
	mu_assert_eq(sizeof(RzDbgListInfo), 56, "RzDbgListInfo");
	// Breakpoint_Item
	mu_assert_eq(offsetof(RzBreakpointItem, size), 40, "RzBreakpointItem.size");
	mu_assert_eq(offsetof(RzBreakpointItem, enabled), 64, "RzBreakpointItem.enabled");
	mu_assert_eq(offsetof(RzBreakpointItem, data), 136, "RzBreakpointItem.data");
	mu_assert_eq(offsetof(RzBreakpointItem, expr), 152, "RzBreakpointItem.expr");
	mu_assert_eq(sizeof(RzBreakpointItem), 160, "RzBreakpointItem");
	// Breakpoint_Context
	mu_assert_eq(offsetof(RzBreakpointContext, get_sw_breakpoint_size_at), 32, "RzBreakpointContext.get_sw_breakpoint_size_at");
	mu_assert_eq(sizeof(RzBreakpointContext), 40, "RzBreakpointContext");
	// Breakpoint
	mu_assert_eq(offsetof(RzBreakpoint, iob), 64, "RzBreakpoint.iob");
	mu_assert_eq(offsetof(RzBreakpoint, nhwbps), 388 - without_ptrace, "RzBreakpoint.nhwbps");
	mu_assert_eq(offsetof(RzBreakpoint, baddr), 416 - without_ptrace, "RzBreakpoint.baddr");
	mu_assert_eq(sizeof(RzBreakpoint), 424 - without_ptrace, "RzBreakpoint");
	// Breakpoint_Trace
	mu_assert_eq(offsetof(RzBreakpointTrace, length), 40, "RzBreakpointTrace.length");
	mu_assert_eq(offsetof(RzBreakpointTrace, bitlen), 44, "RzBreakpointTrace.bitlen");
	mu_assert_eq(sizeof(RzBreakpointTrace), 48, "RzBreakpointTrace");
	// Core_Bind
	mu_assert_eq(offsetof(RzCoreBind, puts), 40, "RzCoreBind.puts");
	mu_assert_eq(offsetof(RzCoreBind, archbits), 88, "RzCoreBind.archbits");
	mu_assert_eq(offsetof(RzCoreBind, config_get_bool), 136, "RzCoreBind.config_get_bool");
	mu_assert_eq(offsetof(RzCoreBind, flagsGet), 184, "RzCoreBind.flagsGet");
	mu_assert_eq(offsetof(RzCoreBind, consPop), 208, "RzCoreBind.consPop");
	mu_assert_eq(sizeof(RzCoreBind), 216, "RzCoreBind");
	// Core
	mu_assert_eq(offsetof(RzCore, cons), 144, "RzCore.cons");
	mu_assert_eq(offsetof(RzCore, dbg), 1288, "RzCore.dbg");
	// Command_Output
	mu_assert_eq(offsetof(RzCmdStateOutput, d), 8, "RzCmdStateOutput.d");
	mu_assert_eq(sizeof(RzCmdStateOutput), 16, "RzCmdStateOutput");
	// Analysis_Function
	mu_assert_eq(offsetof(RzAnalysisFunction, labels), 32, "RzAnalysisFunction.labels");
	mu_assert_eq(offsetof(RzAnalysisFunction, stack), 128, "RzAnalysisFunction.stack");
	mu_assert_eq(offsetof(RzAnalysisFunction, ninstr), 140, "RzAnalysisFunction.ninstr");
	// Analysis_Value
	mu_assert_eq(offsetof(RzAnalysisValue, delta), 24, "RzAnalysisValue.delta");
	mu_assert_eq(offsetof(RzAnalysisValue, plugin_specific), 72, "RzAnalysisValue.plugin_specific");
	mu_assert_eq(sizeof(RzAnalysisValue), 80, "RzAnalysisValue");
	// Analysis_Hint
	mu_assert_eq(offsetof(RzAnalysisHint, ret), 40, "RzAnalysisHint.ret");
	mu_assert_eq(offsetof(RzAnalysisHint, type), 88, "RzAnalysisHint.type");
	mu_assert_eq(offsetof(RzAnalysisHint, nword), 120, "RzAnalysisHint.nword");
	mu_assert_eq(offsetof(RzAnalysisHint, enum_name), 136, "RzAnalysisHint.enum_name");
	mu_assert_eq(sizeof(RzAnalysisHint), 144, "RzAnalysisHint");
	// Analysis_Op
	mu_assert_eq(offsetof(RzAnalysisOp, stackop), 28, "RzAnalysisOp.stackop");
	mu_assert_eq(offsetof(RzAnalysisOp, family), 52, "RzAnalysisOp.family");
	mu_assert_eq(offsetof(RzAnalysisOp, fail), 80, "RzAnalysisOp.fail");
	mu_assert_eq(offsetof(RzAnalysisOp, stackptr), 600, "RzAnalysisOp.stackptr");
	mu_assert_eq(offsetof(RzAnalysisOp, access), 720, "RzAnalysisOp.access");
	mu_assert_eq(offsetof(RzAnalysisOp, scale), 832, "RzAnalysisOp.scale");
	mu_assert_eq(offsetof(RzAnalysisOp, datatype), 1000, "RzAnalysisOp.datatype");
	mu_assert_eq(sizeof(RzAnalysisOp), 1008, "RzAnalysisOp");
	// Esil_Callbacks
	mu_assert_eq(offsetof(RzAnalysisEsilCallbacks, hook_mem_write), 40, "RzAnalysisEsilCallbacks.hook_mem_write");
	mu_assert_eq(offsetof(RzAnalysisEsilCallbacks, reg_write), 80, "RzAnalysisEsilCallbacks.reg_write");
	mu_assert_eq(sizeof(RzAnalysisEsilCallbacks), 88, "RzAnalysisEsilCallbacks");
	// Esil_Config
	mu_assert_eq(offsetof(RzEsilConfig, verbose), 8, "RzEsilConfig.verbose");
	// Esil
	mu_assert_eq(offsetof(RzAnalysisEsil, addrmask), 40, "RzAnalysisEsil.addrmask");
	mu_assert_eq(offsetof(RzAnalysisEsil, parse_goto), 68, "RzAnalysisEsil.parse_goto");
	mu_assert_eq(offsetof(RzAnalysisEsil, trap), 108, "RzAnalysisEsil.trap");
	mu_assert_eq(offsetof(RzAnalysisEsil, current_opstr), 152, "RzAnalysisEsil.current_opstr");
	mu_assert_eq(offsetof(RzAnalysisEsil, cmd), 344, "RzAnalysisEsil.cmd");
	mu_assert_eq(offsetof(RzAnalysisEsil, config), 376, "RzAnalysisEsil.config");
	mu_assert_eq(sizeof(RzAnalysisEsil), 384, "RzAnalysisEsil");
	// Bin_Object_Load_Options
	mu_assert_eq(offsetof(RzBinObjectLoadOptions, elf_load_sections), 26, "RzBinObjectLoadOptions.elf_load_sections");
	mu_assert_eq(offsetof(RzBinObjectLoadOptions, elf_checks_segments), 28, "RzBinObjectLoadOptions.elf_checks_segments");
	mu_assert_eq(sizeof(RzBinObjectLoadOptions), 32, "RzBinObjectLoadOptions");
	// Bin_Options
	mu_assert_eq(offsetof(RzBinOptions, filename), 56, "RzBinOptions.filename");
	mu_assert_eq(sizeof(RzBinOptions), 64, "RzBinOptions");
	// Bin_Info
	mu_assert_eq(offsetof(RzBinInfo, cpu), 40, "RzBinInfo.cpu");
	mu_assert_eq(offsetof(RzBinInfo, rpath), 88, "RzBinInfo.rpath");
	mu_assert_eq(offsetof(RzBinInfo, bits), 136, "RzBinInfo.bits");
	// Bin_Object
	mu_assert_eq(offsetof(RzBinObject, vfiles), 64, "RzBinObject.vfiles");
	mu_assert_eq(offsetof(RzBinObject, binsym), 248, "RzBinObject.binsym");
	mu_assert_eq(offsetof(RzBinObject, bin_obj), 304, "RzBinObject.bin_obj");
	mu_assert_eq(sizeof(RzBinObject), 312, "RzBinObject");
	// Bin_Section
	mu_assert_eq(offsetof(RzBinSection, perm), 40, "RzBinSection.perm");
	// Bin_File
	mu_assert_eq(offsetof(RzBinFile, offset), 32, "RzBinFile.offset");
	mu_assert_eq(offsetof(RzBinFile, o), 40, "RzBinFile.o");
	// Bin
	mu_assert_eq(offsetof(RzBin, maxstrbuf), 40, "RzBin.maxstrbuf");
	mu_assert_eq(offsetof(RzBin, binfiles), 88, "RzBin.binfiles");
	mu_assert_eq(offsetof(RzBin, force), 456 - without_ptrace, "RzBin.force");
	mu_assert_eq(offsetof(RzBin, srcdir), 488 - without_ptrace, "RzBin.srcdir");
	mu_assert_eq(offsetof(RzBin, filter_rules), 504 - without_ptrace, "RzBin.filter_rules");
#endif
	mu_end;
}

static bool test_debug_constants(void) {
	mu_assert_eq(RZ_SYS_BITS_16, 2, "bits 16");
	mu_assert_eq(RZ_SYS_BITS_32, 4, "bits 32");
	mu_assert_eq(RZ_SYS_BITS_64, 8, "bits 64");
	mu_assert_eq(RZ_REG_NAME_PC, 0, "pc");
	mu_assert_eq(RZ_REG_NAME_SP, 1, "sp");
	mu_assert_eq(RZ_REG_NAME_BP, 3, "bp");
	mu_assert_eq(RZ_REG_NAME_LR, 4, "lr");
	mu_assert_eq(RZ_REG_NAME_A0, 5, "a0");
	mu_assert_eq(RZ_REG_NAME_SN, 23, "sn");
	mu_assert_eq(RZ_REG_TYPE_LAST, 13, "register types");
	mu_assert_eq(RZ_DEBUG_REASON_STEP, 7, "step");
	mu_assert_eq(RZ_DEBUG_REASON_ERROR, 13, "error");
	mu_assert_eq(RZ_DEBUG_REASON_USERSUSP, 24, "suspended");
	mu_assert_eq(RZ_DBG_RECOIL_CONTINUE, 2, "recoil");
	mu_assert_eq(RZ_DEBUG_SIGNAL_SOURCE_INTERNAL, 2, "signal source");
	mu_assert_eq(RZ_EVENT_DEBUG_PROCESS_FINISHED, 10, "event");
	mu_assert_eq(DRX_API_REMOVE_BP, 3, "drx");
	mu_assert_eq(RZ_ANALYSIS_OP_TYPE_MASK, 0x8000ffff, "type mask");
	mu_assert_eq((ut32)RZ_ANALYSIS_OP_TYPE_RJMP, 0x10000002, "rjmp");
	mu_assert_eq((ut32)RZ_ANALYSIS_OP_TYPE_IRJMP, 0x18000002, "irjmp");
	mu_assert_eq((ut32)RZ_ANALYSIS_OP_TYPE_CJMP, 0x80000001, "cjmp");
	mu_assert_eq((ut32)RZ_ANALYSIS_OP_TYPE_MJMP, 0x20000001, "mjmp");
	mu_assert_eq((ut32)RZ_ANALYSIS_OP_TYPE_RCALL, 0x10000004, "rcall");
	mu_assert_eq((ut32)RZ_ANALYSIS_OP_TYPE_IRCALL, 0x18000004, "ircall");
	mu_assert_eq((ut32)RZ_ANALYSIS_OP_TYPE_CCALL, 0x80000003, "ccall");
	mu_assert_eq(RZ_ANALYSIS_OP_TYPE_RET, 5, "ret");
	mu_assert_eq(RZ_ANALYSIS_OP_TYPE_ILL, 6, "ill");
	mu_assert_eq(RZ_ANALYSIS_OP_TYPE_SWI, 11, "swi");
	mu_assert_eq(RZ_ANALYSIS_OP_PREFIX_LOCK, 8, "lock");
	mu_assert_eq(RZ_ANALYSIS_STACK_INC, 2, "stack");
	mu_assert_eq(RZ_ANALYSIS_STACK_DEC, 3, "stack after a pop");
	mu_assert_eq(RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN, 2, "align");
	mu_assert_eq(RZ_ANALYSIS_ACC_W, 2, "write access");
	mu_assert_eq(RZ_ANALYSIS_VAL_IMM, 3, "immediate");
	mu_assert_eq(RZ_BIN_REQ_INFO, 0x10, "info");
	mu_assert_eq(RZ_CORE_BIN_ACC_SYMBOLS, 0x40, "symbols");
	mu_assert_eq(RZ_CORE_BIN_ACC_MAPS, 0x80000000, "maps");
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_debug_layout);
	mu_run_test(test_debug_constants);
	return tests_passed != tests_run;
}

mu_main(all_tests)
