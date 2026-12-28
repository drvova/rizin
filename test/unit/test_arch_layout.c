// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Checks the layouts which librz/arch/odin/layout.odin asserts.
 */

#include <rz_analysis.h>
#include <rz_arch.h>
#include <rz_core.h>
#include "librz/arch/analysis_private.h"
#include "librz/arch/asm_private.h"
#include "minunit.h"

#if __linux__ && UINTPTR_MAX == UINT64_MAX

#define check_offset(type, member, offset) mu_assert_eq(offsetof(type, member), offset, #type "." #member)
#define check_size(type, size)             mu_assert_eq(sizeof(type), size, "size of " #type)

static bool test_arch_layout(void) {
	// RzIOBind has two members less
	const size_t without_ptrace = HAVE_PTRACE ? 0 : 2 * sizeof(void *);
	check_offset(RzAnalysis, bits, 32);
	check_offset(RzAnalysis, cpp_abi, 56);
	check_offset(RzAnalysis, last_disasm_reg_size, 60);
	check_offset(RzAnalysis, fcns, 88);
	check_offset(RzAnalysis, last_disasm_reg, 120);
	check_offset(RzAnalysis, binb, 544 - without_ptrace);
	check_offset(RzAnalysis, esil_config, 840 - without_ptrace);
	check_offset(RzAnalysis, limit, 1016 - without_ptrace);
	check_offset(RzAnalysis, ht_xrefs_from, 1056 - without_ptrace);
	check_offset(RzAnalysis, addr_hints, 1088 - without_ptrace);
	check_offset(RzAnalysis, meta, 1120 - without_ptrace);
	check_offset(RzAnalysis, sdb_classes, 1192 - without_ptrace);
	check_offset(RzAnalysis, reflines, 1384 - without_ptrace);
	check_offset(RzAnalysis, imports, 1416 - without_ptrace);
	check_offset(RzAnalysis, arch_target, 1448 - without_ptrace);
	check_offset(RzAnalysis, gadget_cache, 1480 - without_ptrace);
	check_offset(RzAnalysis, sdb_types_path, 1528 - without_ptrace);
	check_offset(RzAnalysis, ht_virtual_xrefs, 1560 - without_ptrace);
	check_offset(RzAnalysis, intr, 1568 - without_ptrace);
	check_size(RzAnalysis, 1576 - without_ptrace);
	check_offset(RzAnalysisBlock, jump, 48);
	check_offset(RzAnalysisBlock, cond, 72);
	check_offset(RzAnalysisBlock, sp_entry, 152);
	check_offset(RzAnalysisBlock, ninstr, 180);
	check_offset(RzAnalysisBlock, parent_reg_arena_size, 204);
	check_offset(RzAnalysisBlock, fcns, 208);
	check_offset(RzAnalysisBlock, ref, 224);
	check_size(RzAnalysisBlock, 232);
	check_offset(RzAnalysisMetaUserItem, count, 32);
	check_offset(RzAnalysisMetaUserItem, pj, 48);
	check_size(RzAnalysisMetaUserItem, 56);
	check_offset(RzGadgetCache, allow_conditional, 32);
	check_offset(RzGadgetCache, free, 40);
	check_size(RzGadgetCache, 48);
	check_offset(RzAnalysisAttr, next, 16);
	check_size(RzAnalysisAttr, 24);
	check_offset(RzAnalysisFcnMeta, numcallrefs, 20);
	check_size(RzAnalysisFcnMeta, 24);
	check_offset(RzAnalysisFunction, addr, 24);
	check_offset(RzAnalysisFunction, ret_type, 104);
	check_offset(RzAnalysisFunction, maxstack, 136);
	check_offset(RzAnalysisFunction, meta, 160);
	check_offset(RzAnalysisFunction, analysis, 192);
	check_size(RzAnalysisFunction, 200);
	check_offset(RzAnalysisFuncArg, c_type, 32);
	check_offset(RzAnalysisFuncArg, src, 48);
	check_size(RzAnalysisFuncArg, 56);
	check_offset(RzAnalysisMetaItem, space, 24);
	check_size(RzAnalysisMetaItem, 32);
	check_offset(RzAnalysisCaseOp, value, 16);
	check_size(RzAnalysisCaseOp, 24);
	check_offset(RzAnalysisSwitchOp, cases, 32);
	check_offset(RzAnalysisSwitchOp, enum_type, 40);
	check_size(RzAnalysisSwitchOp, 48);
	check_offset(RzAnalysisCallbacks, flg_class_set, 32);
	check_offset(RzAnalysisCallbacks, log, 64);
	check_offset(RzAnalysisCallbacks, read_at, 72);
	check_size(RzAnalysisCallbacks, 80);
	check_offset(RzAnalysisILTrace, arena, 24);
	check_offset(RzAnalysisILTrace, instructions, 152);
	check_size(RzAnalysisILTrace, 160);
	check_offset(RzAnalysisOptions, jmpref, 16);
	check_offset(RzAnalysisOptions, loads, 26);
	check_offset(RzAnalysisOptions, followbrokenfcnsrefs, 36);
	check_offset(RzAnalysisOptions, norevisit, 49);
	check_offset(RzAnalysisOptions, noncode, 64);
	check_offset(RzAnalysisOptions, jmptbl_maxcount, 80);
	check_offset(RzAnalysisOptions, armthumb, 93);
	check_offset(RzAnalysisOptions, retpoline, 95);
	check_size(RzAnalysisOptions, 96);
	check_size(RHintCb, 8);
	check_offset(RzAnalysisILVM, vm, 8);
	check_size(RzAnalysisILVM, 16);
	check_offset(RzAnalysisDebugInfo, type_by_offset, 32);
	check_offset(RzAnalysisDebugInfo, dw, 64);
	check_offset(RzAnalysisDebugInfo, visited, 72);
	check_size(RzAnalysisDebugInfo, 80);
	check_size(RzAnalysisAddrHintRecord, 16);
	check_offset(RzAnalysisHint, fail, 32);
	check_offset(RzAnalysisHint, syntax, 64);
	check_offset(RzAnalysisHint, size, 96);
	check_offset(RzAnalysisHint, high, 116);
	check_offset(RzAnalysisHint, enum_name, 136);
	check_size(RzAnalysisHint, 144);
	check_offset(RzAnalysisBind, get_hint, 16);
	check_size(RzAnalysisBind, 24);
	check_offset(RzAnalysisVarAccess, type, 24);
	check_size(RzAnalysisVarAccess, 32);
	check_offset(RzAnalysisVarStoragePiece, storage, 8);
	check_size(RzAnalysisVarStoragePiece, 16);
	check_size(RzAnalysisVarStorage, 16);
	check_offset(RzAnalysisDwarfVariable, prefer_name, 32);
	check_offset(RzAnalysisDwarfVariable, cu_index, 52);
	check_size(RzAnalysisDwarfVariable, 56);
	check_offset(RzAnalysisVar, accesses, 40);
	check_offset(RzAnalysisVar, argnum, 164);
	check_offset(RzAnalysisVar, origin, 168);
	check_size(RzAnalysisVar, 184);
	check_offset(RzAnalysisDeclCoord, decl_file, 8);
	check_size(RzAnalysisDeclCoord, 16);
	check_offset(RzAnalysisVarGlobal, constraints, 48);
	check_offset(RzAnalysisVarGlobal, coord, 112);
	check_size(RzAnalysisVarGlobal, 128);
	check_offset(RzAnalysisDwarfFunction, name, 32);
	check_offset(RzAnalysisDwarfFunction, vtable_addr, 64);
	check_offset(RzAnalysisDwarfFunction, access, 144);
	check_size(RzAnalysisDwarfFunction, 152);
	check_offset(RzAnalysisValue, base, 16);
	check_offset(RzAnalysisValue, seg, 48);
	check_offset(RzAnalysisValue, plugin_specific, 72);
	check_size(RzAnalysisValue, 80);
	check_offset(RzAnalysisOp, type2, 24);
	check_offset(RzAnalysisOp, nopcode, 40);
	check_offset(RzAnalysisOp, id, 56);
	check_offset(RzAnalysisOp, jump, 72);
	check_offset(RzAnalysisOp, val, 104);
	check_offset(RzAnalysisOp, refptr, 608);
	check_offset(RzAnalysisOp, dst, 712);
	check_offset(RzAnalysisOp, il_op, 808);
	check_offset(RzAnalysisOp, disp, 840);
	check_offset(RzAnalysisOp, datatype, 1000);
	check_size(RzAnalysisOp, 1008);
	check_offset(RzAnalysisCond, arg, 8);
	check_size(RzAnalysisCond, 24);
	check_offset(RzAnalysisTaskItem, start_address, 24);
	check_size(RzAnalysisTaskItem, 32);
	check_offset(RzAnalysisXRef, type, 16);
	check_size(RzAnalysisXRef, 24);
	check_offset(RzAnalysisRefline, type, 24);
	check_offset(RzAnalysisRefline, direction, 28);
	check_size(RzAnalysisRefline, 32);
	check_offset(RzAnalysisCycleFrame, prev, 16);
	check_size(RzAnalysisCycleFrame, 24);
	check_offset(RzAnalysisCycleHook, cycles, 8);
	check_size(RzAnalysisCycleHook, 16);
	check_offset(RzAnalysisRefStr, cols, 8);
	check_size(RzAnalysisRefStr, 16);
	check_offset(RzAnalysisILInitStateVar, val, 8);
	check_size(RzAnalysisILInitStateVar, 16);
	check_offset(RzAnalysisILInitState, cb, 56);
	check_size(RzAnalysisILInitState, 64);
	check_offset(RzAnalysisILConfig, labels, 24);
	check_offset(RzAnalysisILConfig, init_state, 80);
	check_size(RzAnalysisILConfig, 88);
	check_offset(RzAnalysisILMem, base_buf, 8);
	check_size(RzAnalysisILMem, 16);
	check_offset(RzAnalysisILContext, memory, 16);
	check_size(RzAnalysisILContext, 72);
	check_offset(RzAnalysisPlugin, author, 32);
	check_offset(RzAnalysisPlugin, fileformat_type, 56);
	check_offset(RzAnalysisPlugin, analysis_mask, 88);
	check_offset(RzAnalysisPlugin, get_reg_profile, 120);
	check_offset(RzAnalysisPlugin, esil_fini, 144);
	check_size(RzAnalysisPlugin, 152);
	check_offset(RzILTraceMemOp, data_len, 44);
	check_size(RzILTraceMemOp, 48);
	check_offset(RzILTraceRegOp, value, 16);
	check_size(RzILTraceRegOp, 24);
	check_offset(RzILTraceInstruction, write_reg_ops, 32);
	check_offset(RzILTraceInstruction, read_reg_ops, 40);
	check_size(RzILTraceInstruction, 48);
	check_offset(RzAnalysisSpTrack, reg, 16);
	check_size(RzAnalysisSpTrack, 32);
	check_offset(RzAnalysisFcnVarsCache, arg_vars, 8);
	check_size(RzAnalysisFcnVarsCache, 16);
	check_offset(RzAnalysisMatchThreadInfo, percentage, 4);
	check_size(RzAnalysisMatchThreadInfo, 8);
	check_offset(RzAnalysisMatchOpt, user, 24);
	check_size(RzAnalysisMatchOpt, 32);
	check_offset(RzAnalysisMatchPair, similarity, 16);
	check_size(RzAnalysisMatchPair, 24);
	check_offset(RzAnalysisMatchResult, unmatch_b, 16);
	check_size(RzAnalysisMatchResult, 24);
	check_offset(RzAnalysisJmpTableParams, jmptbl_off, 32);
	check_offset(RzAnalysisJmpTableParams, sp, 64);
	check_offset(RzAnalysisJmpTableParams, relative, 80);
	check_size(RzAnalysisJmpTableParams, 88);
	check_offset(RzAnalysisData, len, 32);
	check_offset(RzAnalysisData, sbuf, 48);
	check_size(RzAnalysisData, 56);
	check_offset(RVTableContext, read_addr, 16);
	check_size(RVTableContext, 24);
	check_offset(RVTableInfo, methods, 8);
	check_size(RVTableInfo, 64);
	check_offset(RVTableMethodInfo, vtable_offset, 8);
	check_size(RVTableMethodInfo, 16);
	check_offset(RzCppVariableBook, class_var_list, 24);
	check_size(RzCppVariableBook, 32);
	check_offset(RzAnalysisMethod, method_type, 32);
	check_size(RzAnalysisMethod, 40);
	check_offset(RzAnalysisBaseClass, class_name, 16);
	check_size(RzAnalysisBaseClass, 24);
	check_offset(RzAnalysisVTable, size, 24);
	check_size(RzAnalysisVTable, 32);
	check_offset(RzSerializeAnalysisFunctionLoadCtx, piece_parser, 32);
	check_size(RzSerializeAnalysisFunctionLoadCtx, 40);
	check_offset(RzAnalysisEsilWord, str, 8);
	check_size(RzAnalysisEsilWord, 16);
	check_offset(RzAnalysisEsilSource, content, 8);
	check_size(RzAnalysisEsilSource, 16);
	check_offset(RzAnalysisEsil, address, 32);
	check_offset(RzAnalysisEsil, nowrite, 56);
	check_offset(RzAnalysisEsil, parse_goto_recursion_counter, 72);
	check_offset(RzAnalysisEsil, jump_target_set, 104);
	check_offset(RzAnalysisEsil, cur, 128);
	check_offset(RzAnalysisEsil, sources, 224);
	check_offset(RzAnalysisEsil, cb, 256);
	check_offset(RzAnalysisEsil, in_cmd_step, 364);
	check_offset(RzAnalysisEsil, config, 376);
	check_size(RzAnalysisEsil, 384);
	check_offset(RzAnalysisEsilInterruptHandler, fini, 32);
	check_size(RzAnalysisEsilInterruptHandler, 40);
	check_offset(RzAnalysisEsilRegChange, data, 8);
	check_size(RzAnalysisEsilRegChange, 16);
	check_offset(RzAnalysisEsilMemChange, data, 4);
	check_size(RzAnalysisEsilMemChange, 8);
	check_offset(RzAnalysisEsilTrace, arena, 24);
	check_offset(RzAnalysisEsilTrace, instructions, 152);
	check_size(RzAnalysisEsilTrace, 160);
	check_offset(RzAnalysisEsilCallbacks, mem_read, 32);
	check_offset(RzAnalysisEsilCallbacks, reg_read, 64);
	check_offset(RzAnalysisEsilCallbacks, reg_write, 80);
	check_size(RzAnalysisEsilCallbacks, 88);
	check_offset(RzAnalysisEsilInterState, emustack_max, 32);
	check_offset(RzAnalysisEsilInterState, callbacks_set, 144);
	check_size(RzAnalysisEsilInterState, 152);
	check_offset(RzEsilConfig, stack_depth, 24);
	check_offset(RzEsilConfig, addr_size, 56);
	check_offset(RzEsilConfig, iotrap, 81);
	check_offset(RzEsilConfig, mdev_range, 88);
	check_offset(RzEsilConfig, cmd_intr, 120);
	check_offset(RzEsilConfig, cmd_ioer, 144);
	check_size(RzEsilConfig, 152);
	check_offset(RzAnalysisRzilRegChange, data, 8);
	check_size(RzAnalysisRzilRegChange, 16);
	check_offset(RzAnalysisRzilMemChange, data, 4);
	check_size(RzAnalysisRzilMemChange, 8);
	check_offset(RzAnalysisEsilInterrupt, esil, 24);
	check_size(RzAnalysisEsilInterrupt, 32);
	check_offset(RzAnalysisEsilOp, type, 16);
	check_size(RzAnalysisEsilOp, 24);
	check_offset(RzAnalysisEsilEOffset, idx, 8);
	check_size(RzAnalysisEsilEOffset, 16);
	check_offset(RzAnalysisEsilBB, enter, 40);
	check_size(RzAnalysisEsilBB, 48);
	check_offset(RzAnalysisEsilMemoryRegion, size, 8);
	check_size(RzAnalysisEsilMemoryRegion, 16);
	check_offset(RzAsmOp, buf_asm, 88);
	check_offset(RzAsmOp, asm_toks, 168);
	check_size(RzAsmOp, 176);
	check_offset(RzAsmCode, code_offset, 32);
	check_offset(RzAsmCode, code_align, 48);
	check_size(RzAsmCode, 56);
	check_offset(RzAsmEqu, value, 8);
	check_size(RzAsmEqu, 16);
	check_offset(RzAsm, cpu, 32);
	check_offset(RzAsm, pc, 56);
	check_offset(RzAsm, binb, 88);
	check_offset(RzAsm, syscall, 184);
	check_offset(RzAsm, invhex, 216);
	check_offset(RzAsm, immdisp, 229);
	check_offset(RzAsm, pseudo, 244);
	check_size(RzAsm, 248);
	check_offset(RzAsmPlugin, cpus, 32);
	check_offset(RzAsmPlugin, endian, 60);
	check_offset(RzAsmPlugin, assemble, 88);
	check_offset(RzAsmPlugin, platforms, 120);
	check_offset(RzAsmPlugin, sw_breakpoint, 136);
	check_size(RzAsmPlugin, 144);
	check_offset(RzParse, subreg, 25);
	check_offset(RzParse, subrel_addr, 32);
	check_offset(RzParse, cur, 56);
	check_offset(RzParse, flag_get, 104);
	check_offset(RzParse, label_get, 112);
	check_size(RzParse, 120);
	check_offset(RzParsePlugin, parse, 32);
	check_offset(RzParsePlugin, replace, 64);
	check_size(RzParsePlugin, 72);
	check_offset(RzArchPlugin, p_parse, 16);
	check_size(RzArchPlugin, 24);
	check_offset(AnalysisLeAddrPair, reg_name, 16);
	check_size(AnalysisLeAddrPair, 24);
	check_offset(RzPlatformProfile, io_size, 32);
	check_offset(RzPlatformProfile, page_size, 64);
	check_offset(RzPlatformProfile, registers_extended, 88);
	check_size(RzPlatformProfile, 96);
	check_offset(RzPlatformTarget, profile, 16);
	check_size(RzPlatformTarget, 24);
	check_offset(RzPlatformItem, comment, 8);
	check_size(RzPlatformItem, 16);
	check_offset(RzPlatformTargetIndex, path, 8);
	check_size(RzPlatformTargetIndex, 16);
	check_offset(RzCore, rasm, 0);
	check_offset(RzCore, analysis, 16);
	check_offset(RzCore, bin, 32);
	check_offset(RzCore, config, 72);
	check_offset(RzCore, cons, 144);
	check_offset(RzCore, num, 168);
	check_offset(RzCore, flags, 1296);
	check_offset(RzCore, sys_path, 1872);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_arch_layout);
	return tests_passed != tests_run;
}

#else

static bool all_tests(void) {
	return tests_passed != tests_run;
}

#endif

mu_main(all_tests)
