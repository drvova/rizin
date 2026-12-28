// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_cmd.h>
#include <rz_agraph.h>
#include <rz_heap_glibc.h>
#include <rz_windows_heap.h>
#include <rz_basefind.h>
#include <rz_cmp.h>
#include <rz_gadget.h>
#include <rz_project.h>
#include "../../librz/core/core_private.h"
#include "minunit.h"

/**
 * librz/core/odin/abi.odin, command_abi.odin and visual_commands.odin mirror these structures and
 * have the same numbers.
 */
static bool test_core_layout(void) {
#if __linux__ && (__x86_64__ || __aarch64__)
	// Core_Plugin
	mu_assert_eq(offsetof(RzCorePlugin, analysis), 56, "RzCorePlugin.analysis");
	mu_assert_eq(sizeof(RzCorePlugin), 64, "RzCorePlugin");
	// Seek_Item
	mu_assert_eq(offsetof(RzCoreSeekItem, idx), 16, "RzCoreSeekItem.idx");
	mu_assert_eq(sizeof(RzCoreSeekItem), 24, "RzCoreSeekItem");
	// Core_File
	mu_assert_eq(offsetof(RzCoreFile, maps), 136, "RzCoreFile.maps");
	mu_assert_eq(offsetof(RzCoreFile, maps), 136, "RzCoreFile.maps");
	mu_assert_eq(sizeof(RzCoreFile), 192, "RzCoreFile");
	// Io_Map_Info
	mu_assert_eq(offsetof(RzCoreIOMapInfo, perm_orig), 8, "RzCoreIOMapInfo.perm_orig");
	mu_assert_eq(sizeof(RzCoreIOMapInfo), 16, "RzCoreIOMapInfo");
	// Core_Times
	mu_assert_eq(offsetof(RzCoreTimes, file_open_time), 16, "RzCoreTimes.file_open_time");
	mu_assert_eq(sizeof(RzCoreTimes), 24, "RzCoreTimes");
	// Autocomplete
	mu_assert_eq(offsetof(RzCoreAutocomplete, subcmds), 24, "RzCoreAutocomplete.subcmds");
	mu_assert_eq(sizeof(RzCoreAutocomplete), 32, "RzCoreAutocomplete");
	// Screen_Gadget
	mu_assert_eq(offsetof(RzCoreGadget, cmd), 16, "RzCoreGadget.cmd");
	mu_assert_eq(sizeof(RzCoreGadget), 24, "RzCoreGadget");
	// Address_Options
	mu_assert_eq(offsetof(RzCoreAddrOptions, use_spaces_around_delta), 16, "RzCoreAddrOptions.use_spaces_around_delta");
	mu_assert_eq(sizeof(RzCoreAddrOptions), 24, "RzCoreAddrOptions");
	// Address_Description
	mu_assert_eq(offsetof(RzCoreAddr, source_column), 76, "RzCoreAddr.source_column");
	mu_assert_eq(sizeof(RzCoreAddr), 80, "RzCoreAddr");
	// Task
	mu_assert_eq(offsetof(RzCoreTask, thread), 56, "RzCoreTask.thread");
	mu_assert_eq(offsetof(RzCoreTask, runner_user), 88, "RzCoreTask.runner_user");
	mu_assert_eq(sizeof(RzCoreTask), 96, "RzCoreTask");
	// Task_Scheduler
	mu_assert_eq(offsetof(RzCoreTaskScheduler, oneshot_running), 100, "RzCoreTaskScheduler.oneshot_running");
	mu_assert_eq(sizeof(RzCoreTaskScheduler), 104, "RzCoreTaskScheduler");
	// Seek_History
	mu_assert_eq(offsetof(RzCoreSeekHistory, saved_item), 120, "RzCoreSeekHistory.saved_item");
	mu_assert_eq(sizeof(RzCoreSeekHistory), 144, "RzCoreSeekHistory");
	// Core
	mu_assert_eq(offsetof(RzCore, config), 72, "RzCore.config");
	mu_assert_eq(offsetof(RzCore, offset), 88, "RzCore.offset");
	mu_assert_eq(offsetof(RzCore, cons), 144, "RzCore.cons");
	mu_assert_eq(offsetof(RzCore, root_cmd_descriptor), 200, "RzCore.root_cmd_descriptor");
	mu_assert_eq(offsetof(RzCore, parser), 1264, "RzCore.parser");
	mu_assert_eq(offsetof(RzCore, last_cmd_status), 1384, "RzCore.last_cmd_status");
	mu_assert_eq(offsetof(RzCore, rtr_host), 1408, "RzCore.rtr_host");
	mu_assert_eq(offsetof(RzCore, tasks), 1488, "RzCore.tasks");
	mu_assert_eq(offsetof(RzCore, seek_history), 1712, "RzCore.seek_history");
	mu_assert_eq(offsetof(RzCore, vmarks), 1896, "RzCore.vmarks");
	mu_assert_eq(offsetof(RzCore, offname_cache), 4008, "RzCore.offname_cache");
	mu_assert_eq(offsetof(RzCore, temporary_profile), 4016, "RzCore.temporary_profile");
	mu_assert_eq(sizeof(RzCore), 4024, "RzCore");
	// Symbol_Names
	mu_assert_eq(offsetof(RzBinSymNames, methflag), 80, "RzBinSymNames.methflag");
	mu_assert_eq(sizeof(RzBinSymNames), 88, "RzBinSymNames");
	// Disassembly_Text
	mu_assert_eq(offsetof(RzAnalysisDisasmText, text), 16, "RzAnalysisDisasmText.text");
	mu_assert_eq(sizeof(RzAnalysisDisasmText), 24, "RzAnalysisDisasmText");
	// Math_Options
	mu_assert_eq(sizeof(RzCoreMathOptions), 8, "RzCoreMathOptions");
	// Analysis_Name
	mu_assert_eq(offsetof(RzCoreAnalysisName, offset), 24, "RzCoreAnalysisName.offset");
	mu_assert_eq(sizeof(RzCoreAnalysisName), 32, "RzCoreAnalysisName");
	// Decoded_Bytes
	mu_assert_eq(offsetof(RzCoreDecodedBytes, as_op), 1008, "RzCoreDecodedBytes.as_op");
	mu_assert_eq(offsetof(RzCoreDecodedBytes, oplen), 1248, "RzCoreDecodedBytes.oplen");
	mu_assert_eq(sizeof(RzCoreDecodedBytes), 1256, "RzCoreDecodedBytes");
	// Il_Print_Options
	mu_assert_eq(offsetof(RzCoreILPrintOptions, vec), 8, "RzCoreILPrintOptions.vec");
	mu_assert_eq(sizeof(RzCoreILPrintOptions), 16, "RzCoreILPrintOptions");
	// Asm_Hit
	mu_assert_eq(offsetof(RzCoreAsmHit, valid), 20, "RzCoreAsmHit.valid");
	mu_assert_eq(sizeof(RzCoreAsmHit), 24, "RzCoreAsmHit");
	// Disassembly_Options
	mu_assert_eq(offsetof(RzCoreDisasmOptions, vec), 16, "RzCoreDisasmOptions.vec");
	mu_assert_eq(sizeof(RzCoreDisasmOptions), 24, "RzCoreDisasmOptions");
	// Disassembly_Op
	mu_assert_eq(offsetof(RzCoreDisasmOp, assembly_colored), 32, "RzCoreDisasmOp.assembly_colored");
	mu_assert_eq(sizeof(RzCoreDisasmOp), 40, "RzCoreDisasmOp");
	// Bin_Filter
	mu_assert_eq(offsetof(RzCoreBinFilter, name), 8, "RzCoreBinFilter.name");
	mu_assert_eq(sizeof(RzCoreBinFilter), 16, "RzCoreBinFilter");
	// Statistics_Item
	mu_assert_eq(offsetof(RzCoreAnalysisStatsItem, perm), 40, "RzCoreAnalysisStatsItem.perm");
	mu_assert_eq(sizeof(RzCoreAnalysisStatsItem), 44, "RzCoreAnalysisStatsItem");
	// Statistics
	mu_assert_eq(offsetof(RzCoreAnalysisStats, blocks), 24, "RzCoreAnalysisStats.blocks");
	mu_assert_eq(sizeof(RzCoreAnalysisStats), 80, "RzCoreAnalysisStats");
	// Command_Output
	mu_assert_eq(offsetof(RzCmdStateOutput, d), 8, "RzCmdStateOutput.d");
	mu_assert_eq(sizeof(RzCmdStateOutput), 16, "RzCmdStateOutput");
	// Parsed_Args
	mu_assert_eq(offsetof(RzCmdParsedArgs, extra), 24, "RzCmdParsedArgs.extra");
	mu_assert_eq(sizeof(RzCmdParsedArgs), 32, "RzCmdParsedArgs");
	// Command_Macro
	mu_assert_eq(offsetof(RzCmdMacro, code), 24, "RzCmdMacro.code");
	mu_assert_eq(sizeof(RzCmdMacro), 32, "RzCmdMacro");
	// Legacy_Command
	mu_assert_eq(offsetof(RzCmdItem, callback), 64, "RzCmdItem.callback");
	mu_assert_eq(sizeof(RzCmdItem), 72, "RzCmdItem");
	// Command_Aliases
	mu_assert_eq(offsetof(RzCmdAlias, remote), 24, "RzCmdAlias.remote");
	mu_assert_eq(sizeof(RzCmdAlias), 32, "RzCmdAlias");
	// Detail_Entry
	mu_assert_eq(offsetof(RzCmdDescDetailEntry, arg_str), 16, "RzCmdDescDetailEntry.arg_str");
	mu_assert_eq(sizeof(RzCmdDescDetailEntry), 24, "RzCmdDescDetailEntry");
	// Detail
	mu_assert_eq(offsetof(RzCmdDescDetail, entries), 8, "RzCmdDescDetail.entries");
	mu_assert_eq(sizeof(RzCmdDescDetail), 16, "RzCmdDescDetail");
	// Descriptor_Argument
	mu_assert_eq(offsetof(RzCmdDescArg, choices.choices_cb), 40, "RzCmdDescArg.choices.choices_cb");
	mu_assert_eq(sizeof(RzCmdDescArg), 48, "RzCmdDescArg");
	// Descriptor_Help
	mu_assert_eq(offsetof(RzCmdDescHelp, args), 64, "RzCmdDescHelp.args");
	mu_assert_eq(sizeof(RzCmdDescHelp), 72, "RzCmdDescHelp");
	// Command_Descriptor
	mu_assert_eq(offsetof(RzCmdDesc, children), 32, "RzCmdDesc.children");
	mu_assert_eq(offsetof(RzCmdDesc, d), 96, "RzCmdDesc.d");
	mu_assert_eq(sizeof(RzCmdDesc), 120, "RzCmdDesc");
	// Command_Registry
	mu_assert_eq(offsetof(RzCmd, aliases), 2056, "RzCmd.aliases");
	mu_assert_eq(offsetof(RzCmd, batch), 2129, "RzCmd.batch");
	mu_assert_eq(sizeof(RzCmd), 2136, "RzCmd");
	// Legacy_Command_Descriptor
	mu_assert_eq(offsetof(RzCmdDescriptor, sub), 32, "RzCmdDescriptor.sub");
	mu_assert_eq(sizeof(RzCmdDescriptor), 1048, "RzCmdDescriptor");
	// Glibc_Arena
	mu_assert_eq(offsetof(MallocState, fastbinsY), 16, "MallocState.fastbinsY");
	mu_assert_eq(offsetof(MallocState, top), 96, "MallocState.top");
	mu_assert_eq(offsetof(MallocState, bins), 112, "MallocState.bins");
	mu_assert_eq(offsetof(MallocState, binmap), 2144, "MallocState.binmap");
	mu_assert_eq(offsetof(MallocState, next), 2160, "MallocState.next");
	mu_assert_eq(offsetof(MallocState, max_system_mem), 2192, "MallocState.max_system_mem");
	mu_assert_eq(sizeof(MallocState), 2200, "MallocState");
	// Glibc_Chunk_Item
	mu_assert_eq(offsetof(RzHeapChunkListItem, size), 8, "RzHeapChunkListItem.size");
	mu_assert_eq(offsetof(RzHeapChunkListItem, status), 16, "RzHeapChunkListItem.status");
	mu_assert_eq(sizeof(RzHeapChunkListItem), 24, "RzHeapChunkListItem");
	// Glibc_Arena_Item
	mu_assert_eq(offsetof(RzArenaListItem, type), 8, "RzArenaListItem.type");
	mu_assert_eq(offsetof(RzArenaListItem, arena), 16, "RzArenaListItem.arena");
	mu_assert_eq(sizeof(RzArenaListItem), 24, "RzArenaListItem");
	// Glibc_Chunk_Info
	mu_assert_eq(offsetof(RzHeapChunkSimple, non_main_arena), 24, "RzHeapChunkSimple.non_main_arena");
	mu_assert_eq(offsetof(RzHeapChunkSimple, prev_inuse), 25, "RzHeapChunkSimple.prev_inuse");
	mu_assert_eq(offsetof(RzHeapChunkSimple, is_mmapped), 26, "RzHeapChunkSimple.is_mmapped");
	mu_assert_eq(offsetof(RzHeapChunkSimple, fd), 32, "RzHeapChunkSimple.fd");
	mu_assert_eq(offsetof(RzHeapChunkSimple, bk_nextsize), 56, "RzHeapChunkSimple.bk_nextsize");
	mu_assert_eq(sizeof(RzHeapChunkSimple), 64, "RzHeapChunkSimple");
	// Glibc_Bin
	mu_assert_eq(offsetof(RzHeapBin, bin_num), 32, "RzHeapBin.bin_num");
	mu_assert_eq(offsetof(RzHeapBin, type), 40, "RzHeapBin.type");
	mu_assert_eq(offsetof(RzHeapBin, chunks), 48, "RzHeapBin.chunks");
	mu_assert_eq(offsetof(RzHeapBin, message), 56, "RzHeapBin.message");
	mu_assert_eq(sizeof(RzHeapBin), 64, "RzHeapBin");
	// Glibc_Chunk
	mu_assert_eq(offsetof(RzHeapChunk, size), 8, "RzHeapChunk.size");
	mu_assert_eq(offsetof(RzHeapChunk, bk_nextsize), 40, "RzHeapChunk.bk_nextsize");
	mu_assert_eq(sizeof(RzHeapChunk), 48, "RzHeapChunk");
	// Heap_Graph
	mu_assert_eq(offsetof(RzAGraph, can), 8, "RzAGraph.can");
	mu_assert_eq(offsetof(RzAGraph, layout), 64, "RzAGraph.layout");
	// Windows_Heap_Config
	mu_assert_eq(offsetof(RzWindowsHeapConfig, build_number), 4, "RzWindowsHeapConfig.build_number");
	mu_assert_eq(offsetof(RzWindowsHeapConfig, entry), 8, "RzWindowsHeapConfig.entry");
	mu_assert_eq(offsetof(RzWindowsHeapConfig, segment), 44, "RzWindowsHeapConfig.segment");
	mu_assert_eq(offsetof(RzWindowsHeapConfig, heap), 84, "RzWindowsHeapConfig.heap");
	mu_assert_eq(offsetof(RzWindowsHeapConfig, entry_granularity), 144, "RzWindowsHeapConfig.entry_granularity");
	mu_assert_eq(sizeof(RzWindowsHeapConfig), 148, "RzWindowsHeapConfig");
	// Windows_Heap_Entry
	mu_assert_eq(offsetof(RzWindowsHeapEntry, flags), 24, "RzWindowsHeapEntry.flags");
	mu_assert_eq(offsetof(RzWindowsHeapEntry, is_busy), 26, "RzWindowsHeapEntry.is_busy");
	mu_assert_eq(sizeof(RzWindowsHeapEntry), 32, "RzWindowsHeapEntry");
	// Windows_Heap_Info
	mu_assert_eq(offsetof(RzWindowsHeapInfo, segment_signature), 24, "RzWindowsHeapInfo.segment_signature");
	mu_assert_eq(offsetof(RzWindowsHeapInfo, encoding), 40, "RzWindowsHeapInfo.encoding");
	mu_assert_eq(offsetof(RzWindowsHeapInfo, front_end_heap_type), 60, "RzWindowsHeapInfo.front_end_heap_type");
	mu_assert_eq(offsetof(RzWindowsHeapInfo, front_end_heap), 64, "RzWindowsHeapInfo.front_end_heap");
	mu_assert_eq(offsetof(RzWindowsHeapInfo, free_blocks), 80, "RzWindowsHeapInfo.free_blocks");
	mu_assert_eq(sizeof(RzWindowsHeapInfo), 88, "RzWindowsHeapInfo");
	// Last values of the enumerations
	mu_assert_eq(RZ_CMD_STATUS_EXIT, 5, "RZ_CMD_STATUS_EXIT");
	mu_assert_eq(RZ_CMD_ARG_TYPE_EVAL_KEY, 12, "RZ_CMD_ARG_TYPE_EVAL_KEY");
	mu_assert_eq(RZ_CMD_ARG_TYPE_PF_FDF_FILE, 28, "RZ_CMD_ARG_TYPE_PF_FDF_FILE");
	mu_assert_eq(RZ_CMD_ESCAPE_SINGLE_QUOTED_ARG, 4, "RZ_CMD_ESCAPE_SINGLE_QUOTED_ARG");
	mu_assert_eq(RZ_OUTPUT_MODE_STR_BUF, 512, "RZ_OUTPUT_MODE_STR_BUF");
	mu_assert_eq(RZ_CMD_DESC_TYPE_ARGV_STATE, 5, "RZ_CMD_DESC_TYPE_ARGV_STATE");
	mu_assert_eq(RZ_CORE_TASK_STATE_DONE, 3, "RZ_CORE_TASK_STATE_DONE");
	mu_assert_eq(RZ_CORE_ANALYSIS_NAME_TYPE_ADDRESS, 3, "RZ_CORE_ANALYSIS_NAME_TYPE_ADDRESS");
	mu_assert_eq(RZ_CORE_ANALYSIS_EXPERIMENTAL, 2, "RZ_CORE_ANALYSIS_EXPERIMENTAL");
	mu_assert_eq(RZ_CORE_GRAPH_FORMAT_UNK, 8, "RZ_CORE_GRAPH_FORMAT_UNK");
	mu_assert_eq(RZ_CORE_GRAPH_TYPE_UNK, 13, "RZ_CORE_GRAPH_TYPE_UNK");
	mu_assert_eq(RZ_CORE_PRINT_FORMAT_TYPE_INVALID, 3, "RZ_CORE_PRINT_FORMAT_TYPE_INVALID");
	mu_assert_eq(RZ_CORE_DISASM_STRINGS_MODE_FUNCTION, 3, "RZ_CORE_DISASM_STRINGS_MODE_FUNCTION");
	// agraph_abi.odin, compare.odin, memory_watcher.odin, basefind.odin and gadget_registers.odin have the types below
	// Ascii_Node
	mu_assert_eq(offsetof(RzANode, x), 24, "RzANode.x");
	mu_assert_eq(offsetof(RzANode, shortcut_w), 68, "RzANode.shortcut_w");
	mu_assert_eq(offsetof(RzANode, offset), 80, "RzANode.offset");
	mu_assert_eq(sizeof(RzANode), 88, "RzANode");
	// Ascii_Graph_Hits
	mu_assert_eq(offsetof(RzAGraphHits, word_nth), 64, "RzAGraphHits.word_nth");
	mu_assert_eq(sizeof(RzAGraphHits), 72, "RzAGraphHits");
	// Ascii_Graph
	mu_assert_eq(offsetof(RzAGraph, layout), 64, "RzAGraph.layout");
	mu_assert_eq(offsetof(RzAGraph, is_interactive), 86, "RzAGraph.is_interactive");
	mu_assert_eq(offsetof(RzAGraph, update_seek_on), 104, "RzAGraph.update_seek_on");
	mu_assert_eq(offsetof(RzAGraph, on_curnode_change), 128, "RzAGraph.on_curnode_change");
	mu_assert_eq(offsetof(RzAGraph, has_dummy_nodes), 147, "RzAGraph.has_dummy_nodes");
	mu_assert_eq(offsetof(RzAGraph, back_edges), 168, "RzAGraph.back_edges");
	mu_assert_eq(offsetof(RzAGraph, ghits), 224, "RzAGraph.ghits");
	mu_assert_eq(sizeof(RzAGraph), 304, "RzAGraph");
	// Comparison
	mu_assert_eq(offsetof(RzCompareData, same), 4, "RzCompareData.same");
	mu_assert_eq(offsetof(RzCompareData, addr2), 32, "RzCompareData.addr2");
	mu_assert_eq(sizeof(RzCompareData), 40, "RzCompareData");
	// Memory_Watcher
	mu_assert_eq(offsetof(RzCoreCmpWatcher, cmd), 12, "RzCoreCmpWatcher.cmd");
	mu_assert_eq(offsetof(RzCoreCmpWatcher, odata), 48, "RzCoreCmpWatcher.odata");
	mu_assert_eq(sizeof(RzCoreCmpWatcher), 64, "RzCoreCmpWatcher");
	// Basefind_Score
	mu_assert_eq(offsetof(RzBaseFindScore, score), 8, "RzBaseFindScore.score");
	mu_assert_eq(sizeof(RzBaseFindScore), 16, "RzBaseFindScore");
	// Basefind_Thread_Info
	mu_assert_eq(offsetof(RzBaseFindThreadInfo, begin_address), 8, "RzBaseFindThreadInfo.begin_address");
	mu_assert_eq(offsetof(RzBaseFindThreadInfo, percentage), 32, "RzBaseFindThreadInfo.percentage");
	mu_assert_eq(sizeof(RzBaseFindThreadInfo), 40, "RzBaseFindThreadInfo");
	// Basefind_Options
	mu_assert_eq(offsetof(RzBaseFindOpt, start_address), 8, "RzBaseFindOpt.start_address");
	mu_assert_eq(offsetof(RzBaseFindOpt, callback), 40, "RzBaseFindOpt.callback");
	mu_assert_eq(sizeof(RzBaseFindOpt), 56, "RzBaseFindOpt");
	// Gadget_Register
	mu_assert_eq(offsetof(RzGadgetRegInfo, is_mem_write), 12, "RzGadgetRegInfo.is_mem_write");
	mu_assert_eq(offsetof(RzGadgetRegInfo, init_val), 16, "RzGadgetRegInfo.init_val");
	mu_assert_eq(sizeof(RzGadgetRegInfo), 48, "RzGadgetRegInfo");
	// Gadget_Info
	mu_assert_eq(offsetof(RzGadgetInfo, is_syscall), 29, "RzGadgetInfo.is_syscall");
	mu_assert_eq(offsetof(RzGadgetInfo, dependencies), 48, "RzGadgetInfo.dependencies");
	mu_assert_eq(sizeof(RzGadgetInfo), 56, "RzGadgetInfo");
	// Gadget_Cache_Node
	mu_assert_eq(offsetof(RzGadgetCacheNode, delay_size), 40, "RzGadgetCacheNode.delay_size");
	mu_assert_eq(sizeof(RzGadgetCacheNode), 48, "RzGadgetCacheNode");
	// Gadget_Constraint
	mu_assert_eq(offsetof(RzGadgetConstraint, args), 8, "RzGadgetConstraint.args");
	mu_assert_eq(sizeof(RzGadgetConstraint), 48, "RzGadgetConstraint");
	// Gadget_Search_Context
	mu_assert_eq(offsetof(RzGadgetSearchContext, greparg), 24, "RzGadgetSearchContext.greparg");
	mu_assert_eq(offsetof(RzGadgetSearchContext, mask), 44, "RzGadgetSearchContext.mask");
	mu_assert_eq(offsetof(RzGadgetSearchContext, max_count), 72, "RzGadgetSearchContext.max_count");
	mu_assert_eq(offsetof(RzGadgetSearchContext, constraints), 128, "RzGadgetSearchContext.constraints");
	mu_assert_eq(sizeof(RzGadgetSearchContext), 136, "RzGadgetSearchContext");
	mu_assert_eq(RZ_CORE_TASK_JOIN_ERR_ALL_NO_SEM, 4, "RZ_CORE_TASK_JOIN_ERR_ALL_NO_SEM");
	mu_assert_eq(RZ_PROJECT_ERR_UNKNOWN, 8, "RZ_PROJECT_ERR_UNKNOWN");
	mu_assert_eq(offsetof(RzAGraph, need_reload_nodes), 112, "RzAGraph.need_reload_nodes");
	mu_assert_eq(offsetof(RzAGraph, intr), 296, "RzAGraph.intr");
	// Visual_Tab
	mu_assert_eq(offsetof(RzCoreVisualTab, name), 80, "RzCoreVisualTab.name");
	mu_assert_eq(sizeof(RzCoreVisualTab), 112, "RzCoreVisualTab");
	// Visual_Util
	mu_assert_eq(offsetof(RzVisualUtil, numbuf_i), 1080, "RzVisualUtil.numbuf_i");
	mu_assert_eq(sizeof(RzVisualUtil), 1088, "RzVisualUtil");
	// Visual_View
	mu_assert_eq(offsetof(RzCoreVisualView, printMode), 72, "RzCoreVisualView.printMode");
	mu_assert_eq(sizeof(RzCoreVisualView), 96, "RzCoreVisualView");
	// Visual
	mu_assert_eq(offsetof(RzCoreVisual, printidx), 12, "RzCoreVisual.printidx");
	mu_assert_eq(offsetof(RzCoreVisual, splitPtr), 56, "RzCoreVisual.splitPtr");
	mu_assert_eq(offsetof(RzCoreVisual, panels_root), 88, "RzCoreVisual.panels_root");
	mu_assert_eq(offsetof(RzCoreVisual, util), 112, "RzCoreVisual.util");
	mu_assert_eq(sizeof(RzCoreVisual), 1200, "RzCoreVisual");
	mu_assert_eq(RZ_CORE_VISUAL_MODE_CD, 4, "RZ_CORE_VISUAL_MODE_CD");
	// Panels
	mu_assert_eq(offsetof(RzPanelModel, filter), 96, "RzPanelModel.filter");
	mu_assert_eq(sizeof(RzPanelModel), 160, "RzPanelModel");
	mu_assert_eq(sizeof(RzPanelView), 52, "RzPanelView");
	mu_assert_eq(sizeof(RzPanelsMenuItem), 88, "RzPanelsMenuItem");
	mu_assert_eq(sizeof(RzPanelsMenu), 32, "RzPanelsMenu");
	mu_assert_eq(offsetof(RzPanelsTab, panels_menu), 40, "RzPanelsTab.panels_menu");
	mu_assert_eq(offsetof(RzPanelsTab, name), 96, "RzPanelsTab.name");
	mu_assert_eq(sizeof(RzPanelsTab), 112, "RzPanelsTab");
	mu_assert_eq(offsetof(RzPanelsRoot, active_tab), 64, "RzPanelsRoot.active_tab");
	mu_assert_eq(sizeof(RzPanelsRoot), 96, "RzPanelsRoot");
	mu_assert_eq(NONE, 2, "NONE");
	mu_assert_eq(PANEL_MODE_HELP, 4, "PANEL_MODE_HELP");
	mu_assert_eq(QUIT, 3, "QUIT");
#endif
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_core_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
