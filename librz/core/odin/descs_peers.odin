// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions which other modules port at the same time, only needed until they are merged
package rz_core

import "core:c"

@(default_calling_convention = "c")
foreign _ {
	rz_alias_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_alias_list_cmd_base64_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_alias_list_cmd_plain_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyse_name_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_all_esil_functions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_all_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_appcall_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_basic_block_find_paths_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_basic_block_info_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_basic_block_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_class_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_base_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_base_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_base_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_class_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_graph_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_info_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_class_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_class_method_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_method_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_method_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_vtable_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_vtable_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_class_vtable_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_class_vtable_lookup_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_continue_until_addr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_continue_until_breakpoint_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_continue_until_call_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_continue_until_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_continue_until_except_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_continue_until_syscall_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_data_function_gaps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_data_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_data_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_data_kind_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_data_trampoline_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_devirtualize_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_esil_deinit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_esil_init_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_esil_init_mem_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_esil_init_mem_p_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_esil_init_mem_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_esil_init_p_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_add_nodepth_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_add_recu_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_address_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_function_all_opcode_stat_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_analyze_args_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_analyze_jmptable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_autoname_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_blocks_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_blocks_asciiart_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_blocks_color_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_blocks_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_blocks_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_blocks_edge_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_blocks_info_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_blocks_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_blocks_switch_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_cc_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_function_cc_load_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_cc_reg_usage_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_cc_set_get_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_count_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_create_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_describe_offset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_import_list_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_import_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_info_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_list_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_list_calls_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_list_in_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_opcode_stat_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_returns_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_setbits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_signature_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_signature_editor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_signature_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_function_signature_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_size_sum_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_stacksz_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_strings_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_function_type_matching_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_until_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_constraints_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_constraints_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_constraints_set_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_detect_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_dis_refs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_display_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_reads_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_regs_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_regs_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_regs_getref_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_regs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_regs_setref_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_stack_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_stack_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_stack_getref_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_stack_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_stack_setref_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_stackframe_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_function_vars_writes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_function_vars_xrefs_args_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_function_vars_xrefs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_function_vars_xrefs_vars_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_function_xrefs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_functions_map_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_functions_merge_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_constraints_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_constraints_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_global_variable_constraints_set_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_delete_byaddr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_delete_byname_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_retype_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_global_variable_xrefs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_graph_bb_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_callgraph_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_callgraph_global_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_cfg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_custom_clear_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_custom_edge_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_custom_edge_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_custom_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_custom_node_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_custom_node_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_dataref_global_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_dataref_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_format_choices :: proc(core: ^Core) -> [^]cstring ---
	rz_analysis_graph_icfg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_il_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_imports_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_line_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_normal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_refs_global_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_refs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_graph_xrefs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_arch_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_bits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_enum_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_fail_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_high_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_immbase_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_jump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_offset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_opcode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_optype_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_ptr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_ret_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_stackframe_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_syntax_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_del_val_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_list_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_hint_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_hint_set_arch_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_bits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_enum_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_fail_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_high_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_immbase_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_hint_set_jump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_offset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_opcode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_optype_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_ptr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_ret_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_stackframe_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_syntax_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_hint_set_val_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_info_show_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_list_struct_offsets_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_list_vtables_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_print_global_variable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_print_rtti_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_print_rtti_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_recover_all_classes_from_bin_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_recover_rtti_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_arenas_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_reg_arenas_hexdump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_arenas_pop_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_arenas_push_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_arenas_stack_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_arenas_swap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_arenas_write_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_arenas_zero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_cc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_cond_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_flags_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_flags_unset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_profile_comments_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_reg_profile_gdb_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_profile_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_reg_profile_open_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_reg_roles_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_reg_types_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_regs_args_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_regs_columns_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_regs_diff_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_regs_fpu_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_regs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_regs_prev_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_regs_references_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analysis_regs_valgroup_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_rtti_demangle_class_name_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_syscall_dump_assembly_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_syscall_dump_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_syscall_name_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_syscall_number_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_syscall_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_syscall_show_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_virtual_xrefs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_xrefs_copy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_from_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_xrefs_graph_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_xrefs_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analysis_xrefs_set_0_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_set_C_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_set_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_set_d_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_set_s_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_to_graph_cmd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analysis_xrefs_to_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analyze_all_consecutive_functions_in_section_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_data_references_to_code_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_function_calls_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_function_calls_to_imports_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_functions_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_functions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_objc_references_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_objc_stubs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_preludes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_all_unresolved_jumps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analyze_cycles_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_emu_fcn_find_args_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_emu_fcn_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_emulate_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_eval_expr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_eval_opcode_expr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_expr_help_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_insn_access_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_analyze_esil_int_list_load_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_int_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_sdb_query_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_sdb_reset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_esil_set_pc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_everything_experimental_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_everything_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_function_linked_offsets_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_n_bytes_desc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_n_bytes_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_n_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analyze_n_bytes_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_n_ins_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_n_ins_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analyze_n_ins_il_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_n_ins_il_pretty_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_n_ins_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_opcode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_recursively_all_function_types_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_simple_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_symbols_entries_flags_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_symbols_entries_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_analyze_value_to_maps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_analyze_xrefs_section_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_apply_signatures_from_sigdb_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_ascii_to_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_assembly_of_hex_alias_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_assembly_of_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_autoname_all_functions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_autoname_all_functions_noreturn_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_base64_decode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_base64_encode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_basefind_compute_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_block_decrease_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_block_flag_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_block_increase_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_block_max_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_calc_expr_show_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_calculate_command_time_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_calculate_expr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_calculate_string_length_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_check_between_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_base64_decode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_base64_encode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_catalog_json_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_clear_cop_gadget_cache_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_clear_jop_gadget_cache_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_clear_rop_gadget_cache_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_add_memory_watcher_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_addr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cmp_bits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cmp_disasm_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cmp_hex_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_hex_block_hexdiff_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cmp_hex_diff_lines_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_hexpair_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cmp_list_compare_watchers_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_cmp_remove_watcher_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_reset_watcher_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cmp_unified1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_unified2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_unified4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_unified8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_unified_disasm_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_unified_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_cmp_update_watcher_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_comments_in_n_instructions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cop_gadget_search_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_cop_search_stack_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_add_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_add_bp_module_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_add_bp_noreturn_func_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_add_cond_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_add_hw_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_add_watchpoint_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_allocate_maps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_bp_plugin_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_bp_set_expr_cur_offset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_bt_disable_bp_trace_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_bt_enable_bp_trace_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_bt_toggle_bp_trace_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_command_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_back_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_call_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_call_over_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_exception_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_execution_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_fork_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_mapped_io_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_ret_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_send_signal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_syscall_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_traptrace_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_unknown_call_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_continue_until_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_core_dump_generate_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_current_modules_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_deallocate_map_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_descriptor_close_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_descriptor_dup_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_descriptor_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_descriptor_open_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_descriptor_read_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_descriptor_seek_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_descriptor_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_disable_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_disable_bp_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_disable_bp_trace_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_display_bt_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_display_bt_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_display_bt_local_vars_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_display_bt_oneline_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_dmL_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_dmS_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_dmi_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_dmi_closest_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_dmi_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_dml_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_dump_maps_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_dump_maps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_dump_maps_writable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_enable_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_enable_bp_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_enable_bp_trace_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_esil_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_esil_continue_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_esil_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_esil_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_esil_step_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_esil_step_until_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_executable_path_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_handler_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_handler_set_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_heap_block_flag_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_heap_jemalloc_a_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_heap_jemalloc_b_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_heap_jemalloc_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_heap_jemalloc_e_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_heap_jemalloc_ei_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_inject_assembly_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_inject_egg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_inject_opcode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_inject_opcode_restore_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_inject_syscall_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_list_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_list_bp_indexes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_list_maps_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_list_maps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_list_trace_session_mmap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_load_trace_session_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_map_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_modules_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_name_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_attach_fd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_attach_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_attachable_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_pid_detach_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_display_forked_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_pid_select_forked_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_select_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_signal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_pid_thread_select_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_process_close_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_process_heap_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_process_heaps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_process_profile_edit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_process_profile_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_remove_all_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_remove_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_remove_bp_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_run_command_bp_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_save_trace_session_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_set_cond_bp_win_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_set_expr_bp_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_show_bp_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_show_cur_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_signal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_signal_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_signal_name_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_signal_number_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_signal_option_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_start_trace_session_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_back_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_cond_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_frame_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_line_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_over_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_prog_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_skip_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_until_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_until_flag_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_until_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_until_instr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_until_instr_regex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_step_until_optype_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_stop_trace_session_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_thread_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_toggle_bp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_toggle_bp_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_toggle_bp_trace_index_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_add_addrs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_calls_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_esils_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_graph_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_debug_trace_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_interactive_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_trace_tag_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_traces_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_traces_esil_delete_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_traces_esil_i_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_traces_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_debug_traces_reset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_wait_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_window_identify_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_debug_windows_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_detail_cop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_detail_jop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_detail_rop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassemble_recursively_from_current_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassemble_recursively_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassemble_recursively_no_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassemble_ropchain_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassemble_summarize_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassemble_summarize_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassemble_summarize_n_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_all_methods_class_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_all_possible_opcodes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_all_possible_opcodes_treeview_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_disassembly_basic_block_as_text_json_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_basic_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_function_summary_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_n_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_n_instrs_as_text_json_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_n_instructions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_disassembly_n_instructions_with_flow_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_eval_color_display_palette_css_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_highlight_current_instruction_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_highlight_instruction_word_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_highlight_list_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_highlight_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_eval_color_highlight_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_highlight_remove_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_list_current_theme_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_eval_color_list_help_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_list_reload_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_load_next_theme_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_load_previous_theme_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_load_theme_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_eval_color_set_colorful_palette_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_set_default_palette_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_eval_color_set_random_palette_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_force_quit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_force_quit_without_history_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_help_search_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_help_search_interactive_everything_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_help_search_interactive_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_help_search_interactive_settings_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_archs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_binary_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_class_apply_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_class_as_source_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_class_fields_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_class_methods_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_classes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_classes_to_struct_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_cop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_cur_export_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_cur_section_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_cur_segment_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_cur_symbol_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_demangle_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_demangle_lang_choices :: proc(core: ^Core) -> [^]cstring ---
	rz_cmd_info_demangle_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_dwarf_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_entry_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_entryexits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_exports_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_fields_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_guess_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_hashes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_imports_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_jop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_libs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_main_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_memory_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_pdb_download_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_pdb_load_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_pdb_show_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_plugins_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_purge_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_query_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_relocs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_resources_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_rop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_section_bars_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_info_sections_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_segments_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_signature_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_source_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_sourcelines_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_sourcelines_here_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_strings_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_structured_data_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_info_symbols_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_trycatch_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_versions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_whole_strings_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_info_xrefs_strings_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_jop_gadget_search_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_jop_search_stack_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_math_help_vars_details_cb :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> [^]Detail ---
	rz_cmd_pdb_extract_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_2bpp_tiles_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_8bit_hexpair_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_8bit_hexpair_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_asn1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_print_asn1_structure_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_axml_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_asm_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_bash_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_c_cpp_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_c_cpp_double_word_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_c_cpp_half_word_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_c_cpp_word_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_golang_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_java_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_json_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_kotlin_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_nodejs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_objc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_python_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_rizin_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_rust_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_swift_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_with_inst_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_byte_array_yara_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_apply_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_delete_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_delete_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_dot_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_format_named_dot_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_format_named_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_format_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_value_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_format_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_hash_cfg_algo_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_hash_cfg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_magic_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_print_pkcs7_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_pkcs8_pkey_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_print_protobuf_standard_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_protobuf_verbose_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_raw_colors_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_raw_gunzip_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_raw_gunzip_verbose_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_raw_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_raw_printable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_raw_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_timestamp_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_timestamp_dos_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_timestamp_hfs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_timestamp_ntfs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_timestamp_unix_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_print_x509_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_query_cop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_query_jop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_query_rop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_quit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_rop_gadget_search_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_rop_search_stack_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_assemble_1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_I_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_a_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_d_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_d_slash_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_d_slasha_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_e_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_f_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_fl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_assemble_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_assemble_i_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_l_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_m_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_o_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_s_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_sl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_assemble_t_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_assemble_tl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_blocks_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_cop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_cryptographic_material_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_deltified_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_graph_path_follow_calls_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_graph_path_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_hash_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_hash_entropy_fractional_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_hash_entropy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_hex_regex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_insn_offset_backwards_fallback_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_insn_offset_backwards_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_jop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_magic_bin_headers_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_search_magic_const_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_pattern_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_reference_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_reference_call_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_reference_execute_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_reference_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_reference_read_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_reference_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_rop_gadget_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_str_chunk_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_cmd_search_string_sensitive_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v1_range_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v2_range_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v4_range_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_alias_v8_range_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_search_value_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_cmd_shell_ascii_table_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_cat_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_cd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_clear_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_clippy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_cp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_date_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_diff_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_echo_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_env_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_exit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_flush_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_fortune_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_ls_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_mkdir_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_mv_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_pkill_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_pwd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_rm_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_sleep_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_sort_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_uname_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_uniq_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_shell_which_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_cmd_sizes_of_n_instructions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_comment_append_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_editor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_filelink_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_function_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_comment_function_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_function_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_comment_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_comment_unique_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_compare_and_set_core_num_value_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_convert_mne_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_core_autocomplete_rotate_theme :: proc(core: ^Core) -> [^]cstring ---
	rz_debug_drx_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_drx_unset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_info_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_memory_permission_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_arenas_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_reg_arenas_hexdump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_arenas_pop_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_arenas_push_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_arenas_stack_size_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_arenas_swap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_arenas_write_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_arenas_zero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_cc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_cond_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_flags_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_flags_unset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_profile_comments_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_reg_profile_gdb_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_profile_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_reg_profile_open_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_reg_roles_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_reg_types_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_regs_args_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_debug_regs_columns_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_regs_diff_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_regs_fpu_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_debug_regs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_regs_prev_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_debug_regs_references_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_debug_regs_valgroup_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_delete_global_imports_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_display_opcode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_compile_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_config_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_encoder_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_list_plugins_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_padding_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_reset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_show_config_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_syscall_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_egg_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_esil_of_assembly_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_esil_of_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_eval_bool_invert_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_eval_editor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_eval_expr_print_octal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_eval_getset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_eval_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_eval_readonly_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_eval_reset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_eval_spaces_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_eval_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_exec_cmd_if_core_num_value_negative_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_exec_cmd_if_core_num_value_nonzero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_exec_cmd_if_core_num_value_positive_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_exec_cmd_if_core_num_value_zero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_alias_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_append_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_color_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_comment_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_describe_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_describe_closest_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_describe_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_distance_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_exists_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_graph_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_hexdump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_length_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_list_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_list_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_local_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_local_list_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_local_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_local_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_move_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_ordinals_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_range_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_realname_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_relocate_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_space_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_space_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_space_move_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_space_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_space_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_space_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_space_stack_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_space_stack_pop_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_space_stack_push_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_tag_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_tag_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_tag_search_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_zone_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_zone_around_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_zone_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_flag_zone_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flag_zone_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flirt_create_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flirt_dump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flirt_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_flirt_scan_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_generate_random_number_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_generate_sequence_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_get_addr_references_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_global_imports_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_hash_bang_details_cb :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> [^]Detail ---
	rz_hash_bang_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_help_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_hex_of_assembly_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_hex_to_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_history_clear_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_history_list_or_exec_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_history_save_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_back_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_evaluate_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_over_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_over_until_addr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_skip_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_skip_until_addr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_skip_until_expr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_until_addr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_until_expr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_step_until_opt_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_trace_start_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_trace_stop_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_vm_initialize_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_vm_status_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_il_vm_step_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_vm_step_until_addr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_vm_step_until_addr_with_events_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_il_vm_step_with_events_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_input_any_key_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_input_conditional_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_input_msg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_input_prompt_echo_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_input_prompt_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_input_yank_hud_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_input_yesno_no_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_input_yesno_yes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_inquiry_analyze_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_inquiry_analyze_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_panel_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_panel_load_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_panel_store_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_config_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_disas_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_emu_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_graph_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_help_detail_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_help_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interactive_visual_management_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interpret_editor_2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interpret_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interpret_macro_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interpret_macro_multiple_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interpret_output_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interpret_pipe_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_interpret_script_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_last_cmd_status_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_last_output_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_list_cpu_details_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_list_mne_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_list_plugins_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_list_rizin_vars_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_list_signatures_in_sigdb_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_macros_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_macros_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_append_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_color_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_comment_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_describe_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_mark_distance_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_list_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_mark_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_mark_move_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_range_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_mark_realname_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_mark_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_data_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_data_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_data_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_data_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_data_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_format_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_format_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_format_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_format_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_hidden_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_hidden_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_hidden_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_hidden_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_list_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_magic_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_magic_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_magic_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_magic_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_space_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_space_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_space_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_space_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_space_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_8bit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_string_pascal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_utf8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_wide16_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_string_wide32_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_type_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_type_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_type_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_type_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_var_comment_append_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_var_comment_editor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_var_comment_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_var_comment_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_meta_var_reg_comment_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_meta_var_stack_comment_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_num_to_units_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_numeric_expr_to_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_arch_bits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_list_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_open_binary_reload_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_select_fd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_select_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_select_id_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_binary_show_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_close_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_close_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_core_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_exchange_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_list_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_open_malloc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_all_fd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_deprioritize_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_flags_global_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_flags_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_list_ascii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_list_cur_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_open_maps_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_open_maps_map_fd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_map_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_name_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_name_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_name_id_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_name_id_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_prioritize_binid_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_prioritize_fd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_prioritize_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_relocate_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_relocate_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_maps_resize_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_nobin_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_nobin_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_prioritize_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_prioritize_next_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_prioritize_next_rotate_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_prioritize_prev_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_show_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_open_use_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_open_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_phys2virt_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_plugins_asm_cpu_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_asm_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_bin_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_core_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_crypto_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_debug_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_demanglers_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_hash_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_io_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_lang_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_load_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_plugins_parser_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_plugins_unload_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_pointer_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_analysis_details_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_areas_no_functions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_binary_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_bitstream_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_bitstring_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_boundaries_prot_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_byte_bitstream_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_calls_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_columns_debug_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_columns_disassembly_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_columns_hex_annotated_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_columns_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_columns_hex_op_colored_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_columns_hex_words_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_commands_after_traps_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_current_block_json_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_delta_pointer_table_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_djb2_hash_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_0x00_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_0xff_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_bbs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_call_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_chisquare_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_d_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_entropy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_0x00_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_0x00_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_0xff_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_0xff_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_bbs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_bbs_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_call_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_call_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_chisquare_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_chisquare_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_entropy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_entropy_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_invalid_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_invalid_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_ioc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_ioc_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_jump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_jump_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_m_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_m_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_minentropy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_minentropy_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_printable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_printable_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_priv_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_priv_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_serialcorr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_serialcorr_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_stats_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_stats_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_z_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_equal_z_visual_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_invalid_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_ioc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_jump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_m_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_minentropy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_printable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_priv_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_serialcorr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_stats_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_two_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_equal_z_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_first_string_current_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_function_rzil_enriched_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_function_rzil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_alias_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_annotated_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_bits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_comments_alias_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_comments_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_emoji_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_format_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_hex2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_hex2l_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_hex4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_hex4l_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_hex8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_hex8l_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_hexii_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_hexless_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_hexless_words_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_hexpair_bytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_n_lines_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_oct_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexdump_signed_integer2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_signed_integer4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_signed_integer8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_signed_integer_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexdump_sparse_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_hexword_references_1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexword_references_2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexword_references_4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexword_references_8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_hexword_references_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_init_time_values_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_instr_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_instr_esil_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_instr_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_instr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_instr_opcodes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_instr_recursive_at_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_instr_recursive_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_instr_until_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_instructions_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_instructions_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_key_mosaic_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_key_randomart_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_minus_entropy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_minus_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_minus_table_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_op_analysis_color_map_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_operation_2swap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_4swap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_8swap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_and_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_div_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_mul_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_or_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_shl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_shr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_sub_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_operation_xor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pascal_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_pattern0_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern_debruijn_find_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern_debruijn_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern_latin_alphabet_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern_num_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_pattern_oxff_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_rising_and_falling_entropy_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_string_as_libcpp_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_string_c_cpp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_string_escaped_newlines_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_string_wrap_width_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_strings_current_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_url_encode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_url_encode_wide_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_url_encode_zero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_print_utf16be_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_utf16le_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_utf32be_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_utf32le_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_utf8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_print_value1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_value2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_value4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_value8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_print_value_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_project_open_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_project_open_no_bin_io_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_project_save_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_push_escaped_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_query_dump_json_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_query_sdb_get_set_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_query_shell_sdb_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_quit_kill_nosave_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_quit_kill_save_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_quit_nokill_nosave_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_quit_nokill_save_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_rebase_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_recover_all_golang_functions_strings_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_gdb_debug_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_gdb_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_io_system_run_cmd_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_mode_disable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_mode_enable_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_open_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_send_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_tcp_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_webserver_restart_fg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_webserver_start_fg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_remote_webserver_stop_fg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_binary_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_core_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_debug_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_debug_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_debug_rzrun_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_malloc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_nobin_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_nobin_headers_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_nobin_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_nobin_write_headers_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reopen_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_repeat_forward_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_resize_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_resize_human_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_resize_insert_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_resize_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_sdb_namespace_dump_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_sdb_namespace_load_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_asz_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_base_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_basicblock_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_begin_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_blocksize_backward_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_blocksize_forward_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_delta_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_end_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_function_current_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_history_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_seek_next_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_opcode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_padded_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_prev_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_redo_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_register_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_undo_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_seek_undo_reset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_set_active_tab_next_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_set_active_tab_zero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_set_last_eval_expr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_value_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_value_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_value_i1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_value_i2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_value_i4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_value_i8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_value_int_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_version_info_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_show_version_major_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_version_minor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_version_numeric_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_show_version_patch_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_system_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_system_to_cons_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_tasks_break_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_tasks_delete_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_tasks_delete_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_tasks_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_tasks_output_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_tasks_transient_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_tasks_wait_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_cc_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_cc_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_cc_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_define_from_format_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_define_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_enum_bitfield_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_enum_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_enum_c_nl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_enum_find_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_type_function_cc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_function_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_function_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_list_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_list_c_nl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_list_enum_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_list_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_list_noreturn_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_list_structure_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_list_typedef_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_list_union_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_noreturn_del_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_noreturn_del_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_open_editor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_open_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_open_sdb_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_print_hexstring_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_print_value_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_rename_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_structure_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_structure_c_nl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_typeclass_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_typeclass_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_type_typeclass_set_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_typedef_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_union_c_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_union_c_nl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_xrefs_function_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_type_xrefs_graph_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_type_xrefs_list_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_type_xrefs_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_virt2phys_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_1_dec_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_1_inc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_2_dec_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_2_inc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_4_dec_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_4_inc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_8_dec_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_8_inc_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_assembly_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_assembly_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_assembly_inside_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_assembly_opcode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_base64_decode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_base64_encode_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_bits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_block_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_cache_commit_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_cache_commit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_cache_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_write_cache_remove_all_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_cache_remove_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_debruijn_find_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_debruijn_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_duplicate_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_extend_hexbytes_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_extend_shift_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_extend_zero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_from_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_from_io_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_from_io_xchg_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_from_socket_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_hex_from_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_hex_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_length_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_mask_reset_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_mask_set_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_2byteswap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_4byteswap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_8byteswap_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_add_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_and_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_decrypt_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_div_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_encrypt_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_mul_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_or_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_sequence_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_shl_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_shr_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_sub_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_op_xor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_pcache_commit_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_pcache_list_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_write_random_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_unified_patch_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_unset_bits_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_value1_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_value2_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_value4_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_value8_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_value_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_wide_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_zero_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_write_zero_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_editor_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_yank_hex_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_hexpairs_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_hud_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_paste_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_string_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_string_print_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_to_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_yank_whole_file_handler :: proc(core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status ---
}
