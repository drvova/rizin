// SPDX-FileCopyrightText: 2020 HoundThe <cgkajm@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_analysis.h>
#include <rz_util.h>
#include <rz_util/rz_graph_drawable.h>
#include "minunit.h"
#include "analysis_private.h"

bool test_inherit_graph_creation() {
	RzCore *core = rz_core_new();
	rz_core_cmd0(core, "ac A");
	rz_core_cmd0(core, "ac B");
	rz_core_cmd0(core, "ac C");
	rz_core_cmd0(core, "ac D");
	rz_core_cmd0(core, "acb B A");
	rz_core_cmd0(core, "acb C A");
	rz_core_cmd0(core, "acb D B");
	rz_core_cmd0(core, "acb D C");
	RzGraph *graph = rz_analysis_class_get_inheritance_graph(core->analysis);
	mu_assert_notnull(graph, "Couldn't create the graph");
	mu_assert_eq(rz_graph_count_nodes(graph), 4, "Wrong node count");

	RzIterator iter = (RzIterator){ 0 };
	mu_assert_true(rz_graph_get_nodes(graph, &iter), "get_nodes iterator");
	RzGraphNode *node;
	int i = 0;
	rz_iterator_foreach(&iter, node) {
		const RzGraphNodeInfo *info = rz_graph_node_get_data(node);
		switch (i++) {
		case 0:
			mu_assert_streq(info->def.title, "A", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 2, "Wrong node out-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter A");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "B", "Wrong node name");
						break;
					case 1:
						mu_assert_streq(out_info->def.title, "C", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 1:
			mu_assert_streq(info->def.title, "B", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 1, "Wrong node out-nodes");
			mu_assert_eq(rz_graph_in_degree(graph, node), 1, "Wrong node in-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter B");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "D", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 2:
			mu_assert_streq(info->def.title, "C", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 1, "Wrong node out-nodes");
			mu_assert_eq(rz_graph_in_degree(graph, node), 1, "Wrong node in-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter C");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "D", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 3:
			mu_assert_streq(info->def.title, "D", "Wrong node name");
			mu_assert_eq(rz_graph_in_degree(graph, node), 2, "Wrong node in-nodes");
			break;
		default:
			break;
		}
	}
	rz_iterator_fini(&iter);

	rz_core_free(core);
	rz_graph_free(graph);
	mu_end;
}

bool test_class_method_access() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_class_create(analysis, "Aeropause");
	RzAnalysisMethod meth = { .name = "some_method", .real_name = "some_method<char, int>", .addr = 0x1337, .vtable_offset = -1 };
	mu_assert_eq(rz_analysis_class_method_set(analysis, "Aeropause", &meth), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "set");
	// leaked the content of the attribute
	mu_assert_true(rz_analysis_class_method_exists(analysis, "Aeropause", "some_method"), "exists");
	mu_assert_false(rz_analysis_class_method_exists(analysis, "Aeropause", "other"), "does not exist");

	RzAnalysisMethod got;
	mu_assert_eq(rz_analysis_class_method_get(analysis, "Aeropause", "some_method", &got), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "get");
	mu_assert_streq(got.real_name, "some_method<char, int>", "real name with a separator");
	rz_analysis_class_method_fini(&got);

	mu_assert_eq(rz_analysis_class_method_rename(analysis, "Aeropause", "some_method", "f<a, b>"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "rename");
	mu_assert_eq(rz_analysis_class_method_get(analysis, "Aeropause", "f<a, b>", &got), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "get renamed");
	mu_assert_streq(got.name, "f_a__b_", "name");
	mu_assert_streq(got.real_name, "f<a, b>", "renamed real name with a separator");
	mu_assert_eq(got.addr, 0x1337, "address");
	rz_analysis_class_method_fini(&got);
	mu_assert_eq(rz_analysis_class_method_delete(analysis, "Aeropause", "f<a, b>"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "delete");
	mu_assert_null(sdb_const_get(analysis->sdb_classes_attrs, "attrtypes.Aeropause"), "no attributes");
	rz_analysis_free(analysis);
	mu_end;
}

bool test_class_rename_unsanitized() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_class_create(analysis, "std.vector<int>");
	rz_analysis_class_create(analysis, "Derived");
	RzAnalysisMethod meth = { .name = "push", .real_name = "push", .addr = 0x1337, .vtable_offset = -1 };
	rz_analysis_class_method_set(analysis, "std.vector<int>", &meth);
	RzAnalysisBaseClass base = { .class_name = "std.vector<int>", .offset = 8 };
	mu_assert_eq(rz_analysis_class_base_set(analysis, "Derived", &base), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "base set");
	rz_analysis_class_base_fini(&(RzAnalysisBaseClass){ .id = base.id });
	base.id = NULL;
	mu_assert_eq(rz_analysis_class_base_set(analysis, "Derived", &base), RZ_ANALYSIS_CLASS_ERR_OTHER, "same base again");

	mu_assert_eq(rz_analysis_class_rename(analysis, "std.vector<int>", "std.vector<a,b>"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "rename");
	mu_assert_true(rz_analysis_class_method_exists(analysis, "std.vector<a,b>", "push"), "method of the renamed class");
	mu_assert_false(rz_analysis_class_method_exists(analysis, "std.vector<int>", "push"), "method of the old class");
	RzVector *bases = rz_analysis_class_base_get_all(analysis, "Derived");
	mu_assert_eq(rz_vector_len(bases), 1, "bases");
	mu_assert_streq(((RzAnalysisBaseClass *)rz_vector_index_ptr(bases, 0))->class_name, "std_vector_a_b_", "renamed base");
	mu_assert_eq(((RzAnalysisBaseClass *)rz_vector_index_ptr(bases, 0))->offset, 8, "offset of the renamed base");
	rz_vector_free(bases);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_class_set_nonexistent() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_class_create(analysis, "Base");
	RzAnalysisBaseClass base = { .class_name = "Base" };
	mu_assert_eq(rz_analysis_class_base_set(analysis, "Later", &base), RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_CLASS, "base of no class");
	RzAnalysisVTable vtable = { .addr = 0x1337 };
	mu_assert_eq(rz_analysis_class_vtable_set(analysis, "Later", &vtable), RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_CLASS, "vtable of no class");

	// the failed calls must not leave an id behind which was never written
	rz_analysis_class_create(analysis, "Later");
	mu_assert_eq(rz_analysis_class_base_set(analysis, "Later", &base), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "base");
	mu_assert_streq(base.id, "0", "id of the base");
	mu_assert_eq(rz_analysis_class_vtable_set(analysis, "Later", &vtable), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "vtable");
	mu_assert_streq(vtable.id, "0", "id of the vtable");
	free(base.id);
	rz_analysis_class_vtable_fini(&vtable);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_class_flags() {
	RzCore *core = rz_core_new();
	RzAnalysis *analysis = core->analysis;
	rz_analysis_class_create(analysis, "org.Some");
	RzAnalysisMethod meth = { .name = "run", .real_name = "run", .addr = 0x1337, .vtable_offset = -1 };
	rz_analysis_class_method_set(analysis, "org.Some", &meth);
	RzAnalysisVTable vtable = { .addr = 0x4242 };
	rz_analysis_class_vtable_set(analysis, "org.Some", &vtable);
	mu_assert_notnull(rz_flag_get_i(core->flags, 0x1337), "flag of the method");
	mu_assert_notnull(rz_flag_get_i(core->flags, 0x4242), "flag of the vtable");
	mu_assert_eq(rz_analysis_class_rename(analysis, "org.Some", "Other"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "rename");
	mu_assert_notnull(rz_flag_get(core->flags, "method.Other.run"), "renamed flag of the method");
	mu_assert_notnull(rz_flag_get(core->flags, "vtable.Other.0"), "renamed flag of the vtable");
	mu_assert_eq(rz_analysis_class_rename(analysis, "Other", "org.Some"), RZ_ANALYSIS_CLASS_ERR_SUCCESS, "rename back");
	rz_analysis_class_vtable_delete(analysis, "org.Some", vtable.id);
	mu_assert_null(rz_flag_get_i(core->flags, 0x4242), "flag of the deleted vtable");
	rz_analysis_class_delete(analysis, "org.Some");
	mu_assert_null(rz_flag_get_i(core->flags, 0x1337), "flag of the deleted class");
	rz_analysis_class_vtable_fini(&vtable);
	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_inherit_graph_creation);
	mu_run_test(test_class_method_access);
	mu_run_test(test_class_rename_unsanitized);
	mu_run_test(test_class_set_nonexistent);
	mu_run_test(test_class_flags);
	return tests_passed != tests_run;
}

mu_main(all_tests)
