// SPDX-FileCopyrightText: 2016 Jeffrey Crowell <crowell@bu.edu>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

void sum_node(RTreeNode *n, RTreeVisitor *vis) {
	int cur = (int)(intptr_t)vis->data;
	vis->data = (void *)(intptr_t)(cur + (int)(intptr_t)n->data);
}

void add_to_list(RTreeNode *n, RTreeVisitor *vis) {
	RzList *res = (RzList *)vis->data;
	rz_list_append(res, n->data);
}

#define check_list(act, exp, descr) \
	do { \
		RzListIter *ita = rz_list_iterator(act); \
		RzListIter *ite = rz_list_iterator(exp); \
		while (ita && ite) { \
			int a = (int)(intptr_t)rz_list_val(ita); \
			int e = (int)(intptr_t)rz_list_val(ite); \
			mu_assert_eq(a, e, descr); \
			ita = rz_list_next(ita); \
			ite = rz_list_next(ite); \
		} \
		mu_assert("lists must have same elements", (!ita && !ite)); \
	} while (0)

#define check_str_list(act, exp, descr) \
	do { \
		RzListIter *ita = rz_list_iterator(act); \
		RzListIter *ite = rz_list_iterator(exp); \
		while (ita && ite) { \
			char *a = rz_list_val(ita); \
			char *e = rz_list_val(ite); \
			mu_assert_streq(a, e, descr); \
			ita = rz_list_next(ita); \
			ite = rz_list_next(ite); \
		} \
		mu_assert("lists must have same elements", (!ita && !ite)); \
	} while (0)

bool test_rz_tree() {
	RTreeVisitor calc = { 0 };
	RTreeVisitor lister = { 0 };
	RTree *t = rz_tree_new();

	calc.pre_visit = (RTreeNodeVisitCb)sum_node;
	calc.data = (void *)0;

	rz_tree_add_node(t, NULL, (void *)1);
	rz_tree_bfs(t, &calc);
	mu_assert_eq(1, (int)(intptr_t)calc.data, "calc.data.root");

	rz_tree_add_node(t, t->root, (void *)2);
	RTreeNode *s = rz_tree_add_node(t, t->root, (void *)3);
	RTreeNode *u = rz_tree_add_node(t, t->root, (void *)4);
	calc.data = (void *)0;
	rz_tree_bfs(t, &calc);
	mu_assert_eq(10, (int)(intptr_t)calc.data, "calc.data.childs");

	rz_tree_add_node(t, s, (void *)5);
	rz_tree_add_node(t, s, (void *)10);
	rz_tree_add_node(t, u, (void *)11);
	lister.pre_visit = (RTreeNodeVisitCb)add_to_list;

	RzList *exp1 = rz_list_new();
	rz_list_append(exp1, (void *)1);
	rz_list_append(exp1, (void *)2);
	rz_list_append(exp1, (void *)3);
	rz_list_append(exp1, (void *)4);
	rz_list_append(exp1, (void *)5);
	rz_list_append(exp1, (void *)10);
	rz_list_append(exp1, (void *)11);
	lister.data = rz_list_new();
	rz_tree_bfs(t, &lister);
	check_list((RzList *)lister.data, exp1, "lister.bfs");
	rz_list_free(exp1);
	rz_list_free((RzList *)lister.data);

	RzList *exp2 = rz_list_new();
	rz_list_append(exp2, (void *)1);
	rz_list_append(exp2, (void *)2);
	rz_list_append(exp2, (void *)3);
	rz_list_append(exp2, (void *)5);
	rz_list_append(exp2, (void *)10);
	rz_list_append(exp2, (void *)4);
	rz_list_append(exp2, (void *)11);
	lister.data = rz_list_new();
	rz_tree_dfs(t, &lister);
	check_list((RzList *)lister.data, exp2, "lister.preorder");
	rz_list_free(exp2);
	rz_list_free((RzList *)lister.data);

	rz_tree_reset(t);
	RTreeNode *root = rz_tree_add_node(t, NULL, "root");
	RTreeNode *first = rz_tree_add_node(t, root, "first");
	rz_tree_add_node(t, root, "second");
	rz_tree_add_node(t, root, "third");
	rz_tree_add_node(t, first, "f_first");
	rz_tree_add_node(t, first, "f_second");

	RzList *exp3 = rz_list_new();
	rz_list_append(exp3, "root");
	rz_list_append(exp3, "first");
	rz_list_append(exp3, "f_first");
	rz_list_append(exp3, "f_second");
	rz_list_append(exp3, "second");
	rz_list_append(exp3, "third");
	lister.data = rz_list_new();
	rz_tree_dfs(t, &lister);
	check_str_list((RzList *)lister.data, exp3, "lister.reset.preorder");
	rz_list_free(exp3);
	rz_list_free((RzList *)lister.data);

	rz_tree_free(t);
	mu_end;
}

static void record_free(void *data) {
	(*(int *)data)++;
}

static void append_mark(RTreeNode *n, RTreeVisitor *vis, char mark) {
	RzStrBuf *sb = vis->data;
	rz_strbuf_appendf(sb, "%c%d ", mark, (int)(intptr_t)n->data);
}

static void visit_pre(RTreeNode *n, RTreeVisitor *vis) {
	append_mark(n, vis, '<');
}

static void visit_post(RTreeNode *n, RTreeVisitor *vis) {
	append_mark(n, vis, '>');
}

static void visit_child(RTreeNode *n, RTreeVisitor *vis) {
	append_mark(n, vis, '+');
}

bool test_rz_tree_visitor(void) {
	RTree *t = rz_tree_new();
	RTree *other = rz_tree_new();
	mu_assert_null(rz_tree_add_node(NULL, NULL, NULL), "no tree");
	RTreeNode *root = rz_tree_add_node(t, NULL, (void *)1);
	mu_assert_null(rz_tree_add_node(t, NULL, (void *)2), "the root can't be replaced");
	mu_assert_null(rz_tree_add_node(other, root, (void *)2), "the parent must be in the tree");
	RTreeNode *a = rz_tree_add_node(t, root, (void *)2);
	rz_tree_add_node(t, root, (void *)3);
	RTreeNode *b = rz_tree_add_node(t, a, (void *)4);
	mu_assert_eq(root->depth, 0, "depth of the root");
	mu_assert_eq(b->depth, 2, "depth of a grandchild");
	mu_assert_eq(root->n_children, 2, "children of the root");
	mu_assert_ptreq(b->parent, a, "parent");
	mu_assert_ptreq(b->tree, t, "tree");

	RzStrBuf sb;
	rz_strbuf_init(&sb);
	RTreeVisitor vis = { .pre_visit = visit_pre, .post_visit = visit_post, .discover_child = visit_child, .data = &sb };
	rz_tree_dfs(t, &vis);
	mu_assert_streq(rz_strbuf_get(&sb), "<1 +3 +2 >1 <2 +4 >2 <4 >4 <3 >3 ", "dfs callbacks");
	rz_strbuf_set(&sb, "");
	rz_tree_bfs(t, &vis);
	mu_assert_streq(rz_strbuf_get(&sb), "<1 +2 +3 >1 <2 +4 >2 <3 >3 <4 >4 ", "bfs callbacks");
	rz_strbuf_set(&sb, "");
	rz_tree_dfs(other, &vis);
	rz_tree_bfs(NULL, &vis);
	mu_assert_streq(rz_strbuf_get(&sb), "", "nothing to visit");
	rz_strbuf_fini(&sb);

	int freed = 0;
	a->data = &freed;
	a->free = record_free;
	rz_tree_reset(t);
	mu_assert_eq(freed, 1, "data is freed by the function of its node");
	mu_assert_null(t->root, "reset tree is empty");
	rz_tree_free(t);
	rz_tree_free(other);
	rz_tree_free(NULL);
	mu_end;
}

// The Odin port accesses the same structures.
bool test_rz_tree_layout(void) {
	mu_assert_eq(rz_offsetof(RTreeNode, parent), 0, "parent");
	mu_assert_eq(rz_offsetof(RTreeNode, tree), sizeof(void *), "tree");
	mu_assert_eq(rz_offsetof(RTreeNode, children), 2 * sizeof(void *), "children");
	mu_assert_eq(rz_offsetof(RTreeNode, n_children), 3 * sizeof(void *), "n_children");
	mu_assert_eq(rz_offsetof(RTreeNode, depth), 3 * sizeof(void *) + 4, "depth");
	mu_assert_eq(rz_offsetof(RTreeNode, free), 3 * sizeof(void *) + 8, "free");
	mu_assert_eq(rz_offsetof(RTreeNode, data), 4 * sizeof(void *) + 8, "data");
	mu_assert_eq(sizeof(RTreeNode), 5 * sizeof(void *) + 8, "size");
	mu_assert_eq(rz_offsetof(RTree, root), 0, "root");
	mu_assert_eq(sizeof(RTree), sizeof(void *), "size");
	mu_assert_eq(rz_offsetof(RTreeVisitor, pre_visit), 0, "pre_visit");
	mu_assert_eq(rz_offsetof(RTreeVisitor, post_visit), sizeof(void *), "post_visit");
	mu_assert_eq(rz_offsetof(RTreeVisitor, discover_child), 2 * sizeof(void *), "discover_child");
	mu_assert_eq(rz_offsetof(RTreeVisitor, data), 3 * sizeof(void *), "data");
	mu_assert_eq(sizeof(RTreeVisitor), 4 * sizeof(void *), "size");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_tree);
	mu_run_test(test_rz_tree_visitor);
	mu_run_test(test_rz_tree_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
