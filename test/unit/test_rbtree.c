// SPDX-FileCopyrightText: 2017 Fangrui Song <i@maskray.me>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <rz_util.h>
#include "minunit.h"

static void random_iota(int *a, int n) {
	int i;
	a[0] = 0;
	for (i = 1; i < n; i++) {
		int x = rand() % (i + 1);
		if (i != x) {
			a[i] = a[x];
		}
		a[x] = i;
	}
}

struct Node {
	int key;
	int size; // subtree size
	RBNode rb; // intrusive red-black tree node
};

static void freefn(RBNode *a, void *user) {
	free(container_of(a, struct Node, rb));
}

static void size(RBNode *a_) {
	int i;
	struct Node *a = container_of(a_, struct Node, rb);
	a->size = 1;
	for (i = 0; i < 2; i++) {
		if (a_->child[i]) {
			a->size += container_of(a_->child[i], struct Node, rb)->size;
		}
	}
}

static int cmp(const void *a, const RBNode *b, void *user) {
	return ((const struct Node *)a)->key - container_of(b, const struct Node, rb)->key;
}

static struct Node *make(int key) {
	struct Node *x = RZ_NEW(struct Node);
	x->key = key;
	return x;
}

static bool check1(RBNode *x, int dep, int black, bool leftmost) {
	static int black_;
	if (x) {
		black += !x->red;
		if (x->red && ((x->child[0] && x->child[0]->red) || (x->child[1] && x->child[1]->red))) {
			printf("error: red violation\n");
			return false;
		}
		if ((x->child[0] ? container_of(x->child[0], struct Node, rb)->size : 0) +
				(x->child[1] ? container_of(x->child[1], struct Node, rb)->size : 0) + 1 !=
			container_of(x, struct Node, rb)->size) {
			printf("error: size violation\n");
			return false;
		}
		if (!check1(x->child[0], dep + 1, black, leftmost)) {
			return false;
		}
		if (!check1(x->child[1], dep + 1, black, false)) {
			return false;
		}
	} else if (leftmost) {
		black_ = black;
	} else if (black_ != black) {
		printf("error: different black height\n");
		return false;
	}
	return true;
}

bool check(RBNode *tree) {
	return check1(tree, 0, 0, true);
}

bool test_rz_rbtree_bound_iterate() {
	struct Node key = { 0 };
	RBIter it;
	RBNode *tree = NULL;
	struct Node *x;
	int i;

	RBIter f = rz_rbtree_first(tree);
	mu_assert_eq(f.len, 0, "iter with 0 length");

	for (i = 0; i < 99; i++) {
		x = make(i * 2);
		rz_rbtree_insert(&tree, x, &x->rb, cmp, NULL);
	}

	// lower_bound
	key.key = 0x24;
	it = rz_rbtree_lower_bound_forward(tree, &key, cmp, NULL);
	i = 0x24;
	rz_rbtree_iter_while(it, x, struct Node, rb) {
		mu_assert_eq(x->key, i, "lower_bound_forward equal");
		i += 2;
	}
	mu_assert_eq(i - 2, 98 * 2, "lower_bound_forward complete");

	key.key = 0x25;
	it = rz_rbtree_lower_bound_forward(tree, &key, cmp, NULL);
	i = 0x26;
	rz_rbtree_iter_while(it, x, struct Node, rb) {
		mu_assert_eq(x->key, i, "lower_bound_forward more");
		i += 2;
	}
	mu_assert_eq(i - 2, 98 * 2, "lower_bound_forward complete");

	// upper_bound
	key.key = 0x24;
	it = rz_rbtree_upper_bound_backward(tree, &key, cmp, NULL);
	i = 0x24;
	rz_rbtree_iter_while_prev(it, x, struct Node, rb) {
		mu_assert_eq(x->key, i, "upper_bound_backward");
		i -= 2;
	}
	mu_assert_eq(i + 2, 0, "upper_bound_backward complete");

	key.key = 0x25;
	it = rz_rbtree_upper_bound_backward(tree, &key, cmp, NULL);
	i = 0x24;
	rz_rbtree_iter_while_prev(it, x, struct Node, rb) {
		mu_assert_eq(x->key, i, "upper_bound_backward less");
		i -= 2;
	}
	mu_assert_eq(i + 2, 0, "upper_bound_backward complete");

	rz_rbtree_free(tree, freefn, NULL);
	mu_end;
}

bool test_rz_rbtree_bound_iterate_equal(void) {
#define KEYS   8
#define EQUALS 20
	RBNode *tree = NULL;
	struct Node *x;
	RBIter it;
	for (int i = 0; i < KEYS * EQUALS; i++) {
		x = make(i % KEYS * 2);
		rz_rbtree_insert(&tree, x, &x->rb, cmp, NULL);
	}
	for (int i = -1; i <= KEYS * 2; i++) {
		struct Node key = { .key = i };
		int lower = 0, upper = 0;
		rz_rbtree_foreach (tree, it, x, struct Node, rb) {
			lower += x->key >= i;
			upper += x->key <= i;
		}

		it = rz_rbtree_lower_bound_forward(tree, &key, cmp, NULL);
		mu_assert_eq(it.len != 0, lower != 0, "lower_bound_forward has nodes");
		if (it.len) {
			mu_assert_ptreq(it.path[it.len - 1], rz_rbtree_lower_bound(tree, &key, cmp, NULL), "starts at lower_bound");
		}
		rz_rbtree_iter_while(it, x, struct Node, rb) {
			mu_assert("not less", x->key >= i);
			lower--;
		}
		mu_assert_eq(lower, 0, "lower_bound_forward yields all nodes");

		it = rz_rbtree_upper_bound_backward(tree, &key, cmp, NULL);
		mu_assert_eq(it.len != 0, upper != 0, "upper_bound_backward has nodes");
		if (it.len) {
			mu_assert_ptreq(it.path[it.len - 1], rz_rbtree_upper_bound(tree, &key, cmp, NULL), "starts at upper_bound");
		}
		rz_rbtree_iter_while_prev(it, x, struct Node, rb) {
			mu_assert("not greater", x->key <= i);
			upper--;
		}
		mu_assert_eq(upper, 0, "upper_bound_backward yields all nodes");
	}
	rz_rbtree_free(tree, freefn, NULL);
	mu_end;
#undef KEYS
#undef EQUALS
}

// The C and Odin implementations and the macros in the header share this layout.
bool test_rz_rbtree_layout(void) {
	mu_assert_eq(rz_offsetof(RBNode, child), 0, "child");
	mu_assert_eq(rz_offsetof(RBNode, red), 2 * sizeof(void *), "red");
	mu_assert_eq(sizeof(RBNode), 3 * sizeof(void *), "size of RBNode");
	mu_assert_eq(rz_offsetof(RBIter, len), 0, "len");
	mu_assert_eq(rz_offsetof(RBIter, path), sizeof(void *), "path");
	mu_assert_eq(sizeof(RBIter), (RZ_RBTREE_MAX_HEIGHT + 1) * sizeof(void *), "size of RBIter");
	mu_assert_eq(rz_offsetof(RContRBNode, node), 0, "node");
	mu_assert_eq(rz_offsetof(RContRBNode, data), 3 * sizeof(void *), "data");
	mu_assert_eq(sizeof(RContRBNode), 4 * sizeof(void *), "size of RContRBNode");
	mu_assert_eq(rz_offsetof(RContRBTree, root), 0, "root");
	mu_assert_eq(rz_offsetof(RContRBTree, free), sizeof(void *), "free");
	mu_assert_eq(sizeof(RContRBTree), 2 * sizeof(void *), "size of RContRBTree");
	mu_end;
}

static int count_nodes(RBNode *x) {
	return x ? 1 + count_nodes(x->child[0]) + count_nodes(x->child[1]) : 0;
}

// A tree which is not a valid red-black tree must neither overflow the path nor lose nodes.
bool test_rz_rbtree_delete_too_deep(void) {
#define DEPTH 99
	// Each rotation adds two nodes to the path. The limit is hit at both of them,
	// because the variants without a rotation at the first node start with a single one.
	for (int variant = 0; variant < 4; variant++) {
		const bool rotate_first = variant & 1;
		const bool has_key = variant & 2;
		struct Node chain[DEPTH] = { 0 }, left[DEPTH] = { 0 }, leaf[DEPTH] = { 0 };
		for (int i = 0; i < DEPTH; i++) {
			chain[i].key = 3 * i + 2;
			left[i].key = 3 * i + 1;
			leaf[i].key = 3 * i;
			chain[i].rb.child[0] = &left[i].rb;
			if (i < DEPTH - 1) {
				chain[i].rb.child[1] = &chain[i + 1].rb;
			}
			if (i || rotate_first) {
				left[i].rb.child[0] = &leaf[i].rb;
				leaf[i].rb.red = true;
			}
		}
		// The node which replaces the deleted one is at the end of the chain.
		struct Node top = { .key = DEPTH * 3, .rb = { .child = { &chain[0].rb, NULL } } };
		RBNode *tree = has_key ? &top.rb : &chain[0].rb;
		int nodes = count_nodes(tree);
		struct Node key = { .key = DEPTH * 3 };
		mu_assert_false(rz_rbtree_delete(&tree, &key, cmp, NULL, NULL, NULL), "delete");
		mu_assert_eq(count_nodes(tree), nodes, "no node lost");
	}
	mu_end;
#undef DEPTH
}

bool test_rz_rbtree_update_sum(void) {
#define N 100
	RBNode *tree = NULL;
	struct Node *nodes[N];
	for (int i = 0; i < N; i++) {
		nodes[i] = make(i);
		rz_rbtree_aug_insert(&tree, nodes[i], &nodes[i]->rb, cmp, NULL, size);
	}
	for (int i = 0; i < N; i++) {
		nodes[i]->size = -1;
		mu_assert_true(rz_rbtree_aug_update_sum(tree, nodes[i], &nodes[i]->rb, cmp, NULL, size), "updated");
		mu_assert("sum", check(tree));
	}
	struct Node other = { .key = N / 2 };
	mu_assert_false(rz_rbtree_aug_update_sum(tree, &other, &other.rb, cmp, NULL, size), "not in the tree");
	mu_assert_false(rz_rbtree_aug_update_sum(NULL, &other, &other.rb, cmp, NULL, size), "empty tree");
	rz_rbtree_free(tree, freefn, NULL);
	mu_end;
#undef N
}

bool test_rz_rbtree_bound() {
	struct Node key = { 0 };
	RBNode *tree = NULL;
	struct Node *x;
	int i;

	for (i = 0; i < 99; i++) {
		x = make(i * 2);
		rz_rbtree_insert(&tree, x, &x->rb, cmp, NULL);
	}

	key.key = 0x24;
	x = container_of(rz_rbtree_lower_bound(tree, &key, cmp, NULL), struct Node, rb);
	mu_assert_eq(x->key, 0x24, "lower bound equal");

	key.key = 0x25;
	x = container_of(rz_rbtree_lower_bound(tree, &key, cmp, NULL), struct Node, rb);
	mu_assert_eq(x->key, 0x26, "lower bound more");

	key.key = 0x24;
	x = container_of(rz_rbtree_upper_bound(tree, &key, cmp, NULL), struct Node, rb);
	mu_assert_eq(x->key, 0x24, "upper bound equal");

	key.key = 0x25;
	x = container_of(rz_rbtree_upper_bound(tree, &key, cmp, NULL), struct Node, rb);
	mu_assert_eq(x->key, 0x24, "upper bound less");
	rz_rbtree_free(tree, freefn, NULL);

	mu_end;
}

static bool insert_delete(int *a, int n, RBNodeSum sum) {
	RBNode *tree = NULL;
	struct Node *x;
	int i, t;

	for (i = 0; i < n; i++) {
		x = make(a[i]);
		rz_rbtree_aug_insert(&tree, x, &x->rb, cmp, NULL, sum);
		if (sum) {
			mu_assert_eq(i + 1, container_of(tree, struct Node, rb)->size, "size");
			mu_assert("shape", check(tree));
		}
	}

	random_iota(a, n);
	for (i = 0; i < n; i++) {
		struct Node x = { .key = a[i] };
		t = rz_rbtree_aug_delete(&tree, &x, cmp, NULL, freefn, NULL, sum);
		mu_assert("delete", t);
		t = rz_rbtree_aug_delete(&tree, &x, cmp, NULL, freefn, NULL, sum);
		mu_assert("delete non-existent", !t);
		if (sum) {
			if (i == n - 1)
				mu_assert("size", tree == NULL);
			else
				mu_assert_eq(n - i - 1, container_of(tree, struct Node, rb)->size, "size");
			mu_assert("shape", check(tree));
		}
	}

	rz_rbtree_free(tree, freefn, NULL);
	return MU_PASSED;
}

bool test_rz_rbtree_insert_delete(void) {
#define N 1000
	int a[N], i;

	// Random
	random_iota(a, N);
	insert_delete(a, N, NULL);

	// Increasing
	for (i = 0; i < N; i++)
		a[i] = i;
	insert_delete(a, N, NULL);

	// Decreasing
	for (i = 0; i < N; i++)
		a[i] = N - 1 - i;
	insert_delete(a, N, NULL);

	mu_end;
#undef N
}

bool test_rz_rbtree_augmented_insert_delete(void) {
#define N 1000
	int a[N], i;

	// Random
	random_iota(a, N);
	insert_delete(a, N, size);

	// Increasing
	for (i = 0; i < N; i++)
		a[i] = i;
	insert_delete(a, N, size);

	// Decreasing
	for (i = 0; i < N; i++)
		a[i] = N - 1 - i;
	insert_delete(a, N, size);

	mu_end;
#undef N
}

bool test_rz_rbtree_augmented_insert_delete2(void) {
#define N 1000
	RBNode *tree = NULL;
	struct Node *x;
	int a[N], i, t;

	// Random
	random_iota(a, N);
	for (i = 0; i < N; i++) {
		x = make(a[i] * 2);
		rz_rbtree_aug_insert(&tree, x, &x->rb, cmp, NULL, size);
	}
	for (i = 0; i < N; i++) {
		struct Node x = { .key = a[i] * 2 + 1 };
		t = rz_rbtree_aug_delete(&tree, &x, cmp, NULL, freefn, NULL, size);
		mu_assert("delete non-existent", !t);
		mu_assert_eq(N - i, container_of(tree, struct Node, rb)->size, "size");
		mu_assert("shape", check(tree));

		x.key = a[i] * 2;
		t = rz_rbtree_aug_delete(&tree, &x, cmp, NULL, freefn, NULL, size);
		mu_assert("delete", t);
		mu_assert("shape", check(tree));
	}

	mu_end;
#undef N
}

bool test_rz_rbtree_traverse(void) {
	RBIter it;
	RBNode *tree = NULL;
	struct Node *x;
	int i;

	for (i = 0; i < 99; i++) {
		x = make(i);
		rz_rbtree_insert(&tree, x, &x->rb, cmp, NULL);
	}
	i = 0;
	rz_rbtree_foreach (tree, it, x, struct Node, rb) {
		mu_assert_eq(i, x->key, "foreach");
		i++;
	}
	rz_rbtree_foreach_prev(tree, it, x, struct Node, rb) {
		i--;
		mu_assert_eq(i, x->key, "foreach_prev");
	}

	rz_rbtree_free(tree, freefn, NULL);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_rbtree_bound);
	mu_run_test(test_rz_rbtree_bound_iterate);
	mu_run_test(test_rz_rbtree_bound_iterate_equal);
	mu_run_test(test_rz_rbtree_layout);
	mu_run_test(test_rz_rbtree_delete_too_deep);
	mu_run_test(test_rz_rbtree_update_sum);
	mu_run_test(test_rz_rbtree_insert_delete);
	mu_run_test(test_rz_rbtree_traverse);
	mu_run_test(test_rz_rbtree_augmented_insert_delete);
	mu_run_test(test_rz_rbtree_augmented_insert_delete2);
	return tests_passed != tests_run;
}

mu_main(all_tests)
