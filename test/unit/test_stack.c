// SPDX-FileCopyrightText: 2016 Jeffrey Crowell <crowell@bu.edu>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

// Test that popping from an empty stack works.
bool test_rz_stack_pop_empty(void) {
	RzStack *stack = rz_stack_new(10);
	void *elem = rz_stack_pop(stack);
	mu_assert_eq((int)(intptr_t)elem, 0, "pop empty stack");
	rz_stack_free(stack);
	mu_end;
}

// Test that we can retrieve an item pushed onto a stack.
bool test_rz_stack_push_pop(void) {
	RzStack *stack = rz_stack_new(10);
	rz_stack_push(stack, (void *)(intptr_t)0x1337);
	void *elem = rz_stack_pop(stack);
	mu_assert_eq((int)(intptr_t)elem, 0x1337, "push pop stack");
	rz_stack_free(stack);
	mu_end;
}

// Test that the FIFO behavior is done.
bool test_rz_stack_push_pop_multi(void) {
	RzStack *stack = rz_stack_new(10);
	rz_stack_push(stack, (void *)(intptr_t)0x1337);
	rz_stack_push(stack, (void *)(intptr_t)0x8888);
	void *elem = rz_stack_pop(stack);
	mu_assert_eq((int)(intptr_t)elem, 0x8888, "push pop stack");
	elem = rz_stack_pop(stack);
	mu_assert_eq((int)(intptr_t)elem, 0x1337, "push pop stack");
	rz_stack_free(stack);
	mu_end;
}

// Test that stack size grows when more than the allowable number are pushed on.
bool test_rz_stack_grow(void) {
	RzStack *stack = rz_stack_new(2);
	mu_assert_eq(stack->n_elems, 2, "normal stack size");
	rz_stack_push(stack, (void *)(intptr_t)0x1337);
	rz_stack_push(stack, (void *)(intptr_t)0x8888);
	rz_stack_push(stack, (void *)(intptr_t)0xB00B5);
	mu_assert_eq(stack->n_elems, 4, "stack grew!");
	rz_stack_free(stack);
	mu_end;
}

bool test_rz_stack_grow_from_empty(void) {
	RzStack *stack = rz_stack_new(0);
	mu_assert_notnull(stack, "stack without elements");
	for (size_t i = 1; i <= 5; i++) {
		mu_assert_true(rz_stack_push(stack, (void *)i), "push");
	}
	mu_assert_eq(rz_stack_size(stack), 5, "size");
	for (size_t i = 5; i > 0; i--) {
		mu_assert_ptreq(rz_stack_pop(stack), (void *)i, "pop");
	}
	mu_assert_true(rz_stack_is_empty(stack), "empty");
	rz_stack_free(stack);
	mu_end;
}

bool test_rz_stack_grow_failure(void) {
	RzStack *stack = rz_stack_new(2);
	rz_stack_push(stack, (void *)1);
	rz_stack_push(stack, (void *)2);

	// Pretend that the stack has the maximum size.
	stack->n_elems = ST32_MAX;
	stack->top = ST32_MAX - 1;
	mu_assert_false(rz_stack_push(stack, (void *)3), "push on a full stack");
	mu_assert_eq(stack->n_elems, ST32_MAX, "capacity after failure");
	mu_assert_eq(stack->top, ST32_MAX - 1, "top after failure");

	stack->n_elems = 2;
	stack->top = 1;
	mu_assert_ptreq(rz_stack_peek(stack), (void *)2, "elements after failure");
	rz_stack_free(stack);
	mu_end;
}

static size_t freed_sum;

static void count_free(void *ptr) {
	freed_sum = freed_sum * 10 + (size_t)ptr;
}

bool test_rz_stack_newf(void) {
	RzStack *stack = rz_stack_newf(1, count_free);
	mu_assert_null(rz_stack_peek(stack), "peek empty stack");
	for (size_t i = 1; i <= 4; i++) {
		rz_stack_push(stack, (void *)i);
	}
	mu_assert_ptreq(rz_stack_peek(stack), (void *)4, "peek");
	mu_assert_ptreq(rz_stack_pop(stack), (void *)4, "pop");
	freed_sum = 0;
	rz_stack_free(stack);
	mu_assert_eq(freed_sum, 123, "elements are freed in order, without the popped one");
	rz_stack_free(NULL);
	mu_end;
}

// The Odin version relies on this layout, see librz/util/odin/stack.odin.
bool test_rz_stack_layout(void) {
	mu_assert_eq(rz_offsetof(RzStack, elems), 0, "elems");
	mu_assert_eq(rz_offsetof(RzStack, n_elems), sizeof(void *), "n_elems");
	mu_assert_eq(rz_offsetof(RzStack, top), sizeof(void *) + 4, "top");
	mu_assert_eq(rz_offsetof(RzStack, free), sizeof(void *) + 8, "free");
	mu_assert_eq(sizeof(RzStack), 2 * sizeof(void *) + 8, "size");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_stack_pop_empty);
	mu_run_test(test_rz_stack_push_pop);
	mu_run_test(test_rz_stack_push_pop_multi);
	mu_run_test(test_rz_stack_grow);
	mu_run_test(test_rz_stack_grow_from_empty);
	mu_run_test(test_rz_stack_grow_failure);
	mu_run_test(test_rz_stack_newf);
	mu_run_test(test_rz_stack_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)