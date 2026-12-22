// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>

// `top` limits the number of elements to ST32_MAX.
static bool stack_grow(RzStack *s) {
	if (s->n_elems >= ST32_MAX) {
		return false;
	}
	ut32 n_elems = s->n_elems > ST32_MAX / 2 ? ST32_MAX : RZ_MAX(s->n_elems * 2, 1);
	void **elems = realloc(s->elems, n_elems * sizeof(void *));
	if (!elems) {
		return false;
	}
	s->elems = elems;
	s->n_elems = n_elems;
	return true;
}

RZ_API RzStack *rz_stack_new(ut32 n) {
	RzStack *s = RZ_NEW0(RzStack);
	if (!s) {
		return NULL;
	}
	s->elems = RZ_NEWS0(void *, n);
	if (!s->elems) {
		free(s);
		return NULL;
	}
	s->n_elems = n;
	s->top = -1;
	return s;
}

RZ_API RzStack *rz_stack_newf(ut32 n, RzStackFree f) {
	RzStack *s = rz_stack_new(n);
	if (s) {
		s->free = f;
	}
	return s;
}

RZ_API void rz_stack_free(RzStack *s) {
	if (s) {
		if (s->free) {
			int i;
			for (i = 0; i <= s->top; i++) {
				s->free(s->elems[i]);
			}
		}
		free(s->elems);
		free(s);
	}
}

/**
 * \brief Push \p el on the stack, which grows if it is full.
 * \return False if the stack can not grow. It is not changed in this case and does not own \p el.
 */
RZ_API bool rz_stack_push(RzStack *s, void *el) {
	if (s->top == s->n_elems - 1 && !stack_grow(s)) {
		return false;
	}

	s->top++;
	s->elems[s->top] = el;
	return true;
}

// the caller should be take care of the object returned
RZ_API void *rz_stack_pop(RzStack *s) {
	if (s->top == -1) {
		return NULL;
	}
	void *res = s->elems[s->top];
	s->top--;
	return res;
}

RZ_API bool rz_stack_is_empty(RzStack *s) {
	return s->top == -1;
}

RZ_API size_t rz_stack_size(RzStack *s) {
	return (size_t)(s->top + 1);
}

RZ_API void *rz_stack_peek(RzStack *s) {
	return rz_stack_is_empty(s) ? NULL : s->elems[s->top];
}
