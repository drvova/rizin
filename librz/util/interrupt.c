// SPDX-FileCopyrightText: 2026 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_interrupt.h>
#include <rz_util/rz_alloc.h>
#include <rz_util/rz_sys.h>
#include <rz_util/rz_time.h>
#include <rz_util/rz_assert.h>
#include <rz_util/rz_stack.h>
#include <stdlib.h>

typedef struct rz_interrupt_frame_t {
	RzInterruptEvent cb;
	void *user;
	bool hooked; ///< Signals were hooked with this frame. hook_signals may have changed since then.
} RzInterruptFrame;

#if __WINDOWS__
#include <windows.h>
#include <signal.h>
#elif __UNIX__
#include <signal.h>
#endif

// <stdatomic.h> is only supported in GCC >= 4.9
// https://gcc.gnu.org/gcc-4.9/changes.html#c
#if __UNIX__ || __WINDOWS__
#if defined(_MSC_VER)
typedef volatile LONG atomic_int;
#define atomic_fetch_add(p, v) InterlockedExchangeAdd((volatile LONG *)(p), (LONG)(v))
#define atomic_fetch_sub(p, v) InterlockedExchangeAdd((volatile LONG *)(p), -(LONG)(v))
#elif defined(__GNUC__) && (__GNUC__ < 4 || (__GNUC__ == 4 && __GNUC_MINOR__ < 9)) && !defined(__clang__)
typedef volatile int atomic_int;
#define atomic_fetch_add(p, v) __sync_fetch_and_add(p, v)
#define atomic_fetch_sub(p, v) __sync_fetch_and_sub(p, v)
#else
#include <stdatomic.h>
#endif

static volatile sig_atomic_t g_sigint_flag = 0; ///< Process-wide SIGINT / Ctrl+C arrival flag
static atomic_int g_hook_count = 0; ///< Active reference counter for hooked signal handlers

#if __WINDOWS__
/**
 * \brief Windows Console Ctrl handler callback
 */
static BOOL WINAPI rz_interrupt_w32_control(DWORD dwCtrlType) {
	if (dwCtrlType == CTRL_C_EVENT || dwCtrlType == CTRL_BREAK_EVENT) {
		g_sigint_flag = 1;
		return TRUE; // Prevents default process termination
	}
	return FALSE;
}

static void rz_interrupt_hook(void) {
	if (atomic_fetch_add(&g_hook_count, 1) == 0) {
		g_sigint_flag = 0;
		SetConsoleCtrlHandler((PHANDLER_ROUTINE)rz_interrupt_w32_control, TRUE);
	}
}

static void rz_interrupt_unhook(void) {
	if (atomic_fetch_sub(&g_hook_count, 1) == 1) {
		SetConsoleCtrlHandler((PHANDLER_ROUTINE)rz_interrupt_w32_control, FALSE);
		g_sigint_flag = 0;
	}
}
#elif __UNIX__
/**
 * \brief Signal handler for SIGINT
 */
static void interrupt_signal_handler(int sig) {
	(void)sig;
	g_sigint_flag = 1;
}

static void rz_interrupt_hook(void) {
	if (atomic_fetch_add(&g_hook_count, 1) == 0) {
		g_sigint_flag = 0;
		rz_sys_signal(SIGINT, interrupt_signal_handler);
	}
}

static void rz_interrupt_unhook(void) {
	if (atomic_fetch_sub(&g_hook_count, 1) == 1) {
		rz_sys_signal(SIGINT, SIG_IGN);
		g_sigint_flag = 0;
	}
}
#endif
#endif

/**
 * \brief Programmatically trigger/simulate a process-wide SIGINT or Ctrl+C signal.
 */
RZ_API void rz_interrupt_raise_sigint(void) {
#if __WINDOWS__
	rz_interrupt_w32_control(CTRL_C_EVENT);
#elif __UNIX__
	raise(SIGINT);
#endif
}

static void break_stack_free(void *ptr) {
	RzInterruptFrame *frame = (RzInterruptFrame *)ptr;
	free(frame);
}

static bool break_stack_is_hooked(const RzInterrupt *intr) {
	if (!intr->break_stack || rz_stack_is_empty(intr->break_stack)) {
		return false;
	}
	const RzInterruptFrame *first = intr->break_stack->elems[0];
	return first->hooked;
}

/**
 * \brief Unhook signals if they were hooked together with the first frame.
 */
static void break_stack_unhook(RzInterrupt *intr) {
#if __UNIX__ || __WINDOWS__
	if (break_stack_is_hooked(intr)) {
		rz_interrupt_unhook();
	}
#endif
}

static RzInterrupt *current_state(RzInterrupt *intr) {
	return intr->task ? intr->task : intr;
}

/**
 * \brief Use the state of another task until the next call.
 *
 * All functions with \p intr work on \p task then, so that an interruption of one task does not reach another one.
 * rz_interrupt_raise() can be called with \p task itself at any time. Only the state in use hooks signals: a SIGINT
 * belongs to the task which was running when it arrived.
 *
 * \param intr Interrupt instance, which has the state of the main task.
 * \param task State of the running task, NULL for the main task. It has to be valid until the next call.
 */
RZ_API void rz_interrupt_set_task(RZ_NULLABLE RzInterrupt *intr, RZ_NULLABLE RZ_BORROW RzInterrupt *task) {
	if (!intr || intr->task == task) {
		return;
	}
#if __UNIX__ || __WINDOWS__
	const bool was_hooked = intr->task ? intr->task_hooked : break_stack_is_hooked(intr);
	if (was_hooked && g_sigint_flag) {
		current_state(intr)->is_breaked = true;
		g_sigint_flag = 0;
	}
	intr->task_hooked = task && intr->hook_signals;
	// in this order there is no moment without the handler between two tasks
	if (task ? intr->task_hooked : break_stack_is_hooked(intr)) {
		rz_interrupt_hook();
	}
	if (was_hooked) {
		rz_interrupt_unhook();
	}
#endif
	intr->task = task;
}

/**
 * \brief Allocate and initialize a new interrupt handler.
 *
 * \return Pointer to new RzInterrupt instance, or NULL on error.
 */
RZ_API RZ_OWN RzInterrupt *rz_interrupt_new(void) {
	RzInterrupt *intr = RZ_NEW0(RzInterrupt);
	if (!intr) {
		return NULL;
	}
	intr->break_stack = rz_stack_newf(6, break_stack_free);
	if (!intr->break_stack) {
		rz_interrupt_free(intr);
		return NULL;
	}
	return intr;
}

/**
 * \brief Free an interrupt handler instance and unhook signals if active.
 *
 * \param intr Interrupt instance.
 */
RZ_API void rz_interrupt_free(RZ_NULLABLE RzInterrupt *intr) {
	if (!intr) {
		return;
	}
	rz_interrupt_set_task(intr, NULL);
	break_stack_unhook(intr);
	rz_stack_free(intr->break_stack);
	free(intr);
}

/**
 * \brief Raise an interrupt flag and invoke current callback.
 *
 * \param intr Interrupt instance.
 */
RZ_API void rz_interrupt_raise(RZ_NULLABLE RzInterrupt *intr) {
	if (!intr) {
		return;
	}
	intr = current_state(intr);
	intr->is_breaked = true;
	if (intr->current_cb) {
		intr->current_cb(intr->current_user);
	}
}

/**
 * \brief Push a break callback to the stack and hook signals if empty.
 *
 * \param intr Interrupt instance.
 * \param cb Callback function.
 * \param user User data pointer passed to callback.
 */
RZ_API void rz_interrupt_break_push(RZ_NULLABLE RzInterrupt *intr, RZ_NULLABLE RzInterruptEvent cb, RZ_NULLABLE void *user) {
	if (!intr) {
		return;
	}
	intr = current_state(intr);
	if (!intr->break_stack) {
		return;
	}

	RzInterruptFrame *frame = RZ_NEW0(RzInterruptFrame);
	if (!frame) {
		return;
	}

	bool first = rz_stack_is_empty(intr->break_stack);
	frame->cb = intr->current_cb;
	frame->user = intr->current_user;
	frame->hooked = first && intr->hook_signals;
	if (!rz_stack_push(intr->break_stack, frame)) {
		free(frame);
		return;
	}
	if (first) {
#if __UNIX__ || __WINDOWS__
		if (frame->hooked) {
			rz_interrupt_hook();
		}
#endif
		intr->is_breaked = false;
	}

	intr->current_cb = cb;
	intr->current_user = user;
}

/**
 * \brief Pop top break callback from the stack and unhook signals when empty.
 *
 * \param intr Interrupt instance.
 */
RZ_API void rz_interrupt_break_pop(RZ_NULLABLE RzInterrupt *intr) {
	if (!intr) {
		return;
	}
	intr = current_state(intr);
	if (!intr->break_stack || rz_stack_is_empty(intr->break_stack)) {
		return;
	}

	if (rz_stack_size(intr->break_stack) == 1) {
		break_stack_unhook(intr);
		intr->is_breaked = false;
	}

	RzInterruptFrame *frame = (RzInterruptFrame *)rz_stack_pop(intr->break_stack);
	intr->current_cb = frame->cb;
	intr->current_user = frame->user;
	free(frame);
}

/**
 * \brief Set interrupt timeout, or disable it if one is already set.
 *
 * \param intr Interrupt instance.
 * \param timeout Timeout in units of 2^20 microseconds (about one second), or 0 to disable.
 */
RZ_API void rz_interrupt_timeout(RZ_NULLABLE RzInterrupt *intr, int timeout) {
	if (!intr) {
		return;
	}
	intr = current_state(intr);
	intr->timeout = (timeout && !intr->timeout) ? rz_time_now_mono() + ((ut64)timeout << 20) : 0;
}

/**
 * \brief Clear the interrupted state flag.
 *
 * If \p intr hooks signals, this also forgets a SIGINT or Ctrl+C which was already received.
 *
 * \param intr Interrupt instance.
 */
RZ_API void rz_interrupt_break_clear(RZ_NONNULL RzInterrupt *intr) {
	rz_return_if_fail(intr);
#if __UNIX__ || __WINDOWS__
	if (intr->hook_signals) {
		g_sigint_flag = 0;
	}
#endif
	current_state(intr)->is_breaked = false;
}

/**
 * \brief Reset break state, unhook signals, and clear break stack.
 *
 * \param intr Interrupt instance.
 */
RZ_API void rz_interrupt_break_end(RZ_NULLABLE RzInterrupt *intr) {
	if (!intr) {
		return;
	}
	intr = current_state(intr);
	intr->is_breaked = false;
	intr->timeout = 0;

	break_stack_unhook(intr);
	if (intr->break_stack) {
		rz_stack_free(intr->break_stack);
		intr->break_stack = rz_stack_newf(6, break_stack_free);
	}
	intr->current_cb = NULL;
	intr->current_user = NULL;
}

/**
 * \brief Check if interrupt signal or timeout has occurred.
 *
 * \param intr Interrupt instance.
 * \return True if interrupted, false otherwise.
 */
RZ_API bool rz_interrupt_is_breaked(RZ_NULLABLE RzInterrupt *intr) {
	if (!intr) {
		return false;
	}

	RzInterrupt *state = current_state(intr);
#if __UNIX__ || __WINDOWS__
	if (intr->hook_signals && g_sigint_flag) {
		state->is_breaked = true;
	}
#endif

	if (state->timeout > 0) {
		if (rz_time_now_mono() > state->timeout) {
			state->is_breaked = true;
			state->timeout = 0;
		}
	}

	return state->is_breaked;
}

/**
 * \brief Set break timeout, or disable it if one is already set.
 *
 * \param intr Interrupt instance.
 * \param timeout Timeout in units of 2^20 microseconds (about one second), or 0 to disable.
 */
RZ_API void rz_interrupt_break_timeout(RZ_NULLABLE RzInterrupt *intr, int timeout) {
	if (!intr) {
		return;
	}
	intr = current_state(intr);
	intr->timeout = (timeout && !intr->timeout)
		? rz_time_now_mono() + ((ut64)timeout << 20)
		: 0;
}