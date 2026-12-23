// SPDX-FileCopyrightText: 2022 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"
#if __linux__
#include <dlfcn.h>
#endif

// The C library has dlsym() since glibc 2.34.
#if defined(__GLIBC__) && defined(RTLD_NEXT) && (__GLIBC__ > 2 || __GLIBC_MINOR__ >= 34)
#define HAS_FIRST_USE_TEST 1
#include <pthread.h>
#include <semaphore.h>

static __thread bool stop_in_mutex_init;
static int mutex_count;
static sem_t first_use_begun;
static sem_t first_use_resume;

typedef int (*MutexInit)(pthread_mutex_t *mutex, const pthread_mutexattr_t *attributes);

// Replaces the function of libc, so that a thread can be stopped while it creates a lock.
int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attributes) {
	__atomic_add_fetch(&mutex_count, 1, __ATOMIC_SEQ_CST);
	if (stop_in_mutex_init) {
		stop_in_mutex_init = false;
		sem_post(&first_use_begun);
		sem_wait(&first_use_resume);
	}
	MutexInit next = (MutexInit)dlsym(RTLD_NEXT, "pthread_mutex_init");
	return next(mutex, attributes);
}

static void *first_use_thread(void *user) {
	stop_in_mutex_init = true;
	rz_log_set_show_sources(false);
	stop_in_mutex_init = false;
	sem_post(&first_use_begun);
	return NULL;
}

// Must run before anything else uses the log, because it tests the first use.
static bool test_log_first_use_by_threads(void) {
	sem_init(&first_use_begun, 0, 0);
	sem_init(&first_use_resume, 0, 0);
	pthread_t thread;
	mu_assert_eq(pthread_create(&thread, NULL, first_use_thread, NULL), 0, "create a thread");
	sem_wait(&first_use_begun);
	rz_log_set_level(RZ_LOGLVL_WARN);
	sem_post(&first_use_resume);
	pthread_join(thread, NULL);
	sem_destroy(&first_use_begun);
	sem_destroy(&first_use_resume);
	mu_assert_true(mutex_count <= 1, "all threads use the same lock");
	mu_end;
}
#endif

static int small_check(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	mu_assert_streq(output, "ERROR: 3", "small check msg should be correct");
	return 0;
}

static int bind_check(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	mu_assert_streq(output, "ERROR: 3", "bind check msg should be correct");
	return 0;
}

static int large_check(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	char *exp_msg = RZ_NEWS0(char, 2000);
	strcpy(exp_msg, "ERROR: ");
	for (size_t i = 0; i < 999; i++) {
		exp_msg[strlen("ERROR: ") + i] = 'A';
	}
	mu_assert_streq(output, exp_msg, "large check msg should be correct");
	free(exp_msg);
	return 0;
}

bool test_log_small(void) {
	rz_log_del_callback((RzLogCallback)large_check);
	rz_log_del_callback((RzLogCallback)bind_check);
	rz_log_add_callback((RzLogCallback)small_check);
	rz_log("func", "file", 1, RZ_LOGLVL_ERROR, NULL, "%d", 3);
	mu_end;
}

bool test_log_binding(void) {
	rz_log_del_callback((RzLogCallback)large_check);
	rz_log_del_callback((RzLogCallback)small_check);
	rz_log_add_callback((RzLogCallback)bind_check);
	rz_log_str("func", "file", 1, RZ_LOGLVL_ERROR, NULL, "3");
	mu_end;
}

bool test_log_large(void) {
	rz_log_del_callback((RzLogCallback)small_check);
	rz_log_del_callback((RzLogCallback)bind_check);
	rz_log_add_callback((RzLogCallback)large_check);
	char *buf = RZ_NEWS(char, 1000);
	memset(buf, 0x41, 999);
	buf[999] = '\0';
	rz_log("func", "file", 1, RZ_LOGLVL_ERROR, NULL, "%s", buf);
	free(buf);
	mu_end;
}

bool test_log_set_get(void) {
	rz_log_del_callback((RzLogCallback)small_check);
	rz_log_del_callback((RzLogCallback)bind_check);
	rz_log_set_level(RZ_LOGLVL_FATAL);
	mu_assert_eq(rz_log_get_level(), RZ_LOGLVL_FATAL, "Setter/Getter");
	rz_log_set_level(RZ_LOGLVL_DEBUG);
	mu_assert_eq(rz_log_get_level(), RZ_LOGLVL_DEBUG, "Setter/Getter");
	mu_end;
}

static char *vlog_output(RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	const char *out = NULL;
	va_list args;
	va_start(args, fmtstr);
	rz_vlog("func", "file", 7, level, tag, &out, fmtstr, args);
	va_end(args);
	return (char *)out;
}

bool test_log_format(void) {
	rz_log_set_level(RZ_LOGLVL_DEBUG);

	char *out = vlog_output(RZ_LOGLVL_DEBUG, NULL, "%s %d", "a", 1);
	mu_assert_streq_free(out, "DEBUG: a 1", "tag of the level");
	out = vlog_output(RZ_LOGLVL_VERBOSE, NULL, "a");
	mu_assert_streq_free(out, "VERBOSE: a", "verbose");
	out = vlog_output(RZ_LOGLVL_INFO, NULL, "a");
	mu_assert_streq_free(out, "INFO: a", "info");
	out = vlog_output(RZ_LOGLVL_WARN, "tag", "a");
	mu_assert_streq_free(out, "tag: a", "custom tag");
	out = vlog_output(RZ_LOGLVL_WARN, "", "a");
	mu_assert_streq_free(out, "a", "empty tag");
	out = vlog_output(RZ_LOGLVL_NONE, NULL, "a");
	mu_assert_streq_free(out, "a", "level without a tag");

	rz_log_set_show_sources(true);
	out = vlog_output(RZ_LOGLVL_WARN, NULL, "a");
	mu_assert_streq_free(out, "WARNING: func in file:7: a", "sources");
	rz_log_set_show_sources(false);

	rz_log_set_colors(true);
	out = vlog_output(RZ_LOGLVL_ERROR, NULL, "a");
	mu_assert_streq_free(out, "\x1b[31mERROR\x1b[0m: a", "colors");
	rz_log_set_colors(false);

	rz_log_set_level(RZ_LOGLVL_ERROR);
	out = vlog_output(RZ_LOGLVL_WARN, NULL, "a");
	mu_assert_null(out, "less than the current level");
	out = vlog_output(RZ_LOGLVL_ERROR, NULL, "a");
	mu_assert_streq_free(out, "ERROR: a", "current level");
	mu_end;
}

bool test_log_file(void) {
	char *path = rz_file_temp("rz_log");
	mu_assert_notnull(path, "temporary file");
	rz_log_set_level(RZ_LOGLVL_WARN);
	mu_assert_true(rz_log_set_file(path), "open the file");
	free(vlog_output(RZ_LOGLVL_WARN, NULL, "first\n"));
	free(vlog_output(RZ_LOGLVL_INFO, NULL, "quiet\n"));
	mu_assert_true(rz_log_set_file(path), "open the file again");
	free(vlog_output(RZ_LOGLVL_WARN, NULL, "second\n"));
	mu_assert_true(rz_log_set_file(""), "close the file");
	free(vlog_output(RZ_LOGLVL_WARN, NULL, "third\n"));
	mu_assert_true(rz_log_set_file(NULL), "no file");
	mu_assert_false(rz_log_set_file("/nonexistent/directory/log"), "file which cannot be created");

	char *content = rz_file_slurp(path, NULL);
	mu_assert_streq_free(content, "WARNING: first\nWARNING: second\n", "messages are appended");
	rz_file_rm(path);
	free(path);
	mu_end;
}

static size_t callback_calls;

static void counting_callback(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	if (!strcmp(output, "tag: a 1") && !strcmp(funcname, "func") && !strcmp(filename, "file") &&
		lineno == 9 && level == RZ_LOGLVL_ERROR && !tag && !strcmp(fmtstr, "a %d")) {
		callback_calls++;
	}
}

bool test_log_callback(void) {
	rz_log_set_level(RZ_LOGLVL_WARN);
	rz_log_del_callback((RzLogCallback)large_check);
	rz_log_add_callback(NULL);
	rz_log_del_callback(NULL);
	rz_log_add_callback(counting_callback);
	rz_log_add_callback(counting_callback);
	rz_log("func", "file", 9, RZ_LOGLVL_ERROR, "tag", "a %d", 1);
	mu_assert_eq(callback_calls, 1, "a callback is only added once");
	rz_log_del_callback(counting_callback);
	free(vlog_output(RZ_LOGLVL_ERROR, "tag", "a %d", 1));
	mu_assert_eq(callback_calls, 1, "callback was removed");
	mu_end;
}

bool all_tests() {
#if HAS_FIRST_USE_TEST
	mu_run_test(test_log_first_use_by_threads);
#endif
	mu_run_test(test_log_small);
	mu_run_test(test_log_binding);
	mu_run_test(test_log_large);
	mu_run_test(test_log_set_get);
	mu_run_test(test_log_format);
	mu_run_test(test_log_file);
	mu_run_test(test_log_callback);
	return tests_passed != tests_run;
}

mu_main(all_tests)
