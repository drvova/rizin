// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

#if __UNIX__
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif
#if __linux__
#include <sched.h>
#include <sys/mount.h>
#endif

static bool test_sys_info_layout(void) {
	mu_assert_eq(offsetof(RSysInfo, sysname), 0, "sysname");
	mu_assert_eq(offsetof(RSysInfo, nodename), sizeof(void *), "nodename");
	mu_assert_eq(offsetof(RSysInfo, release), 2 * sizeof(void *), "release");
	mu_assert_eq(offsetof(RSysInfo, version), 3 * sizeof(void *), "version");
	mu_assert_eq(offsetof(RSysInfo, machine), 4 * sizeof(void *), "machine");
	mu_assert_eq(sizeof(RSysInfo), 5 * sizeof(void *), "size");
	mu_end;
}

static bool test_sys_info(void) {
	RSysInfo *info = rz_sys_info();
	mu_assert_notnull(info, "info");
	mu_assert_true(RZ_STR_ISNOTEMPTY(info->sysname), "name of the system");
	rz_sys_info_free(info);
	rz_sys_info_free(NULL);
	mu_end;
}

static bool test_sys_arch(void) {
	mu_assert_eq(rz_sys_arch_id("x86"), RZ_SYS_ARCH_X86, "first");
	mu_assert_eq(rz_sys_arch_id("tms320"), RZ_SYS_ARCH_TMS320, "in the middle");
	mu_assert_eq(rz_sys_arch_id("tricore"), RZ_SYS_ARCH_TRICORE, "last");
	mu_assert_eq(rz_sys_arch_id("X86"), 0, "unknown");
	mu_assert_streq(rz_sys_arch_str(RZ_SYS_ARCH_LM32), "lm32", "name");
	mu_assert_streq(rz_sys_arch_str(RZ_SYS_ARCH_RISCV), "none", "value without a name");
	mu_assert_streq(rz_sys_arch_str(-1), "none", "invalid value");
	mu_end;
}

static bool test_sys_getenv(void) {
	rz_sys_setenv("RZ_TEST_SYS", "0x20");
	char *value = rz_sys_getenv("RZ_TEST_SYS");
	mu_assert_streq_free(value, "0x20", "value");
	mu_assert_eq(rz_sys_getenv_as_unsigned("RZ_TEST_SYS", 7), 32, "number");
	mu_assert_true(rz_sys_getenv_as_bool("RZ_TEST_SYS", true), "default for something else than a boolean");
	rz_sys_setenv("RZ_TEST_SYS", "yes");
	mu_assert_true(rz_sys_getenv_as_bool("RZ_TEST_SYS", false), "boolean");
	mu_assert_eq(rz_sys_getenv_as_unsigned("RZ_TEST_SYS", 7), 7, "default for something else than a number");
	mu_assert_eq(rz_sys_setenv("RZ_TEST_SYS", NULL), 0, "unset");
	mu_assert_null(rz_sys_getenv("RZ_TEST_SYS"), "unset");
	mu_assert_null(rz_sys_getenv(NULL), "no name");
	mu_assert_eq(rz_sys_getenv_as_unsigned("RZ_TEST_SYS", 7), 7, "default for a missing variable");
	mu_end;
}

static bool test_sys_open_perms(void) {
	mu_assert_eq(rz_sys_open_perms(RZ_PERM_R), O_RDONLY, "r");
	mu_assert_eq(rz_sys_open_perms(RZ_PERM_W), O_WRONLY | O_CREAT, "w");
	mu_assert_eq(rz_sys_open_perms(RZ_PERM_RW), O_RDWR | O_CREAT, "rw");
	mu_assert_eq(rz_sys_open_perms(RZ_PERM_R | RZ_PERM_CREAT), O_RDONLY | O_CREAT, "r and create");
	mu_end;
}

#if __UNIX__
static int exit_status(pid_t pid) {
	int status = 0;
	while (waitpid(pid, &status, 0) == -1) {
		if (errno != EINTR) {
			return -1;
		}
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static bool test_sys_cmd_long(void) {
	char *word = malloc(6001);
	mu_assert_notnull(word, "word");
	memset(word, 'a', 6000);
	word[6000] = '\0';
	int status = rz_sys_cmdf("test %s = b; exit 7", word);
	mu_assert_true(WIFEXITED(status), "exit");
	mu_assert_eq(WEXITSTATUS(status), 7, "the end of the command runs");
	char *out = rz_sys_cmd_strf("echo %s", word);
	mu_assert_notnull(out, "output");
	mu_assert_eq(strlen(out), 6001, "the command is not truncated");
	free(out);
	// rz_subprocess_fini() ignores it, but the next tests wait for their children
	rz_sys_signal(SIGCHLD, SIG_DFL);
	free(word);
	mu_end;
}

static bool test_sys_cmd_str(void) {
	int length = -1;
	char *out = rz_sys_cmd_str("cat", "abc", &length);
	mu_assert_eq(length, 3, "the input has no NUL");
	mu_assert_streq_free(out, "abc", "output");
	out = rz_sys_cmd_str("cat", "", &length);
	mu_assert_eq(length, 0, "empty input");
	free(out);
	char *err = NULL;
	out = NULL;
	mu_assert_true(rz_sys_cmd_str_full("sh -c 'echo out; echo err >&2'", NULL, &out, &length, &err), "run");
	mu_assert_streq_free(out, "out\n", "stdout");
	mu_assert_streq_free(err, "err\n", "stderr");
	mu_assert_null(rz_sys_cmd_str("  ", NULL, NULL), "blank command");
	mu_assert_null(rz_sys_cmd_str(NULL, NULL, NULL), "no command");

	// Without file descriptors it fails. LeakSanitizer checks the arguments.
	struct rlimit limit, none;
	mu_assert_eq(getrlimit(RLIMIT_NOFILE, &limit), 0, "getrlimit");
	none = limit;
	none.rlim_cur = 3;
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &none), 0, "setrlimit");
	out = rz_sys_cmd_str("cat a b", NULL, NULL);
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &limit), 0, "setrlimit");
	mu_assert_null(out, "failure");
	rz_sys_signal(SIGCHLD, SIG_DFL);
	mu_end;
}

static bool test_sys_environ(void) {
	fflush(NULL);
	pid_t pid = rz_sys_fork();
	if (!pid) {
		static char first[] = "A=1", second[] = "B=2";
		char *own[] = { first, second, NULL };
		rz_sys_set_environ(own);
		if (rz_sys_get_environ() != own || strcmp(getenv("B"), "2")) {
			rz_sys_exit(1, true);
		}
		if (rz_sys_clearenv() || getenv("A") || own[0] || own[1] || *rz_sys_get_environ()) {
			rz_sys_exit(2, true);
		}
		if (rz_sys_setenv("C", "3") || strcmp(getenv("C"), "3") || strcmp(*rz_sys_get_environ(), "C=3")) {
			rz_sys_exit(3, true);
		}
		if (rz_sys_clearenv() || getenv("C") || rz_sys_setenv("D", "4") || strcmp(getenv("D"), "4")) {
			rz_sys_exit(4, true);
		}
		rz_sys_exit(0, true);
	}
	mu_assert_eq(exit_status(pid), 0, "environment of the child");
	mu_end;
}

static bool test_sys_pipe(void) {
	int fds[2];
	mu_assert_eq(rz_sys_pipe(fds, false), 0, "pipe");
	mu_assert_eq(fcntl(fds[0], F_GETFD) & FD_CLOEXEC, 0, "inherited");
	mu_assert_eq(rz_sys_pipe_close(fds[0]), 0, "close");
	mu_assert_eq(rz_sys_pipe_close(fds[1]), 0, "close");
	mu_end;
}

static volatile sig_atomic_t caught;

static void on_signal(int sig) {
	caught = sig;
}

static bool test_sys_signal(void) {
	int signals[] = { SIGUSR1, SIGUSR2, 0 };
	mu_assert_eq(rz_sys_sigaction(signals, on_signal), 0, "sigaction");
	struct sigaction old;
	mu_assert_eq(sigaction(SIGUSR1, NULL, &old), 0, "installed handler");
	mu_assert_true(sigismember(&old.sa_mask, SIGUSR2) == 1, "the other signals are blocked");
	mu_assert_eq(old.sa_flags & SA_RESTART, 0, "system calls are interrupted");
	mu_assert_eq(rz_sys_kill(rz_sys_getpid(), SIGUSR2), 0, "kill");
	mu_assert_eq(caught, SIGUSR2, "signal");
	mu_assert_eq(rz_sys_signal(SIGUSR1, SIG_DFL), 0, "signal");
	mu_assert_eq(rz_sys_signal(SIGUSR2, SIG_DFL), 0, "signal");
	mu_assert_eq(rz_sys_sigaction(NULL, on_signal), -EINVAL, "no signals");
	mu_end;
}

static bool test_sys_files(void) {
	char dir[] = "/tmp/rz_test_sys_XXXXXX";
	mu_assert_notnull(mkdtemp(dir), "mkdtemp");
	char *path = rz_str_newf("%s/a//b/c", dir);
	mu_assert_true(rz_sys_mkdirp(path), "new directories");
	mu_assert_true(rz_sys_mkdirp(path), "existing directories");
	mu_assert_false(rz_sys_mkdir(path), "existing directory");
	free(path);

	path = rz_str_newf("%s/a/file", dir);
	mu_assert_null(rz_sys_fopen(path, "r"), "missing file");
	FILE *file = rz_sys_fopen(path, "w");
	mu_assert_notnull(file, "new file");
	fputs("content", file);
	fclose(file);
	mu_assert_true(rz_sys_truncate(path, 3), "truncate");
	int fd = rz_sys_open(path, O_RDWR, 0);
	mu_assert_neq(fd, -1, "open");
	mu_assert_eq(lseek(fd, 0, SEEK_END), 3, "size");
	mu_assert_eq(rz_sys_truncate_fd(fd, 10), 0, "truncate_fd");
	mu_assert_eq(lseek(fd, 0, SEEK_END), 10, "size");
	close(fd);
	unlink(path);
	free(path);

	char *old = rz_sys_getdir();
	mu_assert_true(rz_sys_chdir(dir), "chdir");
	RzList *names = rz_sys_dir("a");
	mu_assert_notnull(names, "content of the directory");
	mu_assert_eq(rz_list_length(names), 3, "., .. and b");
	rz_list_free(names);
	mu_assert_null(rz_sys_dir("missing"), "missing directory");
	mu_assert_false(rz_sys_chdir("missing"), "missing directory");
	rmdir("a/b/c");
	rmdir("a/b");
	rmdir("a");
	mu_assert_true(rz_sys_chdir(old), "chdir");
	free(old);
	mu_assert_eq(rmdir(dir), 0, "everything is deleted");
	mu_end;
}
#endif

#if __UNIX__ && defined(__x86_64__)
static bool test_sys_run(void) {
	static const ut8 return_42[] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 };
	mu_assert_eq(rz_sys_run(return_42, sizeof(return_42)), 42, "result of the code");
	// The buffer is freed, but was read-only for whoever gets its memory next
	for (size_t size = 4096; size < 5 * 4096; size += 1024) {
		ut8 *other = malloc(size);
		mu_assert_notnull(other, "allocation");
		memset(other, 1, size);
		free(other);
	}

	ut8 code[3 * 4096];
	memset(code, 0x90, sizeof(code));
	memcpy(code + sizeof(code) - sizeof(return_42), return_42, sizeof(return_42));
	mu_assert_eq(rz_sys_run(code, sizeof(code)), 42, "code with several pages");

	mu_assert_eq(rz_sys_run(code, 0), 0, "nothing to run");
	mu_assert_eq(rz_sys_run(code, -1), 0, "negative length");
	mu_assert_eq(rz_sys_run(NULL, 4), 0, "no code");

	mu_assert_eq(rz_sys_run_rop(code, 0), 0, "empty chain");
	mu_assert_eq(rz_sys_run_rop(code, -1), 0, "negative length of the chain");
	mu_assert_eq(rz_sys_run_rop(NULL, 8), 0, "no chain");
	mu_end;
}
#endif

#if __linux__
static bool test_sys_pid_to_path_long(void) {
	char *root = rz_sys_getdir();
	mu_assert_notnull(root, "working directory");
	char dir[] = "/tmp/rz_test_sys_XXXXXX";
	mu_assert_notnull(mkdtemp(dir), "mkdtemp");
	char name[201];
	memset(name, 'd', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	const int depth = 8;
	mu_assert_true(rz_sys_chdir(dir), "chdir");
	for (int i = 0; i < depth; i++) {
		mu_assert_true(rz_sys_mkdir(name) && rz_sys_chdir(name), "nested directory");
	}
	int status = rz_sys_system("cp /bin/sh ./sh");
	mu_assert_eq(status, 0, "copy of the shell");
	char *expected_dir = rz_sys_getdir();
	char *expected = rz_str_newf("%s/sh", expected_dir);
	free(expected_dir);
	mu_assert_true(strlen(expected) > 1600, "length of the path");

	int input[2], started[2];
	mu_assert_eq(rz_sys_pipe(input, true), 0, "pipe");
	mu_assert_eq(rz_sys_pipe(started, true), 0, "pipe");
	fflush(NULL);
	pid_t pid = rz_sys_fork();
	if (!pid) {
		dup2(input[0], STDIN_FILENO);
		execl("./sh", "sh", "-c", "read line; exit 0", (char *)NULL);
		_exit(1);
	}
	rz_sys_pipe_close(started[1]);
	char byte;
	// Returns when exec closes the other end
	mu_assert_eq(read(started[0], &byte, 1), 0, "exec");
	char *path = rz_sys_pid_to_path(pid);
	rz_sys_pipe_close(input[1]);
	mu_assert_eq(exit_status(pid), 0, "the shell has run");
	rz_sys_pipe_close(input[0]);
	rz_sys_pipe_close(started[0]);

	unlink("sh");
	for (int i = 0; i < depth; i++) {
		rz_sys_chdir("..");
		rmdir(name);
	}
	rz_sys_chdir(root);
	rmdir(dir);
	free(root);
	mu_assert_streq_free(path, expected, "the path is not truncated");
	free(expected);
	mu_assert_null(rz_sys_pid_to_path(-1), "no such process");
	mu_end;
}

#define ASLR_FILE "/proc/sys/kernel/randomize_va_space"

/// Let the calling process see path in place of the setting of the system
static bool hide_aslr_setting(const char *path) {
	if (unshare(CLONE_NEWNS) && unshare(CLONE_NEWUSER | CLONE_NEWNS)) {
		return false;
	}
	return !mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL) && !mount(path, ASLR_FILE, NULL, MS_BIND, NULL);
}

static bool test_sys_aslr(void) {
	char path[] = "/tmp/rz_test_sys_XXXXXX";
	int fd = mkstemp(path);
	mu_assert_neq(fd, -1, "mkstemp");
	mu_assert_eq(write(fd, "0\n", 2), 2, "write");
	close(fd);
	fflush(NULL);
	pid_t pid = rz_sys_fork();
	if (!pid) {
		if (!hide_aslr_setting(path)) {
			_exit(77);
		}
		_exit(rz_sys_aslr(true) ? 0 : 1);
	}
	int status = exit_status(pid);
	size_t size = 0;
	char *content = rz_file_slurp(path, &size);
	unlink(path);
	if (status == 77) {
		printf("mounting is not permitted, the value written to " ASLR_FILE " is not tested\n");
	} else {
		mu_assert_eq(status, 0, "ASLR is enabled");
		mu_assert_eq(size, 2, "only the value is written");
		mu_assert_streq(content, "2\n", "value");
	}
	free(content);
	char *current = rz_file_slurp(ASLR_FILE, NULL);
	if (current && (*current == '1' || *current == '2')) {
		// LeakSanitizer checks this
		mu_assert_true(rz_sys_aslr(true), "already enabled");
	}
	free(current);
	mu_end;
}
#endif

int all_tests() {
	mu_run_test(test_sys_info_layout);
	mu_run_test(test_sys_info);
	mu_run_test(test_sys_arch);
	mu_run_test(test_sys_getenv);
	mu_run_test(test_sys_open_perms);
#if __UNIX__
	mu_run_test(test_sys_cmd_long);
	mu_run_test(test_sys_cmd_str);
	mu_run_test(test_sys_environ);
	mu_run_test(test_sys_pipe);
	mu_run_test(test_sys_signal);
	mu_run_test(test_sys_files);
#endif
#if __UNIX__ && defined(__x86_64__)
	mu_run_test(test_sys_run);
#endif
#if __linux__
	mu_run_test(test_sys_pid_to_path_long);
	mu_run_test(test_sys_aslr);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
