// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_cons.h>
#include "minunit.h"

#if __UNIX__
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <termios.h>
#endif
#if __linux__
#include <sys/syscall.h>
#endif

#define UT_TIMEOUT 100000000

static char tmp_path[1000];

#if __WINDOWS__
static char *remove_cr(ut8 *str) {
	char *s = (char *)str;
	char *start = s;
	while (*s) {
		if (s[0] == '\r' &&
			!(s - start >= 4 && !strncmp(s - 4, RZ_CONS_CLEAR_SCREEN, 4))) {
			memmove(s, s + 1, strlen(s + 1) + 1);
			continue;
		}
		s++;
	}
	return start;
}
#else
#define remove_cr(x) ((char *)(x))
#endif

const char *get_auxiliary_path(const char *s) {
	char *p = rz_sys_pid_to_path(rz_sys_getpid());
	char *pp = (char *)rz_str_lchr(p, RZ_SYS_DIR[0]);
	if (pp) {
		*pp = '\0';
	}
	snprintf(tmp_path, sizeof(tmp_path), "%s%s%s%s%s", p, RZ_SYS_DIR, "auxiliary", RZ_SYS_DIR, s);
	free(p);
	return tmp_path;
}

bool test_noargs_noinput_outerr(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-helloworld");
	RzSubprocess *sp = rz_subprocess_start(exe_path, NULL, 0, NULL, NULL, 0);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Hello World\n", "hello world string should be print on stdout");
	mu_assert_streq(remove_cr(spo->err), "This is on err\n", "stderr should be found");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_args(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-helloworld");
	const char *args[] = { "rizin" };
	RzSubprocess *sp = rz_subprocess_start(exe_path, args, 1, NULL, NULL, 0);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Hello rizin\n", "rizin arg should be passed and printed");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_env(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-helloworld");
	const char *envvars[] = { "YOUVAR" };
	const char *envvals[] = { "Rizin Project" };
	RzSubprocess *sp = rz_subprocess_start(exe_path, NULL, 0, envvars, envvals, 1);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Hello Rizin Project\n", "YOUVAR env var should be passed and printed on stdout");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_stdin(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-stdin");
	RzSubprocess *sp = rz_subprocess_start(exe_path, NULL, 0, NULL, NULL, 0);
	mu_assert_notnull(sp, "the subprocess should be created");
	const char *input = "3\n10\n";
	rz_subprocess_stdin_write(sp, (const ut8 *)input, strlen(input));
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "13\n", "the sum should be printed on stdout");
	mu_assert_eq(spo->ret, 13, "return value is the sum, 13");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_multi(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-stdin");
	RzSubprocess *sp1 = rz_subprocess_start(exe_path, NULL, 0, NULL, NULL, 0);
	RzSubprocess *sp2 = rz_subprocess_start(exe_path, NULL, 0, NULL, NULL, 0);
	RzSubprocess *sp3 = rz_subprocess_start(exe_path, NULL, 0, NULL, NULL, 0);
	const char *input1 = "3\n10\n";
	const char *input2 = "1\n2\n";
	const char *input3 = "5\n7\n";
	rz_subprocess_stdin_write(sp1, (const ut8 *)input1, strlen(input1));
	rz_subprocess_wait(sp1, UT_TIMEOUT);
	rz_subprocess_stdin_write(sp2, (const ut8 *)input2, strlen(input2));
	rz_subprocess_stdin_write(sp3, (const ut8 *)input3, strlen(input3));
	rz_subprocess_wait(sp2, UT_TIMEOUT);
	rz_subprocess_wait(sp3, UT_TIMEOUT);
	RzSubprocessOutput *spo1 = rz_subprocess_drain(sp1);
	mu_assert_eq(spo1->ret, 13, "return value is the sum");
	RzSubprocessOutput *spo2 = rz_subprocess_drain(sp2);
	mu_assert_eq(spo2->ret, 3, "return value is the sum");
	RzSubprocessOutput *spo3 = rz_subprocess_drain(sp3);
	mu_assert_eq(spo3->ret, 12, "return value is the sum");
	rz_subprocess_output_free(spo1);
	rz_subprocess_output_free(spo2);
	rz_subprocess_output_free(spo3);
	rz_subprocess_free(sp1);
	rz_subprocess_free(sp2);
	rz_subprocess_free(sp3);
	rz_subprocess_fini();
	mu_end;
}

bool test_sys_cmd_str_empty(void) {
	char *out = rz_sys_cmd_str("", NULL, NULL);
	mu_assert_null(out, "empty command must fail");
	out = rz_sys_cmd_str("  \t ", NULL, NULL);
	mu_assert_null(out, "blank command must fail");
	mu_end;
}

bool test_specialchar_args(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-multiargs");
	const char *args[] = { "ri$in", " awesome project ", "'single $quoted'", "\"double $quoted\"", "{", "(", "]", "[" };
	RzSubprocess *sp = rz_subprocess_start(exe_path, args, RZ_ARRAY_SIZE(args), NULL, NULL, 0);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Hello ri$in  awesome project  'single $quoted' \"double $quoted\" { ( ] [\n", "all args should be correctly printed");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_nopipes(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-helloworld");
	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_NONE;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_NONE;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_NONE;
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "", "hello world string should be not intercepted on stdout");
	mu_assert_streq(remove_cr(spo->err), "", "stderr should not be intercepted");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_stdoutonly(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-helloworld");
	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_NONE;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_NONE;
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Hello World\n", "hello world string should be on stdout");
	mu_assert_streq(remove_cr(spo->err), "", "stderr should not be intercepted");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_stderronly(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-helloworld");
	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_NONE;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_NONE;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "", "stdout should not be intercepted");
	mu_assert_streq(remove_cr(spo->err), "This is on err\n", "stderr should not be intercepted");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_stdoutstderr(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-helloworld");
	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_NONE;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_STDOUT;
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_strcontains(remove_cr(spo->out), "Hello World\n", "stdout should be captured in out");
	mu_assert_strcontains(remove_cr(spo->out), "This is on err\n", "stderr should be captured in out");
	mu_assert_streq(remove_cr(spo->err), "", "stderr should not be intercepted");
	mu_assert_eq(spo->ret, 0, "return value is 0");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_interactive(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-interactive");
	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_NONE;
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_stdin_write(sp, (const ut8 *)"3\n", strlen("3\n"));
	rz_subprocess_stdin_write(sp, (const ut8 *)"5\n", strlen("5\n"));
	RzStrBuf *sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	int c = atoi(rz_strbuf_get(sb));
	char buf[100];
	snprintf(buf, sizeof(buf), "%d\n", 3 + 5 + c);
	rz_subprocess_stdin_write(sp, (const ut8 *)buf, strlen(buf));
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Right\n", "A Good message should be returned");
	mu_assert_eq(spo->ret, 0, "subprocess exited in the right way");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

#if HAVE_FORKPTY && HAVE_OPENPTY && HAVE_LOGIN_TTY
bool test_interactive_pty(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-interactive");

	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	/* Try all PTY */
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.make_raw = true;

	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_stdin_write(sp, (const ut8 *)"3\n", strlen("3\n"));
	rz_subprocess_stdin_write(sp, (const ut8 *)"5\n", strlen("5\n"));

	RzStrBuf *sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	int c = atoi(rz_strbuf_get(sb));
	char buf[100];
	snprintf(buf, sizeof(buf), "%d\n", 3 + 5 + c);
	rz_subprocess_stdin_write(sp, (const ut8 *)buf, strlen(buf));

	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Right\n", "A Good message should be returned");
	mu_assert_eq(spo->ret, 0, "subprocess exited in the right way");

	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_interactive_custom_pty(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-interactive");

	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_STDOUT;
	opt.make_raw = true;
	opt.pty = rz_subprocess_openpty(NULL, NULL, NULL);

	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_stdin_write(sp, (const ut8 *)"3\n", strlen("3\n"));
	rz_subprocess_stdin_write(sp, (const ut8 *)"5\n", strlen("5\n"));

	RzStrBuf *sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	int c = atoi(rz_strbuf_get(sb));
	char buf[100];
	snprintf(buf, sizeof(buf), "%d\n", 3 + 5 + c);
	rz_subprocess_stdin_write(sp, (const ut8 *)buf, strlen(buf));

	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Right\n", "A Good message should be returned");
	mu_assert_eq(spo->ret, 0, "subprocess exited in the right way");

	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	rz_subprocess_pty_free(opt.pty);
	mu_end;
}

bool test_interactive_not_raw_pty(void) {
	rz_subprocess_init();
	const char *exe_path = get_auxiliary_path("subprocess-interactive");

	RzSubprocessOpt opt = { 0 };
	opt.file = exe_path;
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_PTY;
	/* Not raw, so all input will be echoe-ed */
	opt.make_raw = false;

	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_stdin_write(sp, (const ut8 *)"3\n", strlen("3\n"));
	rz_subprocess_stdin_write(sp, (const ut8 *)"5\n", strlen("5\n"));

	/* CRLF is returned, can be changed by using custom PTY with custom term params
	Not necessary for testing here though */
	RzStrBuf *sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	mu_assert_streq(remove_cr(rz_strbuf_get(sb)), "3\r\n", "No 3");
	sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	mu_assert_streq(remove_cr(rz_strbuf_get(sb)), "5\r\n", "No 5");

	sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	int c = atoi(rz_strbuf_get(sb));
	char buf[100];
	snprintf(buf, sizeof(buf), "%d\n", 3 + 5 + c);
	rz_subprocess_stdin_write(sp, (const ut8 *)buf, strlen(buf));

	sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	mu_assert_eq(atoi(rz_strbuf_get(sb)), 3 + 5 + c, "No 3 + 5 + c");

	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq(remove_cr(spo->out), "Right\r\n", "A Good message should be returned");
	mu_assert_eq(spo->ret, 0, "subprocess exited in the right way");

	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}
#else
bool test_interactive_pty(void) {
	mu_end;
}
bool test_interactive_custom_pty(void) {
	mu_end;
}
bool test_interactive_not_raw_pty(void) {
	mu_end;
}
#endif // PTY functions

bool test_subprocess_layout(void) {
	mu_assert_eq(rz_offsetof(RzSubprocessOutput, out), 0, "out");
	mu_assert_eq(rz_offsetof(RzSubprocessOutput, out_len), sizeof(void *), "out_len");
	mu_assert_eq(rz_offsetof(RzSubprocessOutput, err), 2 * sizeof(void *), "err");
	mu_assert_eq(rz_offsetof(RzSubprocessOutput, err_len), 3 * sizeof(void *), "err_len");
	mu_assert_eq(rz_offsetof(RzSubprocessOutput, ret), 3 * sizeof(void *) + 4, "ret");
	mu_assert_eq(rz_offsetof(RzSubprocessOutput, timeout), 3 * sizeof(void *) + 8, "timeout");
	mu_assert_eq(rz_offsetof(RzPty, master_fd), 0, "master_fd");
	mu_assert_eq(rz_offsetof(RzPty, slave_fd), 4, "slave_fd");
	mu_assert_eq(rz_offsetof(RzPty, name), 8, "name");
	mu_assert_eq(sizeof(RzPty), 8 + sizeof(void *), "size of RzPty");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, file), 0, "file");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, args), sizeof(void *), "args");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, args_size), 2 * sizeof(void *), "args_size");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, envvars), 3 * sizeof(void *), "envvars");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, envvals), 4 * sizeof(void *), "envvals");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, env_size), 5 * sizeof(void *), "env_size");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, stdin_pipe), 6 * sizeof(void *), "stdin_pipe");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, stdout_pipe), 6 * sizeof(void *) + 4, "stdout_pipe");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, stderr_pipe), 6 * sizeof(void *) + 8, "stderr_pipe");
	const size_t pty = sizeof(void *) == 8 ? 64 : 36;
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, pty), pty, "pty");
	mu_assert_eq(rz_offsetof(RzSubprocessOpt, make_raw), pty + sizeof(void *), "make_raw");
	mu_assert_eq(sizeof(RzSubprocessOpt), pty + 2 * sizeof(void *), "size of RzSubprocessOpt");
	mu_end;
}

#if __UNIX__
static RzSubprocess *start_shell(const char *script) {
	const char *args[] = { "-c", script };
	return rz_subprocess_start("/bin/sh", args, RZ_ARRAY_SIZE(args), NULL, NULL, 0);
}

bool test_kill_running(void) {
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("read line");
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_kill(sp);
	mu_assert_eq(rz_subprocess_ret(sp), -SIGKILL, "negated signal");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_init_after_fork(void) {
	mu_assert_true(rz_subprocess_init(), "init");
	// The thread must not be starting anymore, because sanitizers can deadlock after fork() then.
	RzSubprocess *sp = start_shell("exit 7");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_ret(sp), 7, "return value");
	rz_subprocess_free(sp);
	pid_t child = fork();
	if (!child) {
		alarm(20);
		rz_subprocess_init();
		sp = start_shell("exit 9");
		int ret = sp ? rz_subprocess_ret(sp) : -1;
		rz_subprocess_free(sp);
		rz_subprocess_fini();
		struct sigaction action;
		sigaction(SIGCHLD, NULL, &action);
		_exit(action.sa_handler == SIG_DFL ? ret : 1);
	}
	int status = 0;
	mu_assert_eq(waitpid(child, &status, 0), child, "waitpid");
	mu_assert_true(WIFEXITED(status), "the child has its own thread");
	mu_assert_eq(WEXITSTATUS(status), 9, "return value in the child");

	sp = start_shell("exit 8");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_ret(sp), 8, "the parent is not affected");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

#if __linux__
static int count_kill = 0;

// Replaces the function of the C library, to see which signals are sent.
int kill(pid_t pid, int sig) {
	count_kill++;
	return syscall(SYS_kill, pid, sig);
}

bool test_kill_exited(void) {
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("exit 3");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_wait(sp, UT_TIMEOUT), RZ_SUBPROCESS_DEAD, "it exits");
	mu_assert_eq(rz_subprocess_ret(sp), 3, "return value");
	count_kill = 0;
	rz_subprocess_kill(sp);
	mu_assert_eq(count_kill, 0, "the PID may belong to another process by now");
	mu_assert_eq(rz_subprocess_ret(sp), 3, "return value");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}
#endif

bool test_readline_eof(void) {
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("printf 'one\\n\\nlast'");
	mu_assert_notnull(sp, "the subprocess should be created");
	const char *lines[] = { "one\n", "\n", "last", "", "" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(lines); i++) {
		RzStrBuf *sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
		mu_assert_streq(rz_strbuf_get(sb), lines[i], "line");
	}
	mu_assert_eq(rz_subprocess_ret(sp), 0, "return value");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_readline_timeout(void) {
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("printf abc; read line; echo $line");
	mu_assert_notnull(sp, "the subprocess should be created");
	RzStrBuf *sb = rz_subprocess_stdout_readline(sp, 500);
	mu_assert_streq(rz_strbuf_get(sb), "abc", "incomplete line");
	sb = rz_subprocess_stdout_readline(sp, 10);
	mu_assert_eq(rz_strbuf_length(sb), 0, "nothing to read");
	mu_assert_eq(rz_subprocess_stdin_write(sp, (const ut8 *)"def\n", 4), 4, "write");
	sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	mu_assert_streq(rz_strbuf_get(sb), "def\n", "complete line");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_timeout_while_reading(void) {
	rz_subprocess_init();
	// Ends without the test as well.
	RzSubprocess *sp = start_shell("i=0; while [ $i -lt 2000000 ]; do echo a; i=$((i + 1)); done");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_wait(sp, 100), RZ_SUBPROCESS_TIMEDOUT, "timeout with constant output");
	mu_assert_true(rz_strbuf_length(rz_subprocess_stdout_read(sp, 1, UT_TIMEOUT)) > 0, "output");
	mu_assert_eq(rz_subprocess_wait(sp, 0), RZ_SUBPROCESS_TIMEDOUT, "no time");
	mu_assert_eq(rz_subprocess_ret(sp), -1, "does not wait after a timeout");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_ret_after_timeout(void) {
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("read line; exec >&- 2>&-; sleep 0.3; exit 7");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_strbuf_length(rz_subprocess_stdout_read(sp, 1, 10)), 0, "no output yet");
	mu_assert_eq(rz_subprocess_wait(sp, UT64_MAX), RZ_SUBPROCESS_DEAD, "end of the output");
	mu_assert_eq(rz_subprocess_ret(sp), 7, "waits for the process");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_long_timeout(void) {
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("sleep 0.1; echo a");
	mu_assert_notnull(sp, "the subprocess should be created");
	// This many milliseconds are a multiple of 2^64 microseconds.
	mu_assert_eq(rz_subprocess_wait(sp, 1ull << 61), RZ_SUBPROCESS_DEAD, "no timeout");
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq((char *)spo->out, "a\n", "output");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_nested_init(void) {
	mu_assert_true(rz_subprocess_init(), "first init");
	RzSubprocess *outer = start_shell("read line; exit 5");
	mu_assert_notnull(outer, "the subprocess should be created");

	mu_assert_true(rz_subprocess_init(), "second init");
	RzSubprocess *inner = start_shell("exit 6");
	mu_assert_notnull(inner, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_ret(inner), 6, "return value");
	rz_subprocess_free(inner);
	rz_subprocess_fini();

	mu_assert_eq(rz_subprocess_wait(outer, UT_TIMEOUT), RZ_SUBPROCESS_DEAD, "it exits");
	mu_assert_eq(rz_subprocess_ret(outer), 5, "return value");
	rz_subprocess_free(outer);
	rz_subprocess_fini();
	mu_end;
}

static void on_sigchld(int sig) {
}

bool test_other_children(void) {
	struct sigaction action = { 0 }, current;
	action.sa_handler = on_sigchld;
	action.sa_flags = SA_RESTART;
	mu_assert_eq(sigaction(SIGCHLD, &action, NULL), 0, "sigaction");

	rz_subprocess_init();
	pid_t child = fork();
	if (!child) {
		_exit(4);
	}
	RzSubprocess *sp = start_shell("sleep 0.2");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	mu_assert_eq(rz_subprocess_ret(sp), 0, "return value");
	rz_subprocess_free(sp);
	int status = 0;
	mu_assert_eq(waitpid(child, &status, 0), child, "the child was not started by rz_subprocess");
	mu_assert_eq(WEXITSTATUS(status), 4, "exit status");
	rz_subprocess_fini();

	mu_assert_eq(sigaction(SIGCHLD, NULL, &current), 0, "sigaction");
	mu_assert_true(current.sa_handler == on_sigchld, "handler is restored");
	mu_assert_true(current.sa_flags & SA_RESTART, "flags are restored");
	signal(SIGCHLD, SIG_DFL);
	mu_end;
}

bool test_system_after_fini(void) {
	rz_subprocess_init();
	rz_subprocess_fini();
	int status = system("exit 3");
	mu_assert_neq(status, -1, "the exit status is available");
	mu_assert_eq(WEXITSTATUS(status), 3, "exit status");
	mu_end;
}

bool test_free_running(void) {
	rz_subprocess_init();
	for (int i = 0; i < 3; i++) {
		RzSubprocess *sp = start_shell("read line");
		mu_assert_notnull(sp, "the subprocess should be created");
		rz_subprocess_free(sp);
	}
	RzSubprocess *sp = start_shell("sleep 0.2; exit 2");
	mu_assert_eq(rz_subprocess_ret(sp), 2, "return value");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_assert_eq(waitpid(-1, NULL, WNOHANG), -1, "all of them were reaped");
	mu_end;
}

bool test_stdin_closed_by_child(void) {
	void (*previous)(int) = signal(SIGPIPE, SIG_IGN);
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("exec <&-; echo closed; sleep 0.3");
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	mu_assert_eq(rz_subprocess_stdin_write(sp, (const ut8 *)"a", 1), -1, "nobody reads");
	mu_assert_true(signal(SIGPIPE, SIG_DFL) == SIG_IGN, "disposition of SIGPIPE is kept");
	mu_assert_eq(rz_subprocess_stdin_write(sp, (const ut8 *)"a", 1), -1, "does not kill this process");
	sigset_t pending;
	sigpending(&pending);
	mu_assert_false(sigismember(&pending, SIGPIPE), "no signal is left");
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	signal(SIGPIPE, previous);
	mu_end;
}

bool test_large_input(void) {
	const size_t size = 1000003;
	ut8 *input = malloc(size);
	mu_assert_notnull(input, "malloc");
	for (size_t i = 0; i < size; i++) {
		input[i] = i % 251;
	}
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("echo first; tee /dev/stderr");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_stdin_write(sp, input, size), size, "everything is written");
	RzStrBuf *sb = rz_subprocess_stdout_readline(sp, UT_TIMEOUT);
	mu_assert_streq(rz_strbuf_get(sb), "first\n", "output from before the end of the input");
	sb = rz_subprocess_stdout_read(sp, 1000, UT_TIMEOUT);
	mu_assert_eq(rz_strbuf_length(sb), 1000, "requested length");
	mu_assert_memeq(rz_strbuf_getbin(sb, NULL), input, 1000, "output");
	mu_assert_eq(rz_subprocess_wait(sp, UT_TIMEOUT), RZ_SUBPROCESS_DEAD, "it exits");
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_eq(spo->out_len, size - 1000, "length of the remaining output");
	mu_assert_memeq(spo->out, input + 1000, size - 1000, "remaining output");
	mu_assert_eq(spo->err_len, size, "length of stderr");
	mu_assert_memeq(spo->err, input, size, "stderr");
	mu_assert_eq(spo->ret, 0, "return value");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	free(input);
	mu_end;
}

bool test_closed_stdio(void) {
	int saved = dup(STDIN_FILENO);
	close(STDIN_FILENO);
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("read line; echo $line");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(fcntl(STDIN_FILENO, F_GETFD), -1, "no pipe replaces the closed file");
	mu_assert_eq(rz_subprocess_stdin_write(sp, (const ut8 *)"input\n", 6), 6, "write");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	if (saved != -1) {
		dup2(saved, STDIN_FILENO);
		close(saved);
	}
	mu_assert_streq((char *)spo->out, "input\n", "the child can read the input");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

#if !__APPLE__ // select() is used there, which does not support them
bool test_many_files(void) {
	struct rlimit limit, raised;
	mu_assert_eq(getrlimit(RLIMIT_NOFILE, &limit), 0, "getrlimit");
	raised = limit;
	raised.rlim_cur = FD_SETSIZE + 64;
	if (limit.rlim_max != RLIM_INFINITY && limit.rlim_max < raised.rlim_cur) {
		mu_end;
	}
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &raised), 0, "setrlimit");
	int first = open("/dev/null", O_RDONLY);
	int last = first;
	while (last < FD_SETSIZE + 8) {
		last = dup(first);
		mu_assert_neq(last, -1, "dup");
	}
	rz_subprocess_init();
	RzSubprocess *sp = start_shell("echo out; echo err >&2");
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_wait(sp, UT_TIMEOUT), RZ_SUBPROCESS_DEAD, "it exits");
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq((char *)spo->out, "out\n", "stdout");
	mu_assert_streq((char *)spo->err, "err\n", "stderr");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	for (int fd = first; fd <= last; fd++) {
		close(fd);
	}
	setrlimit(RLIMIT_NOFILE, &limit);
	mu_end;
}
#endif

bool test_missing_program(void) {
	rz_subprocess_init();
	RzSubprocess *sp = rz_subprocess_start("/nonexistent/program", NULL, 0, NULL, NULL, 0);
	mu_assert_notnull(sp, "the failure is only known to the child");
	mu_assert_eq(rz_subprocess_wait(sp, UT_TIMEOUT), RZ_SUBPROCESS_DEAD, "it exits");
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq((char *)spo->out, "", "stdout");
	mu_assert_streq((char *)spo->err, "exec: No such file or directory\n", "stderr");
	mu_assert_eq(spo->ret, 255, "return value");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_env_replace(void) {
	rz_sys_setenv("RZ_TEST_SUBPROCESS", "parent");
	rz_subprocess_init();
	const char *args[] = { "-c", "echo $RZ_TEST_SUBPROCESS $RZ_TEST_SUBPROCESS_2" };
	const char *envvars[] = { "RZ_TEST_SUBPROCESS_2", "RZ_TEST_SUBPROCESS", "RZ_TEST_SUB" };
	const char *envvals[] = { "new", "child", "" };
	RzSubprocess *sp = rz_subprocess_start("/bin/sh", args, 2, envvars, envvals, RZ_ARRAY_SIZE(envvars));
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_wait(sp, UT_TIMEOUT);
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq((char *)spo->out, "child new\n", "variables of the child");
	char *value = rz_sys_getenv("RZ_TEST_SUBPROCESS");
	mu_assert_streq_free(value, "parent", "variable of this process");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	rz_sys_setenv("RZ_TEST_SUBPROCESS", NULL);
	mu_end;
}
#endif

#if HAVE_FORKPTY && HAVE_OPENPTY && HAVE_LOGIN_TTY
bool test_stderr_pty(void) {
	const char *args[] = { "-c", "echo out; echo err >&2; test -t 2 && test ! -t 1" };
	RzSubprocessOpt opt = { 0 };
	opt.file = "/bin/sh";
	opt.args = args;
	opt.args_size = RZ_ARRAY_SIZE(args);
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	opt.stderr_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.make_raw = true;
	rz_subprocess_init();
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_wait(sp, UT_TIMEOUT), RZ_SUBPROCESS_DEAD, "it exits");
	RzSubprocessOutput *spo = rz_subprocess_drain(sp);
	mu_assert_streq((char *)spo->out, "out\n", "stdout uses the pipe");
	mu_assert_streq((char *)spo->err, "err\n", "stderr uses the PTY");
	mu_assert_eq(spo->ret, 0, "only stderr is a terminal");
	rz_subprocess_output_free(spo);
	rz_subprocess_free(sp);
	rz_subprocess_fini();
	mu_end;
}

bool test_openpty_params(void) {
	struct winsize size = { .ws_row = 12, .ws_col = 34 };
	struct termios defaults, params, actual;
	RzPty *pty = rz_subprocess_openpty(NULL, NULL, NULL);
	mu_assert_notnull(pty, "openpty");
	mu_assert_eq(tcgetattr(pty->slave_fd, &defaults), 0, "tcgetattr");
	rz_subprocess_close_pty(pty);
	rz_subprocess_pty_free(pty);

	params = defaults;
	params.c_lflag ^= ECHO;
	pty = rz_subprocess_openpty(NULL, &params, &size);
	mu_assert_notnull(pty, "openpty");
	mu_assert_eq(tcgetattr(pty->slave_fd, &actual), 0, "tcgetattr");
	mu_assert_eq(actual.c_lflag, params.c_lflag, "terminal attributes are used");
	struct winsize actual_size = { 0 };
	mu_assert_eq(ioctl(pty->slave_fd, TIOCGWINSZ, &actual_size), 0, "TIOCGWINSZ");
	mu_assert_eq(actual_size.ws_row, 12, "rows");
	mu_assert_eq(actual_size.ws_col, 34, "columns");
	rz_subprocess_close_pty(pty);
	rz_subprocess_pty_free(pty);
	mu_end;
}

bool test_pty_after_failure(void) {
	rz_subprocess_init();
	RzSubprocessOpt opt = { 0 };
	opt.file = "/bin/sh";
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_CREATE;
	opt.pty = rz_subprocess_openpty(NULL, NULL, NULL);
	mu_assert_notnull(opt.pty, "openpty");
	struct rlimit limit, none;
	mu_assert_eq(getrlimit(RLIMIT_NOFILE, &limit), 0, "getrlimit");
	none = limit;
	none.rlim_cur = 0;
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &none), 0, "setrlimit");
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	setrlimit(RLIMIT_NOFILE, &limit);
	mu_assert_null(sp, "there are no files left");
	mu_assert_eq(fcntl(opt.pty->master_fd, F_GETFD), -1, "the PTY is closed");
	mu_assert_eq(fcntl(opt.pty->slave_fd, F_GETFD), -1, "the PTY is closed");
	rz_subprocess_pty_free(opt.pty);
	rz_subprocess_fini();
	mu_end;
}

bool test_closed_pty(void) {
	rz_subprocess_init();
	RzSubprocessOpt opt = { 0 };
	const char *args[] = { "-c", "exit 3" };
	opt.file = "/bin/sh";
	opt.args = args;
	opt.args_size = RZ_ARRAY_SIZE(args);
	opt.stdout_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.pty = rz_subprocess_openpty(NULL, NULL, NULL);
	mu_assert_notnull(opt.pty, "openpty");
	RzSubprocess *sp = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(sp, "the subprocess should be created");
	rz_subprocess_close_pty(opt.pty);
	mu_assert_eq(rz_subprocess_wait(sp, UT_TIMEOUT), RZ_SUBPROCESS_TIMEDOUT, "there is nothing to read");
	mu_assert_eq(rz_subprocess_ret(sp), 3, "waits for the process");
	rz_subprocess_free(sp);
	rz_subprocess_pty_free(opt.pty);
	rz_subprocess_fini();
	mu_end;
}

bool test_pty_not_inherited(void) {
	rz_subprocess_init();
	RzSubprocessOpt opt = { 0 };
	const char *args[] = { "-c", "read line" };
	opt.file = "/bin/sh";
	opt.args = args;
	opt.args_size = RZ_ARRAY_SIZE(args);
	opt.stdin_pipe = RZ_SUBPROCESS_PIPE_PTY;
	opt.pty = rz_subprocess_openpty(NULL, NULL, NULL);
	RzSubprocess *terminal = rz_subprocess_start_opt(&opt);
	mu_assert_notnull(terminal, "the subprocess should be created");
	char script[64];
	snprintf(script, sizeof(script), "test ! -e /dev/fd/%d", opt.pty->master_fd);
	RzSubprocess *other = start_shell(script);
	mu_assert_notnull(other, "the subprocess should be created");
	mu_assert_eq(rz_subprocess_ret(other), 0, "the PTY of another subprocess is not inherited");
	rz_subprocess_free(other);
	rz_subprocess_free(terminal);
	rz_subprocess_pty_free(opt.pty);
	rz_subprocess_fini();
	mu_end;
}
#endif

bool all_tests() {
	mu_run_test(test_noargs_noinput_outerr);
	mu_run_test(test_args);
	mu_run_test(test_env);
	mu_run_test(test_stdin);
	mu_run_test(test_multi);
	mu_run_test(test_sys_cmd_str_empty);
	mu_run_test(test_specialchar_args);
	mu_run_test(test_nopipes);
	mu_run_test(test_stdoutonly);
	mu_run_test(test_stderronly);
	mu_run_test(test_stdoutstderr);
	mu_run_test(test_interactive);
	mu_run_test(test_interactive_pty);
	mu_run_test(test_interactive_custom_pty);
	mu_run_test(test_interactive_not_raw_pty);
	mu_run_test(test_subprocess_layout);
#if __UNIX__
	mu_run_test(test_kill_running);
	mu_run_test(test_init_after_fork);
#if __linux__
	mu_run_test(test_kill_exited);
#endif
	mu_run_test(test_readline_eof);
	mu_run_test(test_readline_timeout);
	mu_run_test(test_timeout_while_reading);
	mu_run_test(test_ret_after_timeout);
	mu_run_test(test_long_timeout);
	mu_run_test(test_nested_init);
	mu_run_test(test_other_children);
	mu_run_test(test_system_after_fini);
	mu_run_test(test_free_running);
	mu_run_test(test_stdin_closed_by_child);
	mu_run_test(test_large_input);
	mu_run_test(test_closed_stdio);
#if !__APPLE__
	mu_run_test(test_many_files);
#endif
	mu_run_test(test_missing_program);
	mu_run_test(test_env_replace);
#endif
#if HAVE_FORKPTY && HAVE_OPENPTY && HAVE_LOGIN_TTY
	mu_run_test(test_stderr_pty);
	mu_run_test(test_openpty_params);
	mu_run_test(test_pty_after_failure);
	mu_run_test(test_closed_pty);
	mu_run_test(test_pty_not_inherited);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
