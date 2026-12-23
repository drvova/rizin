// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_socket.h>
#include "minunit.h"

// rz_run_start() uses posix_spawn() on macOS, which ignores most directives.
#define TEST_PROCESSES (__UNIX__ && !__APPLE__)

static char tmp_path[1000];
static const char *runprofile =
	"program=%s\n"
	"arg1=argument1\n"
	"arg2=argument2\n"
	"arg3=argument3\n"
	"setenv=FOO=BAR\n"
	"timeout=3\n"
	"stdout=foo.txt\n";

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

bool test_rz_run_profile_parse(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");

	const char *exe_path = get_auxiliary_path("subprocess-multiargs");
	char *profile = rz_str_newf(runprofile, exe_path);
	bool res = rz_run_parse(rp, profile);
	mu_assert_true(res, "parse run profile");

	free(profile);
	rz_run_free(rp);
	mu_end;
}

bool test_rz_run_blank_command(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");
	// a blank command substitution must fail cleanly
	mu_assert_false(rz_run_parseline(rp, "arg1=!"), "blank ! command");
	mu_assert_false(rz_run_parseline(rp, "arg1=!  "), "blank ! command with spaces");
	mu_assert_false(rz_run_parseline(rp, "arg1=` `"), "blank backtick command");
	mu_assert_false(rz_run_parseline(rp, "arg2=:! "), "blank :! command");
	rz_run_free(rp);
	mu_end;
}

static bool test_rz_run_layout(void) {
	const size_t word = sizeof(void *);
	const size_t args = RZ_RUN_PROFILE_NARGS * word;
	mu_assert_eq(offsetof(RzRunProfile, _argc), args, "_argc");
	mu_assert_eq(offsetof(RzRunProfile, _daemon), args + 4, "_daemon");
	mu_assert_eq(offsetof(RzRunProfile, _system), args + 8, "_system");
	mu_assert_eq(offsetof(RzRunProfile, _bits), args + 8 + 12 * word, "_bits");
	mu_assert_eq(offsetof(RzRunProfile, _pidfile), args + 16 + 12 * word, "_pidfile");
	mu_assert_eq(offsetof(RzRunProfile, _rzpreload), args + 16 + 13 * word, "_rzpreload");
	mu_assert_eq(offsetof(RzRunProfile, _setuid), args + 56 + 13 * word, "_setuid");
	mu_assert_eq(offsetof(RzRunProfile, _pty), args + 56 + 20 * word, "_pty");
	mu_assert_eq(sizeof(RzRunProfile), args + 72 + 20 * word, "size");
	mu_end;
}

static bool test_rz_run_directives(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_eq(rp->_aslr, -1, "default aslr");
	rz_sys_setenv("RZ_TEST_SOURCE", "from the environment");
	mu_assert_true(rz_run_parse(rp,
			       "#!/usr/bin/rz-run\r\n"
			       "program=first\r\n"
			       "\n"
			       "# arg1=no\n"
			       "program=second\n"
			       "arg1='it\\n'\n"
			       "arg1=\"it\\n\"\n"
			       "arg2=@5@ab\n"
			       "arg3=:0x4142\n"
			       "daemon=false\n"
			       "pidfile=pid\n"
			       "connect=host:1\n"
			       "listen=2\n"
			       "setuid=3\nseteuid=4\nsetgid=5\nsetegid=6\n"
			       "stdio=file\n"
			       "stdio=!command\n"
			       "input=text\n"
			       "timeoutsig=SIGTERM\n"
			       "aslr=no\n"
			       "arg512=no\n"
			       "unknown=ignored\n"
			       "setenv=RZ_TEST_COPY=$RZ_TEST_SOURCE\n"),
		"a profile with comments, CRLF and variables");
	mu_assert_streq(rp->_program, "second", "program");
	mu_assert_streq(rp->_args[0], "second", "arg0");
	mu_assert_streq(rp->_args[1], "it\n", "escaped");
	mu_assert_streq(rp->_args[2], "ababa", "repeated");
	mu_assert_streq(rp->_args[3], "AB", "hex");
	mu_assert_eq(rp->_argc, 4, "argc");
	mu_assert_false(rp->_daemon, "daemon=false");
	mu_assert_eq(rp->_aslr, 0, "aslr=no");
	mu_assert_eq(rp->_timeout_sig, SIGTERM, "timeoutsig");
	mu_assert_streq(rp->_stdin, "file", "stdin");
	mu_assert_streq(rp->_stdio, "!command", "stdio");
	mu_assert_streq(rp->_connect, "host:1", "connect");
	mu_assert_streq(rp->_setegid, "6", "setegid");
	char *copy = rz_sys_getenv("RZ_TEST_COPY");
	mu_assert_streq_free(copy, "from the environment", "a variable is replaced by its value");

	mu_assert_false(rz_run_parseline(rp, "setenv=A=$RZ_TEST_UNSET"), "unset variable");
	mu_assert_false(rz_run_parseline(rp, "arg1"), "no value");
	mu_assert_false(rz_run_parseline(rp, "arg1=@-1@A"), "negative count");
	mu_assert_false(rz_run_parseline(rp, "arg1=@0@A"), "count of zero");
	mu_assert_false(rz_run_parseline(rp, "arg1=:zz"), "invalid hex");
	mu_assert_false(rz_run_parseline(rp, "arg1='x"), "unterminated");
	rz_run_free(rp);
	rz_sys_setenv("RZ_TEST_SOURCE", NULL);
	rz_sys_setenv("RZ_TEST_COPY", NULL);
	mu_end;
}

#if __UNIX__
static bool test_rz_run_clearenv(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	char *path = rz_sys_getenv("PATH");
	rz_sys_setenv("RZ_TEST_CLEAR", "x");
	mu_assert_true(rz_run_parseline(rp, "clearenv=false"), "clearenv=false");
	char *value = rz_sys_getenv("RZ_TEST_CLEAR");
	mu_assert_streq_free(value, "x", "kept");
	mu_assert_true(rz_run_parseline(rp, "clearenv=true"), "clearenv=true");
	value = rz_sys_getenv("RZ_TEST_CLEAR");
	mu_assert_null(value, "cleared");
	rz_sys_setenv("PATH", path);
	free(path);
	rz_run_free(rp);
	mu_end;
}
#endif

static bool test_rz_run_envfile(void) {
	char *long_value = malloc(5001);
	for (int i = 0; i < 5000; i++) {
		long_value[i] = "ab="[i % 3];
	}
	long_value[5000] = 0;
	char *content = rz_str_newf("RZ_TEST_A=1\r\nRZ_TEST_LONG=%s\nno variable\nRZ_TEST_LAST=3", long_value);
	char *path = NULL;
	int fd = rz_file_mkstemp("envfile", &path);
	mu_assert_neq(fd, -1, "temporary file");
	close(fd);
	mu_assert_true(rz_file_dump(path, (const ut8 *)content, strlen(content), false), "write");
	char *line = rz_str_newf("envfile=%s", path);

	RzRunProfile *rp = rz_run_new(NULL);
	bool ok = rz_run_parseline(rp, line);
	rz_file_rm(path);
	mu_assert_true(ok, "envfile");
	char *value = rz_sys_getenv("RZ_TEST_A");
	mu_assert_streq_free(value, "1", "CRLF");
	value = rz_sys_getenv("RZ_TEST_LONG");
	bool same = value && !strcmp(value, long_value);
	free(value);
	mu_assert_true(same, "long line");
	value = rz_sys_getenv("RZ_TEST_LAST");
	mu_assert_streq_free(value, "3", "last line without newline");
	mu_assert_false(rz_run_parseline(rp, line), "missing envfile");
	rz_run_free(rp);
	free(line);
	free(path);
	free(content);
	free(long_value);
	mu_end;
}

#if __UNIX__
static bool test_rz_run_environ_profile(void) {
	char *env[] = {
		"RZ_TEST_1=back\\slash \"quoted\"", "RZ_TEST_2=two\nlines\r", "RZ_TEST_3='", "RZ_TEST_4=",
		"RZ_TEST_5=!echo no", "RZ_TEST_6=a=$b", "RZ_TEST_7=\t\xff\x01", "RZ_TEST_NOTHING", NULL
	};
	mu_assert_null(rz_run_get_environ_profile(NULL), "no environment");
	char *profile = rz_run_get_environ_profile(env);
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_true(rz_run_parse(rp, profile), "parse the profile");
	for (int i = 0; strchr(env[i], '='); i++) {
		char name[] = "RZ_TEST_0";
		name[8] = '1' + i;
		char *value = rz_sys_getenv(name);
		mu_assert_streq_free(value, strchr(env[i], '=') + 1, "the value is unchanged");
		rz_sys_setenv(name, NULL);
	}
	rz_run_free(rp);
	free(profile);
	mu_end;
}
#endif

#if TEST_PROCESSES
/**
 * Runs the profile in another process.
 * \param output Receives what it writes to the standard output.
 * \return The exit status of the process, or -1 if a signal ended it.
 */
static int run_profile(const char *profile, char *output, size_t output_size) {
	int out[2];
	if (pipe(out) == -1) {
		return -1;
	}
	fflush(NULL);
	int pid = fork();
	if (!pid) {
		alarm(10);
		dup2(out[1], 1);
		close(out[0]);
		close(out[1]);
		RzRunProfile *rp = rz_run_new(NULL);
		if (!rz_run_parse(rp, profile) || rz_run_config_env(rp)) {
			_exit(100);
		}
		_exit(rz_run_start(rp) ? 101 : 0);
	}
	close(out[1]);
	size_t size = 0;
	ssize_t r;
	while ((r = read(out[0], output + size, output_size - 1 - size)) > 0) {
		size += r;
	}
	output[size] = 0;
	close(out[0]);
	int status;
	waitpid(pid, &status, 0);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static bool test_rz_run_profile(void) {
	char out[4096];
	char *profile = rz_str_newf(runprofile, get_auxiliary_path("subprocess-multiargs"));
	mu_assert_eq(run_profile(profile, out, sizeof(out)), 0, "run success");
	free(profile);
	char *written = rz_file_slurp("foo.txt", NULL);
	rz_file_rm("foo.txt");
	mu_assert_streq_free(written, "Hello argument1 argument2 argument3\n", "output of the program");
	mu_end;
}

static bool test_rz_run_process(void) {
	char out[4096];
	mu_assert_eq(run_profile("program=/bin/sh\narg1=-c\narg2=exit 3\n", out, sizeof(out)), 3, "status of a program");
	mu_assert_eq(run_profile("system=exit 3\n", out, sizeof(out)), 3, "status of a command");
	mu_assert_eq(run_profile("arg1=x\n", out, sizeof(out)), 100, "nothing to run");

	mu_assert_eq(run_profile("system=ulimit -n; ulimit -c\nmaxfd=50\n", out, sizeof(out)), 0, "maxfd");
	mu_assert_streq(out, "50\n0\n", "limits");

	RzStrBuf *sb = rz_strbuf_new("program=/bin/sh\narg1=-c\narg2=echo $# ${508}\n");
	for (int i = 3; i < RZ_RUN_PROFILE_NARGS; i++) {
		rz_strbuf_appendf(sb, "arg%d=n%d\n", i, i);
	}
	char *profile = rz_strbuf_drain(sb);
	int status = run_profile(profile, out, sizeof(out));
	free(profile);
	mu_assert_eq(status, 0, "all arguments");
	mu_assert_streq(out, "508 n511\n", "the last argument is passed");

	profile = "runlib=libc.so.6\nrunlib.fcn=exit\narg1=\n";
	mu_assert_eq(run_profile(profile, out, sizeof(out)), 100, "empty argument");
	mu_assert_eq(run_profile("runlib=/nonexistent.so\n", out, sizeof(out)), 101, "runlib without function");
	mu_end;
}

static bool test_rz_run_daemon(void) {
	char out[4096];
	mu_assert_eq(run_profile("daemon=true\nprogram=/bin/echo\narg1=once\n", out, sizeof(out)), 0, "daemon");
	mu_assert_streq(out, "once\n", "the program runs once");
	ut64 start = rz_time_now_mono();
	mu_assert_eq(run_profile("daemon=true\ntimeout=1\nprogram=/bin/sleep\narg1=8\n", out, sizeof(out)), 0, "daemon with timeout");
	mu_assert_true(rz_time_now_mono() - start < 6 * RZ_USEC_PER_SEC, "the timeout ends the daemon");
	mu_assert_eq(run_profile("timeout=1\nprogram=/bin/sleep\narg1=8\n", out, sizeof(out)), -1, "timeout");
	mu_end;
}

static bool test_rz_run_privileges(void) {
	char out[4096];
	mu_assert_eq(run_profile("nice=1\nsystem=nice\n", out, sizeof(out)), 0, "nice is not used for commands");
	int before = atoi(out);
	mu_assert_eq(run_profile("nice=1\nprogram=/bin/sh\narg1=-c\narg2=nice\n", out, sizeof(out)), 0, "nice");
	mu_assert_eq(atoi(out), RZ_MIN(before + 1, 19), "nice");
	if (geteuid() != 0) {
		mu_end;
	}
	char *profile = rz_str_newf("nice=%d\nprogram=/bin/sh\narg1=-c\narg2=nice\n", -1 - before);
	int status = run_profile(profile, out, sizeof(out));
	free(profile);
	// a container may forbid it
	if (status != 101) {
		mu_assert_streq(out, "-1\n", "-1 is not an error");
	}
	const char *ids[][2] = { { "-u", "1234\n" }, { "-rg", "1235\n" }, { "-g", "1236\n" } };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(ids); i++) {
		profile = rz_str_newf("setuid=1234\nsetgid=1235\nsetegid=1236\nprogram=id\narg1=%s\n", ids[i][0]);
		status = run_profile(profile, out, sizeof(out));
		free(profile);
		mu_assert_eq(status, 0, "user and groups");
		mu_assert_streq(out, ids[i][1], "user and groups");
	}
	mu_end;
}

static bool test_rz_run_stdin(void) {
	char out[4096];
	mu_assert_eq(run_profile("input=:0x4142\nsystem=wc -c\n", out, sizeof(out)), 0, "hex input");
	mu_assert_eq(atoi(out), 2, "hex input");
	mu_assert_eq(run_profile("input=@200000@A\nsystem=wc -c\n", out, sizeof(out)), 0, "input larger than a pipe");
	mu_assert_eq(atoi(out), 200000, "input larger than a pipe");
	mu_assert_eq(run_profile("input=@200000@A\nsystem=true\n", out, sizeof(out)), 0, "unused input");
	mu_assert_eq(run_profile("stdin=\"some text\"\nsystem=cat\n", out, sizeof(out)), 0, "text");
	mu_assert_streq(out, "some text\n", "text");
	mu_assert_eq(run_profile("stdin=\"\nsystem=cat\n", out, sizeof(out)), 100, "unterminated text");
	mu_assert_eq(run_profile("stdin=/nonexistent\nsystem=cat\n", out, sizeof(out)), 100, "missing file");
	int saved = dup(0);
	close(0);
	int status = run_profile("stdin=/bin/sh\nsystem=test -s /dev/stdin && echo readable\n", out, sizeof(out));
	dup2(saved, 0);
	close(saved);
	mu_assert_eq(status, 0, "closed stdin");
	mu_assert_streq(out, "readable\n", "a file replaces a closed stdin");
	mu_end;
}

static bool test_rz_run_redirect_to_command(void) {
	char out[4096];
	mu_assert_eq(run_profile("stdin=!echo from the command\nsystem=cat\n", out, sizeof(out)), 0, "stdin");
	mu_assert_streq(out, "from the command\n", "stdin");
	mu_assert_eq(run_profile("stdout=!tr a-z A-Z\nsystem=echo from the program\n", out, sizeof(out)), 0, "stdout");
	mu_assert_streq(out, "FROM THE PROGRAM\n", "stdout");
	mu_assert_eq(run_profile("stderr=!tr a-z A-Z\nsystem=echo an error >&2\n", out, sizeof(out)), 0, "stderr");
	mu_assert_streq(out, "AN ERROR\n", "stderr");
	// the program answers the command, which ends with a status for the program
	mu_assert_eq(run_profile("stdio=!echo question; read x; test \"$x\" = \"answer question\" && echo 7\n"
				 "system=test -t 0 && read x; echo answer $x; read y; exit $y\n",
			     out, sizeof(out)),
		7, "stdio");
	mu_assert_streq(out, "", "stdio");
	mu_end;
}

static bool check_socket_profile(bool pty) {
	RzSocket *server = rz_socket_new(false);
	server->local = true;
	mu_assert_true(rz_socket_listen(server, "22611", NULL), "listen");
	fflush(NULL);
	int pid = fork();
	if (!pid) {
		alarm(10);
		rz_socket_close_fd(server);
		RzRunProfile *rp = rz_run_new(NULL);
		rz_run_parse(rp, pty ? "pty=true\nconnect=127.0.0.1:22611\nsystem=read x; test -t 0 && echo terminal $x\n" : "connect=127.0.0.1:22611\nsystem=read x; test -t 0 || echo socket $x\n");
		_exit(rz_run_config_env(rp) || rz_run_start(rp));
	}
	RzSocket *client = rz_socket_accept_timeout(server, 10);
	mu_assert_notnull(client, "connection");
	rz_socket_block_time(client, true, 10, 0);
	rz_sys_usleep(300000);
	rz_socket_write(client, "in\n", 3);
	char out[64] = { 0 };
	rz_socket_read_block(client, (ut8 *)out, sizeof(out) - 1);
	rz_socket_free(client);
	rz_socket_free(server);
	waitpid(pid, NULL, 0);
	mu_assert_true(rz_str_startswith(out, pty ? "terminal in" : "socket in\n"), "output of the program");
	mu_end;
}

static bool test_rz_run_connect(void) {
	return check_socket_profile(false);
}

static bool test_rz_run_connect_pty(void) {
	return check_socket_profile(true);
}

static bool test_rz_run_listen(void) {
	fflush(NULL);
	int pid = fork();
	if (!pid) {
		alarm(10);
		RzRunProfile *rp = rz_run_new(NULL);
		rz_run_parse(rp, "listen=22612\nfork=true\nsystem=read x; echo got $x\n");
		_exit(rz_run_config_env(rp) || rz_run_start(rp));
	}
	for (int i = 0; i < 3; i++) {
		RzSocket *s = rz_socket_new(false);
		bool connected = false;
		for (int tries = 0; tries < 50 && !connected; tries++) {
			rz_sys_usleep(50000);
			connected = rz_socket_connect_tcp(s, "127.0.0.1", "22612", 1);
		}
		mu_assert_true(connected, "connect");
		rz_socket_block_time(s, true, 10, 0);
		rz_socket_write(s, "in\n", 3);
		char out[64] = { 0 };
		rz_socket_read_block(s, (ut8 *)out, sizeof(out) - 1);
		rz_socket_free(s);
		mu_assert_true(rz_str_startswith(out, "got in\n"), "each connection has a program");
	}
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	mu_end;
}
#else
static bool test_rz_run_profile(void) {
	RzRunProfile *rp = rz_run_new(NULL);
	mu_assert_notnull(rp, "create new run profile");

	const char *exe_path = get_auxiliary_path("subprocess-multiargs");
	char *profile = rz_str_newf(runprofile, exe_path);
	bool res = rz_run_parse(rp, profile);
	mu_assert_true(res, "parse run profile");

	int exitcode = rz_run_start(rp);
	mu_assert_eq(exitcode, 0, "run success");

	free(profile);
	rz_run_free(rp);
	mu_end;
}
#endif

int all_tests() {
	mu_run_test(test_rz_run_profile_parse);
	mu_run_test(test_rz_run_blank_command);
	mu_run_test(test_rz_run_layout);
	mu_run_test(test_rz_run_directives);
	mu_run_test(test_rz_run_envfile);
#if __UNIX__
	mu_run_test(test_rz_run_clearenv);
	mu_run_test(test_rz_run_environ_profile);
#endif
#if TEST_PROCESSES
	mu_run_test(test_rz_run_profile);
	mu_run_test(test_rz_run_process);
	mu_run_test(test_rz_run_daemon);
	mu_run_test(test_rz_run_privileges);
	mu_run_test(test_rz_run_stdin);
	mu_run_test(test_rz_run_redirect_to_command);
	mu_run_test(test_rz_run_connect);
	mu_run_test(test_rz_run_connect_pty);
	mu_run_test(test_rz_run_listen);
#else
	// must be the last one, because it ends this process
	mu_run_test(test_rz_run_profile);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
