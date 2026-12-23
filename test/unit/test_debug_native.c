// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Tests of the native debug plugin with real processes. Each test starts its own child, waits until
 * the child reports that it is ready, and kills it at the end.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <rz_debug.h>
#include <rz_drx.h>
#include <rz_util.h>
#include "minunit.h"

#if __linux__ && __x86_64__ && DEBUGGER

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/procfs.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef NT_FILE
#define NT_FILE 0x46494c45
#endif
#ifndef NT_SIGINFO
#define NT_SIGINFO 0x53494749
#endif

/// Seconds after which a test that hangs is killed.
#define TIME_LIMIT  120
#define PAGE        0x1000ULL

/// Memory which the child shares with the test.
typedef struct {
	volatile int ready;
	volatile int tid;
	volatile ut64 tls;
	volatile ut64 addr;
	volatile int fds[5];
	char path[PATH_MAX];
} Shared;

typedef void (*ChildFunc)(Shared *shared);

static Shared *shared = NULL;
static RzBreakpointContext bp_ctx = { 0 };

/// Exit if the preparation of a test failed.
static void require(bool ok, const char *what) {
	if (!ok) {
		perror(what);
		exit(1);
	}
}

static void pause_forever(void) {
	while (true) {
		pause();
	}
}

static void become_ready(Shared *shared) {
	shared->ready = 1;
	pause_forever();
}

static void child_simple(Shared *shared) {
	become_ready(shared);
}

/// Start a child with this value in shared->path.
static int start_child_with_path(ChildFunc func, const char *path) {
	memset(shared, 0, sizeof(*shared));
	rz_str_ncpy(shared->path, path, sizeof(shared->path));
	fflush(stdout);
	int pid = fork();
	if (!pid) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		func(shared);
		_exit(1);
	}
	while (!shared->ready) {
		// Never continue with an invalid id, because it is an argument of kill().
		require(pid > 0 && !waitpid(pid, NULL, WNOHANG), "child");
		usleep(1000);
	}
	return pid;
}

static int start_child(ChildFunc func) {
	return start_child_with_path(func, "");
}

static void end_child(int pid) {
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
}

typedef struct {
	RzIO *io;
	RzCons *cons;
	RzDebug *dbg;
	/// The native plugin, which a test can change.
	RzDebugPlugin plugin;
} Debugger;

static void debugger_init(Debugger *d) {
	d->io = rz_io_new();
	d->cons = rz_cons_new();
	d->dbg = rz_debug_new(&bp_ctx);
	d->dbg->bits = RZ_SYS_BITS_64;
	rz_io_bind(d->io, &d->dbg->iob);
	d->dbg->cons = d->cons;
	rz_debug_use(d->dbg, "native");
	d->plugin = *d->dbg->cur;
	d->dbg->cur = &d->plugin;
}

static void debugger_fini(Debugger *d) {
	rz_debug_free(d->dbg);
	rz_cons_free(d->cons);
	rz_io_free(d->io);
}

/// Attach and make the memory of the process accessible.
static void debugger_attach(Debugger *d, int pid) {
	char uri[32];
	rz_debug_attach(d->dbg, pid);
	rz_io_open_nomap(d->io, rz_strf(uri, "attach://%d", pid), RZ_PERM_RWX, 0);
}

static void set_string(char **field, const char *value) {
	free(*field);
	*field = rz_str_dup(value);
}

static int tracer_of(int pid, int tid) {
	char path[64];
	char *status = rz_file_slurp(rz_strf(path, "/proc/%d/task/%d/status", pid, tid), NULL);
	const char *field = status ? strstr(status, "\nTracerPid:") : NULL;
	int tracer = field ? atoi(field + strlen("\nTracerPid:")) : -1;
	free(status);
	return tracer;
}

static bool test_layouts(void) {
	mu_assert_eq(sizeof(struct user_regs_struct), 216, "user_regs_struct");
	mu_assert_eq(rz_offsetof(struct user_regs_struct, rip), 128, "rip");
	mu_assert_eq(rz_offsetof(struct user_regs_struct, fs_base), 168, "fs_base");
	mu_assert_eq(rz_offsetof(struct user_regs_struct, gs_base), 176, "gs_base");
	mu_assert_eq(sizeof(struct user_fpregs_struct), 512, "user_fpregs_struct");
	mu_assert_eq(rz_offsetof(struct user_fpregs_struct, ftw), 4, "ftw");
	mu_assert_eq(rz_offsetof(struct user_fpregs_struct, rdp), 16, "rdp");
	mu_assert_eq(rz_offsetof(struct user_fpregs_struct, mxcsr), 24, "mxcsr");
	mu_assert_eq(rz_offsetof(struct user_fpregs_struct, st_space), 32, "st_space");
	mu_assert_eq(rz_offsetof(struct user_fpregs_struct, xmm_space), 160, "xmm_space");
	mu_assert_eq(rz_offsetof(struct user, u_debugreg), 848, "u_debugreg");
	mu_assert_eq(sizeof(siginfo_t), 128, "siginfo_t");
	mu_assert_eq(rz_offsetof(siginfo_t, si_errno), 4, "si_errno");
	mu_assert_eq(rz_offsetof(siginfo_t, si_code), 8, "si_code");
	mu_assert_eq(rz_offsetof(siginfo_t, si_pid), 16, "si_pid");
	mu_assert_eq(rz_offsetof(siginfo_t, si_addr), 16, "si_addr");
	mu_assert_eq(sizeof(struct _xstate), 832, "_xstate");
	mu_assert_eq(rz_offsetof(struct _xstate, fpstate._xmm), 160, "_xmm");
	mu_assert_eq(rz_offsetof(struct _xstate, ymmh), 576, "ymmh");
	mu_assert_eq(sizeof(struct iovec), 16, "iovec");
	mu_assert_eq(sizeof(prpsinfo_t), 136, "prpsinfo_t");
	mu_assert_eq(rz_offsetof(prpsinfo_t, pr_sname), 1, "pr_sname");
	mu_assert_eq(rz_offsetof(prpsinfo_t, pr_flag), 8, "pr_flag");
	mu_assert_eq(rz_offsetof(prpsinfo_t, pr_uid), 16, "pr_uid");
	mu_assert_eq(rz_offsetof(prpsinfo_t, pr_pid), 24, "pr_pid");
	mu_assert_eq(rz_offsetof(prpsinfo_t, pr_sid), 36, "pr_sid");
	mu_assert_eq(rz_offsetof(prpsinfo_t, pr_fname), 40, "pr_fname");
	mu_assert_eq(rz_offsetof(prpsinfo_t, pr_psargs), 56, "pr_psargs");
	mu_assert_eq(sizeof(prstatus_t), 336, "prstatus_t");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_cursig), 12, "pr_cursig");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_sigpend), 16, "pr_sigpend");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_sighold), 24, "pr_sighold");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_pid), 32, "pr_pid");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_utime), 48, "pr_utime");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_cstime), 96, "pr_cstime");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_reg), 112, "pr_reg");
	mu_assert_eq(rz_offsetof(prstatus_t, pr_fpvalid), 328, "pr_fpvalid");
	mu_assert_eq(sizeof(Elf64_Ehdr), 64, "Elf64_Ehdr");
	mu_assert_eq(rz_offsetof(Elf64_Ehdr, e_phoff), 32, "e_phoff");
	mu_assert_eq(rz_offsetof(Elf64_Ehdr, e_phnum), 56, "e_phnum");
	mu_assert_eq(sizeof(Elf64_Phdr), 56, "Elf64_Phdr");
	mu_assert_eq(rz_offsetof(Elf64_Phdr, p_offset), 8, "p_offset");
	mu_assert_eq(rz_offsetof(Elf64_Phdr, p_align), 48, "p_align");
	mu_assert_eq(sizeof(Elf64_Shdr), 64, "Elf64_Shdr");
	mu_assert_eq(rz_offsetof(Elf64_Shdr, sh_info), 44, "sh_info");
	mu_assert_eq(sizeof(Elf64_Nhdr), 12, "Elf64_Nhdr");
	mu_assert_eq(sizeof(Elf64_auxv_t), 16, "Elf64_auxv_t");
	mu_assert_eq(sizeof(struct dirent), 280, "dirent");
	mu_assert_eq(rz_offsetof(struct dirent, d_name), 19, "d_name");
	mu_assert_eq(NT_X86_XSTATE, 0x202, "NT_X86_XSTATE");
	mu_end;
}

static char *expected_profile_64(void) {
#include "../../librz/debug/p/native/reg/linux-x64.h"
}

static char *expected_profile_32(void) {
#include "../../librz/debug/p/native/reg/linux-x64-32.h"
}

static bool test_register_profiles(void) {
	Debugger d;
	debugger_init(&d);
	d.dbg->bits = RZ_SYS_BITS_64;
	char *profile = d.plugin.reg_profile(d.dbg);
	char *expected = expected_profile_64();
	mu_assert_streq(profile, expected, "64 bit");
	free(profile);
	free(expected);
	d.dbg->bits = RZ_SYS_BITS_32;
	profile = d.plugin.reg_profile(d.dbg);
	expected = expected_profile_32();
	mu_assert_streq(profile, expected, "32 bit");
	free(profile);
	free(expected);
	debugger_fini(&d);
	mu_end;
}

static void child_with_misleading_name(Shared *shared) {
	prctl(PR_SET_NAME, "Tgid:1 Uid:7");
	become_ready(shared);
}

static bool test_name_with_field(void) {
	Debugger d;
	int pid = start_child(child_with_misleading_name);
	debugger_init(&d);
	debugger_attach(&d, pid);
	RzList *threads = d.plugin.threads(d.dbg, pid);
	mu_assert_eq(rz_list_length(threads), 1, "number of threads");
	RzDebugPid *thread = rz_list_first_val(threads);
	mu_assert_notnull(thread, "thread");
	mu_assert_eq(thread->pid, pid, "tid");
	mu_assert_eq(thread->ppid, getpid(), "ppid");
	mu_assert_eq(thread->uid, getuid(), "uid");
	mu_assert_eq(thread->status, RZ_DBG_PROC_STOP, "status");
	rz_list_free(threads);
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static bool test_processes(void) {
	Debugger d;
	int pid = start_child(child_simple);
	debugger_init(&d);
	RzList *list = d.plugin.pids(d.dbg, pid);
	mu_assert_eq(rz_list_length(list), 1, "only the process");
	RzDebugPid *process = rz_list_first_val(list);
	mu_assert_eq(process->pid, pid, "pid");
	mu_assert_true(process->runnable, "runnable");
	mu_assert_notnull(process->path, "path");
	rz_list_free(list);

	list = d.plugin.pids(d.dbg, getpid());
	bool found_parent = false, found_child = false;
	RzListIter *it;
	rz_list_foreach (list, it, process) {
		found_parent |= process->pid == getpid();
		found_child |= process->pid == pid;
	}
	mu_assert_true(found_parent && found_child, "process and child");
	rz_list_free(list);
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static void *thread_paused(void *user) {
	Shared *shared = user;
	shared->tls = (ut64)pthread_self();
	shared->tid = syscall(SYS_gettid);
	pause_forever();
	return NULL;
}

static void child_with_thread(Shared *shared) {
	pthread_t thread;
	pthread_create(&thread, NULL, thread_paused, shared);
	while (!shared->tid) {
		usleep(1000);
	}
	become_ready(shared);
}

static bool test_tls_keeps_thread(void) {
	Debugger d;
	int pid = start_child(child_with_thread);
	debugger_init(&d);
	debugger_attach(&d, pid);
	mu_assert_eq(d.dbg->n_threads, 2, "number of threads");
	mu_assert_eq(d.dbg->tid, pid, "selected thread");
	ut64 pc = rz_debug_reg_get(d.dbg, "rsp");
	rz_debug_get_tls(d.dbg, shared->tid);
	mu_assert_eq(d.dbg->tid, pid, "the selected thread does not change");
	mu_assert_eq(rz_reg_getv(d.dbg->reg, "rsp"), pc, "registers of the selected thread");
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static bool test_threads_without_descriptors(void) {
	Debugger d;
	int pid = start_child(child_simple);
	debugger_init(&d);
	debugger_attach(&d, pid);
	struct rlimit old, limit;
	getrlimit(RLIMIT_NOFILE, &old);
	limit = old;
	int fd = dup(0);
	close(fd);
	limit.rlim_cur = fd;
	setrlimit(RLIMIT_NOFILE, &limit);
	RzList *threads = d.plugin.threads(d.dbg, pid);
	setrlimit(RLIMIT_NOFILE, &old);
	mu_assert_null(threads, "the directory can not be opened");
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static void child_with_files(Shared *shared) {
	int fds[2];
	shared->fds[0] = open("/proc/self/exe", O_RDONLY);
	shared->fds[1] = open("/dev/null", O_WRONLY);
	require(!pipe(fds), "pipe");
	shared->fds[2] = fds[0];
	require(!socketpair(AF_UNIX, SOCK_STREAM, 0, fds), "socketpair");
	shared->fds[3] = fds[0];
	shared->fds[4] = open("/", O_RDONLY);
	become_ready(shared);
}

static bool test_descriptors(void) {
	const char types[] = { '-', 'C', 'P', 'S', '-' };
	const int perms[] = { RZ_PERM_R, RZ_PERM_W, RZ_PERM_R, RZ_PERM_RW, RZ_PERM_R };
	Debugger d;
	int pid = start_child(child_with_files);
	debugger_init(&d);
	mu_assert_notnull(d.plugin.desc.list, "init sets the procedures for descriptors");
	mu_assert_eq(d.plugin.desc.open("x"), 0, "open");
	RzList *list = d.plugin.desc.list(pid);
	mu_assert_notnull(list, "descriptors");
	int found = 0;
	RzListIter *it;
	RzDebugDesc *desc;
	rz_list_foreach (list, it, desc) {
		for (int i = 0; i < 5; i++) {
			if (desc->fd == shared->fds[i]) {
				mu_assert_eq(desc->type, types[i], desc->path);
				mu_assert_eq(desc->perm, perms[i], desc->path);
				found++;
			}
		}
	}
	mu_assert_eq(found, 5, "all descriptors");
	rz_list_free(list);
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

/// Map a page at this offset of a new file, whose path is in shared->path. The mapping is private.
static ut8 *map_file(Shared *shared, void *addr, ut64 offset) {
	char *path = NULL;
	int fd = shared->path[0] ? open(shared->path, O_RDWR | O_CREAT, 0600) : rz_file_mkstemp("native", &path);
	if (path) {
		rz_str_ncpy(shared->path, path, sizeof(shared->path));
	}
	require(!ftruncate(fd, offset + PAGE), "ftruncate");
	ut8 *data = mmap(addr, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | (addr ? MAP_FIXED : 0), fd, offset);
	close(fd);
	return data == MAP_FAILED ? NULL : data;
}

static void child_with_large_offset(Shared *shared) {
	shared->addr = (ut64)(size_t)map_file(shared, NULL, 0x123456000);
	become_ready(shared);
}

static RzDebugMap *find_map(RzList /*<RzDebugMap *>*/ *maps, ut64 addr) {
	RzListIter *it;
	RzDebugMap *map;
	rz_list_foreach (maps, it, map) {
		if (map->addr == addr) {
			return map;
		}
	}
	return NULL;
}

static bool test_map_with_large_offset(void) {
	Debugger d;
	int pid = start_child(child_with_large_offset);
	unlink(shared->path);
	mu_assert_notnull((void *)(size_t)shared->addr, "mapping");
	debugger_init(&d);
	debugger_attach(&d, pid);
	RzList *maps = d.plugin.map_get(d.dbg);
	RzDebugMap *map = find_map(maps, shared->addr);
	mu_assert_notnull(map, "map");
	mu_assert_eq(map->offset, 0x123456000, "offset");
	mu_assert_eq(map->addr_end, shared->addr + PAGE, "end");
	mu_assert_eq(map->perm, RZ_PERM_RW, "perm");
	mu_assert_false(map->shared, "shared");
	mu_assert_true(rz_str_startswith(map->name, shared->path), "name");
	mu_assert_streq(map->file, map->name, "file");
	rz_list_free(maps);
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static void child_with_long_path(Shared *shared) {
	shared->addr = (ut64)(size_t)map_file(shared, NULL, 0);
	become_ready(shared);
}

static bool test_map_with_long_path(void) {
	Debugger d;
	char name[201];
	memset(name, 'd', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	char *root = rz_file_temp("native");
	char *dir = rz_str_newf("%s/%s/%s/%s/%s/%s/%s/%s/%s", root, name, name, name, name, name, name, name, name);
	mu_assert_true(rz_sys_mkdirp(dir), "directories");
	char *path = rz_str_newf("%s/file", dir);
	int pid = start_child_with_path(child_with_long_path, path);
	debugger_init(&d);
	debugger_attach(&d, pid);
	RzList *maps = d.plugin.map_get(d.dbg);
	unlink(path);
	while (strlen(dir) >= strlen(root)) {
		rmdir(dir);
		*strrchr(dir, '/') = '\0';
	}
	RzDebugMap *map = find_map(maps, shared->addr);
	mu_assert_notnull(map, "map");
	mu_assert_streq(map->name, path, "name");
	rz_list_free(maps);
	free(path);
	free(dir);
	free(root);
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static bool test_syscall_continue_of_killed_process(void) {
	Debugger d;
	int pid = start_child(child_simple);
	debugger_init(&d);
	// Otherwise the process stops before it exits.
	d.dbg->trace_aftersyscall = false;
	debugger_attach(&d, pid);
	kill(pid, SIGKILL);
	siginfo_t info;
	mu_assert_eq(waitid(P_PID, pid, &info, WEXITED | WNOWAIT), 0, "wait");
	mu_assert_eq(info.si_code, CLD_KILLED, "killed");
	mu_assert_eq(d.plugin.contsc(d.dbg, pid, 0), -1, "the process is dead");
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static bool test_write_of_few_registers(void) {
	Debugger d;
	int pid = start_child(child_simple);
	debugger_init(&d);
	debugger_attach(&d, pid);

	struct user_regs_struct before, after;
	struct {
		ut64 r15;
		ut8 other[sizeof(before)];
	} regs;
	mu_assert_eq(d.plugin.reg_read(d.dbg, RZ_REG_TYPE_GPR, (ut8 *)&before, sizeof(before)), sizeof(before), "read");
	regs.r15 = 0x1122334455667788;
	memset(regs.other, 0x11, sizeof(regs.other));
	mu_assert_true(d.plugin.reg_write(d.dbg, RZ_REG_TYPE_GPR, (ut8 *)&regs, sizeof(regs.r15)), "write");
	mu_assert_eq(d.plugin.reg_read(d.dbg, RZ_REG_TYPE_GPR, (ut8 *)&after, sizeof(after)), sizeof(after), "read");
	mu_assert_eq(after.r15, regs.r15, "written register");
	before.r15 = after.r15;
	mu_assert_memeq((ut8 *)&after, (ut8 *)&before, sizeof(after), "other registers");

	struct user_fpregs_struct fp_before, fp_after, fp;
	mu_assert_eq(d.plugin.reg_read(d.dbg, RZ_REG_TYPE_FPU, (ut8 *)&fp_before, sizeof(fp)), sizeof(fp), "read");
	memset(&fp, 0x11, sizeof(fp));
	const int size = rz_offsetof(struct user_fpregs_struct, st_space) + 8;
	memcpy(&fp, &fp_before, size - 8);
	mu_assert_true(d.plugin.reg_write(d.dbg, RZ_REG_TYPE_FPU, (ut8 *)&fp, size), "write");
	mu_assert_eq(d.plugin.reg_read(d.dbg, RZ_REG_TYPE_FPU, (ut8 *)&fp_after, sizeof(fp)), sizeof(fp), "read");
	mu_assert_eq(fp_after.st_space[0], 0x11111111, "written register");
	mu_assert_memeq((ut8 *)fp_after.xmm_space, (ut8 *)fp_before.xmm_space, sizeof(fp.xmm_space), "other registers");

	// The rest of a heap block is not accessible, which ASAN checks.
	ut8 *few = malloc(8);
	memcpy(few, &before, 8);
	mu_assert_true(d.plugin.reg_write(d.dbg, RZ_REG_TYPE_GPR, few, 8), "write");
	memset(few, 0, 8);
	mu_assert_eq(d.plugin.reg_write(d.dbg, RZ_REG_TYPE_DRX, few, 8), sizeof(before), "write");
	free(few);
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

extern char native_trap[];

static void child_with_ymm(Shared *shared) {
	ut64 value[4] = { 0x1111, 0x2222, 0x3333, 0x4444 };
	shared->ready = 1;
	__asm__ volatile("vmovdqu %0, %%ymm3\n1: jmp 1b" ::"m"(value));
}

static bool test_ymm(void) {
	if (!__builtin_cpu_supports("avx")) {
		mu_end;
	}
	Debugger d;
	int pid = start_child(child_with_ymm);
	debugger_init(&d);
	debugger_attach(&d, pid);
	ut64 regs[64] = { 0 };
	// The child can stop before it sets the register.
	while (!regs[12]) {
		mu_assert_eq(d.plugin.reg_read(d.dbg, RZ_REG_TYPE_YMM, (ut8 *)regs, sizeof(regs)), sizeof(regs), "read");
		if (!regs[12]) {
			d.plugin.step(d.dbg);
			waitpid(pid, NULL, __WALL);
		}
	}
	mu_assert_eq(regs[12], 0x1111, "bits 0 to 63");
	mu_assert_eq(regs[13], 0x2222, "bits 64 to 127");
	mu_assert_eq(regs[14], 0x3333, "bits 128 to 191");
	mu_assert_eq(regs[15], 0x4444, "bits 192 to 255");
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

/// Never called, the test sets the program counter of its child to native_trap. The kernel can move the program
/// counter back by the two bytes of a system call instruction to restart pause().
static __attribute__((used)) void trap_forever(void) {
	while (true) {
		__asm__ volatile(".globl native_trap\nnop\nnop\nnative_trap: int3");
	}
}

static bool test_library_breakpoint(void) {
	Debugger d;
	int pid = start_child(child_simple);
	debugger_init(&d);
	debugger_attach(&d, pid);
	ut64 trap = (ut64)(size_t)native_trap;
	mu_assert_true(rz_debug_reg_set(d.dbg, "rip", trap), "jump to the trap");
	RzBreakpointItem *bp = rz_bp_add_hw(d.dbg->bp, trap, 1, RZ_PERM_X);
	bp->hw = 0;
	bp->internal = 1;
	set_string(&d.dbg->glob_libs, "*");
	d.plugin.cont(d.dbg, pid, pid, 0);
	mu_assert_eq(d.plugin.wait(d.dbg, pid), RZ_DEBUG_REASON_BREAKPOINT, "internal breakpoint without commands");
	bp->data = rz_str_dup("echo dbg.libs: sym.imp.dlopen");
	for (int i = 0; i < 2; i++) {
		d.plugin.cont(d.dbg, pid, pid, 0);
		mu_assert_eq(d.plugin.wait(d.dbg, pid), RZ_DEBUG_REASON_NEW_LIB, "reason");
		mu_assert_streq(bp->data, "echo dbg.libs: sym.imp.dlopen;ps@r:rdi", "commands");
	}
	debugger_fini(&d);
	end_child(pid);
	mu_end;
}

static void child_that_forks(Shared *shared) {
	shared->ready = 1;
	while (!shared->addr) {
		usleep(1000);
	}
	if (!fork()) {
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		shared->tid = getpid();
		__asm__ volatile("int3");
	}
	pause_forever();
}

static bool test_follow_child(void) {
	Debugger d;
	int pid = start_child(child_that_forks);
	debugger_init(&d);
	debugger_attach(&d, pid);
	d.dbg->follow_child = true;
	shared->addr = 1;
	rz_debug_continue(d.dbg);
	mu_assert_neq(shared->tid, 0, "the new process runs");
	mu_assert_eq(d.dbg->pid, shared->tid, "the debugger follows the new process");
	mu_assert_eq(d.dbg->reason.type, RZ_DEBUG_REASON_BREAKPOINT, "the new process hits its breakpoint");
	mu_assert_eq(tracer_of(pid, pid), 0, "the first process runs without the debugger");
	debugger_fini(&d);
	kill(shared->tid, SIGKILL);
	end_child(pid);
	mu_end;
}

static bool test_drx_list(void) {
	Debugger d;
	debugger_init(&d);
	RzReg *reg = d.dbg->reg;
	mu_assert_true(d.plugin.drx(d.dbg, 1, 0x1000, 4, RZ_PERM_W, 1, DRX_API_SET_BP), "global");
	mu_assert_true(d.plugin.drx(d.dbg, 2, 0x2000, 1, RZ_PERM_X, 0, DRX_API_SET_BP), "local");
	mu_assert_eq(rz_reg_getv(reg, "dr1"), 0x1000, "dr1");
	mu_assert_eq(rz_reg_getv(reg, "dr7"), 0xd00018, "dr7");
	mu_assert_eq(d.plugin.drx(d.dbg, 0, 0x2000, 0, 0, 0, DRX_API_GET_BP), 2, "index");
	mu_assert_eq(d.plugin.drx(d.dbg, 0, 0x3000, 0, 0, 0, DRX_API_GET_BP), -1, "no index");

	char *path = NULL;
	int fd = rz_file_mkstemp("native", &path);
	fflush(stdout);
	int old = dup(1);
	dup2(fd, 1);
	d.plugin.drx(d.dbg, 0, 0, 0, 0, 0, DRX_API_LIST);
	fflush(stdout);
	dup2(old, 1);
	close(old);
	close(fd);
	char *text = rz_file_slurp(path, NULL);
	unlink(path);
	free(path);
	mu_assert_streq(text,
		"- dr0 Lx 0x00000000 1\n"
		"* dr1 Gw 0x00001000 4\n"
		"* dr2 Lx 0x00002000 1\n"
		"- dr3 Lx 0x00000000 1\n"
		"- dr6 Lx 0x00000000 1\n"
		"- dr7 Lx 0x00d00018 1\n",
		"list");
	free(text);
	mu_assert_true(d.plugin.drx(d.dbg, 1, 0, 0, 0, 0, DRX_API_REMOVE_BP), "remove");
	mu_assert_eq(rz_reg_getv(reg, "dr1"), 0, "dr1");
	mu_assert_eq(rz_reg_getv(reg, "dr7"), 0xd00010, "dr7");
	debugger_fini(&d);
	mu_end;
}

/// Memory of a fake 64 bit target: a stack with three words, a call before the address of the first word
#define FAKE_STACK 0x10000ULL
static bool read_fake_memory(RzIO *io, ut64 addr, ut8 *buf, size_t len) {
	const ut64 stack[] = { 0x1005, 0x2005, 0x3005 };
	if (addr == 0x1000) {
		const ut8 call[] = { 0xe8, 0, 0, 0, 0 };
		memcpy(buf, call, RZ_MIN(len, sizeof(call)));
		return true;
	}
	if (addr >= FAKE_STACK && addr < FAKE_STACK + sizeof(stack)) {
		memcpy(buf, (const ut8 *)stack + (addr - FAKE_STACK), RZ_MIN(len, FAKE_STACK + sizeof(stack) - addr));
		return true;
	}
	return false;
}

static bool test_backtrace_of_unreadable_memory(void) {
	Debugger d;
	debugger_init(&d);
	d.dbg->bits = RZ_SYS_BITS_64;
	d.dbg->iob.read_at = read_fake_memory;
	set_string(&d.dbg->arch, "x86");
	set_string(&d.dbg->btalgo, "fuzzy");
	rz_reg_setv(d.dbg->reg, "rip", 0x5000);
	d.dbg->btdepth = 128;
	RzList *frames = d.plugin.frames(d.dbg, FAKE_STACK);
	mu_assert_eq(rz_list_length(frames), 2, "pc and one return address");
	RzDebugFrame *frame = rz_list_last_val(frames);
	mu_assert_eq(frame->addr, 0x1005, "return address");
	rz_list_free(frames);

	// More words than the part of the stack that is read
	d.dbg->btdepth = 0x40000;
	frames = d.plugin.frames(d.dbg, FAKE_STACK);
	mu_assert_eq(rz_list_length(frames), 2, "pc and one return address");
	rz_list_free(frames);

	set_string(&d.dbg->btalgo, "");
	d.dbg->btdepth = 128;
	frames = d.plugin.frames(d.dbg, 0x7000);
	mu_assert_eq(rz_list_length(frames), 1, "only the pc");
	rz_list_free(frames);

	set_string(&d.dbg->btalgo, "analysis");
	d.dbg->analysis = rz_analysis_new(NULL);
	frames = d.plugin.frames(d.dbg, 0x7000);
	mu_assert_eq(rz_list_length(frames), 1, "only the pc");
	rz_list_free(frames);
	rz_analysis_free(d.dbg->analysis);
	d.dbg->analysis = NULL;

	// A negative depth has no frames in all modes.
	set_string(&d.dbg->btalgo, "");
	d.dbg->bits = RZ_SYS_BITS_32;
	d.dbg->btdepth = -1;
	frames = d.plugin.frames(d.dbg, FAKE_STACK);
	mu_assert_eq(rz_list_length(frames), 1, "only the pc");
	rz_list_free(frames);
	debugger_fini(&d);
	mu_end;
}

static bool test_backtrace_of_trace(void) {
	Debugger d;
	debugger_init(&d);
	set_string(&d.dbg->btalgo, "trace");
	d.dbg->call_frames = rz_list_newf(free);
	RzDebugFrame *frame = RZ_NEW0(RzDebugFrame);
	frame->addr = 0x1234;
	frame->sp = 0x10;
	rz_list_append(d.dbg->call_frames, frame);
	rz_reg_setv(d.dbg->reg, "rip", 0x5000);
	RzList *frames = d.plugin.frames(d.dbg, UT64_MAX);
	mu_assert_eq(rz_list_length(frames), 2, "frames");
	mu_assert_ptreq(frames->free, free, "the caller owns the frames");
	mu_assert_eq(((RzDebugFrame *)rz_list_first_val(frames))->addr, 0x5000, "pc");
	mu_assert_eq(((RzDebugFrame *)rz_list_last_val(frames))->addr, 0x1234, "frame");
	mu_assert_eq(((RzDebugFrame *)rz_list_last_val(frames))->sp, 0x10, "sp");
	rz_list_free(frames);
	mu_assert_eq(rz_list_length(d.dbg->call_frames), 1, "the trace is unchanged");
	mu_assert_eq(((RzDebugFrame *)rz_list_first_val(d.dbg->call_frames))->addr, 0x1234, "the trace is unchanged");
	debugger_fini(&d);
	mu_end;
}

static int shared_fd;

static bool all_tests(void) {
	mu_run_test(test_layouts);
	mu_run_test(test_register_profiles);
	mu_run_test(test_name_with_field);
	mu_run_test(test_processes);
	mu_run_test(test_tls_keeps_thread);
	mu_run_test(test_threads_without_descriptors);
	mu_run_test(test_descriptors);
	mu_run_test(test_map_with_large_offset);
	mu_run_test(test_map_with_long_path);
	mu_run_test(test_syscall_continue_of_killed_process);
	mu_run_test(test_write_of_few_registers);
	mu_run_test(test_ymm);
	mu_run_test(test_library_breakpoint);
	mu_run_test(test_follow_child);
	mu_run_test(test_drx_list);
	mu_run_test(test_backtrace_of_unreadable_memory);
	mu_run_test(test_backtrace_of_trace);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	alarm(TIME_LIMIT);
	char *path = NULL;
	shared_fd = rz_file_mkstemp("native", &path);
	require(!ftruncate(shared_fd, sizeof(Shared)), "ftruncate");
	unlink(path);
	free(path);
	shared = mmap(NULL, sizeof(Shared), PROT_READ | PROT_WRITE, MAP_SHARED, shared_fd, 0);
	return all_tests();
}

#else

int main(int argc, char **argv) {
	return 0;
}

#endif
