// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include <rz_debug.h>
#include <winkd.h>
#include "librz/bin/format/dmp/dmp_specs.h"
#include "librz/bin/format/pe/pe_specs.h"
#include "minunit.h"

/*
 * The memory of a small Windows kernel (build 7601, 64 bit). The kernel image at its start is a
 * valid PE file, the kernel debugger serves it and the dumps contain it.
 */
#define KERNEL           0xfffff80000200000
#define KERNEL_SIZE      0x4000
#define MEMORY_SIZE      0x20000
#define USER_PAGE        0x10000 // virtual address
#define PDATA            0x2000
#define UNWIND_A         0x2200
#define UNWIND_B         0x2240
#define UNWIND_C         0x2280
#define UNWIND_CHAINED   0x22c0
#define DEBUG_DIRECTORY  0x2100
#define CODE_VIEW        0x2120
#define DEBUGGER_DATA    0x4000
#define PROCESSOR_BLOCK  0x4400
#define SERVICE_PACK     0x4408
#define DEBUGGER_POINTER 0x4410
#define PROCESS_HEAD     0x5000
#define PROCESS_1        0x5100
#define PROCESS_2        0x5600
#define THREAD_1         0x5b00
#define THREAD_2         0x6000
#define PROCESSOR        0x6500
#define CONTEXT          0x6700
#define MODULE_HEAD      0x6c40
#define MODULE_1         0x6c80
#define MODULE_2         0x6d40
#define MODULE_NAMES     0x6e00
#define VAD_ROOT         0x6f10
#define VAD_LEFT         0x6f60
#define PML4             0x7000
#define PDPT             0x8000
#define PD               0x9000
#define PT_USER          0xa000
#define USER_PAGE_DATA   0xb000
#define PT_KERNEL        0xc000
#define STACK            0xd000

#define PHYSICAL         0x100000 // address of the memory without translation
#define KERNEL_TIMESTAMP 0x4ce7951a
#define KERNEL_GUID      "F8E2A8B5C9B74BF4A6E4A48F180099942"

static ut8 memory[MEMORY_SIZE];
static struct {
	ut64 rsp, rbp, rip;
} context_registers;

static void set_name(ut32 at, const char *name) {
	for (size_t i = 0; name[i]; i++) {
		rz_write_le16(memory + at + i * 2, name[i]);
	}
}

static void set_process(ut32 at, ut32 pid, const char *name, ut32 next, ut32 thread, ut32 vad) {
	memory[at] = 3;
	rz_write_le64(memory + at + 0x28, PHYSICAL + PML4);
	rz_write_le64(memory + at + 0x180, pid);
	rz_write_le64(memory + at + 0x188, KERNEL + next);
	strcpy((char *)memory + at + 0x2e0, name);
	rz_write_le64(memory + at + 0x308, KERNEL + thread + 0x420);
	rz_write_le64(memory + at + 0x338, USER_PAGE);
	rz_write_le64(memory + at + 0x448, vad ? KERNEL + vad : 0);
}

static void set_thread(ut32 at, ut32 tid, ut32 process) {
	memory[at] = 6;
	memory[at + 0x49] = 1;
	rz_write_le64(memory + at + 0x70, KERNEL + process);
	rz_write_le64(memory + at + 0x3b8, tid);
	rz_write_le64(memory + at + 0x410, KERNEL + 0x1000);
	rz_write_le64(memory + at + 0x420, KERNEL + process + 0x308);
}

static void set_module(ut32 at, ut32 next, ut64 address, ut32 size, ut32 name_at, const char *name) {
	rz_write_le64(memory + at, KERNEL + next);
	rz_write_le64(memory + at + 0x30, address);
	rz_write_le32(memory + at + 0x40, size);
	rz_write_le16(memory + at + 0x48, strlen(name) * 2);
	rz_write_le64(memory + at + 0x50, KERNEL + name_at);
	rz_write_le32(memory + at + 0x9c, KERNEL_TIMESTAMP);
	set_name(name_at, name);
}

static void set_vad(ut32 at, ut32 left, ut32 parent, ut32 first, ut32 last) {
	memcpy(memory + at - 12, "VadS", 4);
	rz_write_le64(memory + at, left ? KERNEL + left : 0);
	rz_write_le64(memory + at + 16, KERNEL + parent);
	rz_write_le32(memory + at + 24, first);
	rz_write_le32(memory + at + 28, last);
}

static void set_function(int index, ut32 begin, ut32 end, ut32 unwind) {
	rz_write_le32(memory + PDATA + index * 12, begin);
	rz_write_le32(memory + PDATA + index * 12 + 4, end);
	rz_write_le32(memory + PDATA + index * 12 + 8, unwind);
}

static ut8 *data_directory(int index) {
	return memory + 0x80 + 24 + 112 + index * 8;
}

static void set_image(void) {
	memcpy(memory, "MZ", 2);
	rz_write_le32(memory + 0x3c, 0x80);
	ut8 *pe = memory + 0x80;
	memcpy(pe, "PE\0\0", 4);
	rz_write_le16(pe + 4, 0x8664);
	rz_write_le16(pe + 6, 1);
	rz_write_le32(pe + 8, KERNEL_TIMESTAMP);
	rz_write_le16(pe + 20, 240);
	rz_write_le16(pe + 22, 0x22);
	ut8 *optional = pe + 24;
	rz_write_le16(optional, 0x20b);
	rz_write_le32(optional + 4, 0x3000);
	rz_write_le32(optional + 16, 0x1000);
	rz_write_le32(optional + 20, 0x1000);
	rz_write_le64(optional + 24, KERNEL);
	rz_write_le32(optional + 32, 0x1000);
	rz_write_le32(optional + 36, 0x1000);
	rz_write_le32(optional + 56, KERNEL_SIZE);
	rz_write_le32(optional + 60, 0x1000);
	rz_write_le16(optional + 68, 1);
	rz_write_le32(optional + 108, 16);
	rz_write_le32(data_directory(3), PDATA);
	rz_write_le32(data_directory(3) + 4, 3 * 12);
	rz_write_le32(data_directory(6), DEBUG_DIRECTORY);
	rz_write_le32(data_directory(6) + 4, 28);
	ut8 *section = optional + 240;
	memcpy(section, ".text", 5);
	rz_write_le32(section + 8, 0x3000);
	rz_write_le32(section + 12, 0x1000);
	rz_write_le32(section + 16, 0x3000);
	rz_write_le32(section + 20, 0x1000);
	rz_write_le32(section + 36, 0x60000020);

	rz_write_le32(memory + DEBUG_DIRECTORY + 12, 2);
	rz_write_le32(memory + DEBUG_DIRECTORY + 16, 24 + 13);
	rz_write_le32(memory + DEBUG_DIRECTORY + 20, CODE_VIEW);
	rz_write_le32(memory + DEBUG_DIRECTORY + 24, CODE_VIEW);
	memcpy(memory + CODE_VIEW, "RSDS\xb5\xa8\xe2\xf8\xb7\xc9\xf4\x4b\xa6\xe4\xa4\x8f\x18\x00\x99\x94\x02\0\0\0ntkrnlmp.pdb", 24 + 13);

	set_function(0, 0x1000, 0x1100, UNWIND_A);
	set_function(1, 0x1100, 0x1200, UNWIND_B);
	set_function(2, 0x1200, 0x1300, UNWIND_C);
	// 4: rsp -= 32, 2: push rbx
	memcpy(memory + UNWIND_A, "\x01\x04\x02\x00\x04\x32\x02\x30", 8);
	// 12: save rbp at rsp + 0x10008, 4: rsp -= 128
	memcpy(memory + UNWIND_B, "\x01\x0c\x04\x00\x0c\x54\x01\x20\x04\x01\x10\x00", 12);
	// 8: rbp = rsp + 16, then as in the chained information
	memcpy(memory + UNWIND_C, "\x21\x08\x01\x15\x08\x03\x00\x00\x00\x12\x00\x00\x00\x13\x00\x00\xc0\x22\x00\x00", 20);
	memcpy(memory + UNWIND_CHAINED, "\x01\x04\x01\x00\x04\x50", 6);
}

/// Set the stack of the functions A, B and C
static void set_stack(void) {
	const ut32 b = STACK + 32 + 8 + 8;
	const ut32 c = b + 128 + 8;
	rz_write_le64(memory + STACK + 32 + 8, KERNEL + 0x1110);
	rz_write_le64(memory + b + 128, KERNEL + 0x1210);
	rz_write_le64(memory + b + 0x10008, KERNEL + c + 0x100 + 16);
	rz_write_le64(memory + b + 8, 0x4141);
	rz_write_le64(memory + c + 0x100 + 8, 0x1234);
	context_registers.rsp = KERNEL + STACK;
	context_registers.rbp = 0x5555;
	context_registers.rip = KERNEL + 0x1010;
}

static void set_context(ut8 *context) {
	rz_write_le32(context + 0x30, 0x10001f);
	rz_write_le64(context + 0x98, context_registers.rsp);
	rz_write_le64(context + 0xa0, context_registers.rbp);
	rz_write_le64(context + 0xf8, context_registers.rip);
}

static void set_memory(void) {
	memset(memory, 0, sizeof(memory));
	set_image();
	set_stack();
	rz_write_le16(memory + DEBUGGER_DATA + K_PaeEnabled, 1);
	rz_write_le64(memory + DEBUGGER_DATA + K_PsActiveProcessHead, KERNEL + PROCESS_HEAD);
	rz_write_le64(memory + DEBUGGER_DATA + K_CmNtCSDVersion, KERNEL + SERVICE_PACK);
	rz_write_le16(memory + DEBUGGER_DATA + K_OffsetKThreadApcProcess, 0x70);
	rz_write_le64(memory + SERVICE_PACK, 0x100);
	rz_write_le64(memory + DEBUGGER_POINTER, KERNEL + DEBUGGER_DATA);
	rz_write_le64(memory + PROCESS_HEAD, KERNEL + PROCESS_1 + 0x188);
	set_process(PROCESS_1, 1000, "first.exe", PROCESS_2 + 0x188, THREAD_1, VAD_ROOT);
	set_process(PROCESS_2, 2000, "second.exe", PROCESS_HEAD, THREAD_2, 0);
	set_thread(THREAD_1, 1001, PROCESS_1);
	set_thread(THREAD_2, 2001, PROCESS_2);
	rz_write_le64(memory + PROCESSOR_BLOCK, KERNEL + PROCESSOR);
	rz_write_le64(memory + PROCESSOR + 8, KERNEL + THREAD_1);
	rz_write_le64(memory + PROCESSOR + 0x100, KERNEL + CONTEXT);
	set_context(memory + CONTEXT);
	rz_write_le64(memory + MODULE_HEAD, KERNEL + MODULE_1);
	set_module(MODULE_1, MODULE_2, KERNEL, KERNEL_SIZE, MODULE_NAMES, "\\SystemRoot\\ntoskrnl.exe");
	set_module(MODULE_2, MODULE_HEAD, KERNEL + 0x1000000, 0x1000, MODULE_NAMES + 0x40, "\\SystemRoot\\hal.dll");
	set_vad(VAD_ROOT, VAD_LEFT, 0, 0x10, 0x1f);
	set_vad(VAD_LEFT, 0, VAD_ROOT, 0x40, 0x40);
	// The first page of the user space and the memory above at KERNEL
	rz_write_le64(memory + PML4, PHYSICAL | PDPT | 1);
	rz_write_le64(memory + PML4 + 0x1f0 * 8, PHYSICAL | PDPT | 1);
	rz_write_le64(memory + PDPT, PHYSICAL | PD | 1);
	rz_write_le64(memory + PD, PHYSICAL | PT_USER | 1);
	rz_write_le64(memory + PD + 8, PHYSICAL | PT_KERNEL | 1);
	rz_write_le64(memory + PT_USER + 0x10 * 8, PHYSICAL | USER_PAGE_DATA | 1);
	for (ut32 at = 0; at < MEMORY_SIZE; at += 0x1000) {
		rz_write_le64(memory + PT_KERNEL + at / 0x1000 * 8, PHYSICAL | at | 1);
	}
	rz_write_le64(memory + USER_PAGE_DATA + 0x10, 0x140000000);
}

/// Create or remove one file of a symbol store
static void change_store(const char *store, const char *name, const char *id, bool remove, const ut8 *data, int size) {
	char *parent = rz_str_newf("%s/%s", store, name);
	char *directory = rz_str_newf("%s/%s", parent, id);
	char *path = rz_str_newf("%s/%s", directory, name);
	if (remove) {
		rz_file_rm(path);
		rz_file_rm(directory);
		rz_file_rm(parent);
	} else {
		rz_sys_mkdirp(directory);
		if (data) {
			rz_file_dump(path, data, size, false);
		}
	}
	free(path);
	free(directory);
	free(parent);
}

static void change_kernel_store(const char *store, bool remove, bool with_executable, bool with_pdb) {
	char id[32];
	rz_strf(id, "%08x%x", KERNEL_TIMESTAMP, KERNEL_SIZE);
	change_store(store, "ntoskrnl.exe", id, remove, with_executable ? memory : NULL, KERNEL_SIZE);
	change_store(store, "ntkrnlmp.pdb", KERNEL_GUID, remove, with_pdb ? (const ut8 *)"none" : NULL, 4);
}

/// Create a directory with the files that the plugins would download
static char *create_store(bool with_executable, bool with_pdb) {
	char *base = rz_file_tmpdir();
	char *store = rz_str_newf("%s/rz_test_symbols_%d", base, (int)getpid());
	free(base);
	change_kernel_store(store, false, with_executable, with_pdb);
	return store;
}

static void remove_store(char *store) {
	change_kernel_store(store, true, false, false);
	rz_file_rm(store);
	free(store);
}

static RzCore *new_core(const char *store) {
	RzCore *core = rz_core_new();
	rz_config_set(core->config, "pdb.server", "http://127.0.0.1:1");
	rz_config_set(core->config, "pdb.symstore", store);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	return core;
}

static bool check_frame(RzList /*<RzDebugFrame *>*/ *frames, int index, ut64 address, ut64 sp, int size) {
	RzDebugFrame *frame = rz_list_get_n(frames, index);
	mu_assert_notnull(frame, "frame");
	mu_assert_eq(frame->addr, address, "address of the frame");
	mu_assert_eq(frame->sp, sp, "stack pointer of the frame");
	mu_assert_eq(frame->size, size, "size of the frame");
	return true;
}

static bool check_frames(RzDebug *dbg) {
	RzList *frames = dbg->cur->frames(dbg, 0);
	mu_assert_eq(rz_list_length(frames), 4, "frames");
	const ut64 b = KERNEL + STACK + 48;
	const ut64 c = b + 136;
	if (!check_frame(frames, 0, KERNEL + 0x1010, KERNEL + STACK, 40) ||
		!check_frame(frames, 1, KERNEL + 0x1110, b, 128) ||
		!check_frame(frames, 2, KERNEL + 0x1210, c, 0x108) ||
		!check_frame(frames, 3, 0x1234, c + 0x110, 0)) {
		return false;
	}
	RzDebugFrame *frame = rz_list_get_n(frames, 2);
	mu_assert_eq(frame->bp, c + 0x110, "base pointer of the frame");
	rz_list_free(frames);
	return true;
}

static bool check_modules(RzDebug *dbg) {
	RzList *modules = dbg->cur->modules_get(dbg);
	mu_assert_eq(rz_list_length(modules), 2, "modules");
	RzDebugMap *module = rz_list_get_n(modules, 0);
	mu_assert_eq(module->addr, KERNEL, "address of the kernel");
	mu_assert_eq(module->addr_end, KERNEL + KERNEL_SIZE, "end of the kernel");
	mu_assert_streq(module->file, "\\SystemRoot\\ntoskrnl.exe", "file of the kernel");
	rz_list_free(modules);
	return true;
}

/// Call each function without a target
static bool check_no_target(RzDebug *dbg) {
	ut8 data[2048] = { 0 };
	RzBreakpointItem item = { .addr = KERNEL + 0x1000 };
	RzDebugPlugin *plugin = dbg->cur;
	mu_assert_null(plugin->pids(dbg, 0), "processes");
	mu_assert_null(plugin->threads(dbg, 0), "threads");
	mu_assert_null(plugin->modules_get(dbg), "modules");
	mu_assert_null(plugin->map_get(dbg), "maps");
	mu_assert_null(plugin->frames(dbg, 0), "frames");
	mu_assert_false(plugin->select(dbg, 1000, 1001), "select");
	if (plugin->reg_read) {
		mu_assert_eq(plugin->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), -1, "read registers");
		mu_assert_false(plugin->reg_write(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), "write registers");
		mu_assert_false(plugin->cont(dbg, 0, 0, 0), "continue");
		mu_assert_eq(plugin->wait(dbg, 0), RZ_DEBUG_REASON_ERROR, "wait");
		mu_assert_false(plugin->breakpoint(dbg->bp, &item, true), "breakpoint");
		mu_assert_false(plugin->detach(dbg, 0), "detach");
		free(item.data);
	} else {
		mu_assert_false(plugin->sync_registers(dbg, dbg->reg, false), "registers");
	}
	return true;
}

#if __linux__

#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static bool read_all(int client, void *data, size_t size) {
	return recv(client, data, size, MSG_WAITALL) == (ssize_t)size;
}

static void send_kd_packet(int client, ut32 leader, ut16 type, ut32 id, const void *data, ut16 size) {
	ut8 packet[2048];
	ut32 checksum = 0;
	for (int i = 0; i < size; i++) {
		checksum += ((const ut8 *)data)[i];
	}
	rz_write_le32(packet, leader);
	rz_write_le16(packet + 4, type);
	rz_write_le16(packet + 6, size);
	rz_write_le32(packet + 8, id);
	rz_write_le32(packet + 12, checksum);
	if (size) {
		memcpy(packet + 16, data, size);
	}
	packet[16 + size] = 0xaa;
	if (write(client, packet, 16 + size + (leader == KD_PACKET_DATA)) < 0) {
		_exit(1);
	}
}

static void send_state(int client, ut32 id, ut32 state, ut32 code, ut16 size) {
	ut8 data[80] = { 0 };
	rz_write_le32(data, state);
	rz_write_le32(data + 8, 1);
	rz_write_le64(data + 16, KERNEL + THREAD_1);
	rz_write_le64(data + 24, KERNEL + 0x1010);
	rz_write_le32(data + 32, code);
	rz_write_le64(data + 48, KERNEL + 0x1020);
	send_kd_packet(client, KD_PACKET_DATA, KD_PACKET_TYPE_STATE_CHANGE64, id, data, size);
}

/// A kernel debugger for one connection
static void serve_kd(int client, ut16 build) {
	ut8 request[2048];
	ut8 reply[2048];
	ut32 id = KD_INITIAL_PACKET_ID;
	bool started = false;
	bool continued = false;
	for (;;) {
		if (!read_all(client, request, 1)) {
			return;
		}
		if (request[0] == 'b') {
			continue;
		}
		if (!read_all(client, request + 1, 15)) {
			return;
		}
		const ut16 type = rz_read_le16(request + 4);
		const ut16 length = rz_read_le16(request + 6);
		if (rz_read_le32(request) == KD_PACKET_CTRL) {
			if (type == KD_PACKET_TYPE_RESET) {
				send_kd_packet(client, KD_PACKET_CTRL, KD_PACKET_TYPE_RESET, KD_INITIAL_PACKET_ID, NULL, 0);
				id = KD_INITIAL_PACKET_ID ^ 1;
				send_state(client, id, DbgKdExceptionStateChange, 0x80000003, 80);
				started = true;
			}
			continue;
		}
		if (!started || length < 56 || length > 1500 || !read_all(client, request + 16, (size_t)length + 1)) {
			return;
		}
		send_kd_packet(client, KD_PACKET_CTRL, KD_PACKET_TYPE_ACKNOWLEDGE, rz_read_le32(request + 8), NULL, 0);
		memset(reply, 0, sizeof(reply));
		memcpy(reply, request + 16, 56);
		ut16 size = 56;
		ut32 at = 0;
		switch (rz_read_le32(reply)) {
		case DbgKdGetVersionApi:
			rz_write_le16(reply + 18, build);
			rz_write_le16(reply + 22, DBGKD_VERS_FLAG_DATA | DBGKD_VERS_FLAG_PTR64);
			rz_write_le16(reply + 24, KD_MACH_AMD64);
			rz_write_le64(reply + 32, KERNEL);
			rz_write_le64(reply + 40, KERNEL + MODULE_HEAD);
			rz_write_le64(reply + 48, KERNEL + DEBUGGER_POINTER);
			break;
		case DbgKdReadVirtualMemoryApi:
		case DbgKdReadPhysicalMemoryApi: {
			ut64 address = rz_read_le64(reply + 16);
			const ut32 count = rz_read_le32(reply + 24);
			if (rz_read_le32(reply) == DbgKdReadVirtualMemoryApi) {
				address -= KERNEL;
			} else {
				address -= PHYSICAL;
			}
			if (address >= MEMORY_SIZE || count > MEMORY_SIZE - address) {
				rz_write_le32(reply + 8, KD_RET_ERR);
				break;
			}
			at = address;
			memcpy(reply + 56, memory + at, count);
			rz_write_le32(reply + 28, count);
			size += count;
			break;
		}
		case DbgKdGetContextApi:
			set_context(reply + 56);
			size += 0x4d0;
			break;
		case DbgKdSetContextApi:
			context_registers.rip = rz_read_le64(request + 16 + 56 + 0xf8);
			break;
		case DbgKdWriteBreakPointApi:
			rz_write_le32(reply + 24, 7);
			break;
		case DbgKdRestoreBreakPointApi:
			rz_write_le32(reply + 8, rz_read_le32(reply + 16) == 7 ? KD_RET_OK : KD_RET_ERR);
			break;
		case DbgKdContinueApi:
			// The target runs until its next event: a packet without the exception and a module, then a write to NULL
			if (!continued) {
				id ^= 1;
				send_state(client, id, DbgKdExceptionStateChange, 0, 32);
				id ^= 1;
				send_state(client, id, DbgKdLoadSymbolsStateChange, 0, 80);
			} else {
				id ^= 1;
				send_state(client, id, DbgKdExceptionStateChange, 0xc0000005, 80);
			}
			continued = true;
			continue;
		}
		id ^= 1;
		send_kd_packet(client, KD_PACKET_DATA, KD_PACKET_TYPE_STATE_MANIPULATE, id, reply, size);
	}
}

/// Connect the core to a kernel debugger of a child process
static RzIODesc *open_kd(RzCore *core, ut16 build, pid_t *child) {
	struct sockaddr_un address = { .sun_family = AF_UNIX };
	char *directory = rz_file_tmpdir();
	snprintf(address.sun_path, sizeof(address.sun_path), "%s/rz_test_kd_%d", directory, (int)getpid());
	free(directory);
	rz_file_rm(address.sun_path);
	int server = socket(AF_UNIX, SOCK_STREAM, 0);
	if (bind(server, (struct sockaddr *)&address, sizeof(address)) || listen(server, 1)) {
		perror("open_kd");
		return NULL;
	}
	*child = fork();
	if (!*child) {
		alarm(60);
		int client = accept(server, NULL, NULL);
		serve_kd(client, build);
		_exit(0);
	}
	close(server);
	rz_config_set_i(core->config, "io.va", 0);
	char uri[160];
	RzIODesc *desc = rz_io_open_nomap(core->io, rz_strf(uri, "winkd://%s", address.sun_path), RZ_PERM_RW, 0);
	rz_file_rm(address.sun_path);
	return desc;
}

static void stop_child(pid_t child) {
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
}

static bool test_winkd_no_target(void) {
	RzCore *core = new_core("/");
	mu_assert_true(rz_debug_use(core->dbg, "winkd"), "use");
	mu_assert_false(core->dbg->cur->attach(core->dbg, 0), "attach without a connection");
	if (!check_no_target(core->dbg)) {
		return false;
	}
	rz_core_free(core);
	mu_end;
}

static bool test_winkd(void) {
	set_memory();
	char *store = create_store(true, true);
	RzCore *core = new_core(store);
	RzCore *other = new_core(store);
	RzDebug *dbg = core->dbg;
	pid_t child;
	RzIODesc *desc = open_kd(core, 7601, &child);
	mu_assert_notnull(desc, "open");
	mu_assert_true(rz_debug_use(dbg, "winkd"), "use");
	mu_assert_true(rz_debug_use(other->dbg, "winkd"), "use without a connection");
	mu_assert_true(rz_debug_attach(dbg, 1000), "attach");
	mu_assert_eq(dbg->bits, RZ_SYS_BITS_64, "bits");
	mu_assert_eq(dbg->pid, 1000, "process");
	mu_assert_eq(dbg->tid, 1001, "thread");
	if (!check_no_target(other->dbg)) {
		return false;
	}

	for (int i = 0; i < 2; i++) {
		RzList *processes = dbg->cur->pids(dbg, 0);
		mu_assert_eq(rz_list_length(processes), 2, "processes");
		RzDebugPid *process = rz_list_get_n(processes, 1);
		mu_assert_eq(process->pid, 2000, "second process");
		mu_assert_streq(process->path, "second.exe", "name of the second process");
		rz_list_free(processes);
		RzList *threads = dbg->cur->threads(dbg, 0);
		mu_assert_eq(rz_list_length(threads), 1, "threads");
		RzDebugPid *thread = rz_list_get_n(threads, 0);
		mu_assert_eq(thread->pid, 1001, "thread");
		mu_assert_eq(thread->status, 'r', "status of the thread");
		rz_list_free(threads);
	}
	if (!check_modules(dbg)) {
		return false;
	}
	RzList *maps = dbg->cur->map_get(dbg);
	mu_assert_eq(rz_list_length(maps), 2, "maps");
	RzDebugMap *map = rz_list_get_n(maps, 1);
	mu_assert_eq(map->addr, 0x40000, "address of the second map");
	mu_assert_eq(map->addr_end, 0x40fff, "end of the second map");
	rz_list_free(maps);

	// The registers are larger than the buffer, then they come from a cache
	ut8 data[2048] = { 0 };
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, 0x100), 0x100, "read registers into a small buffer");
	mu_assert_eq(rz_read_le64(data + 0xf8), KERNEL + 0x1010, "rip");
	mu_assert_true(rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, false), "sync registers");
	mu_assert_eq(rz_debug_reg_get(dbg, "PC"), KERNEL + 0x1010, "PC");
	ut8 *small = malloc(4);
	mu_assert_false(dbg->cur->reg_write(dbg, RZ_REG_TYPE_GPR, small, 4), "write a part of the registers");
	free(small);
	mu_assert_true(dbg->cur->reg_write(dbg, RZ_REG_TYPE_GPR, data, 0x100), "write registers");
	if (!check_frames(dbg)) {
		return false;
	}

	RzBreakpointItem item = { .addr = KERNEL + 0x1000 };
	mu_assert_true(dbg->cur->breakpoint(dbg->bp, &item, true), "set breakpoint");
	mu_assert_eq(rz_read_le32(item.data), 7, "handle of the breakpoint");
	mu_assert_true(dbg->cur->breakpoint(dbg->bp, &item, false), "remove breakpoint");
	free(item.data);
	mu_assert_true(dbg->cur->select(dbg, 2000, 2001), "select the second process");
	mu_assert_false(dbg->cur->select(dbg, 3000, 1), "select an unknown process");

	mu_assert_true(dbg->cur->cont(dbg, 0, 0, 0), "continue");
	mu_assert_eq(dbg->cur->wait(dbg, 0), RZ_DEBUG_REASON_NEW_LIB, "wait for a module");
	mu_assert_true(dbg->cur->cont(dbg, 0, 0, 0), "continue again");
	mu_assert_eq(dbg->cur->wait(dbg, 0), RZ_DEBUG_REASON_SEGFAULT, "wait for an exception");
	mu_assert_eq(dbg->reason.addr, KERNEL + 0x1020, "address of the exception");
	mu_assert_eq((ut32)dbg->reason.signum, 0xc0000005, "code of the exception");

	mu_assert_true(dbg->cur->detach(dbg, 0), "detach");
	mu_assert_null(dbg->cur->pids(dbg, 0), "processes after detaching");
	// The ids of the packets start again, whatever the last one was
	for (int i = 0; i < 2; i++) {
		mu_assert_true(dbg->cur->attach(dbg, 0), "attach again");
		ut8 byte;
		for (int j = 0; j <= i; j++) {
			mu_assert_true(dbg->iob.read_at(dbg->iob.io, KERNEL, &byte, 1), "read memory");
		}
		mu_assert_true(dbg->cur->detach(dbg, 0), "detach again");
	}
	mu_assert_true(dbg->cur->attach(dbg, 0), "attach for the last time");
	rz_io_desc_close(desc);
	if (!check_no_target(dbg)) {
		return false;
	}
	stop_child(child);
	rz_core_free(other);
	rz_core_free(core);
	remove_store(store);
	mu_end;
}

/// Without a profile and without debug information the target is not usable
static bool test_winkd_unknown_build(void) {
	set_memory();
	for (int i = 0; i < 2; i++) {
		char *store = create_store(i, false);
		RzCore *core = new_core(store);
		pid_t child;
		mu_assert_notnull(open_kd(core, 1234, &child), "open");
		mu_assert_true(rz_debug_use(core->dbg, "winkd"), "use");
		mu_assert_false(core->dbg->cur->attach(core->dbg, 0), "attach");
		mu_assert_false(core->dbg->cur->attach(core->dbg, 0), "attach again");
		if (!check_no_target(core->dbg)) {
			return false;
		}
		stop_child(child);
		rz_core_free(core);
		remove_store(store);
	}
	mu_end;
}

#endif

#define TRIAGE_DRIVERS (sizeof(dmp64_header) + sizeof(dmp64_triage))
#define TRIAGE_STRINGS (TRIAGE_DRIVERS + 2 * sizeof(dmp_driver_entry64))
#define TRIAGE_MEMORY  0x3000

typedef struct {
	ut32 type; ///< DMP_DUMPTYPE_*
	ut32 machine;
	ut32 processors;
	dmp64_triage triage;
} DumpOptions;

static const DumpOptions triage_options = {
	.type = DMP_DUMPTYPE_TRIAGE,
	.machine = PE_IMAGE_FILE_MACHINE_AMD64,
	.processors = 1,
	.triage = {
		.ServicePackBuild = 1,
		.ProcessOffset = TRIAGE_MEMORY + PROCESS_1,
		.ThreadOffset = TRIAGE_MEMORY + THREAD_1,
		.CallStackOffset = TRIAGE_MEMORY + STACK,
		.SizeOfCallStack = 0x1000,
		.TopOfStack = 0xfffff88000001000,
		.DriverListOffset = TRIAGE_DRIVERS,
		.DriverCount = 2,
		.DataBlocksOffset = TRIAGE_STRINGS + 0x100,
		.DataBlocksCount = 1,
	}
};

static const DumpOptions kernel_options = {
	.type = DMP_DUMPTYPE_BITMAPKERNEL,
	.machine = PE_IMAGE_FILE_MACHINE_AMD64,
	.processors = 1,
};

static void set_driver(ut8 *file, int index, ut64 address, ut32 size, const char *name) {
	ut8 *driver = file + TRIAGE_DRIVERS + index * sizeof(dmp_driver_entry64);
	const ut32 name_at = TRIAGE_STRINGS + index * 0x80;
	rz_write_le32(driver, name_at);
	ut8 *entry = driver + rz_offsetof(dmp_driver_entry64, LdrEntry);
	rz_write_le64(entry + rz_offsetof(dmp_kldr_data_table_entry64, DllBase), address);
	rz_write_le32(entry + rz_offsetof(dmp_kldr_data_table_entry64, SizeOfImage), size);
	rz_write_le32(entry + rz_offsetof(dmp_kldr_data_table_entry64, TimeDateStamp), KERNEL_TIMESTAMP);
	rz_write_le32(file + name_at, strlen(name));
	for (size_t i = 0; name[i]; i++) {
		rz_write_le16(file + name_at + 4 + i * 2, name[i]);
	}
}

static void add_struct(RzCore *core, const char *name, const char *member, ut32 offset) {
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	type->name = rz_str_dup(name);
	RzTypeStructMember item = { .name = rz_str_dup(member), .type = rz_type_identifier_of_base_type_str(typedb, "uint64_t"), .offset = offset };
	rz_vector_push(&type->struct_data.members, &item);
	rz_type_db_save_base_type(typedb, type);
}

/// Write the memory into a dump and load it
static RzIODesc *open_dump(RzCore *core, const DumpOptions *options) {
	const size_t size = TRIAGE_MEMORY + MEMORY_SIZE;
	ut8 *file = calloc(1, size);
	dmp64_header *header = (dmp64_header *)file;
	memcpy(header->Signature, DMP64_MAGIC, 8);
	rz_write_le32(&header->MajorVersion, 15);
	rz_write_le32(&header->MinorVersion, 7601);
	rz_write_le64(&header->DirectoryTableBase, PHYSICAL + PML4);
	rz_write_le64(&header->PsLoadedModuleList, KERNEL + MODULE_HEAD);
	rz_write_le64(&header->PsActiveProcessHead, KERNEL + PROCESS_HEAD);
	rz_write_le32(&header->MachineImageType, options->machine);
	rz_write_le32(&header->NumberProcessors, options->processors);
	rz_write_le64(&header->KdDebuggerDataBlock, KERNEL + DEBUGGER_DATA);
	rz_write_le32(&header->DumpType, options->type);
	set_context(header->ContextRecord);
	memcpy(file + TRIAGE_MEMORY, memory, MEMORY_SIZE);
	if (options->type == DMP_DUMPTYPE_TRIAGE) {
		const dmp64_triage *triage = &options->triage;
		dmp64_triage *out = (dmp64_triage *)(file + sizeof(dmp64_header));
#define SET(member) rz_write_le32(&out->member, triage->member)
		SET(ServicePackBuild);
		SET(ProcessOffset);
		SET(ThreadOffset);
		SET(CallStackOffset);
		SET(SizeOfCallStack);
		SET(DriverListOffset);
		SET(DriverCount);
		SET(DataBlocksOffset);
		SET(DataBlocksCount);
#undef SET
		rz_write_le64(&out->TopOfStack, triage->TopOfStack);
		set_driver(file, 0, KERNEL, KERNEL_SIZE, "\\SystemRoot\\ntoskrnl.exe");
		set_driver(file, 1, KERNEL + 0x1000000, 0x1000, "\\SystemRoot\\hal.dll");
		ut8 *block = file + triage_options.triage.DataBlocksOffset;
		rz_write_le64(block, KERNEL);
		rz_write_le32(block + 8, TRIAGE_MEMORY);
		rz_write_le32(block + 12, MEMORY_SIZE);
	} else {
		dmp_bmp_header *bitmap = (dmp_bmp_header *)(file + sizeof(dmp64_header));
		memcpy(bitmap->Signature, DMP_BMP_MAGIC, 8);
		rz_write_le64(&bitmap->FirstPage, TRIAGE_MEMORY);
		rz_write_le64(&bitmap->TotalPresentPages, MEMORY_SIZE / 0x1000);
		rz_write_le64(&bitmap->Pages, (PHYSICAL + MEMORY_SIZE) / 0x1000);
		memset(bitmap->Bitmap + PHYSICAL / 0x1000 / 8, 0xff, MEMORY_SIZE / 0x1000 / 8);
	}
	char *directory = rz_file_tmpdir();
	char *path = rz_str_newf("%s/rz_test_dump_%d", directory, (int)getpid());
	char *uri = rz_str_newf("dmp://%s", path);
	rz_file_dump(path, file, size, false);
	free(file);
	RzIODesc *desc = NULL;
	RzCoreFile *core_file = rz_core_file_open(core, uri, RZ_PERM_R, 0);
	if (core_file && rz_core_bin_load(core, uri, UT64_MAX)) {
		desc = rz_io_desc_get(core->io, core_file->fd);
	}
	rz_file_rm(path);
	free(uri);
	free(path);
	free(directory);
	// These come from the debug information
	add_struct(core, "_KTHREAD", "Process", 0x70);
	add_struct(core, "_KPRCB", "Context", 0x100);
	rz_flag_set(core->flags, "pdb.ntkrnlmp.KiProcessorBlock", KERNEL + PROCESSOR_BLOCK, 8);
	return desc;
}

/// The low parts of each register are in it
static bool test_x64_profile(void) {
	static const char *names[][4] = {
		{ "rax", "eax", "ax", "al" },
		{ "rbx", "ebx", "bx", "bl" },
		{ "rcx", "ecx", "cx", "cl" },
		{ "rdx", "edx", "dx", "dl" },
		{ "rsi", "esi", "si", "sil" },
		{ "rdi", "edi", "di", "dil" },
		{ "rbp", "ebp", "bp", "bpl" },
		{ "rsp", "esp", "sp", "spl" },
		{ "r8", "r8d", "r8w", "r8b" },
		{ "r9", "r9d", "r9w", "r9b" },
		{ "r10", "r10d", "r10w", "r10b" },
		{ "r11", "r11d", "r11w", "r11b" },
		{ "r12", "r12d", "r12w", "r12b" },
		{ "r13", "r13d", "r13w", "r13b" },
		{ "r14", "r14d", "r14w", "r14b" },
		{ "r15", "r15d", "r15w", "r15b" },
	};
	RzCore *core = new_core("/");
	// The profile without a dump
	RzDebugPlugin *plugin = ht_sp_find(core->dbg->plugins, "dmp", NULL);
	mu_assert_notnull(plugin, "plugin");
	char *profile = plugin->reg_profile(core->dbg);
	RzReg *reg = rz_reg_new();
	mu_assert_true(rz_reg_set_profile_string(reg, profile), "profile");
	free(profile);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		mu_assert_true(rz_reg_setv(reg, names[i][0], 0x1122334455667700 + i), "set");
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		ut64 value = 0x1122334455667700 + i;
		mu_assert_eq(rz_reg_getv(reg, names[i][1]), (ut32)value, names[i][1]);
		mu_assert_eq(rz_reg_getv(reg, names[i][2]), (ut16)value, names[i][2]);
		mu_assert_eq(rz_reg_getv(reg, names[i][3]), (ut8)value, names[i][3]);
	}
	rz_reg_free(reg);
	rz_core_free(core);
	mu_end;
}

static bool test_dmp_no_target(void) {
	RzCore *core = new_core("/");
	mu_assert_false(rz_debug_use(core->dbg, "dmp"), "use without a file");
	mu_assert_notnull(rz_io_open_nomap(core->io, "dmp://malloc://512", RZ_PERM_R, 0), "open");
	mu_assert_false(rz_debug_use(core->dbg, "dmp"), "use without a binary");
	rz_core_free(core);
	mu_end;
}

static bool check_dump(RzCore *core, RzIODesc *desc) {
	RzDebug *dbg = core->dbg;
	for (int i = 0; i < 2; i++) {
		mu_assert_true(rz_debug_use(dbg, "dmp"), "use");
		mu_assert_eq(dbg->cur->attach(dbg, 0), 1000, "attach");
		mu_assert_eq(dbg->pid, 1000, "process");
		mu_assert_eq(dbg->tid, 1001, "thread");
		DmpCtx *dump = desc->data;
		mu_assert_eq(rz_vector_len(&dump->KiProcessorBlock), 1, "processors");
		mu_assert_true(rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, false), "sync registers");
		mu_assert_eq(rz_debug_reg_get(dbg, "PC"), KERNEL + 0x1010, "PC");
		if (!check_modules(dbg) || !check_frames(dbg)) {
			return false;
		}
		if (!i) {
			mu_assert_true(rz_debug_use(dbg, "null"), "use another plugin");
		}
	}
	RzList *processes = dbg->cur->pids(dbg, 0);
	mu_assert_eq(rz_list_length(processes), 2, "processes");
	RzDebugPid *process = rz_list_get_n(processes, 0);
	mu_assert_eq(process->status, 'r', "status of the first process");
	rz_list_free(processes);
	RzList *threads = dbg->cur->threads(dbg, 0);
	mu_assert_eq(rz_list_length(threads), 1, "threads");
	rz_list_free(threads);
	RzList *maps = dbg->cur->map_get(dbg);
	mu_assert_eq(rz_list_length(maps), 2, "maps");
	rz_list_free(maps);
	return true;
}

static bool test_dmp_triage(void) {
	set_memory();
	char *store = create_store(true, true);
	RzCore *core = new_core(store);
	RzIODesc *desc = open_dump(core, &triage_options);
	mu_assert_notnull(desc, "open");
	if (!check_dump(core, desc)) {
		return false;
	}
	RzDebug *dbg = core->dbg;
	mu_assert_eq(dbg->cur->select(dbg, 2000, 2001), 1001, "no other thread");

	rz_core_free(core);
	remove_store(store);
	mu_end;
}

static bool test_dmp_kernel(void) {
	set_memory();
	char *store = create_store(true, true);
	RzCore *core = new_core(store);
	RzIODesc *desc = open_dump(core, &kernel_options);
	mu_assert_notnull(desc, "open");
	if (!check_dump(core, desc)) {
		return false;
	}
	RzDebug *dbg = core->dbg;
	mu_assert_eq(dbg->cur->select(dbg, 2000, 2001), 2001, "select the second process");
	mu_assert_true(rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, false), "sync registers");

	rz_io_desc_close(desc);
	if (!check_no_target(dbg)) {
		return false;
	}
	rz_core_free(core);
	remove_store(store);
	mu_end;
}

/// The context of the thread is at the end of the memory
static bool test_dmp_partial_context(void) {
	set_memory();
	const ut32 context = MEMORY_SIZE - 0xe0;
	rz_write_le64(memory + PROCESSOR + 0x100, KERNEL + context);
	rz_write_le64(memory + context + 0x98, KERNEL + STACK);
	char *store = create_store(true, true);
	RzCore *core = new_core(store);
	RzDebug *dbg = core->dbg;
	mu_assert_notnull(open_dump(core, &kernel_options), "open");
	mu_assert_true(rz_debug_use(dbg, "dmp"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 0), "attach");
	rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, false);
	mu_assert_eq(rz_debug_reg_get(dbg, "SP"), KERNEL + STACK, "SP");
	mu_assert_eq(rz_debug_reg_get(dbg, "PC"), 0, "PC is not in the dump");
	rz_core_free(core);
	remove_store(store);
	mu_end;
}

/// The executable of the kernel is available, but not its debug information
static bool test_dmp_without_pdb(void) {
	set_memory();
	char *store = create_store(true, false);
	RzCore *core = new_core(store);
	mu_assert_notnull(open_dump(core, &kernel_options), "open");
	mu_assert_true(rz_debug_use(core->dbg, "dmp"), "use");
	rz_core_free(core);
	remove_store(store);
	mu_end;
}

static bool test_dmp_malformed(void) {
	set_memory();
	char *store = create_store(true, true);
	DumpOptions options[6];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(options); i++) {
		options[i] = triage_options;
	}
	options[0].triage.CallStackOffset = options[0].triage.ThreadOffset;
	options[1].triage.CallStackOffset = options[1].triage.ThreadOffset - 1;
	options[2].triage.ThreadOffset = 0xfffff000;
	options[2].triage.CallStackOffset = 0xfffff800;
	options[3].triage.ThreadOffset = TRIAGE_MEMORY;
	options[4].triage.ProcessOffset = options[4].triage.ThreadOffset + 1;
	options[5].processors = UT32_MAX;
	const bool usable[RZ_ARRAY_SIZE(options)] = { false, false, false, false, false, true };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(options); i++) {
		RzCore *core = new_core(store);
		mu_assert_notnull(open_dump(core, &options[i]), "open");
		mu_assert_eq(rz_debug_use(core->dbg, "dmp"), usable[i], "use");
		if (usable[i]) {
			mu_assert_true(core->dbg->cur->attach(core->dbg, 0), "attach");
		}
		rz_core_free(core);
	}
	remove_store(store);
	mu_end;
}

/// Get the length of the backtrace of the memory in a dump
static int count_frames(ut32 machine) {
	char *store = create_store(true, true);
	DumpOptions options = triage_options;
	options.machine = machine;
	RzCore *core = new_core(store);
	int count = -1;
	if (open_dump(core, &options) && rz_debug_use(core->dbg, "dmp")) {
		core->dbg->cur->attach(core->dbg, 0);
		rz_debug_reg_profile_sync(core->dbg);
		RzList *frames = core->dbg->cur->frames(core->dbg, 0);
		count = rz_list_length(frames);
		rz_list_free(frames);
	}
	rz_core_free(core);
	remove_store(store);
	return count;
}

static bool test_unwind_malformed(void) {
	// The frame register is never set
	set_memory();
	memcpy(memory + UNWIND_A, "\x01\x40\x01\x05\x00\x00", 6);
	mu_assert_true(count_frames(PE_IMAGE_FILE_MACHINE_AMD64) > 1, "frame register");
	// The operand of the last code is missing
	for (int i = 0; i < 2; i++) {
		set_memory();
		memcpy(memory + UNWIND_A, i ? "\x01\x04\x01\x00\x00\x11" : "\x01\x04\x01\x00\x00\x01", 6);
		mu_assert_true(count_frames(PE_IMAGE_FILE_MACHINE_AMD64) > 1, "operand");
	}
	// Unknown version
	set_memory();
	memory[UNWIND_A] = 3;
	mu_assert_eq(count_frames(PE_IMAGE_FILE_MACHINE_AMD64), 1, "version");
	// The size of the table is not a multiple of the size of a function
	set_memory();
	rz_write_le32(data_directory(3) + 4, 3 * 12 + 1);
	mu_assert_eq(count_frames(PE_IMAGE_FILE_MACHINE_AMD64), 4, "size of the table");
	// The table is larger than the module
	set_memory();
	rz_write_le32(data_directory(3) + 4, 0xf0000000);
	mu_assert_eq(count_frames(PE_IMAGE_FILE_MACHINE_AMD64), 0, "large table");
	mu_end;
}

static bool test_unwind_endless(void) {
	// Chained to itself
	set_memory();
	memcpy(memory + UNWIND_A, "\x21\x00\x00\x00\x00\x10\x00\x00\x00\x11\x00\x00\x00\x22\x00\x00", 16);
	mu_assert_eq(count_frames(PE_IMAGE_FILE_MACHINE_AMD64), 1, "chain");
	// The frame of an interrupt that returns to itself
	set_memory();
	memcpy(memory + UNWIND_A, "\x01\x00\x01\x00\x00\x0a", 6);
	rz_write_le64(memory + STACK, KERNEL + 0x1010);
	rz_write_le64(memory + STACK + 24, KERNEL + STACK);
	mu_assert_true(count_frames(PE_IMAGE_FILE_MACHINE_AMD64) > 1, "interrupt");
	mu_end;
}

/// The frame pointer points to itself
static bool test_generic_endless(void) {
	set_memory();
	// SwitchFrame of the thread is not known, so the registers come from the context
	ut8 *context = memory + CONTEXT;
	memset(context, 0, 0x390);
	rz_write_le64(context + 8 + 29 * 8, KERNEL + STACK);
	rz_write_le64(context + 8 + 30 * 8, KERNEL + 0x1000);
	rz_write_le64(context + 8 + 31 * 8, KERNEL + STACK);
	rz_write_le64(context + 8 + 32 * 8, KERNEL + 0x1010);
	rz_write_le64(memory + STACK, KERNEL + STACK);
	rz_write_le64(memory + STACK + 8, KERNEL + 0x1020);
	mu_assert_true(count_frames(PE_IMAGE_FILE_MACHINE_ARM64) > 1, "frames");
	mu_end;
}

bool all_tests() {
#if __linux__
	mu_run_test(test_winkd_no_target);
	mu_run_test(test_winkd);
	mu_run_test(test_winkd_unknown_build);
#endif
	mu_run_test(test_x64_profile);
	mu_run_test(test_dmp_no_target);
	mu_run_test(test_dmp_triage);
	mu_run_test(test_dmp_kernel);
	mu_run_test(test_dmp_partial_context);
	mu_run_test(test_dmp_without_pdb);
	mu_run_test(test_dmp_malformed);
	mu_run_test(test_unwind_malformed);
	mu_run_test(test_unwind_endless);
	mu_run_test(test_generic_endless);
	return tests_passed != tests_run;
}

mu_main(all_tests)
