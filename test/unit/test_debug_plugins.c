// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_debug.h>
#include <libgdbr.h>
#include <gdbclient/commands.h>
#include "minunit.h"

#if __linux__

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void stop_child(pid_t child) {
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
}

/**
 * Start a process that accepts one connection on 127.0.0.1 and passes it to \p serve
 */
static pid_t start_server(void (*serve)(int client), int *port) {
	int server = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in address = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t length = sizeof(address);
	if (server < 0 || bind(server, (struct sockaddr *)&address, length) || listen(server, 1) || getsockname(server, (struct sockaddr *)&address, &length)) {
		perror("start_server");
		return -1;
	}
	*port = ntohs(address.sin_port);
	pid_t child = fork();
	if (!child) {
		alarm(60);
		int client = accept(server, NULL, NULL);
		serve(client);
		close(client);
		_exit(0);
	}
	close(server);
	return child;
}

/// Connect the core to a server
static RzIODesc *open_server(RzCore *core, const char *protocol, void (*serve)(int client), pid_t *child) {
	int port = 0;
	*child = start_server(serve, &port);
	char uri[64];
	return rz_io_open_nomap(core->io, rz_strf(uri, "%s://127.0.0.1:%d", protocol, port), RZ_PERM_RW, 0);
}

static ut64 register_value(RzDebug *dbg, const char *name) {
	RzRegItem *item = rz_reg_get(dbg->reg, name, RZ_REG_TYPE_ANY);
	return item ? rz_reg_get_value(dbg->reg, item) : UT64_MAX;
}

static bool set_profile(RzDebug *dbg) {
	char *profile = dbg->cur->reg_profile(dbg);
	bool ret = profile && rz_reg_set_profile_string(dbg->reg, profile);
	free(profile);
	return ret;
}

// The io plugin runs "sh -f <script> -q"
#define BOCHS_SCRIPT \
	"printf '<bochs:1> '\n" \
	"paging=0\n" \
	"while read -r line; do\n" \
	"  echo \"$line\" >> \"$0.log\"\n" \
	"  case \"$line\" in\n" \
	"  'info break') printf 'Num Type           Disp Enb Address\\n  1 pbreakpoint    keep y   0x000000001234\\n 12 pbreakpoint    keep y   0x000000005678\\n';;\n" \
	"  regs) printf 'CPU0:\\nrax: 11223344_55667788\\nrbx: 00000000_0000000b\\nrcx: 00000000_000000c1\\nr8 : 00000000_00000008\\nrip: 00000000_0000fff0\\neflags 0x80000002: id vip vif\\n';;\n" \
	"  sreg) printf 'es:0x0010, dh=0x00009300, dl=0x0000ffff, valid=7\\n\\tData segment, base=0x00000000\\ncs:0xf000, dh=0xff0093ff\\ntr:0x0000, dh=0x00008b00\\n';;\n" \
	"  dreg) printf 'DR0=0x0102030405060708\\nDR6=0xffff0ff0: bt bs bd\\nDR7=0x00000400: DR3=Code-Byte\\n';;\n" \
	"  'info tab') if [ $paging = 0 ]; then paging=1; echo 'paging off'; else\n" \
	"    printf 'cr3: 0x000000101000\\n0x00000000c0000000-0x00000000c1ffffff -> 0x000000000000-0x000001ffffff\\n0x0bad\\n0x00000000ffffd000-0x00000000ffffdfff -> 0x0000fec00000-0x0000fec00fff\\n'; fi;;\n" \
	"  step) printf 'next\\n<boc'; sleep 0.1; printf 'hs:3> '; continue;;\n" \
	"  continue) exit 0;;\n" \
	"  esac\n" \
	"  printf '<bochs:2> '\n" \
	"done\n"

static RzIODesc *open_bochs(RzCore *core, const char *script, const char *text) {
	if (!rz_file_dump(script, (const ut8 *)text, strlen(text), false)) {
		return NULL;
	}
	char *uri = rz_str_newf("bochs:///bin/sh#%s", script);
	RzIODesc *desc = rz_io_open_nomap(core->io, uri, RZ_PERM_RW, 0);
	free(uri);
	return desc;
}

static bool test_debug_bochs(void) {
	char *directory = rz_file_tmpdir();
	char *script = rz_str_newf("%s/rz_test_debug_bochs_%d", directory, (int)getpid());
	char *log = rz_str_newf("%s.log", script);
	RzCore *core = rz_core_new();
	mu_assert_notnull(open_bochs(core, script, BOCHS_SCRIPT), "open");
	RzDebug *dbg = core->dbg;
	mu_assert_true(rz_debug_use(dbg, "bochs"), "use");

	mu_assert_true(set_profile(dbg), "profile");
	mu_assert_true(dbg->cur->sync_registers(dbg, dbg->reg, false), "read registers");
	mu_assert_eq(register_value(dbg, "rax"), 0x1122334455667788, "rax");
	mu_assert_eq(register_value(dbg, "r8"), 8, "r8");
	mu_assert_eq(register_value(dbg, "cl"), 0xc1, "cl is a part of rcx");
	mu_assert_eq(register_value(dbg, "eflags"), 0x80000002, "eflags");
	mu_assert_eq(register_value(dbg, "es"), 0x10, "es");
	mu_assert_eq(register_value(dbg, "rip"), 0xffff0, "cs:ip");
	mu_assert_eq(register_value(dbg, "dr0"), 0x0102030405060708, "dr0");
	mu_assert_eq(register_value(dbg, "dr6"), 0xffff0ff0, "dr6");
	mu_assert_eq(register_value(dbg, "dr7"), 0x400, "dr7");
	mu_assert_true(dbg->cur->sync_registers(dbg, dbg->reg, true), "write registers");

	RzBreakpointItem item = { .addr = 0x5678 };
	mu_assert_true(dbg->cur->breakpoint(dbg->bp, &item, true), "set breakpoint");
	mu_assert_true(dbg->cur->breakpoint(dbg->bp, &item, false), "remove breakpoint");
	item.addr = 0x567;
	mu_assert_false(dbg->cur->breakpoint(dbg->bp, &item, true), "breakpoint that does not exist");
	mu_assert_true(dbg->cur->step(dbg), "step with a prompt in two parts");

	char *commands = rz_file_slurp(log, NULL);
	mu_assert_notnull(commands, "log");
	mu_assert_strcontains(commands, "break 0x5678\ninfo break\ninfo break\ndelete 12\n", "index of the breakpoint");
	mu_assert_strcontains(commands, "set rax = 0x1122334455667788\n", "written register");
	free(commands);

	RzList *maps = dbg->cur->map_get(dbg);
	mu_assert_eq(rz_list_length(maps), 1, "maps without paging");
	RzDebugMap *map = rz_list_get_n(maps, 0);
	mu_assert_eq(map->addr_end, UT32_MAX, "end of the memory");
	rz_list_free(maps);
	maps = dbg->cur->map_get(dbg);
	mu_assert_eq(rz_list_length(maps), 2, "maps with paging");
	map = rz_list_get_n(maps, 0);
	mu_assert_streq(map->name, "page_0", "name");
	mu_assert_eq(map->addr, 0xc0000000, "start");
	mu_assert_eq(map->addr_end, 0xc2000000, "end is exclusive");
	mu_assert_eq(map->size, 0x2000000, "size");
	map = rz_list_get_n(maps, 1);
	mu_assert_eq(map->addr, 0xffffd000, "start");
	mu_assert_eq(map->addr_end, 0xffffe000, "end is exclusive");
	rz_list_free(maps);

	RzIODesc *bochs = core->io->desc;
	mu_assert_notnull(rz_io_open_nomap(core->io, "malloc://32", RZ_PERM_RW, 0), "other file");
	mu_assert_false(dbg->cur->breakpoint(dbg->bp, &item, true), "breakpoint in another file");
	rz_io_use_fd(core->io, bochs->fd);
	dbg->cur->cont(dbg, 0, 0, 0);
	mu_assert_false(dbg->cur->sync_registers(dbg, dbg->reg, false), "registers after the end of bochs");
	mu_assert_null(dbg->cur->map_get(dbg), "maps after the end of bochs");
	rz_core_free(core);

	rz_file_rm(script);
	rz_file_rm(log);
	free(script);
	free(log);
	free(directory);
	mu_end;
}

/// Lines which are shorter than expected and numbers which are longer
#define BOCHS_SCRIPT_MALFORMED \
	"printf '<bochs:1> '\n" \
	"n=0\n" \
	"while read -r line; do\n" \
	"  case \"$line\" in\n" \
	"  regs) n=$((n+1)); if [ $n = 1 ]; then printf 'CPU0:\\na\\n'; else\n" \
	"    printf 'CPU0:\\nrax: 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728\\n'; fi;;\n" \
	"  sreg) printf '\\n';;\n" \
	"  esac\n" \
	"  printf '<bochs:2> '\n" \
	"done\n"

static bool test_debug_bochs_malformed(void) {
	char *directory = rz_file_tmpdir();
	char *script = rz_str_newf("%s/rz_test_debug_bochs_malformed_%d", directory, (int)getpid());
	RzCore *core = rz_core_new();
	mu_assert_notnull(open_bochs(core, script, BOCHS_SCRIPT_MALFORMED), "open");
	RzDebug *dbg = core->dbg;
	mu_assert_true(rz_debug_use(dbg, "bochs"), "use");
	mu_assert_true(set_profile(dbg), "profile");
	mu_assert_true(dbg->cur->sync_registers(dbg, dbg->reg, false), "short lines");
	mu_assert_true(dbg->cur->sync_registers(dbg, dbg->reg, false), "long numbers");
	rz_core_free(core);
	rz_file_rm(script);
	free(script);
	free(directory);
	mu_end;
}

static void send_packet(int client, const char *text) {
	ut8 checksum = 0;
	for (const char *c = text; *c; c++) {
		checksum += *c;
	}
	char *packet = rz_str_newf("+$%s#%02x", text, checksum);
	(void)!send(client, packet, strlen(packet), MSG_NOSIGNAL);
	free(packet);
}

// Too many for the initial size of the buffer for requests
#define GDB_REGISTERS 1500
#define MAPS_COUNT    300

static char *maps_text(void) {
	RzStrBuf *text = rz_strbuf_new("");
	for (int i = 0; i < MAPS_COUNT; i++) {
		rz_strbuf_appendf(text, "%x000-%x000 r%cxp 00000000 08:05 265428 /usr/lib/a_library_with_a_long_name/number_%d.so\n", i + 1, i + 2, i % 2 ? 'w' : '-', i);
	}
	return rz_strbuf_drain(text);
}

/// Answer a request to read from the only file
static void send_file(int client, const char *request) {
	unsigned int length = 0, offset = 0;
	sscanf(request, "vFile:pread:5,%x,%x", &length, &offset);
	char *text = maps_text();
	offset = RZ_MIN(offset, strlen(text));
	length = RZ_MIN(length, RZ_MIN(512, strlen(text) - offset));
	char *packet = rz_str_newf("F%x;%.*s", length, (int)length, text + offset);
	send_packet(client, packet);
	free(packet);
	free(text);
}

/// How the next server behaves, set before it is started
static struct {
	const char *vcont; ///< Reply to vCont?
	const char *change; ///< Reply to requests that change the memory, the registers or the breakpoints
	const char *exit; ///< Reply when it has to continue, or NULL to end
	const char *first_register;
	const char *features; ///< Reply to qSupported
} gdb_replies = { "", "OK", NULL, "0102030405060708", "PacketSize=400" };

/// A minimal gdbserver that ends at a watchpoint at 0x666 and if it has to continue
static void serve_gdb(int client) {
	char packet[4096];
	size_t length = 0;
	bool inside = false;
	char c;
	while (recv(client, &c, 1, 0) == 1) {
		if (c == '$') {
			inside = true;
			length = 0;
			continue;
		}
		if (!inside) {
			continue;
		}
		if (c != '#') {
			packet[length] = c;
			length = RZ_MIN(length + 1, sizeof(packet) - 1);
			continue;
		}
		inside = false;
		packet[length] = '\0';
		(void)!recv(client, &c, 1, MSG_WAITALL);
		(void)!recv(client, &c, 1, MSG_WAITALL);
		if (rz_str_startswith(packet, "qSupported")) {
			send_packet(client, gdb_replies.features);
		} else if (!strcmp(packet, "?")) {
			send_packet(client, "S05");
		} else if (!strcmp(packet, "qC")) {
			send_packet(client, "QC1");
		} else if (packet[0] == 'g') {
			char registers[2 * GDB_REGISTERS + 1];
			memset(registers, '0', sizeof(registers));
			memcpy(registers, gdb_replies.first_register, 16);
			registers[2 * GDB_REGISTERS] = '\0';
			send_packet(client, registers);
		} else if (packet[0] == 'c') {
			if (!gdb_replies.exit) {
				return;
			}
			send_packet(client, gdb_replies.exit);
		} else if (packet[0] == 'C') {
			// The number of SIGUSR2, which is 31 in the protocol on all systems
			char expected[8];
			const int number = strstr(gdb_replies.features, "native-signals+") ? SIGUSR2 : 31;
			snprintf(expected, sizeof(expected), "C%02x", number);
			char *stop = rz_str_newf("T%02xthread:1;", !strcmp(packet, expected) ? number : 5);
			send_packet(client, stop);
			free(stop);
		} else if (!strcmp(packet, "vCont?")) {
			send_packet(client, gdb_replies.vcont);
		} else if (strchr("MG", packet[0]) || packet[0] == 'z') {
			send_packet(client, gdb_replies.change);
		} else if (packet[0] == 'H') {
			send_packet(client, "OK");
		} else if (packet[0] == 'Z') {
			if (strstr(packet, ",666,")) {
				return;
			}
			send_packet(client, gdb_replies.change);
		} else if (rz_str_startswith(packet, "vFile:open:")) {
			send_packet(client, "F5");
		} else if (rz_str_startswith(packet, "vFile:pread:")) {
			send_file(client, packet);
		} else if (rz_str_startswith(packet, "vFile:close:")) {
			send_packet(client, "F0");
		} else {
			send_packet(client, "");
		}
	}
}

static bool test_debug_gdb_not_connected(void) {
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	ut8 data[64] = { 0 };
	RzBreakpointItem item = { .addr = 0x5678, .size = 1, .perm = RZ_PERM_X };
	mu_assert_eq(dbg->cur->attach(dbg, 1), -1, "attach");
	mu_assert_false(dbg->cur->step(dbg), "step");
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), -1, "read registers");
	mu_assert_true(rz_reg_set_profile_string(dbg->reg, "=PC\trip\ngpr\trip\t8\t0\t0\n"), "set profile");
	dbg->pid = 1;
	mu_assert_false(rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, true), "write registers");
	mu_assert_null(dbg->cur->map_get(dbg), "maps");
	mu_assert_null(dbg->cur->threads(dbg, 1), "threads");
	mu_assert_null(dbg->cur->pids(dbg, 1), "processes");
	mu_assert_false(dbg->cur->breakpoint(dbg->bp, &item, true), "breakpoint");
	mu_assert_false(dbg->cur->kill(dbg, 1, 1, 9), "kill");
	mu_assert_false(dbg->cur->select(dbg, 1, 1), "select");
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_UNKNOWN, "wait");
	mu_assert_eq(dbg->cur->detach(dbg, 1), -1, "detach");
	RzDebugInfo *info = dbg->cur->info(dbg, NULL);
	mu_assert_notnull(info, "info");
	mu_assert_null(info->exe, "executable");
	rz_debug_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_debug_gdb(void) {
	pid_t child;
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	RzIODesc *desc = open_server(core, "gdb", serve_gdb, &child);
	mu_assert_notnull(desc, "open");
	// As after the native plugin, so the registers are not read yet
	dbg->reason.type = RZ_DEBUG_REASON_DEAD;
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	dbg->pid = 1;
	ut8 data[8] = { 0 };
	mu_assert_true(rz_reg_set_profile_string(dbg->reg, "=PC\trip\ngpr\trip\t2\t0\t0\n"), "small profile");
	mu_assert_false(rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, true), "write registers that were never read");
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), 8, "read registers");
	mu_assert_memeq(data, (const ut8 *)"\1\2\3\4\5\6\7\10", 8, "registers");
	mu_assert_true(dbg->cur->set_reg_profile(dbg, "=PC\trip\ngpr\trip\t2\t0\t0\n"), "set profile");
	mu_assert_true(rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, false), "more registers than in the profile");
	mu_assert_eq(register_value(dbg, "rip"), 0x0201, "rip");
	mu_assert_true(rz_debug_reg_sync(dbg, RZ_REG_TYPE_GPR, true), "write registers");

	RzList *maps = dbg->cur->map_get(dbg);
	mu_assert_eq(rz_list_length(maps), MAPS_COUNT, "maps");
	RzDebugMap *map = rz_list_get_n(maps, MAPS_COUNT - 1);
	mu_assert_eq(map->addr, MAPS_COUNT * 0x1000, "last map");
	mu_assert_streq(map->file, "/usr/lib/a_library_with_a_long_name/number_299.so", "file of the last map");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "permissions of the last map");
	rz_list_free(maps);
	maps = dbg->cur->modules_get(dbg);
	mu_assert_eq(rz_list_length(maps), MAPS_COUNT, "modules");
	rz_list_free(maps);

	RzBreakpointItem item = { .addr = 0x5678, .size = 1, .perm = RZ_PERM_W };
	mu_assert_true(dbg->cur->breakpoint(dbg->bp, &item, true), "watchpoint");
	item.addr = 0x666;
	mu_assert_false(dbg->cur->breakpoint(dbg->bp, &item, true), "watchpoint after the connection is lost");
	stop_child(child);
	gdbr_invalidate_reg_cache();
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), -1, "read registers after the connection is lost");

	rz_io_desc_close(desc);
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), -1, "read registers after the file was closed");
	mu_assert_false(dbg->cur->breakpoint(dbg->bp, &item, true), "breakpoint after the file was closed");
	mu_assert_false(dbg->cur->step(dbg), "step after the file was closed");
	rz_core_free(core);
	mu_end;
}

static bool test_debug_gdb_detach(void) {
	pid_t child;
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	mu_assert_notnull(open_server(core, "gdb", serve_gdb, &child), "open");
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	dbg->pid = 1;
	mu_assert_eq(dbg->cur->detach(dbg, 1), 0, "detach");
	mu_assert_eq(dbg->cur->detach(dbg, 1), -1, "detach again");
	stop_child(child);
	rz_core_free(core);
	mu_end;
}

/// The target can only stop as long as there is a server
static bool test_debug_gdb_lost(void) {
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	pid_t child;
	mu_assert_notnull(open_server(core, "gdb", serve_gdb, &child), "open");
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	// This was endless
	alarm(60);
	dbg->cur->cont(dbg, 1, 1, 0);
	alarm(0);
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_UNKNOWN, "wait");
	stop_child(child);
	rz_core_free(core);
	mu_end;
}

/// The registers belong to the architecture unless the target describes its own
static bool test_debug_gdb_architecture(void) {
	pid_t child;
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	RzIODesc *desc = open_server(core, "gdb", serve_gdb, &child);
	mu_assert_notnull(desc, "open");
	const libgdbr_t *gdb = desc->data;
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(rz_debug_set_arch(dbg, "x86", 64), "x86");
	rz_analysis_set_bits(core->analysis, 64);
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	mu_assert_true(gdb->target.valid, "registers of the architecture");
	mu_assert_false(gdb->target.described, "registers of the target");
	mu_assert_eq(gdb->target.arch, rz_sys_arch_id("x86"), "architecture");
	mu_assert_eq(gdb->target.bits, 64, "bits");
	char *profile = dbg->cur->reg_profile(dbg);
	mu_assert_strcontains(profile, "=PC\trip", "64 bits");
	free(profile);
	mu_assert_true(dbg->cur->set_reg_profile(dbg, "=PC\tmine\ngpr\tmine\t8\t0\t0\n"), "set profile");
	profile = dbg->cur->reg_profile(dbg);
	mu_assert_strcontains(profile, "mine", "same architecture");
	free(profile);
	rz_analysis_set_bits(core->analysis, 32);
	profile = dbg->cur->reg_profile(dbg);
	mu_assert_strcontains(profile, "=PC\teip", "32 bits");
	free(profile);
	mu_assert_eq(gdb->target.bits, 32, "changed bits");
	stop_child(child);
	rz_core_free(core);
	mu_end;
}

static bool check_vcont(const char *reply, bool supported, bool step) {
	pid_t child;
	RzCore *core = rz_core_new();
	gdb_replies.vcont = reply;
	RzIODesc *desc = open_server(core, "gdb", serve_gdb, &child);
	gdb_replies.vcont = "";
	mu_assert_notnull(desc, "open");
	const libgdbr_t *gdb = desc->data;
	mu_assert_eq(gdb->stub_features.vContSupported, supported, reply);
	mu_assert_eq(gdb->stub_features.vcont.c, supported, reply);
	mu_assert_eq(gdb->stub_features.vcont.s, step, reply);
	mu_assert_false(gdb->stub_features.vcont.r, reply);
	stop_child(child);
	rz_core_free(core);
	return true;
}

static bool test_debug_gdb_vcont(void) {
	mu_assert_true(check_vcont("vCont;c;C;s;S;t", true, true), "all actions");
	mu_assert_true(check_vcont("vCont;c;stop;return", true, false), "names of other actions");
	mu_assert_true(check_vcont("vCont", false, false), "no actions");
	mu_assert_true(check_vcont("", false, false), "not supported");
	mu_assert_true(check_vcont("E01", false, false), "error");
	mu_end;
}

/// Nothing is changed if the server refuses it, and if it does not know the request
static bool check_refused(const char *reply) {
	pid_t child;
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	gdb_replies.change = reply;
	RzIODesc *desc = open_server(core, "gdb", serve_gdb, &child);
	gdb_replies.change = "OK";
	mu_assert_notnull(desc, "open");
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	const bool ok = !strcmp(reply, "OK");
	mu_assert_eq(rz_io_desc_write_at(desc, 0x100, (const ut8 *)"abc", 3), ok ? 3 : -1, "write");
	RzBreakpointItem item = { .addr = 0x5678, .size = 1, .perm = RZ_PERM_X };
	mu_assert_eq(dbg->cur->breakpoint(dbg->bp, &item, true), ok, "set breakpoint");
	mu_assert_eq(dbg->cur->breakpoint(dbg->bp, &item, false), ok, "remove breakpoint");
	ut8 value[8] = { 1 };
	mu_assert_true(dbg->cur->set_reg_profile(dbg, "=PC\trip\ngpr\trip\t8\t0\t0\n"), "set profile");
	mu_assert_eq(gdbr_write_reg(desc->data, "rip", (char *)value, sizeof(value)), ok ? 0 : -1, "write register");
	stop_child(child);
	rz_core_free(core);
	return true;
}

static bool test_debug_gdb_refused(void) {
	mu_assert_true(check_refused("OK"), "accepted");
	mu_assert_true(check_refused("E01"), "error");
	mu_assert_true(check_refused(""), "not supported");
	mu_end;
}

static bool test_debug_gdb_exit(void) {
	pid_t child;
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	gdb_replies.exit = "W00";
	RzIODesc *desc = open_server(core, "gdb", serve_gdb, &child);
	gdb_replies.exit = NULL;
	mu_assert_notnull(desc, "open");
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	dbg->cur->cont(dbg, 1, 1, 0);
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_DEAD, "wait");
	mu_assert_false(((const libgdbr_t *)desc->data)->connected, "connected");
	stop_child(child);
	rz_core_free(core);
	mu_end;
}

static bool test_debug_gdb_signals(void) {
	pid_t child;
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	gdb_replies.exit = "T0athread:1;";
	RzIODesc *desc = open_server(core, "gdb", serve_gdb, &child);
	gdb_replies.exit = NULL;
	mu_assert_notnull(desc, "open");
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	dbg->cur->cont(dbg, 1, 1, 0);
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_SIGNAL, "stopped by a signal");
	mu_assert_eq(dbg->reason.signum, SIGBUS, "signal 10 of the protocol");
	dbg->cur->cont(dbg, 1, 1, SIGUSR2);
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_SIGNAL, "stopped by the sent signal");
	mu_assert_eq(dbg->reason.signum, SIGUSR2, "sent signal");
	dbg->cur->cont(dbg, 1, 1, SIGTERM);
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_BREAKPOINT, "stopped by a breakpoint");
	mu_assert_eq(dbg->reason.signum, SIGTRAP, "signal of a breakpoint");
	stop_child(child);
	rz_core_free(core);
	mu_end;
}

/// The servers of LLDB use the numbers of their system
static bool test_debug_lldb_signals(void) {
	pid_t child;
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	char *stop = rz_str_newf("T%02xthread:1;", SIGUSR1);
	const char *features = gdb_replies.features;
	gdb_replies.exit = stop;
	gdb_replies.features = "PacketSize=400;qEcho+;native-signals+;QThreadSuffixSupported+";
	RzIODesc *desc = open_server(core, "gdb", serve_gdb, &child);
	gdb_replies.exit = NULL;
	gdb_replies.features = features;
	free(stop);
	mu_assert_notnull(desc, "open");
	mu_assert_true(rz_debug_use(dbg, "gdb"), "use");
	mu_assert_true(dbg->cur->attach(dbg, 1), "attach");
	dbg->cur->cont(dbg, 1, 1, 0);
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_SIGNAL, "stopped by a signal");
	mu_assert_eq(dbg->reason.signum, SIGUSR1, "signal of the system");
	dbg->cur->cont(dbg, 1, 1, SIGUSR2);
	mu_assert_eq(dbg->cur->wait(dbg, 1), RZ_DEBUG_REASON_SIGNAL, "stopped by the sent signal");
	mu_assert_eq(dbg->reason.signum, SIGUSR2, "sent signal");
	stop_child(child);
	rz_core_free(core);
	mu_end;
}

/// What gdbserver sends for the signals of Linux
static bool test_gdb_signal_numbers(void) {
	static const struct {
		int host;
		int protocol;
	} numbers[] = {
		{ SIGHUP, 1 },
		{ SIGINT, 2 },
		{ SIGQUIT, 3 },
		{ SIGILL, 4 },
		{ SIGTRAP, 5 },
		{ SIGABRT, 6 },
		{ SIGFPE, 8 },
		{ SIGKILL, 9 },
		{ SIGBUS, 10 },
		{ SIGSEGV, 11 },
		{ SIGSYS, 12 },
		{ SIGPIPE, 13 },
		{ SIGALRM, 14 },
		{ SIGTERM, 15 },
		{ SIGURG, 16 },
		{ SIGSTOP, 17 },
		{ SIGTSTP, 18 },
		{ SIGCONT, 19 },
		{ SIGCHLD, 20 },
		{ SIGTTIN, 21 },
		{ SIGTTOU, 22 },
		{ SIGIO, 23 },
		{ SIGXCPU, 24 },
		{ SIGXFSZ, 25 },
		{ SIGVTALRM, 26 },
		{ SIGPROF, 27 },
		{ SIGWINCH, 28 },
		{ SIGUSR1, 30 },
		{ SIGUSR2, 31 },
#if __linux__
		{ SIGPWR, 32 },
		{ 32, 77 },
		{ 33, 45 },
		{ 63, 75 },
		{ 64, 78 },
#endif
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(numbers); i++) {
		mu_assert_eq(gdbr_signal_to_host(numbers[i].protocol), numbers[i].host, "to the system");
		mu_assert_eq(gdbr_signal_from_host(numbers[i].host), numbers[i].protocol, "from the system");
	}
	const int unknown[] = { 0, -1, 38, 44, 76, 143, 255 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(unknown); i++) {
		mu_assert_eq(gdbr_signal_to_host(unknown[i]), 0, "signal of other systems");
	}
	mu_assert_eq(gdbr_signal_from_host(1000), GDBR_SIGNAL_UNKNOWN, "unknown signal");
	mu_end;
}

/// Two debuggers with their own connections
static bool test_debug_gdb_two(void) {
	pid_t child[2];
	RzCore *core[2];
	RzIODesc *desc[2];
	ut8 data[8];
	for (int i = 0; i < 2; i++) {
		core[i] = rz_core_new();
		gdb_replies.first_register = i ? "1112131415161718" : "0102030405060708";
		desc[i] = open_server(core[i], "gdb", serve_gdb, &child[i]);
		mu_assert_notnull(desc[i], "open");
		mu_assert_true(rz_debug_use(core[i]->dbg, "gdb"), "use");
		mu_assert_true(core[i]->dbg->cur->attach(core[i]->dbg, 1), "attach");
	}
	gdb_replies.first_register = "0102030405060708";
	for (int i = 0; i < 4; i++) {
		RzDebug *dbg = core[i % 2]->dbg;
		mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), 8, "read registers");
		mu_assert_eq(data[0], i % 2 ? 0x11 : 0x01, "registers of the own connection");
	}
	rz_io_desc_close(desc[1]);
	RzDebug *dbg = core[0]->dbg;
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), 8, "read registers of the other connection");
	for (int i = 0; i < 2; i++) {
		stop_child(child[i]);
		rz_core_free(core[i]);
	}
	mu_end;
}

static const char *io_registers = NULL;

static bool io_check(RzIO *io, const char *path, bool many) {
	return rz_str_startswith(path, "rztest://");
}

static RzIOPlugin io_plugin;

static RzIODesc *io_open(RzIO *io, const char *path, int perm, int mode) {
	return rz_io_desc_new(io, &io_plugin, path, perm, NULL);
}

static int io_close(RzIODesc *desc) {
	return 0;
}

static ut64 io_seek(RzIO *io, RzIODesc *desc, ut64 offset, int whence) {
	return offset;
}

static char *io_system(RzIO *io, RzIODesc *desc, const char *command) {
	if (!strcmp(command, "dm")) {
		return rz_str_dup("sys 4K 0x1000 - 0x2000 r-x first\n0x3000 - 0x4000 s rw- second\n0x6000 - 0x5000 rw- reversed\n");
	}
	if (!strcmp(command, "dr8")) {
		return rz_str_dup(io_registers);
	}
	return rz_str_dup("done");
}

static RzIOPlugin io_plugin = {
	.name = "rztest",
	.desc = "Answers the commands of the debug plugin",
	.license = "LGPL3",
	.uris = "rztest://",
	.check = io_check,
	.open = io_open,
	.close = io_close,
	.lseek = io_seek,
	.system = io_system,
};

static bool test_debug_io(void) {
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	mu_assert_true(rz_io_plugin_add(core->io, &io_plugin), "add plugin");
	mu_assert_notnull(rz_io_open_nomap(core->io, "rztest://", RZ_PERM_RW, 0), "open");
	mu_assert_true(rz_debug_use(dbg, "io"), "use");
	mu_assert_true(dbg->cur->step(dbg), "step");
	mu_assert_true(dbg->cur->cont(dbg, 0, 0, 0), "continue");
	mu_assert_true(dbg->cur->kill(dbg, 0, 0, 9), "kill");
	char *profile = dbg->cur->reg_profile(dbg);
	mu_assert_streq_free(profile, "done", "profile");
	mu_assert_eq(rz_stack_size(core->cons->context->cons_stack), 0, "console is not changed");

	RzList *maps = dbg->cur->map_get(dbg);
	mu_assert_eq(rz_list_length(maps), 2, "maps");
	RzDebugMap *map = rz_list_get_n(maps, 0);
	mu_assert_streq(map->name, "first", "name");
	mu_assert_eq(map->addr_end, 0x2000, "end");
	map = rz_list_get_n(maps, 1);
	mu_assert_streq(map->name, "second", "name");
	mu_assert_eq(map->perm, RZ_PERM_RW, "permissions");
	rz_list_free(maps);

	ut8 data[8];
	memset(data, 0xaa, sizeof(data));
	io_registers = "";
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, 4), -1, "no registers");
	io_registers = "01020304\n";
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, 8), 4, "size of the registers");
	mu_assert_memeq(data, (const ut8 *)"\1\2\3\4\xaa\xaa\xaa\xaa", 8, "registers");
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, 2), 2, "small buffer");
	rz_core_free(core);
	mu_end;
}

#define QNX_REGISTERS 48

/**
 * A minimal pdebug
 *
 * The n-th 32-bit register has the value n.
 */
static void serve_qnx(int client) {
	ut8 frame[2048];
	size_t length = 0;
	ut8 escape = 0;
	ut8 c;
	while (recv(client, &c, 1, 0) == 1) {
		if (c == 0x7d) {
			escape = 0x20;
			continue;
		}
		if (c != 0x7e) {
			frame[length] = c ^ escape;
			length = RZ_MIN(length + 1, sizeof(frame) - 1);
			escape = 0;
			continue;
		}
		// Shorter frames select the channel
		size_t request = length;
		length = 0;
		if (request < 5) {
			continue;
		}
		ut8 reply[8] = { 33, 0, frame[2], 1 };
		size_t size = 4;
		switch (frame[0]) {
		case 11: // register
			reply[0] = 35;
			reply[4] = rz_read_le16(frame + 4) / 4;
			size = 8;
			break;
		case 19: // list of processes
			reply[0] = 32;
			size = 8;
			break;
		case 23: // version
			reply[0] = 34;
			size = 8;
			break;
		}
		ut8 packet[32] = { 0x7e };
		size_t end = 1;
		ut8 sum = 0;
		for (size_t i = 0; i <= size; i++) {
			ut8 byte = i < size ? reply[i] : sum ^ 0xff;
			sum += byte;
			if (byte == 0x7e || byte == 0x7d) {
				packet[end++] = 0x7d;
				byte ^= 0x20;
			}
			packet[end++] = byte;
		}
		packet[end++] = 0x7e;
		(void)!send(client, packet, end, MSG_NOSIGNAL);
	}
}

static bool test_debug_qnx(void) {
	RzCore *core = rz_core_new();
	RzDebug *dbg = core->dbg;
	if (!ht_sp_find(dbg->plugins, "qnx", NULL)) {
		rz_core_free(core);
		mu_ignore;
	}
	pid_t child;
	RzIODesc *desc = open_server(core, "qnx", serve_qnx, &child);
	mu_assert_notnull(desc, "open");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 32);
	mu_assert_true(rz_debug_use(dbg, "qnx"), "use");
	ut8 data[512] = { 0 };
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), -1, "read registers before attaching");
	mu_assert_true(dbg->cur->attach(dbg, 0), "attach");
	mu_assert_true(set_profile(dbg), "profile");
	mu_assert_false(dbg->cur->reg_write(dbg, RZ_REG_TYPE_GPR, data, 4), "write registers that were never read");
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), QNX_REGISTERS, "read registers");
	mu_assert_eq(rz_read_le32(data), 7, "eax");
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, 4), 4, "read registers into a small buffer");

	// The arenas of other types can be larger than what is read
	mu_assert_true(rz_reg_set_profile_string(dbg->reg, "gpr\teax\t.32\t0\t0\nmmx\td0\t.64\t316\t0\n"), "larger profile");
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_MMX, data, sizeof(data)), QNX_REGISTERS, "read registers of a larger arena");

	rz_io_desc_close(desc);
	mu_assert_eq(dbg->cur->reg_read(dbg, RZ_REG_TYPE_GPR, data, sizeof(data)), -1, "read registers after the file was closed");
	mu_assert_false(dbg->cur->reg_write(dbg, RZ_REG_TYPE_GPR, data, 4), "write registers after the file was closed");
	mu_assert_true(dbg->cur->detach(dbg, 0), "detach after the file was closed");
	stop_child(child);
	rz_core_free(core);
	mu_end;
}

#endif

bool all_tests() {
#if __linux__
	mu_run_test(test_debug_bochs);
	mu_run_test(test_debug_bochs_malformed);
	mu_run_test(test_debug_gdb_not_connected);
	mu_run_test(test_debug_gdb);
	mu_run_test(test_debug_gdb_detach);
	mu_run_test(test_debug_gdb_lost);
	mu_run_test(test_debug_gdb_architecture);
	mu_run_test(test_debug_gdb_vcont);
	mu_run_test(test_debug_gdb_refused);
	mu_run_test(test_debug_gdb_exit);
	mu_run_test(test_debug_gdb_signals);
	mu_run_test(test_debug_lldb_signals);
	mu_run_test(test_gdb_signal_numbers);
	mu_run_test(test_debug_gdb_two);
	mu_run_test(test_debug_io);
	mu_run_test(test_debug_qnx);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
