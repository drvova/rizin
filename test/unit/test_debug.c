// SPDX-FileCopyrightText: 2020 Khairulmizam Samsudin <xource@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_debug.h>
#include "minunit.h"
#if __linux__
#include <sys/user.h>

#ifndef offsetof
#define offsetof(type, field) ((size_t)&((type *)0)->field)
#endif

#endif //__linux__

bool test_rz_debug_use(void) {
	RzDebug *dbg;
	bool res;

	RzBreakpointContext bp_ctx = { 0 };
	dbg = rz_debug_new(&bp_ctx);
	mu_assert_notnull(dbg, "rz_debug_new () failed");

	res = rz_debug_use(dbg, "null");
	mu_assert_eq(res, true, "rz_debug_use () failed");
	mu_assert_true(dbg->bits == RZ_SYS_BITS_32 || dbg->bits == RZ_SYS_BITS_64, "bits are the size of a word");

	rz_debug_free(dbg);
	mu_end;
}

bool test_rz_debug_reg_offset(void) {
#if __linux__
#ifdef __x86_64__
#define FPREGS struct user_fpregs_struct
	FPREGS regs;
	mu_assert_eq(sizeof(regs.cwd), 2, "cwd size");
	mu_assert_eq(offsetof(FPREGS, cwd), 0, "cwd offset");

	mu_assert_eq(sizeof(regs.rip), 8, "rip size");
	mu_assert_eq(offsetof(FPREGS, rip), 8, "rip offset");

	mu_assert_eq(sizeof(regs.mxcsr), 4, "mxcsr size");
	mu_assert_eq(offsetof(FPREGS, mxcsr), 24, "mxcsr offset");

	mu_assert_eq(sizeof(regs.mxcr_mask), 4, "mxcr_mask size");
	mu_assert_eq(offsetof(FPREGS, mxcr_mask), 28, "mxcr_mask offset");

	mu_assert_eq(sizeof(regs.st_space[0]) * 2, 8, "st0 size");
	mu_assert_eq(offsetof(FPREGS, st_space[0]), 32, "st0 offset");

	mu_assert_eq(sizeof(regs.xmm_space[0]) * 4, 16, "xmm0 size");
	mu_assert_eq(offsetof(FPREGS, xmm_space[0]), 160, "xmm0 offset");

	mu_assert_eq(offsetof(FPREGS, padding[0]), 416, "x64");
#endif //__x86_64__
#endif //__linux__
	mu_end;
}

/**
 * \name Debug Mock Plugins
 * The below plugin can be used for unit tests to test RzDebug without having
 * to rely on any system-specific behavior.
 * @{
 */

/**
 * Side-channel to signal failure from inside the plugin
 * This is fine to be global since unit-tests are single-threaded.
 */
static bool dbg_mock_failed = false;

static void dbg_mock_fail() {
	// use an extra function to debug the tests easier
	dbg_mock_failed = true;
}

typedef struct {
	ut64 addr;
	ut64 size;
	int perm; ///< RZ_PERM_RWX
} DebugMockHWBP;

typedef struct {
	ut64 pc;
	ut8 a; ///< accumulator
	ut8 flags; ///< flags register, in the gpr arena like x86 rflags
	bool running;
	RzStrBuf output; ///< output of print instructions
	bool is_thumb; ///< only used in multibits variant below
	RzVector /* <DebugMockHWBP> */ hwbps;
} DebugMockCtx;

static bool dbg_mock_init(RzDebug *dbg, void **user) {
	DebugMockCtx *ctx = RZ_NEW0(DebugMockCtx);
	ctx->pc = 0x30;
	ctx->a = 0;
	ctx->running = false;
	rz_strbuf_init(&ctx->output);
	rz_vector_init(&ctx->hwbps, sizeof(DebugMockHWBP), NULL, NULL);
	*user = ctx;
	return true;
}

static void dbg_mock_fini(RzDebug *dbg, void *user) {
	DebugMockCtx *ctx = user;
	rz_strbuf_fini(&ctx->output);
	rz_vector_fini(&ctx->hwbps);
	free(ctx);
}

static int dbg_mock_attach(RzDebug *dbg, int pid) {
	return true;
}

static bool mock_isa_hwbp_at(DebugMockCtx *ctx, ut64 addr, int perm) {
	DebugMockHWBP *bp;
	rz_vector_foreach (&ctx->hwbps, bp) {
		if (bp->addr <= addr && bp->addr + bp->size > addr && (bp->perm & perm)) {
			return true;
		}
	}
	return false;
}

static RzDebugReasonType mock_isa_step(DebugMockCtx *ctx, RzIO *io) {
	// mock mini instruction set:
	static const char *op_nop = "\x00\x00\x00\x00"; ///< nop
	static const char *op_break = "STOP"; ///< software breakpoint
	static const char *op_print = "PRNT"; ///< print something to ctx->output
	static const char op_pfx_load = 'L'; ///< "L<3-nibble hex addr>" load memory at the given addr into a
	static const char op_pfx_store = 'S'; ///< "S<3-nibble hex addr>" store a into memory at given addr

	if (mock_isa_hwbp_at(ctx, ctx->pc, RZ_PERM_X)) {
		return RZ_DEBUG_REASON_BREAKPOINT;
	}

	ut8 opcode[4];
	rz_io_read_at_mapped(io, ctx->pc, opcode, sizeof(opcode));
	ctx->pc += sizeof(opcode);
	if (!memcmp(opcode, op_nop, sizeof(opcode))) {
		return RZ_DEBUG_REASON_NONE;
	}
	if (!memcmp(opcode, op_break, sizeof(opcode))) {
		return RZ_DEBUG_REASON_BREAKPOINT;
	}
	if (!memcmp(opcode, op_print, sizeof(opcode))) {
		rz_strbuf_appendf(&ctx->output, "PRNT with next pc = 0x%" PFMT64x "\n", ctx->pc);
		return RZ_DEBUG_REASON_NONE;
	}
	if (*opcode == op_pfx_load || *opcode == op_pfx_store) {
		char val[4];
		memcpy(val, opcode + 1, 3);
		val[3] = 0;
		ut64 addr = strtoul(val, NULL, 16);
		int perm;
		if (*opcode == op_pfx_load) {
			rz_io_read_at_mapped(io, addr, &ctx->a, 1);
			perm = RZ_PERM_R;
		} else {
			rz_io_write_at(io, addr, &ctx->a, 1);
			perm = RZ_PERM_W;
		}
		if (mock_isa_hwbp_at(ctx, addr, perm)) {
			return RZ_DEBUG_REASON_BREAKPOINT;
		}
		return RZ_DEBUG_REASON_NONE;
	}
	// invalid instruction
	dbg_mock_fail();
	return RZ_DEBUG_REASON_ILLEGAL;
}

static bool dbg_mock_step(RzDebug *dbg) {
	DebugMockCtx *ctx = dbg->plugin_data;
	mock_isa_step(ctx, dbg->iob.io);
	return true;
}

static int dbg_mock_cont(RzDebug *dbg, int pid, int tid, int sig) {
	DebugMockCtx *ctx = dbg->plugin_data;
	ctx->running = true;
	return RZ_DEBUG_REASON_NONE;
}

RzDebugReasonType dbg_mock_wait(RzDebug *dbg, int pid) {
	DebugMockCtx *ctx = dbg->plugin_data;
	if (!ctx->running) {
		return RZ_DEBUG_REASON_NONE;
	}
	RzIO *io = dbg->iob.io;
	RzDebugReasonType r = RZ_DEBUG_REASON_NONE;
	for (ut64 fuel = 0x100; fuel; fuel--) {
		r = mock_isa_step(ctx, io);
		if (r != RZ_DEBUG_REASON_NONE) {
			break;
		}
	}
	ctx->running = false;
	return r;
}

#define DBG_MOCK_REG_PROFILE_SIZE 10

int dbg_mock_reg_read(RzDebug *dbg, int type, ut8 *buf, int size) {
	if (type != RZ_REG_TYPE_GPR) {
		return 0;
	}
	DebugMockCtx *ctx = dbg->plugin_data;
	if (size < DBG_MOCK_REG_PROFILE_SIZE) {
		dbg_mock_fail();
		return 0;
	}
	rz_write_at_le64(buf, ctx->pc, 0);
	buf[8] = ctx->a;
	buf[9] = ctx->flags;
	return DBG_MOCK_REG_PROFILE_SIZE;
}

int dbg_mock_reg_write(RzDebug *dbg, int type, const ut8 *buf, int size) {
	if (type != RZ_REG_TYPE_GPR) {
		return 0;
	}
	DebugMockCtx *ctx = dbg->plugin_data;
	if (size < DBG_MOCK_REG_PROFILE_SIZE) {
		dbg_mock_fail();
		return 0;
	}
	ctx->pc = rz_read_at_le64(buf, 0);
	ctx->a = buf[8];
	ctx->flags = buf[9];
	return DBG_MOCK_REG_PROFILE_SIZE;
}

char *dbg_mock_reg_profile(RzDebug *dbg) {
	return strdup(
		"=PC	pc\n"
		"gpr	pc	.64	0	0\n"
		"gpr	a	.8	8	0\n"
		"flg	f	.8	9	0\n");
}

static int dbg_mock_breakpoint(RzBreakpoint *bp, RzBreakpointItem *b, bool set) {
	RzDebug *dbg = bp->user;
	DebugMockCtx *ctx = dbg->plugin_data;
	if (set) {
		DebugMockHWBP hwbp = {
			.addr = b->addr,
			.size = b->size,
			.perm = b->perm
		};
		rz_vector_push(&ctx->hwbps, &hwbp);
		return true;
	}
	for (size_t i = 0; i < rz_vector_len(&ctx->hwbps); i++) {
		DebugMockHWBP *hwbp = rz_vector_index_ptr(&ctx->hwbps, i);
		if (hwbp->addr == b->addr) {
			rz_vector_remove_at(&ctx->hwbps, i, NULL);
			return true;
		}
	}
	return false;
}

static RzDebugPlugin dbg_mock_plugin = {
	.name = "mock_dbg",
	.license = "LGPL3",
	.arch = "mock_arch",
	.init = dbg_mock_init,
	.fini = dbg_mock_fini,
	.attach = dbg_mock_attach,
	.step = dbg_mock_step,
	.cont = dbg_mock_cont,
	.wait = dbg_mock_wait,
	.breakpoint = dbg_mock_breakpoint,
	.reg_read = dbg_mock_reg_read,
	.reg_write = dbg_mock_reg_write,
	.reg_profile = dbg_mock_reg_profile
};

static bool bp_everything_is_mapped(ut64 addr, int perm, void *user) {
	return true;
}

static RzStrBuf *bp_mock_sw_opcode_at(ut64 addr, void *user) {
	return rz_strbuf_new("STOP");
}

static size_t bp_mock_sw_opcode_size_at(ut64 addr, void *user) {
	return 4;
}

static RzBreakpointContext bp_ctx = {
	.is_mapped = bp_everything_is_mapped,
	.get_sw_breakpoint_at = bp_mock_sw_opcode_at,
	.get_sw_breakpoint_size_at = bp_mock_sw_opcode_size_at,
};

/// @}

/**
 * \name "Thumb" Debug Mock Plugins
 * This is an extension to the above plugin, which supports dynamically switching
 * between two instruction sets, like arm thumb.
 * @{
 */

static RzDebugReasonType mock_isa_multibits_step(DebugMockCtx *ctx, RzIO *io) {
	if (ctx->is_thumb) {
		static const char *op_nop = "\x00\x00"; ///< nop
		static const char *op_break = "st"; ///< software breakpoint
		static const char *op_print = "pr"; ///< print something (just to have something other than 0s)
		static const char *op_switch = "sw"; ///< switch to 32bit isa

		ut8 opcode[2];
		rz_io_read_at_mapped(io, ctx->pc, opcode, sizeof(opcode));
		ctx->pc += sizeof(opcode);
		if (!memcmp(opcode, op_nop, sizeof(opcode))) {
			return RZ_DEBUG_REASON_NONE;
		}
		if (!memcmp(opcode, op_break, sizeof(opcode))) {
			return RZ_DEBUG_REASON_BREAKPOINT;
		}
		if (!memcmp(opcode, op_print, sizeof(opcode))) {
			rz_strbuf_appendf(&ctx->output, "pr with next pc = 0x%" PFMT64x "\n", ctx->pc);
			return RZ_DEBUG_REASON_NONE;
		}
		if (!memcmp(opcode, op_switch, sizeof(opcode))) {
			ctx->is_thumb = false;
			return RZ_DEBUG_REASON_NONE;
		}
	} else {
		static const char *op_nop = "\x00\x00\x00\x00"; ///< nop
		static const char *op_break = "STOP"; ///< software breakpoint
		static const char *op_print = "PRNT"; ///< print something (just to have something other than 0s)
		static const char *op_switch = "SWCH"; ///< switch to 16bit isa

		ut8 opcode[4];
		rz_io_read_at_mapped(io, ctx->pc, opcode, sizeof(opcode));
		ctx->pc += sizeof(opcode);
		if (!memcmp(opcode, op_nop, sizeof(opcode))) {
			return RZ_DEBUG_REASON_NONE;
		}
		if (!memcmp(opcode, op_break, sizeof(opcode))) {
			return RZ_DEBUG_REASON_BREAKPOINT;
		}
		if (!memcmp(opcode, op_print, sizeof(opcode))) {
			rz_strbuf_appendf(&ctx->output, "PRNT with next pc = 0x%" PFMT64x "\n", ctx->pc);
			return RZ_DEBUG_REASON_NONE;
		}
		if (!memcmp(opcode, op_switch, sizeof(opcode))) {
			ctx->is_thumb = true;
			return RZ_DEBUG_REASON_NONE;
		}
	}
	// invalid instruction
	dbg_mock_fail();
	return RZ_DEBUG_REASON_ILLEGAL;
}

RzDebugReasonType dbg_mock_multibits_wait(RzDebug *dbg, int pid) {
	DebugMockCtx *ctx = dbg->plugin_data;
	if (!ctx->running) {
		return RZ_DEBUG_REASON_NONE;
	}
	RzIO *io = dbg->iob.io;
	RzDebugReasonType r = RZ_DEBUG_REASON_NONE;
	for (ut64 fuel = 0x100; fuel; fuel--) {
		r = mock_isa_multibits_step(ctx, io);
		if (r != RZ_DEBUG_REASON_NONE) {
			break;
		}
	}
	ctx->running = false;
	return r;
}

bool dbg_mock_multibits_step(RzDebug *dbg) {
	mock_isa_multibits_step(dbg->plugin_data, dbg->iob.io);
	return true;
}

static RzDebugPlugin dbg_mock_multibits_plugin = {
	.name = "mock_multibits_dbg",
	.license = "LGPL3",
	.arch = "mock_multibits_arch",
	.init = dbg_mock_init,
	.fini = dbg_mock_fini,
	.attach = dbg_mock_attach,
	.cont = dbg_mock_cont,
	.wait = dbg_mock_multibits_wait,
	.step = dbg_mock_multibits_step,
	.reg_read = dbg_mock_reg_read,
	.reg_write = dbg_mock_reg_write,
	.reg_profile = dbg_mock_reg_profile
};

/// @}

#define SETUP_DEBUG(dbg_plugin, bp_ctx) \
	do { \
		dbg_mock_failed = false; \
		dbg = rz_debug_new(bp_ctx); \
		mu_assert_notnull(dbg, "create debug"); \
		bool succ = rz_debug_plugin_add(dbg, dbg_plugin); \
		mu_assert_true(succ, "add mock debug plugin"); \
		io = rz_io_new(); \
		rz_io_bind(io, &dbg->iob); \
		rz_io_bind(io, &dbg->bp->iob); \
		succ = rz_debug_use(dbg, (dbg_plugin)->name); \
		mu_assert_true(succ, "use mock debug plugin"); \
	} while (0)

/**
 * \brief Simple sw breakpoint test
 * Start at 0x30, set breakpoint at 0x50 and continue until it gets hit.
 */
static bool test_debug_sw_bp(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);

	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	rz_io_write_at(io, 0x50, (const ut8 *)"PRNT", 4);

	int r = rz_debug_attach(dbg, 42);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "attach");

	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	ut64 pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x30, "initial pc");

	RzBreakpointItem *b = rz_debug_bp_add(dbg, 0x50, 0, false, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp");
	mu_assert_false(b->hw, "bp is software");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");

	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x50, "pc recoiled after hitting sw breakpoint at 0x54");

	ut8 data[4];
	rz_io_read_at_mapped(io, 0x50, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)"PRNT", 4, "restored original bytes");

	DebugMockCtx *ctx = dbg->plugin_data;
	mu_assert_streq(rz_strbuf_get(&ctx->output), "", "no print hit");

	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * Set up some mixed thumb and non-thumb code, put breakpoints in both parts and check that
 * all of them are set up correctly (selecting the right byte patterns from the bp plugin) and hit.
 */
static RzStrBuf *bp_mock_sw_bp_multibits_opcode_at(ut64 addr, void *user) {
	// this corresponds to the instruction of the program written into io in test_debug_sw_bp_multibits()
	if (addr >= 0x58 && addr < 0x60) {
		return rz_strbuf_new("st");
	}
	return rz_strbuf_new("STOP");
}

static size_t bp_mock_sw_bp_multibits_size_at(ut64 addr, void *user) {
	// this corresponds to the instruction of the program written into io in test_debug_sw_bp_multibits()
	return addr >= 0x58 && addr < 0x60 ? 2 : 4;
}

static bool test_debug_sw_bp_multibits(void) {
	RzBreakpointContext bp_ctx = {
		.is_mapped = bp_everything_is_mapped,
		.get_sw_breakpoint_at = bp_mock_sw_bp_multibits_opcode_at,
		.get_sw_breakpoint_size_at = bp_mock_sw_bp_multibits_size_at,
	};

	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_multibits_plugin, &bp_ctx);

	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	// program is some non-thumb code with a chunk of thumb in between
	rz_io_write_at(io, 0x50, (const ut8 *)"PRNT", 4);
	rz_io_write_at(io, 0x54, (const ut8 *)"SWCH", 4);
	rz_io_write_at(io, 0x58, (const ut8 *)"pr", 2);
	rz_io_write_at(io, 0x5a, (const ut8 *)"pr", 2);
	rz_io_write_at(io, 0x5e, (const ut8 *)"sw", 2);
	rz_io_write_at(io, 0x60, (const ut8 *)"PRNT", 2);
	const char full_code[] =
		/* 0x4c */ "\x00\x00\x00\x00"
			   /* 0x50 */ "PRNT"
			   /* 0x54 */ "SWCH"
			   /* 0x58 */ "pr"
			   /* 0x5a */ "pr"
			   /* 0x5c */ "\x00\x00"
			   /* 0x5e */ "sw"
			   /* 0x60 */ "PRNT"
			   /* 0x64 */ "\x00\x00\x00\x00"
			   /* 0x68 */ "\x00\x00\x00\x00"
			   /* 0x6c */ "\x00\x00\x00\x00";
#define FULL_CODE_SIZE (0x70 - 0x4c)
	mu_assert_eq(sizeof(full_code) - 1, FULL_CODE_SIZE, "code size");
	rz_io_write_at(io, 0x4c, (const ut8 *)full_code, FULL_CODE_SIZE);

	int r = rz_debug_attach(dbg, 42);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "attach");

	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	ut64 pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x30, "initial pc");

	RzBreakpointItem *b = rz_debug_bp_add(dbg, 0x50, 0, false, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp in non-thumb");
	mu_assert_eq(b->size, 4, "non-thumb bp size");
	b = rz_debug_bp_add(dbg, 0x54, 0, false, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp at the end of non-thumb");
	mu_assert_eq(b->size, 4, "non-thumb bp size");
	b = rz_debug_bp_add(dbg, 0x58, 0, false, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp at the beginning of thumb");
	mu_assert_eq(b->size, 2, "thumb bp size");
	b = rz_debug_bp_add(dbg, 0x5a, 0, false, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp in the middle of thumb");
	mu_assert_eq(b->size, 2, "thumb bp size");
	b = rz_debug_bp_add(dbg, 0x5e, 0, false, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp at the end of thumb");
	mu_assert_eq(b->size, 2, "thumb bp size");
	b = rz_debug_bp_add(dbg, 0x68, 0, false, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp after thumb");
	mu_assert_eq(b->size, 4, "non-thumb bp size");

	DebugMockCtx *ctx = dbg->plugin_data;

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");
	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x50, "pc recoiled after hitting sw breakpoint at 0x54");
	mu_assert_streq(rz_strbuf_get(&ctx->output), "", "output");
	ut8 data[FULL_CODE_SIZE];
	rz_io_read_at_mapped(io, 0x4c, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)full_code, sizeof(data), "restored original bytes");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");
	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x54, "pc recoiled after hitting sw breakpoint at 0x54");
	mu_assert_streq(rz_strbuf_get(&ctx->output),
		"PRNT with next pc = 0x54\n",
		"output");
	rz_io_read_at_mapped(io, 0x4c, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)full_code, sizeof(data), "restored original bytes");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");
	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x58, "pc recoiled after hitting sw breakpoint at 0x54");
	mu_assert_streq(rz_strbuf_get(&ctx->output),
		"PRNT with next pc = 0x54\n",
		"output");
	rz_io_read_at_mapped(io, 0x4c, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)full_code, sizeof(data), "restored original bytes");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");
	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x5a, "pc recoiled after hitting sw breakpoint at 0x54");
	mu_assert_streq(rz_strbuf_get(&ctx->output),
		"PRNT with next pc = 0x54\n"
		"pr with next pc = 0x5a\n",
		"output");
	rz_io_read_at_mapped(io, 0x4c, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)full_code, sizeof(data), "restored original bytes");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");
	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x5e, "pc recoiled after hitting sw breakpoint at 0x54");
	mu_assert_streq(rz_strbuf_get(&ctx->output),
		"PRNT with next pc = 0x54\n"
		"pr with next pc = 0x5a\n"
		"pr with next pc = 0x5c\n",
		"output");
	rz_io_read_at_mapped(io, 0x4c, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)full_code, sizeof(data), "restored original bytes");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");
	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x68, "pc recoiled after hitting sw breakpoint at 0x54");
	mu_assert_streq(rz_strbuf_get(&ctx->output),
		"PRNT with next pc = 0x54\n"
		"pr with next pc = 0x5a\n"
		"pr with next pc = 0x5c\n"
		"PRNT with next pc = 0x64\n",
		"output");
	rz_io_read_at_mapped(io, 0x4c, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)full_code, sizeof(data), "restored original bytes");

#undef FULL_CODE_SIZE
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}
/// @}

/**
 * \brief Simple hw breakpoint test
 * Start at 0x30, set breakpoint at 0x50 and 0x80
 */
static bool test_debug_hw_bp(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);

	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	rz_io_write_at(io, 0x50, (const ut8 *)"PRNT", 4);

	int r = rz_debug_attach(dbg, 42);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "attach");

	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	ut64 pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x30, "initial pc");

	RzBreakpointItem *b = rz_debug_bp_add(dbg, 0x50, 0, true, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp");
	mu_assert_true(b->hw, "bp is hardware");

	b = rz_debug_bp_add(dbg, 0x60, 0, true, false, 0, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add bp");
	mu_assert_true(b->hw, "bp is hardware");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");

	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x50, "pc after hitting hw breakpoint at 0x54");

	ut8 data[4];
	rz_io_read_at_mapped(io, 0x50, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)"PRNT", 4, "original bytes");

	DebugMockCtx *ctx = dbg->plugin_data;
	mu_assert_streq(rz_strbuf_get(&ctx->output), "", "no print hit");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");

	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x60, "pc after hitting hw breakpoint at 0x54");
	mu_assert_streq(rz_strbuf_get(&ctx->output), "PRNT with next pc = 0x54\n", "print hit");

	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Simple hw watchpoint test
 * Start at 0x30, set a watchpoint and run until hit
 */
static bool test_debug_hw_watch(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);

	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	const char *code =
		"PRNT" // 0x50
		"L050" // 0x54
		"PRNT" // 0x58
		"S04f" // 0x5c
		"L04f" // 0x60
		"PRNT" // 0x64
		"STOP"; // 0x68
	rz_io_write_at(io, 0x50, (const ut8 *)code, strlen(code));
	int r = rz_debug_attach(dbg, 42);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "attach");

	RzBreakpointItem *b = rz_debug_bp_add(dbg, 0x4c, 4, true, true, RZ_PERM_R, NULL, 0);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_notnull(b, "add wp");
	mu_assert_true(b->hw, "bp is hardware");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");

	rz_debug_reg_sync(dbg, RZ_REG_TYPE_ANY, false);
	mu_assert_false(dbg_mock_failed, "global failure");
	ut64 pc = rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC);
	mu_assert_eq(pc, 0x64, "pc after hitting watchpoint");

	DebugMockCtx *ctx = dbg->plugin_data;
	mu_assert_streq(rz_strbuf_get(&ctx->output), "PRNT with next pc = 0x54\nPRNT with next pc = 0x5c\n",
		"side effects at watchpoint hit");
	mu_assert_eq(rz_reg_getv(dbg->reg, "a"), 'P', "acc side effects at watchpoint hit");

	r = rz_debug_continue(dbg);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "continue");
	mu_assert_streq(rz_strbuf_get(&ctx->output),
		"PRNT with next pc = 0x54\nPRNT with next pc = 0x5c\nPRNT with next pc = 0x68\n",
		"print hit");

	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Sync a register type whose registers live in another arena
 * Like rflags in the x86-64 profiles, the mock flags register lives in the
 * gpr arena, the only one the mock plugin transfers.
 */
static bool test_debug_reg_sync_flg(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);

	int r = rz_debug_attach(dbg, 42);
	mu_assert_false(dbg_mock_failed, "global failure");
	mu_assert_true(r, "attach");
	mu_assert_true(rz_list_empty(dbg->reg->regset[RZ_REG_TYPE_FLG].regs), "no register lives in the flg arena");

	DebugMockCtx *ctx = dbg->plugin_data;
	ctx->flags = 0x24;
	mu_assert_true(rz_debug_reg_sync(dbg, RZ_REG_TYPE_FLG, false), "read flags");
	mu_assert_eq(rz_reg_getv(dbg->reg, "f"), 0x24, "flags read through the gpr arena");

	mu_assert_true(rz_reg_setv(dbg->reg, "f", 0x42), "set flags");
	mu_assert_true(rz_debug_reg_sync(dbg, RZ_REG_TYPE_FLG, true), "write flags");
	mu_assert_eq(ctx->flags, 0x42, "flags written through the gpr arena");
	mu_assert_false(dbg_mock_failed, "global failure");

	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \name Tests with an x86 analysis
 * The analysis decodes the memory as x86, while the plugin still uses the mock
 * instruction set, or only moves the program counter.
 * @{
 */

static bool dbg_mock_step_one_byte(RzDebug *dbg) {
	DebugMockCtx *ctx = dbg->plugin_data;
	ctx->pc++;
	return true;
}

static bool dbg_mock_step_fail(RzDebug *dbg) {
	return false;
}

static RzAnalysis *mock_analysis_x86(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	if (!analysis) {
		return NULL;
	}
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);
	return analysis;
}

static int mock_steps_left;

static bool dbg_mock_step_limited(RzDebug *dbg) {
	return mock_steps_left-- > 0;
}

static void fill_stack(ut8 value) {
	volatile ut8 data[0x4000];
	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = value;
	}
}

/**
 * \brief Memory that can not be read must not be random
 */
static bool test_debug_unreadable(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.step = dbg_mock_step_limited;
	SETUP_DEBUG(&plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	io->ff = false;
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");

	mock_steps_left = 5;
	fill_stack(0xc3); // ret
	mu_assert_eq(rz_debug_continue_until_optype(dbg, RZ_ANALYSIS_OP_TYPE_RET, false), 4, "no ret");

	RzDebugMap *map = rz_debug_map_new("map", 0x100, 0x200, RZ_PERM_RW, 0);
	RzDebugSnap *snap = rz_debug_snap_map(dbg, map);
	mu_assert_notnull(snap, "snapshot");
	for (size_t i = 0; i < snap->size; i++) {
		mu_assert_eq(snap->data[i], 0, "data");
	}
	rz_debug_snap_free(snap);
	rz_debug_map_free(map);

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Step over more instructions than the lookahead buffer has
 */
static bool test_debug_step_over_many(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.step = dbg_mock_step_one_byte;
	SETUP_DEBUG(&plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");

	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	ut8 nops[0x1000];
	memset(nops, 0x90, sizeof(nops));
	nops[0x30 + 510] = 0xb8; // mov eax, 0x90909090
	rz_io_write_at(io, 0, nops, sizeof(nops));
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");

	mu_assert_eq(rz_debug_step_over(dbg, 1500), 1500, "steps");
	mu_assert_eq(rz_debug_reg_get_by_role(dbg, RZ_REG_NAME_PC), 0x30 + 1500, "pc");

	nops[0x700 + 510] = 0xb8;
	nops[0x700 + 600] = 0xc3; // ret
	rz_io_write_at(io, 0, nops, sizeof(nops));
	rz_debug_reg_set_by_role(dbg, RZ_REG_NAME_PC, 0x6ff);
	mu_assert_eq(rz_debug_continue_until_optype(dbg, RZ_ANALYSIS_OP_TYPE_RET, false), 600, "steps until ret");
	mu_assert_eq(rz_debug_reg_get_by_role(dbg, RZ_REG_NAME_PC), 0x700 + 600, "pc at ret");
	mu_assert_false(dbg_mock_failed, "global failure");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief A step that fails must not be counted, and must end a loop of steps
 */
static bool test_debug_step_over_fail(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.step = dbg_mock_step_fail;
	SETUP_DEBUG(&plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");

	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	ut8 nops[0x100];
	memset(nops, 0x90, sizeof(nops));
	rz_io_write_at(io, 0, nops, sizeof(nops));
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	mu_assert_eq(rz_debug_step(dbg, 3), 0, "no step");
	mu_assert_eq(rz_debug_step_over(dbg, 3), 0, "no step over");
	mu_assert_eq(rz_debug_continue_until_optype(dbg, RZ_ANALYSIS_OP_TYPE_RET, true), 0, "no steps");

	plugin.step = NULL;
	mu_assert_eq(rz_debug_step(dbg, 3), 0, "plugin can not step");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief A breakpoint at the instruction must not keep it from being stepped over
 */
static bool test_debug_step_over_bp(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	const ut8 lock_add[8] = { 0xf0, 0x83, 0x80 }; // lock add dword [rax], 0
	rz_io_write_at(io, 0x30, lock_add, sizeof(lock_add));
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x30, 0, false, false, 0, NULL, 0), "breakpoint");

	mu_assert_eq(rz_debug_step_over(dbg, 1), 1, "step over");
	mu_assert_eq(rz_debug_reg_get_by_role(dbg, RZ_REG_NAME_PC), 0x38, "pc");
	mu_assert_notnull(rz_bp_get_at(dbg->bp, 0x30), "breakpoint is kept");
	mu_assert_eq(rz_list_length(dbg->bp->bps), 1, "no other breakpoint is left");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Record steps with software breakpoints
 */
static bool test_debug_step_soft_session(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	ut8 jmp[2] = { 0xeb, 0x02 }; // jmp 4 bytes ahead
	rz_io_write_at(io, 0x30, jmp, sizeof(jmp));
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	dbg->session = rz_debug_session_new();
	mu_assert_true(rz_debug_add_checkpoint(dbg), "checkpoint");
	dbg->swstep = true;
	dbg->trace_continue = true;
	mu_assert_eq(rz_debug_step(dbg, 1), 1, "step");
	mu_assert_eq(rz_debug_reg_get_by_role(dbg, RZ_REG_NAME_PC), 0x34, "pc");
	mu_assert_eq(dbg->session->cnum, 1, "position");
	mu_assert_eq(dbg->session->maxcnum, 1, "end");
	mu_assert_eq(rz_list_length(dbg->bp->bps), 0, "no breakpoint is left");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Record a step with software breakpoints away from a breakpoint
 */
static bool test_debug_step_soft_session_bp(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	ut8 jmp[2] = { 0xeb, 0x02 }; // jmp 0x44
	rz_io_write_at(io, 0x40, jmp, sizeof(jmp));
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x40, 0, false, false, 0, NULL, 0), "breakpoint");
	rz_debug_continue(dbg);
	mu_assert_eq(rz_debug_reg_get_by_role(dbg, RZ_REG_NAME_PC), 0x40, "breakpoint is hit");

	dbg->session = rz_debug_session_new();
	mu_assert_true(rz_debug_add_checkpoint(dbg), "checkpoint");
	dbg->swstep = true;
	mu_assert_eq(rz_debug_step(dbg, 1), 1, "step");
	mu_assert_eq(rz_debug_reg_get_by_role(dbg, RZ_REG_NAME_PC), 0x44, "pc");
	mu_assert_null(dbg->cur_op, "the changes of the step are recorded");
	mu_assert_eq(dbg->session->cnum, 1, "one position for one step");
	mu_assert_eq(dbg->session->maxcnum, 1, "one position for one step");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

static int mock_failing_steps;

static bool dbg_mock_step_fail_once(RzDebug *dbg) {
	if (mock_failing_steps > 0) {
		mock_failing_steps--;
		return false;
	}
	return dbg_mock_step(dbg);
}

/**
 * \brief A failed step away from a breakpoint must not disable the other breakpoints
 */
static bool test_debug_recoil_fail(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.step = dbg_mock_step_fail_once;
	SETUP_DEBUG(&plugin, &bp_ctx);
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	rz_io_write_at(io, 0x60, (const ut8 *)"STOP", 4);
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x40, 0, false, false, 0, NULL, 0), "add bp");
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x50, 0, false, false, 0, NULL, 0), "add bp");
	DebugMockCtx *ctx = dbg->plugin_data;

	rz_debug_continue(dbg);
	mu_assert_eq(ctx->pc, 0x40, "first breakpoint");
	mock_failing_steps = 1;
	mu_assert_eq(rz_debug_step(dbg, 1), 0, "failed step");
	mu_assert_eq(ctx->pc, 0x40, "not moved");
	mock_failing_steps = 0;
	rz_debug_continue(dbg);
	mu_assert_eq(ctx->pc, 0x50, "second breakpoint");
	mu_assert_false(dbg_mock_failed, "global failure");

	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief A failed step must not leave breakpoints in the memory
 */
static bool test_debug_step_fail_memory(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.step = dbg_mock_step_fail;
	plugin.breakpoint = NULL; // software breakpoints are in the memory
	SETUP_DEBUG(&plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x40, 0, false, false, 0, NULL, 0), "add bp");

	const ut8 zeros[0x40] = { 0 };
	ut8 data[0x40];
	mu_assert_eq(rz_debug_step(dbg, 1), 0, "failed step");
	rz_io_read_at_mapped(io, 0x30, data, sizeof(data));
	mu_assert_memeq(data, zeros, sizeof(data), "memory after a step");

	dbg->session = rz_debug_session_new();
	mu_assert_true(rz_debug_add_checkpoint(dbg), "checkpoint");
	dbg->trace_continue = true;
	mu_assert_false(rz_debug_continue_until(dbg, 0x50), "address is not reached");
	rz_io_read_at_mapped(io, 0x30, data, sizeof(data));
	mu_assert_memeq(data, zeros, sizeof(data), "memory without the temporary breakpoint");
	mu_assert_eq(rz_list_length(dbg->bp->bps), 1, "only the breakpoint of the user is left");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

static int arm_mock_reg_read(RzDebug *dbg, int type, ut8 *buf, int size) {
	const ut32 regs[] = { 0x30, 0x100, 0x300 };
	if (type != RZ_REG_TYPE_GPR || size < sizeof(regs)) {
		return 0;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(regs); i++) {
		rz_write_le32(buf + i * 4, regs[i]);
	}
	return sizeof(regs);
}

static char *arm_mock_reg_profile(RzDebug *dbg) {
	return strdup(
		"=PC	pc\n"
		"=SP	sp\n"
		"=LR	lr\n"
		"gpr	pc	.32	0	0\n"
		"gpr	sp	.32	4	0\n"
		"gpr	lr	.32	8	0\n");
}

static ut64 arm_mock_next;

static int arm_mock_cont(RzDebug *dbg, int pid, int tid, int sig) {
	RzBreakpointItem *b = rz_list_first_val(dbg->bp->bps);
	arm_mock_next = b ? b->addr : UT64_MAX;
	return 0;
}

static RzDebugReasonType arm_mock_wait(RzDebug *dbg, int pid) {
	return RZ_DEBUG_REASON_STEP;
}

/**
 * \brief Return with a pop, where the link register has another address
 */
static bool test_debug_step_soft_arm(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = {
		.name = "mock_arm",
		.attach = dbg_mock_attach,
		.reg_read = arm_mock_reg_read,
		.reg_profile = arm_mock_reg_profile,
		.cont = arm_mock_cont,
		.wait = arm_mock_wait,
	};
	SETUP_DEBUG(&plugin, &bp_ctx);
	dbg->analysis = rz_analysis_new(NULL);
	mu_assert_notnull(dbg->analysis, "analysis");
	rz_analysis_use(dbg->analysis, "arm");
	rz_analysis_set_bits(dbg->analysis, 32);
	mu_assert_true(rz_debug_set_arch(dbg, "arm", 32), "arch");
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	dbg->swstep = true;

	const ut8 stack[] = { 0x11, 0x11, 0, 0, 0x00, 0x02, 0, 0 };
	rz_io_write_at(io, 0x100, stack, sizeof(stack));
	rz_io_write_at(io, 0x30, (const ut8 *)"\x10\x80\xbd\xe8", 4); // pop {r4, pc}
	mu_assert_eq(rz_debug_step(dbg, 1), 1, "step over the pop");
	mu_assert_eq(arm_mock_next, 0x200, "address on the stack");
	rz_io_write_at(io, 0x30, (const ut8 *)"\x1e\xff\x2f\xe1", 4); // bx lr
	mu_assert_eq(rz_debug_step(dbg, 1), 1, "step over the branch");
	mu_assert_eq(arm_mock_next, 0x300, "address in the link register");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

static ut64 core_mock_config(void *core, const char *key) {
	return 0;
}

/**
 * \brief The registers of the binary are used if the plugin can not read them,
 * and replace the register profile
 */
static bool test_debug_binary_registers(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.reg_read = NULL;
	plugin.breakpoint = NULL;
	SETUP_DEBUG(&plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	const ut8 ret = 0xc3;
	rz_io_write_at(io, 0x30, &ret, 1);
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	const char *profile =
		"=PC	pc\n"
		"=SP	sp\n"
		"=LR	lr\n"
		"=A0	a\n"
		"gpr	pc	.64	0	0\n"
		"gpr	sp	.64	8	0\n"
		"gpr	lr	.64	16	0\n"
		"gpr	a	.64	24	0\n";
	RzReg *reg = rz_analysis_get_reg(dbg->analysis);
	rz_reg_set_profile_string(reg, profile);

	char regstate[] = "300000000000000040000000000000005000000000000000beef000000000000";
	RzBinObject obj = { .regstate = regstate };
	RzBinFile file = { .o = &obj };
	RzCore *core = RZ_NEW0(RzCore);
	mu_assert_notnull(core, "core");
	core->bin = rz_bin_new();
	core->bin->cur = &file;
	core->analysis = dbg->analysis;
	core->num = rz_num_new(NULL, NULL, NULL);
	core->dbg = dbg;
	dbg->corebind.core = core;
	dbg->corebind.cfggeti = core_mock_config;

	const char *old_profile = "=PC	pc\n=LR	link\ngpr	link	.64	0	0\ngpr	pc	.64	8	0\n";
	rz_reg_set_profile_string(dbg->reg, old_profile);
	dbg->swstep = true;
	mu_assert_eq(rz_debug_step(dbg, 1), 1, "step in a different profile");
	dbg->swstep = false;
	mu_assert_streq(dbg->reg->reg_profile_str, profile, "profile after a step");
	rz_reg_set_profile_string(dbg->reg, old_profile);
	DebugMockCtx *ctx = dbg->plugin_data;
	ctx->pc = 0x30;
	mu_assert_eq(rz_debug_execute(dbg, (const ut8 *)"PRNT", 4, 1), 0xefbe, "result of the code");
	mu_assert_streq(rz_strbuf_get(&ctx->output), "PRNT with next pc = 0x34\n", "code is at the program counter");
	mu_assert_streq(dbg->reg->reg_profile_str, profile, "profile after the execution");

	dbg->corebind.core = NULL;
	core->bin->cur = NULL;
	rz_bin_free(core->bin);
	rz_num_free(core->num);
	free(core);
	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief A step with software breakpoints must not remove the one of the user
 */
static bool test_debug_step_soft_keeps_bp(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	dbg->swstep = true;

	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	// add byte [rax], al; add byte [rax], al: 4 bytes are one nop of the mock isa
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	rz_debug_reg_set_by_role(dbg, RZ_REG_NAME_PC, 0x32);
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x34, 0, false, false, 0, NULL, 0), "add bp");
	rz_debug_reg_set_by_role(dbg, RZ_REG_NAME_PC, 0x30);
	ut8 jmp[2] = { 0xeb, 0x02 }; // jmp 0x34
	rz_io_write_at(io, 0x30, jmp, sizeof(jmp));
	mu_assert_eq(rz_debug_step(dbg, 1), 1, "step");
	mu_assert_notnull(rz_bp_get_at(dbg->bp, 0x34), "breakpoint of the user");
	mu_assert_eq(rz_list_length(dbg->bp->bps), 1, "no other breakpoint");

	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}
/// @}

static RzList *dbg_mock_modules_get(RzDebug *dbg) {
	RzList *list = rz_debug_map_list_new();
	rz_list_append(list, rz_debug_map_new("no file", 0, 0x10, RZ_PERM_R, 0));
	RzDebugMap *map = rz_debug_map_new("lib", 0x50, 0x90, RZ_PERM_RX, 0);
	map->file = strdup("/usr/lib/libmock.so");
	rz_list_append(list, map);
	return list;
}

/**
 * \brief Set a breakpoint relative to a module
 */
static bool test_debug_bp_add_module(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.modules_get = dbg_mock_modules_get;
	plugin.map_get = dbg_mock_modules_get;
	SETUP_DEBUG(&plugin, &bp_ctx);

	RzBreakpointItem *b = rz_debug_bp_add(dbg, 0, 0, false, false, 0, "libmock", 0x10);
	mu_assert_notnull(b, "add bp");
	mu_assert_eq(b->addr, 0x60, "addr");
	mu_assert_streq(b->module_name, "/usr/lib/libmock.so", "module");
	mu_assert_streq(b->name, "/usr/lib/libmock.so+0x10", "name");
	mu_assert_eq(b->module_delta, 0x10, "delta");
	b = rz_debug_bp_add(dbg, 0, 0, false, false, 0, "libmock", 0x100);
	mu_assert_null(b, "outside of the module");
	b = rz_debug_bp_add(dbg, 0, 0, false, false, 0, "0x70", 0);
	mu_assert_notnull(b, "add bp");
	mu_assert_streq(b->name, "/usr/lib/libmock.so+0x20", "name");
	b = rz_debug_bp_add(dbg, 0x80, 0, false, false, 0, NULL, 0);
	mu_assert_notnull(b, "add bp");
	mu_assert_streq(b->name, "/usr/lib/libmock.so+0x30", "name");

	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Execute more code than what fits into a page
 */
static bool test_debug_execute(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.reg_profile = NULL;
	SETUP_DEBUG(&plugin, &bp_ctx);
	rz_reg_set_profile_string(dbg->reg,
		"=PC	pc\n"
		"=SP	sp\n"
		"=A0	a\n"
		"gpr	pc	.64	0	0\n"
		"gpr	a	.8	8	0\n"
		"flg	f	.8	9	0\n"
		"gpr	sp	.64	10	0\n");
	rz_io_open_at(io, "malloc://0x10000", RZ_PERM_RW, 0644, 0x0, NULL);
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	const int size = 0x2000;
	ut8 *code = calloc(size, 1);
	memcpy(code + 0x100, "PRNT", 4);
	memcpy(code + 0x104, "STOP", 4);
	rz_debug_execute(dbg, code, size, 1);
	DebugMockCtx *ctx = dbg->plugin_data;
	mu_assert_streq(rz_strbuf_get(&ctx->output), "PRNT with next pc = 0x134\n", "executed");
	mu_assert_eq(ctx->pc, 0x30, "pc restored");
	ut8 data[4];
	rz_io_read_at_mapped(io, 0x130, data, sizeof(data));
	mu_assert_memeq(data, (const ut8 *)"\x00\x00\x00\x00", 4, "memory restored");
	mu_assert_true(rz_list_empty(dbg->bp->bps), "breakpoint removed");

	mu_assert_notnull(rz_debug_bp_add(dbg, 0x138, 0, false, false, 0, NULL, 0), "add bp");
	rz_debug_execute(dbg, code, 0x108, 0);
	mu_assert_notnull(rz_bp_get_at(dbg->bp, 0x138), "breakpoint of the user");
	mu_assert_false(dbg_mock_failed, "global failure");

	free(code);
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Continue in the past of a session to the next of several breakpoints
 */
static bool test_debug_session_continue(void) {
	RzDebug *dbg;
	RzIO *io;
	SETUP_DEBUG(&dbg_mock_plugin, &bp_ctx);
	rz_io_open_at(io, "malloc://0x1000", RZ_PERM_RW, 0644, 0x0, NULL);
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	dbg->session = rz_debug_session_new();
	mu_assert_true(rz_debug_add_checkpoint(dbg), "checkpoint");
	RzRegItem *pc = rz_reg_get_by_role(dbg->reg, RZ_REG_NAME_PC);
	for (int i = 1; i <= 8; i++) {
		dbg->session->cnum++;
		dbg->session->maxcnum++;
		rz_debug_session_add_reg_change(dbg->session, pc->arena, pc->offset, 0x30 + 4 * i);
	}
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x3c, 0, false, false, 0, NULL, 0), "add bp");
	mu_assert_notnull(rz_debug_bp_add(dbg, 0x48, 0, false, false, 0, NULL, 0), "add bp");

	mu_assert_true(rz_debug_goto_cnum(dbg, 0), "go back");
	rz_debug_continue(dbg);
	mu_assert_eq(dbg->session->cnum, 3, "first breakpoint");
	mu_assert_eq(rz_reg_get_value_by_role(dbg->reg, RZ_REG_NAME_PC), 0x3c, "pc");
	rz_debug_continue(dbg);
	mu_assert_eq(dbg->session->cnum, 6, "second breakpoint");
	rz_debug_continue(dbg);
	mu_assert_eq(dbg->session->cnum, 8, "end");
	mu_assert_true(rz_debug_continue_back(dbg), "continue back");
	mu_assert_eq(dbg->session->cnum, 6, "second breakpoint again");
	mu_assert_true(rz_debug_continue_back(dbg), "continue back");
	mu_assert_eq(dbg->session->cnum, 3, "first breakpoint again");
	mu_assert_true(rz_debug_continue_back(dbg), "continue back");
	mu_assert_eq(dbg->session->cnum, 0, "start");
	mu_assert_false(dbg_mock_failed, "global failure");

	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

/**
 * \brief Continue without a plugin that can do it
 */
static bool test_debug_continue_until_unsupported(void) {
	RzDebug *dbg = rz_debug_new(&bp_ctx);
	mu_assert_notnull(dbg, "create debug");
	mu_assert_false(rz_debug_continue_until(dbg, 0x1234), "no plugin");
	mu_assert_true(rz_debug_use(dbg, "null"), "use null");
	dbg->pid = dbg->tid = 42;
	mu_assert_false(rz_debug_continue_until(dbg, 0x1234), "plugin without cont");
	mu_assert_false(rz_debug_continue_until_nonblock(dbg, 0x1234), "plugin without cont");
	mu_assert_true(rz_list_empty(dbg->bp->bps), "breakpoint removed");

	RzDebugPlugin plugin = { .name = "mock_no_profile", .cont = dbg_mock_cont };
	mu_assert_true(rz_debug_plugin_add(dbg, &plugin), "add plugin");
	mu_assert_true(rz_debug_use(dbg, plugin.name), "use plugin");
	dbg->session = rz_debug_session_new();
	dbg->session->maxcnum = 1;
	mu_assert_false(rz_debug_continue_until(dbg, 0x1234), "no PC register, in the past of a session");
	rz_debug_free(dbg);
	mu_end;
}

static RzDebugReasonType dbg_mock_wait_step(RzDebug *dbg, int pid) {
	return RZ_DEBUG_REASON_STEP;
}

/**
 * \brief Continue by recorded steps, which fail
 */
static bool test_debug_continue_session_step_fail(void) {
	RzDebug *dbg;
	RzIO *io;
	RzDebugPlugin plugin = dbg_mock_plugin;
	plugin.step = dbg_mock_step_limited;
	plugin.wait = dbg_mock_wait_step;
	SETUP_DEBUG(&plugin, &bp_ctx);
	dbg->analysis = mock_analysis_x86();
	mu_assert_notnull(dbg->analysis, "analysis");
	mu_assert_true(rz_debug_attach(dbg, 42), "attach");
	dbg->session = rz_debug_session_new();
	mu_assert_true(rz_debug_add_checkpoint(dbg), "checkpoint");
	dbg->trace_continue = true;
	mock_steps_left = 3;
	mu_assert_eq(rz_debug_continue(dbg), 0, "failed step");
	mu_assert_true(mock_steps_left < 0, "all steps are taken");
	mu_assert_false(rz_debug_continue_until(dbg, 0x1234), "address is not reached");
	rz_analysis_free(dbg->analysis);
	dbg->analysis = NULL;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

static int mock_baddr_requests;

static char *io_mock_system(RzIO *io, RzIODesc *fd, const char *command) {
	mock_baddr_requests += !strcmp(command, "baddr");
	return rz_str_dup("answer");
}

/**
 * \brief The base address of a gdb connection without a process
 */
static bool test_debug_get_baddr(void) {
	RzDebug *dbg = rz_debug_new(&bp_ctx);
	mu_assert_notnull(dbg, "create debug");
	RzIO *io = rz_io_new();
	mu_assert_eq(rz_debug_get_baddr(dbg, NULL), 0, "no io");
	rz_io_bind(io, &dbg->iob);
	mu_assert_eq(rz_debug_get_baddr(dbg, NULL), 0, "no file");
	RzIODesc *desc = rz_io_open_at(io, "malloc://0x10", RZ_PERM_RW, 0644, 0x0, NULL);
	mu_assert_notnull(desc, "file");
	RzIOPlugin *plugin = desc->plugin;
	RzIOPlugin gdb = *plugin;
	gdb.name = "gdb";
	gdb.isdbg = true;
	gdb.system = io_mock_system;
	desc->plugin = &gdb;
	mu_assert_eq(rz_debug_get_baddr(dbg, NULL), 0, "no process");
	mu_assert_eq(mock_baddr_requests, 1, "only the base address is requested");
	desc->plugin = plugin;
	rz_debug_free(dbg);
	rz_io_free(io);
	mu_end;
}

static int mock_set_reg_profile_ret;
static char mock_set_reg_profile_arg[32];

static int dbg_mock_set_reg_profile(RzDebug *dbg, const char *str) {
	rz_str_ncpy(mock_set_reg_profile_arg, str, sizeof(mock_set_reg_profile_arg));
	return mock_set_reg_profile_ret;
}

static bool test_debug_plugin(void) {
	RzBreakpointContext ctx = bp_ctx;
	RzDebug *dbg = rz_debug_new(&ctx);
	mu_assert_notnull(dbg, "create debug");
	mu_assert_null(dbg->cur, "no plugin");
	mu_assert_null(rz_debug_kill_list(dbg), "kill list without a plugin");
	mu_assert_true(rz_debug_reg_profile_sync(dbg), "sync the profile without a plugin");

	RzDebugPlugin plugin = {
		.name = "mock_minimal",
		.breakpoint = dbg_mock_breakpoint,
		.set_reg_profile = dbg_mock_set_reg_profile,
	};
	mu_assert_true(rz_debug_plugin_add(dbg, &plugin), "add");
	mu_assert_true(rz_debug_use(dbg, "mock_minimal"), "use");
	mu_assert_ptreq(dbg->cur, &plugin, "current");

	char *path = rz_file_temp("rz_debug_profile");
	mu_assert_true(rz_file_dump(path, (const ut8 *)"gpr", 3, false), "write profile");
	mock_set_reg_profile_ret = 1;
	mu_assert_true(rz_debug_plugin_set_reg_profile(dbg, path), "set profile");
	mu_assert_streq(mock_set_reg_profile_arg, "gpr", "profile");
	mock_set_reg_profile_ret = 0;
	mu_assert_false(rz_debug_plugin_set_reg_profile(dbg, path), "fail to set profile");
	rz_file_rm(path);
	mu_assert_false(rz_debug_plugin_set_reg_profile(dbg, path), "missing file");
	free(path);

	// without fini, and a breakpoint which needs the data of the plugin
	mu_assert_notnull(rz_bp_add_hw(dbg->bp, 0x50, 4, RZ_PERM_X), "add bp");
	mu_assert_true(rz_debug_plugin_del(dbg, &plugin), "delete");
	mu_assert_null(dbg->cur, "no plugin");
	mu_assert_null(dbg->bp->breakpoint, "no callback");
	mu_assert_true(rz_bp_restore(dbg->bp, true), "restore");
	mu_assert_false(rz_debug_plugin_del(dbg, &plugin), "delete again");
	mu_assert_false(rz_debug_use(dbg, "mock_minimal"), "use deleted");

	rz_debug_free(dbg);
	mu_end;
}

static bool test_debug_maps(void) {
	RzBreakpointContext ctx = { 0 };
	RzDebug *dbg = rz_debug_new(&ctx);
	mu_assert_null(rz_debug_map_new("invalid", 2, 1, 0, 0), "begin after end");
	RzDebugMap *a = rz_debug_map_new("a", 0x1000, 0x2000, RZ_PERM_R, 0);
	RzDebugMap *b = rz_debug_map_new(NULL, 0x2000, 0x3000, RZ_PERM_RW, 1);
	mu_assert_streq(b->name, "", "empty name");
	mu_assert_eq(b->size, 0x1000, "size");
	rz_list_append(dbg->maps, a);
	rz_list_append(dbg->maps, b);
	mu_assert_null(rz_debug_map_get(dbg, 0xfff), "before");
	mu_assert_ptreq(rz_debug_map_get(dbg, 0x1000), a, "start of the first map");
	mu_assert_ptreq(rz_debug_map_get(dbg, 0x1fff), a, "end of the first map");
	mu_assert_ptreq(rz_debug_map_get(dbg, 0x2000), b, "start of the second map");
	mu_assert_null(rz_debug_map_get(dbg, 0x3000), "after");

	b->file = strdup("file");
	b->offset = 3;
	b->shared = true;
	RzDebugMap *clone = rz_debug_map_clone(b);
	mu_assert_streq(clone->file, "file", "file");
	mu_assert_eq(clone->offset, 3, "offset");
	mu_assert_true(clone->shared, "shared");
	mu_assert_eq(clone->user, 1, "user");
	rz_debug_map_free(clone);

	RzDebugSnap snap = { .addr = 0x1000, .addr_end = 0x2000 };
	mu_assert_false(rz_debug_snap_contains(&snap, 0xfff), "before");
	mu_assert_true(rz_debug_snap_contains(&snap, 0x1000), "start");
	mu_assert_true(rz_debug_snap_contains(&snap, 0x1fff), "end");
	mu_assert_false(rz_debug_snap_contains(&snap, 0x2000), "after");
	rz_debug_free(dbg);
	mu_end;
}

static bool test_debug_info(void) {
	RzDebugInfo *info = RZ_NEW0(RzDebugInfo);
	info->usr = strdup("usr");
	info->exe = strdup("exe");
	info->cmdline = strdup("cmdline");
	info->libname = strdup("libname");
	info->cwd = strdup("cwd");
	info->kernel_stack = strdup("kernel_stack"); // checked by the leak sanitizer
	rz_debug_info_free(info);
	rz_debug_info_free(NULL);
	mu_end;
}

int all_tests() {
	RzCons *cons = rz_cons_new(); // there is some windows-specific code in debug that accesses the cons singleton
	mu_run_test(test_rz_debug_use);
	mu_run_test(test_rz_debug_reg_offset);
	mu_run_test(test_debug_sw_bp);
	mu_run_test(test_debug_sw_bp_multibits);
	mu_run_test(test_debug_hw_bp);
	mu_run_test(test_debug_hw_watch);
	mu_run_test(test_debug_reg_sync_flg);
	mu_run_test(test_debug_unreadable);
	mu_run_test(test_debug_step_over_many);
	mu_run_test(test_debug_step_over_fail);
	mu_run_test(test_debug_step_over_bp);
	mu_run_test(test_debug_step_soft_session);
	mu_run_test(test_debug_step_soft_session_bp);
	mu_run_test(test_debug_recoil_fail);
	mu_run_test(test_debug_step_fail_memory);
	mu_run_test(test_debug_binary_registers);
	mu_run_test(test_debug_step_soft_arm);
	mu_run_test(test_debug_step_soft_keeps_bp);
	mu_run_test(test_debug_bp_add_module);
	mu_run_test(test_debug_execute);
	mu_run_test(test_debug_session_continue);
	mu_run_test(test_debug_continue_until_unsupported);
	mu_run_test(test_debug_continue_session_step_fail);
	mu_run_test(test_debug_get_baddr);
	mu_run_test(test_debug_plugin);
	mu_run_test(test_debug_maps);
	mu_run_test(test_debug_info);
	rz_cons_free(cons);
	return tests_passed != tests_run;
}

mu_main(all_tests)
