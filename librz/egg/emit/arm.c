// SPDX-FileCopyrightText: 2010-2011 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include "../egg_private.h"

#define EMIT_NAME emit_arm
#define RZ_ARCH   "arm"
#define RZ_SZ     4
#define RZ_SP     "sp"
#define RZ_BP     "fp"
#define RZ_AX     "r7"
#define RZ_GP \
	{ "r0", "r1", "r2", "r3", "r4" }
#define RZ_NGP 5

#define NUM_ARG_REGS  4 ///< registers with arguments of a function in the AAPCS, the first ones of regs
#define SAVED_FP_SIZE 4
#define SAVED_LR_SIZE 4

static char *regs[] = RZ_GP;

/**
 * \brief Check if \p operand is the address of a variable, see emit_get_var()
 */
static bool is_memory(const char *operand) {
	return strchr(operand, ',');
}

static bool is_number(const char *operand) {
	return IS_DIGIT(*operand) || (*operand == '-' && IS_DIGIT(operand[1]));
}

/**
 * \brief Check if \p value is 8 bits rotated by an even number, like an immediate of the most instructions
 */
static bool is_immediate(ut32 value) {
	for (ut32 rotation = 0; rotation < 32; rotation += 2) {
		if ((rotation ? value << rotation | value >> (32 - rotation) : value) <= UT8_MAX) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Get the code which loads a variable, a number, a register or a symbol
 * \param sz 'b' to load only one byte of a variable, which is extended with zeros
 */
static char *load_operand(const char *reg, const char *operand, int sz) {
	if (*operand == '$') {
		operand++;
	}
	if (is_memory(operand)) {
		return rz_str_newf("  %s %s, [%s]\n", sz == 'b' ? "ldrb" : "ldr", reg, operand);
	}
	if (!is_number(operand)) {
		return rz_str_newf("  mov %s, %s\n", reg, operand);
	}
	const ut32 value = (ut32)strtoll(operand, NULL, 0);
	if (is_immediate(value)) {
		return rz_str_newf("  mov %s, %u\n", reg, value);
	}
	if (value <= UT16_MAX) {
		return rz_str_newf("  movw %s, %u\n", reg, value);
	}
	return rz_str_newf("  movw %s, %u\n  movt %s, %u\n", reg, value & UT16_MAX, reg, value >> 16);
}

static void emit_load_operand(RzEgg *egg, const char *reg, const char *operand, int sz) {
	char *code = load_operand(reg, operand, sz);
	rz_egg_printf(egg, "%s", rz_str_get(code));
	free(code);
}

/**
 * \brief Get the code which sets \p dst to the sum of \p base and \p offset, this changes RZ_AX for some offsets
 */
static char *add_code(const char *dst, const char *base, st32 offset) {
	const char *op = offset < 0 ? "sub" : "add";
	const ut32 distance = offset < 0 ? -(ut32)offset : (ut32)offset;
	char number[16];
	rz_strf(number, "%u", distance);
	if (!is_immediate(distance)) {
		char *load = load_operand(RZ_AX, number, 'l');
		return rz_str_appendf(load, "  %s %s, %s, " RZ_AX "\n", op, dst, base);
	}
	return rz_str_newf("  %s %s, %s, %s\n", op, dst, base, number);
}

static void emit_add(RzEgg *egg, const char *dst, const char *base, st32 offset) {
	char *code = add_code(dst, base, offset);
	rz_egg_printf(egg, "%s", rz_str_get(code));
	free(code);
}

static void emit_begin(RzEgg *egg) {
	/* TODO */
}

static char *emit_syscall(RzEgg *egg, int num) {
	int svc = 0;
	switch (egg->os) {
	case RZ_EGG_OS_DARWIN:
	case RZ_EGG_OS_OSX:
	case RZ_EGG_OS_IOS:
	case RZ_EGG_OS_MACOS:
		svc = 0x80;
		break;
	case RZ_EGG_OS_WATCHOS:
		svc = 0x8000;
		break;
	case RZ_EGG_OS_LINUX:
		svc = 0;
		break;
	}
	return rz_str_newf(": mov " RZ_AX ", `.arg`\n: svc 0x%x\n", svc);
}

static void emit_frame(RzEgg *egg, int sz) {
	rz_egg_printf(egg,
		"  push {fp,lr}\n"
		"  add " RZ_BP ", " RZ_SP ", 4\n");
	if (sz > 0) {
		emit_add(egg, RZ_SP, RZ_SP, -sz);
	}
}

static void emit_frame_end(RzEgg *egg, int sz, int ctx) {
	if (ctx > 0) {
		rz_egg_printf(egg,
			"  sub sp, fp, 4\n"
			"  pop {fp,pc}\n");
	}
}

static void emit_comment(RzEgg *egg, const char *fmt, ...) {
	va_list ap;
	char buf[1024];
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	rz_egg_printf(egg, "# %s\n", buf);
	va_end(ap);
}

static void emit_equ(RzEgg *egg, const char *key, const char *value) {
	rz_egg_printf(egg, ".equ %s, %s\n", key, value);
}

static void emit_syscall_args(RzEgg *egg, int nargs) {
	for (int i = 0; i < nargs; i++) {
		if (i >= RZ_NGP) {
			eprintf("Cannot find gpr %d\n", i);
			break;
		}
		rz_egg_printf(egg, "  ldr %s, [sp, %d]\n", regs[i], i * RZ_SZ);
	}
}

static void emit_set_string(RzEgg *egg, const char *dstvar, const char *str, int j) {
	int rest, off = 0;
	off = strlen(str) + 1;
	rest = (off % 4);
	if (rest) {
		rest = 4 - rest;
	}
	off += rest - 4;
	rz_egg_printf(egg, "  add pc, %d\n", (off));
	// XXX: does not handle \n and so on.. must use rz_util
	// use rz_str_escape to handle \n
	// do not forget mem leak
	rz_egg_printf(egg, ".string \"%s\"\n", str = rz_str_escape(str));
	free((char *)str);
	for (int i = 0; i < rest; i++) {
		rz_egg_printf(egg, ".byte 0\n"); // not .fill, whose size is in words
	}
	rz_egg_printf(egg, "  sub r0, pc, %d\n", off + 12);
	{
		char str[32], *p = rz_egg_lang_mkvar(egg, str, dstvar, 0);
		// rz_egg_printf (egg, "DSTVAR=%s --> %s\n", dstvar, p);
		rz_egg_printf(egg, "  str r0, [%s]\n", p);
		free(p);
	}
}

static void emit_jmp(RzEgg *egg, const char *str, int atr) {
	if (atr) {
		emit_load_operand(egg, RZ_AX, str, 'l');
		rz_egg_printf(egg, "  bx " RZ_AX "\n");
	} else {
		rz_egg_printf(egg, "  b %s\n", str);
	}
}

/**
 * \brief Call a function, whose arguments are on the stack for functions of the program, and in registers for others
 */
static void emit_call(RzEgg *egg, const char *str, int atr) {
	if (atr) {
		emit_load_operand(egg, RZ_AX, str, 'l');
	}
	emit_syscall_args(egg, RZ_MIN(egg->lang.nargs, NUM_ARG_REGS));
	rz_egg_printf(egg, "  %s %s\n", atr ? "blx" : "bl", atr ? RZ_AX : str);
}

static void emit_load_ptr(RzEgg *egg, const char *dst) {
	const char *offset = strchr(dst, ',');
	if (!offset) {
		emit_load_operand(egg, "r0", dst, 'l');
		return;
	}
	char *base = rz_str_ndup(dst, offset - dst);
	emit_add(egg, "r0", rz_str_get(base), atoi(offset + 1));
	free(base);
}

// The result is in r0, which the parser uses.
static void emit_load(RzEgg *egg, const char *dst, int sz) {
	emit_load_operand(egg, RZ_AX, dst, 'l');
	rz_egg_printf(egg, "  %s " RZ_AX ", [" RZ_AX "]\n  mov r0, " RZ_AX "\n", sz == 'b' ? "ldrb" : "ldr");
}

/**
 * \brief Load an operand with the prefix and the size which the parser found into r0, this changes RZ_AX
 */
static void emit_load_value(RzEgg *egg, const char *str) {
	switch (egg->lang.varxs) {
	case '*':
		emit_load(egg, str, egg->lang.varsize);
		break;
	case '&':
		emit_load_ptr(egg, str);
		break;
	default:
		emit_load_operand(egg, "r0", str, egg->lang.varsize);
		break;
	}
}

static void emit_arg(RzEgg *egg, int xs, int num, const char *str) {
	emit_load_value(egg, str);
	rz_egg_printf(egg, "  push {r0}\n");
}

static void emit_get_result(RzEgg *egg, const char *ocn) {
	if (is_memory(ocn)) {
		rz_egg_printf(egg, "  %s r0, [%s]\n", egg->lang.varsize == 'b' ? "strb" : "str", ocn);
	} else {
		rz_egg_printf(egg, "  mov %s, r0\n", ocn);
	}
}

static void emit_restore_stack(RzEgg *egg, int size) {
	emit_add(egg, RZ_SP, RZ_SP, size);
}

static void emit_get_while_end(RzEgg *egg, char *str, const char *ctxpush, const char *label) {
	const char *operand = rz_str_get(ctxpush);
	const char *offset = strchr(operand, ',');
	const int xs = egg->lang.varxs;
	char *load;
	if (xs == '&' && offset) {
		char *base = rz_str_ndup(operand, offset - operand);
		load = add_code(RZ_AX, rz_str_get(base), atoi(offset + 1));
		free(base);
	} else {
		load = load_operand(RZ_AX, operand, xs ? 'l' : egg->lang.varsize);
		if (xs == '*') {
			load = rz_str_appendf(load, "  %s " RZ_AX ", [" RZ_AX "]\n", egg->lang.varsize == 'b' ? "ldrb" : "ldr");
		}
	}
	snprintf(str, RZ_EGG_WHILE_END_SIZE, "%s  push {" RZ_AX "}\n  b %s\n", rz_str_get(load), label);
	free(load);
}

static void emit_while_end(RzEgg *egg, const char *labelback) {
	rz_egg_printf(egg,
		"  pop " RZ_AX "\n"
		"  cmp " RZ_AX ", 0\n"
		"  bne %s\n",
		labelback);
}

/**
 * \brief Get the operand of a variable (type 0) or of an argument on the stack (1 if the frame has no size, 2, 3 without a frame)
 *
 * They are relative to fp, because the arguments of calls change sp. fp is the address of the saved lr, which is
 * below the arguments. The variables start at the lowest address of the frame.
 *
 * A naked function without a size has no frame, so fp belongs to its caller, and lr is not on the stack. A naked
 * function with a size makes a frame of this size like emit_frame() on its own.
 */
static void emit_get_var(RzEgg *egg, int type, char *out, int idx) {
	const ut32 frame_size = (ut32)egg->lang.stackframe + (ut32)egg->lang.stackfixed;
	ut32 offset = (ut32)idx - RZ_SZ; // the parser adds the size
	switch (type) {
	case 0:
		if (frame_size == 0) {
			eprintf("WARNING: Using stack vars in a function without a frame\n");
		}
		offset -= SAVED_FP_SIZE + frame_size;
		break;
	case 3:
		// the parser adds the size of a return address
		snprintf(out, 32, "sp, %d", (int)(offset + (ut32)egg->lang.nargs * RZ_SZ));
		return;
	case 1:
		offset += SAVED_LR_SIZE;
		break;
	case 2:
		break; // the parser adds the sizes of fp and of lr
	default:
		return;
	}
	snprintf(out, 32, "fp, %d", (int)offset);
}

static void emit_trap(RzEgg *egg) {
	rz_egg_printf(egg, "  udf 16\n");
}

/**
 * \brief Emit the branch over a block, which is taken if the condition is false
 */
static void emit_branch(RzEgg *egg, char *b, char *g, char *e, char *n, int sz, const char *dst) {
	char str[64];
	char *arg = "0";
	const char *op = n ? "bne" : "beq";
	if (b) {
		op = e ? "bgt" : "bge";
		arg = b + 1;
	} else if (g) {
		op = e ? "blt" : "ble";
		arg = g + 1;
	} else if (e) {
		op = n ? "beq" : "bne";
		arg = e + 1;
	}
	if (*arg == '=') {
		arg++; /* for <=, >=, ... */
	}
	const bool must_load = rz_egg_lang_must_load(arg);
	// the left side is on the stack until a pop, and loading a value can change RZ_AX
	egg->lang.nargs = must_load ? 1 : 0;
	char *operand = rz_egg_lang_mkvar(egg, str, arg, 0);
	egg->lang.nargs = 0;
	if (must_load) {
		emit_load_value(egg, rz_str_get(operand));
	}
	rz_egg_printf(egg, "  pop " RZ_AX "\n"); /* TODO: add support for more than one arg get arg0 */
	if (!must_load) {
		emit_load_operand(egg, "r0", rz_str_get(operand), 'l');
	}
	rz_egg_printf(egg, "  cmp " RZ_AX ", r0\n  %s %s\n", op, dst);
	free(operand);
}

// Register operands of `sdiv`, the assembler does not know the instruction.
#define SDIV(rd, rn, rm) (0xe710f010 | (rd) << 16 | (rm) << 8 | (rn))

static void emit_mathop(RzEgg *egg, int ch, int vs, int type, const char *eq, const char *p) {
	if (!eq) {
		eq = RZ_AX;
	}
	if (!p) {
		p = RZ_AX;
	}
	if (type == '*') {
		rz_egg_printf(egg, "  ldr " RZ_AX ", [%s]\n", eq);
		eq = RZ_AX;
	}
	const char *op;
	switch (ch) {
	case '^': op = "eor"; break;
	case '&': op = "and"; break;
	case '|': op = "orr"; break;
	case '-': op = "sub"; break;
	case '+': op = "add"; break;
	case '*': op = "mul"; break;
	case '/': op = "sdiv"; break;
	default:
		if (is_memory(p)) {
			if (is_memory(eq) || is_number(eq)) {
				emit_load_operand(egg, RZ_AX, eq, 'l');
				eq = RZ_AX;
			}
			rz_egg_printf(egg, "  %s %s, [%s]\n", vs == 'b' ? "strb" : "str", eq, p);
		} else {
			emit_load_operand(egg, p, eq, vs);
		}
		return;
	}
	if (ch == '*' || ch == '/' || is_memory(eq) ||
		(is_number(eq) && !is_immediate((ut32)strtoll(eq, NULL, 0)))) {
		emit_load_operand(egg, RZ_AX, eq, vs);
		eq = RZ_AX;
	}
	if (ch == '/') {
		const ut32 reg = atoi(p + 1);
		rz_egg_printf(egg, "# sdiv %s, %s, " RZ_AX "\n  .int32 0x%x\n", p, p, SDIV(reg, reg, 7));
		return;
	}
	rz_egg_printf(egg, "  %s %s, %s\n", op, p, eq);
}

static const char *emit_regs(RzEgg *egg, int idx) {
	return regs[(size_t)idx % RZ_NGP];
}

RzEggEmit EMIT_NAME = {
	.retvar = "r0",
	.arch = RZ_ARCH,
	.size = RZ_SZ,
	.jmp = emit_jmp,
	.call = emit_call,
	.begin = emit_begin,
	.equ = emit_equ,
	.regs = emit_regs,
	// .sc = emit_sc,
	.trap = emit_trap,
	.frame = emit_frame,
	.frame_end = emit_frame_end,
	.comment = emit_comment,
	.push_arg = emit_arg,
	.restore_stack = emit_restore_stack,
	.get_result = emit_get_result,
	.syscall_args = emit_syscall_args,
	.set_string = emit_set_string,
	.get_var = emit_get_var,
	.while_end = emit_while_end,
	.get_while_end = emit_get_while_end,
	.branch = emit_branch,
	.load = emit_load,
	.load_ptr = emit_load_ptr,
	.mathop = emit_mathop,
	.syscall = emit_syscall,
};
