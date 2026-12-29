// SPDX-FileCopyrightText: 2010-2013 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

/* pancake // nopcode.org 2010-2013 -- emit module for rcc */

#include <rz_egg.h>
#include <rz_types.h>
#include "../egg_private.h"

/* hardcoded */
#define attsyntax 0

#ifdef ARCH_X86_64
#define EMIT_NAME     emit_x64
#define RZ_ARCH       "x64"
#define RZ_SZ         8
#define RZ_SP         "rsp"
#define RZ_BP         "rbp"
#define RZ_AX         "rax"
#define RZ_DX         "rdx"
#define RZ_WORD       "qword"
#define SYSCALL_ATT   "syscall"
#define SYSCALL_INTEL "syscall"
#define RZ_REG_AR_OFF 1
static char *regs[] = { "rax", "rdi", "rsi", "rdx", "r10", "r8", "r9" };
#else
#define EMIT_NAME     emit_x86
#define RZ_ARCH       "x86"
#define RZ_SZ         4
#define RZ_SP         "esp"
#define RZ_BP         "ebp"
#define RZ_AX         "eax"
#define RZ_DX         "edx"
#define RZ_WORD       "dword"
#define SYSCALL_ATT   "int $0x80"
#define SYSCALL_INTEL "int 0x80"
#define RZ_REG_AR_OFF 0
static char *regs[] = { "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp" };
#endif

#define RZ_NGP (sizeof(regs) / sizeof(char *))

static void emit_begin(RzEgg *egg) {
	// TODO: add 'andb rsp, 0xf0'
	if (attsyntax) {
		rz_egg_printf(egg, "mov %%" RZ_SP ", %%" RZ_BP "\n");
	} else {
		rz_egg_printf(egg, "mov " RZ_BP ", " RZ_SP "\n");
	}
}

static char *emit_syscall(RzEgg *egg, int nargs) {
	char p[512];
	if (attsyntax) {
		return rz_str_dup(": mov $`.arg`, %" RZ_AX "\n: " SYSCALL_ATT "\n");
	}
	switch (egg->os) {
	case RZ_EGG_OS_LINUX:
		strcpy(p, "\n : mov " RZ_AX ", `.arg`\n : " SYSCALL_INTEL "\n");
		break;
	case RZ_EGG_OS_OSX:
	case RZ_EGG_OS_MACOS:
	case RZ_EGG_OS_DARWIN:
#if ARCH_X86_64
		snprintf(p, sizeof(p), "\n"
				       "  : mov rax, `.arg`\n"
				       "  : syscall\n");
#else
		snprintf(p, sizeof(p), "\n"
				       "  : mov eax, `.arg`\n"
				       "  : push eax\n"
				       "  : int 0x80\n"
				       "  : add esp, %d\n",
			4); //(nargs+2)*(egg->bits/8));
#endif
		break;
	default:
		return NULL;
	}
	return rz_str_dup(p);
}

static void emit_frame(RzEgg *egg, int sz) {
	if (sz < 1) {
		return;
	}
	if (attsyntax) {
		rz_egg_printf(egg,
			"  push %%" RZ_BP "\n"
			"  mov %%" RZ_SP ", %%" RZ_BP "\n"
			"  sub $%d, %%" RZ_SP "\n",
			sz);
	} else {
		rz_egg_printf(egg,
			"  push " RZ_BP "\n"
			"  mov " RZ_BP ", " RZ_SP "\n"
			"  sub " RZ_SP ", %d\n",
			sz);
	}
}

static void emit_frame_end(RzEgg *egg, int sz, int ctx) {
	if (sz > 0) {
		if (attsyntax) {
			rz_egg_printf(egg, "  add $%d, %%" RZ_SP "\n", sz);
			rz_egg_printf(egg, "  pop %%" RZ_BP "\n");
		} else {
			rz_egg_printf(egg, "  add " RZ_SP ", %d\n", sz);
			rz_egg_printf(egg, "  pop " RZ_BP "\n");
		}
	}
	if (ctx > 0) {
		rz_egg_printf(egg, "  ret\n");
	}
}

static void emit_comment(RzEgg *egg, const char *fmt, ...) {
	va_list ap;
	char buf[1024];
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	if (attsyntax) {
		rz_egg_printf(egg, "  /* %s */\n", buf);
	} else {
		rz_egg_printf(egg, "# %s\n", buf);
	}
	va_end(ap);
}

static void emit_equ(RzEgg *egg, const char *key, const char *value) {
	rz_egg_printf(egg, ".equ %s,%s\n", key, value);
}

static const char *getreg(int i) {
	if (i < 0 || i >= RZ_NGP) {
		return NULL;
	}
	return regs[i];
}

static void emit_syscall_args(RzEgg *egg, int nargs) {
	int j, k;
	for (j = 0; j < nargs; j++) {
		k = j * RZ_SZ;
		const char *reg = getreg(j + 1);
		if (!reg) {
			eprintf("Cannot find gpr %d\n", j + 1);
			break;
		}
		if (attsyntax) {
			rz_egg_printf(egg, "  mov %d(%%" RZ_SP "), %%%s\n", k, reg);
		} else {
			if (k > 0) {
				rz_egg_printf(egg, "  mov %s, [" RZ_SP "+%d]\n", reg, k);
			} else if (k < 0) {
				rz_egg_printf(egg, "  mov %s, [" RZ_SP "%d]\n", reg, k);
			} else {
				rz_egg_printf(egg, "  mov %s, [" RZ_SP "]\n", reg);
			}
		}
	}
}

static void emit_string(RzEgg *egg, const char *dstvar, const char *str, int j) {
	char *p, str2[64];
	int i, oj = j;

	if (rz_str_startswith(dstvar, ".fix")) {
		// the pointer, the string and a zero of 4 bytes, which the next string can overwrite
		const int end = atoi(dstvar + 4) + RZ_SZ + oj;
		const int frame_size = egg->lang.stackframe + egg->lang.stackfixed;
		if (frame_size > 0 && end + 4 > frame_size) {
			RZ_LOG_ERROR("egg: no room for the string \"%s\" in the stack frame, which needs %d bytes\n", str, end + 4);
			egg->lang.failed = 1;
			return;
		}
		egg->lang.strings_end = RZ_MAX(egg->lang.strings_end, end);
	}

	int len = strlen(str);
	char *s = calloc(1, len + 8);
	if (!s) {
		return;
	}
	memcpy(s, str, len);
	memset(s + len, 0, 4);

	/* XXX: Hack: Adjust offset in RZ_BP correctly for 64b addresses */
#define BPOFF  (RZ_SZ - 4)
#define M32(x) (unsigned int)((x) & 0xffffffff)
	/* XXX: Assumes sizeof(ut32) == 4 */
	for (i = 4; i <= oj; i += 4) {
		/* x86 is always little-endian: read the chunk as LE so the emitted
		 * immediate (and thus the assembled bytes) does not depend on the
		 * host endianness. */
		ut32 n = rz_read_le32(s + i - 4);
		p = rz_egg_lang_mkvar(egg, str2, dstvar, i + BPOFF);
		if (attsyntax) {
			rz_egg_printf(egg, "  movl $0x%x, %s\n", M32(n), p);
		} else {
			rz_egg_printf(egg, "  mov dword %s, 0x%x\n", p, M32(n));
		}
		free(p);
		j -= 4;
	}
#undef M32

	/* zero */
	p = rz_egg_lang_mkvar(egg, str2, dstvar, i + BPOFF);
	if (attsyntax) {
		rz_egg_printf(egg, "  movl $0, %s\n", p);
	} else {
		rz_egg_printf(egg, "  mov dword %s, 0\n", p);
	}
	free(p);

	/* store pointer */
	p = rz_egg_lang_mkvar(egg, str2, dstvar, j + 4 + BPOFF);
	if (attsyntax) {
		rz_egg_printf(egg, "  lea %s, %%" RZ_AX "\n", p);
	} else {
		rz_egg_printf(egg, "  lea " RZ_AX ", %s\n", p);
	}
	free(p);

	p = rz_egg_lang_mkvar(egg, str2, dstvar, 0);
	if (attsyntax) {
		rz_egg_printf(egg, "  mov %%" RZ_AX ", %s\n", p);
	} else {
		rz_egg_printf(egg, "  mov %s, " RZ_AX "\n", p);
	}
	free(p);

#undef BPOFF
	free(s);
}

static void emit_call(RzEgg *egg, const char *str, int atr) {
	if (atr) {
		if (attsyntax) {
			rz_egg_printf(egg, "  call *%s\n", str);
		} else {
			// a variable has its brackets already
			rz_egg_printf(egg, "  call %s\n", str);
		}
	} else {
		rz_egg_printf(egg, "  call %s\n", str);
	}
}

static void emit_jmp(RzEgg *egg, const char *str, int atr) {
	if (str) {
		if (atr) {
			if (attsyntax) {
				rz_egg_printf(egg, "  jmp *%s\n", str);
			} else {
				rz_egg_printf(egg, "  jmp [%s]\n", str);
			}
		} else {
			rz_egg_printf(egg, "  jmp %s\n", str);
		}
	} else {
		eprintf("Jump without destination\n");
	}
}

static bool is_memory(const char *operand) {
	return strchr(operand, attsyntax ? '(' : '[');
}

/**
 * \brief Get the code which loads an operand of the parser into RZ_AX
 * \param xs '*' for the value at the address in \p operand, '&' for its address or 0 for its value
 * \param sz 'b' to load only one byte, which is extended with zeros
 */
static char *load_code(int xs, const char *operand, int sz) {
	const char *byte_load = attsyntax ? "  movzb %s, %%" RZ_AX "\n" : "  movzx " RZ_AX ", byte %s\n";
	const char *load = attsyntax ? "  mov %s, %%" RZ_AX "\n" : "  mov " RZ_AX ", %s\n";
	switch (xs) {
	case '*': {
		char *address = rz_str_newf(load, operand);
		return rz_str_appendf(address, sz == 'b' ? byte_load : load, attsyntax ? "(%" RZ_AX ")" : "[" RZ_AX "]");
	}
	case '&':
		// a register has no address
		if (is_memory(operand)) {
			load = attsyntax ? "  lea %s, %%" RZ_AX "\n" : "  lea " RZ_AX ", %s\n";
		}
		return rz_str_newf(load, operand);
	default:
		return rz_str_newf(sz == 'b' && is_memory(operand) ? byte_load : load, operand);
	}
}

static void emit_load_code(RzEgg *egg, int xs, const char *operand, int sz) {
	char *code = load_code(xs, operand, sz);
	rz_egg_printf(egg, "%s", rz_str_get(code));
	free(code);
}

static void emit_load_ptr(RzEgg *egg, const char *dst) {
	emit_load_code(egg, '&', dst, 'l');
}

static void emit_load(RzEgg *egg, const char *dst, int sz) {
	emit_load_code(egg, '*', dst, sz);
}

/**
 * \brief Store RZ_AX in a variable or a register
 */
static void emit_store(RzEgg *egg, const char *dst, int sz) {
	if (sz == 'b' && is_memory(dst)) {
		rz_egg_printf(egg, attsyntax ? "  movb %%al, %s\n" : "  mov byte %s, al\n", dst);
	} else {
		rz_egg_printf(egg, attsyntax ? "  mov %%" RZ_AX ", %s\n" : "  mov %s, " RZ_AX "\n", dst);
	}
}

static void emit_arg(RzEgg *egg, int xs, int num, const char *str) {
	if (!attsyntax && (*str == '$')) {
		str = str + 1;
	}
	if (!xs && RZ_SZ == 4 && !(egg->lang.varsize == 'b' && is_memory(str))) {
		rz_egg_printf(egg, "  push %s\n", str);
		return;
	}
	// there is no push with an immediate operand of 64 bits
	emit_load_code(egg, xs, str, egg->lang.varsize);
	rz_egg_printf(egg, attsyntax ? "  push %%" RZ_AX "\n" : "  push " RZ_AX "\n");
}

static void emit_get_result(RzEgg *egg, const char *ocn) {
	emit_store(egg, ocn, egg->lang.varsize);
}

static void emit_restore_stack(RzEgg *egg, int size) {
	if (attsyntax) {
		rz_egg_printf(egg, "  add $%d, %%" RZ_SP " /* args */\n", size);
	} else {
		rz_egg_printf(egg, "  add " RZ_SP ", %d\n", size);
	}
}

static void emit_get_while_end(RzEgg *egg, char *str, const char *ctxpush, const char *label) {
	const int xs = egg->lang.varxs, sz = egg->lang.varsize;
	if (!xs && !(sz == 'b' && ctxpush && is_memory(ctxpush))) {
		snprintf(str, RZ_EGG_WHILE_END_SIZE, "  push %s\n  jmp %s\n", ctxpush, label);
		return;
	}
	char *load = load_code(xs, rz_str_get(ctxpush), sz);
	snprintf(str, RZ_EGG_WHILE_END_SIZE, "%s  push %s" RZ_AX "\n  jmp %s\n", rz_str_get(load), attsyntax ? "%" : "", label);
	free(load);
}

static void emit_while_end(RzEgg *egg, const char *labelback) {
	rz_egg_printf(egg, "  pop " RZ_AX "\n");
	rz_egg_printf(egg, "  test " RZ_AX ", " RZ_AX "\n"); // XXX MUST SUPPORT != 0 COMPARE HERE
	rz_egg_printf(egg, "  jnz %s\n", labelback);
}

/**
 * \brief Get the operand of a variable (type 0) or of an argument on the stack (1 and 3 without a frame, 2)
 *
 * The variables start at the lowest address of the frame, which is below RZ_BP. Functions without a frame have
 * no variables. Their arguments are relative to RZ_SP, which the arguments of a call change until it is done.
 */
static void emit_get_var(RzEgg *egg, int type, char *out, int idx) {
	const ut32 frame_size = (ut32)egg->lang.stackframe + (ut32)egg->lang.stackfixed;
	const char *base = RZ_BP;
	ut32 offset = (ut32)idx;
	switch (type) {
	case 0:
		if (frame_size == 0) {
			eprintf("WARNING: Using stack vars in a function without a frame\n");
		}
		offset -= RZ_SZ + frame_size; // the parser adds the size
		break;
	case 1:
	case 3:
		base = RZ_SP;
		offset += (ut32)egg->lang.nargs * RZ_SZ;
		break;
	case 2:
		break;
	default:
		return;
	}
	const int delta = (int)offset;
	if (delta) {
		snprintf(out, 32, "[%s%+d]", base, delta);
	} else {
		snprintf(out, 32, "[%s]", base);
	}
}

static void emit_trap(RzEgg *egg) {
	rz_egg_printf(egg, "  int3\n");
}

static void emit_branch(RzEgg *egg, char *b, char *g, char *e, char *n, int sz, const char *dst) {
	char *p, str[64];
	char *arg = NULL;
	char *op = "jz";
	int signed_value = 1; // XXX: add support for signed/unsigned variables
	// the jump over the block, thus with the opposite condition
	if (b) {
		*b = '\0';
		if (signed_value) {
			op = e ? "jg" : "jge";
		} else {
			op = e ? "ja" : "jae";
		}
		arg = b + 1;
	} else if (g) {
		*g = '\0';
		if (signed_value) {
			op = e ? "jl" : "jle";
		} else {
			op = e ? "jb" : "jbe";
		}
		arg = g + 1;
	}
	if (!arg) {
		if (e) {
			arg = e + 1;
			op = n ? "je" : "jne";
		} else {
			arg = attsyntax ? "$0" : "0";
			if (n) {
				op = "jnz";
			} else {
				op = "jz";
			}
		}
	}

	if (*arg == '=') {
		arg++; /* for <=, >=, ... */
	}
	if (rz_egg_lang_must_load(arg)) {
		egg->lang.nargs = 1; // the left side is still on the stack
		p = rz_egg_lang_mkvar(egg, str, arg, 0);
		egg->lang.nargs = 0;
		emit_load_code(egg, egg->lang.varxs, rz_str_get(p), egg->lang.varsize);
		free(p);
		if (attsyntax) {
			rz_egg_printf(egg, "  cmp %%" RZ_AX ", (%%" RZ_SP ")\n  pop %%" RZ_AX "\n  %s %s\n", op, dst);
		} else {
			rz_egg_printf(egg, "  cmp [" RZ_SP "], " RZ_AX "\n  pop " RZ_AX "\n  %s %s\n", op, dst);
		}
		return;
	}
	p = rz_egg_lang_mkvar(egg, str, arg, 0);
	if (attsyntax) {
		rz_egg_printf(egg, "  pop %%" RZ_AX "\n"); /* TODO: add support for more than one arg get arg0 */
		rz_egg_printf(egg, "  cmp%c %s, %%" RZ_AX "\n", sz, p);
	} else {
		rz_egg_printf(egg, "  pop " RZ_AX "\n"); /* TODO: add support for more than one arg get arg0 */
		rz_egg_printf(egg, "  cmp " RZ_AX ", %s\n", p);
	}
	// if (context>0)
	free(p);
	rz_egg_printf(egg, "  %s %s\n", op, dst);
}

static void emit_mathop(RzEgg *egg, int ch, int vs, int type, const char *eq, const char *p) {
	char *op;
	if (vs == 'b' && eq && is_memory(eq)) {
		emit_load_code(egg, 0, eq, vs);
		eq = attsyntax ? "%" RZ_AX : RZ_AX;
		type = ' ';
	}
	if (vs == 'b' && p && is_memory(p) && ch == '=') {
		if (eq && strcmp(eq, attsyntax ? "%" RZ_AX : RZ_AX)) {
			emit_load_code(egg, 0, eq, 'l');
		}
		emit_store(egg, p, vs);
		return;
	}
	if (!attsyntax && (ch == '*' || ch == '/') && eq && p) {
		// signed like the comparisons
		rz_egg_printf(egg, "  mov " RZ_AX ", %s\n", eq);
		if (ch == '*') {
			rz_egg_printf(egg, "  imul %s, " RZ_AX "\n", p);
			return;
		}
		// the dividend is in dx:ax, and dx can be in use
		rz_egg_printf(egg,
			"  push " RZ_AX "\n"
			"  push " RZ_DX "\n"
			"  mov " RZ_AX ", %s\n"
			"  mov " RZ_DX ", " RZ_AX "\n"
			"  sar " RZ_DX ", %d\n"
			"  idiv " RZ_WORD " [" RZ_SP "+%d]\n"
			"  mov %s, " RZ_AX "\n"
			"  pop " RZ_DX "\n"
			"  add " RZ_SP ", %d\n",
			p, RZ_SZ * 8 - 1, RZ_SZ, p, RZ_SZ);
		return;
	}
	switch (ch) {
	case '^': op = "xor"; break;
	case '&': op = "and"; break;
	case '|': op = "or"; break;
	case '-': op = "sub"; break;
	case '+': op = "add"; break;
	case '*': op = "mul"; break;
	case '/': op = "div"; break;
	default: op = "mov"; break;
	}
	if (attsyntax) {
		if (!eq) {
			eq = "%" RZ_AX;
		}
		if (!p) {
			p = "%" RZ_AX;
		}
		rz_egg_printf(egg, "  %s%c %c%s, %s\n", op, vs, type, eq, p);
	} else {
		if (!eq) {
			eq = RZ_AX;
		}
		if (!p) {
			p = RZ_AX;
		}
		if (type == '*') {
			rz_egg_printf(egg, "  %s %s, [%s]\n", op, p, eq);
		} else {
			rz_egg_printf(egg, "  %s %s, %s\n", op, p, eq);
		}
	}
}

static const char *emit_regs(RzEgg *egg, int idx) {
	return regs[idx % RZ_NGP];
}

static void emit_get_ar(RzEgg *egg, char *out, int idx) {
	const char *reg = emit_regs(egg, (int)(RZ_REG_AR_OFF + (ut32)idx));

	if (reg) {
		strcpy(out, reg);
	}
}

RzEggEmit EMIT_NAME = {
	.retvar = RZ_AX,
	.arch = RZ_ARCH,
	.size = RZ_SZ,
	.init = NULL,
	.begin = emit_begin,
	.fini = NULL,
	.jmp = emit_jmp,
	.call = emit_call,
	.equ = emit_equ,
	.regs = emit_regs,
	//.sc = emit_sc,
	.trap = emit_trap,
	.frame = emit_frame,
	.frame_end = emit_frame_end,
	.comment = emit_comment,
	.push_arg = emit_arg,
	.restore_stack = emit_restore_stack,
	.get_result = emit_get_result,
	.syscall_args = emit_syscall_args,
	.set_string = emit_string,
	.get_ar = emit_get_ar,
	.get_var = emit_get_var,
	.while_end = emit_while_end,
	.get_while_end = emit_get_while_end,
	.branch = emit_branch,
	.load = emit_load,
	.load_ptr = emit_load_ptr,
	.mathop = emit_mathop,
	.syscall = emit_syscall,
};
