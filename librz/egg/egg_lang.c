// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include "egg_private.h"

#define CTX                  egg->context
#define EGG_LANG_DSTVAL_SIZE 4096
#define EGG_LANG_MAX_CONTEXT 31 ///< index of the last element of the arrays with an element for each context
#define EGG_LANG_MAX_DEPTH   64 ///< of includes, inlines and syscall bodies inside of each other
#define EGG_LANG_ABORTED     (-2) ///< result of the parser if the rest of the statement must be skipped

static inline int is_var(char *x) {
	return x[0] == '.' || ((x[0] == '*' || x[0] == '&') && x[1] == '.');
}

static inline int is_space(char c) {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static const char *skipspaces(const char *s) {
	while (is_space(*s)) {
		s++;
	}
	return s;
}

static inline int is_op(char x) {
	switch (x) {
	case '-':
	case '+':
		return 1;
	case '*':
	case '/':
		return 2;
	case '^':
	case '|':
	case '&':
		return 3;
	default:
		return 0;
	}
}

static inline int get_op(char **pos) {
	while (**pos && !(is_op(**pos) && !is_var(*pos))) {
		(*pos)++;
	}
	return (**pos) ? ((is_op(**pos)) + 1) : 0;
}

/* chop word by space/tab/.. */
/* NOTE: ensure string does not starts with spaces */
static char *trim(char *s) {
	char *o;
	for (o = s; *o; o++) {
		if (is_space(*o)) {
			*o = 0;
		}
	}
	return s;
}

/**
 * \brief Add numbers of the program, which wrap around instead of overflowing.
 */
static inline int add_wrapping(int a, int b) {
	return (int)((ut32)a + (ut32)b);
}

/**
 * \brief Append to the current element.
 *
 * An element which is too long is cut, and elem_n is the size of the buffer from then on, which
 * rz_egg_compile() reports.
 */
static void elem_append(RzEgg *egg, char c) {
	const int size = sizeof(egg->lang.elem);
	if (egg->lang.elem_n < size - 1) {
		egg->lang.elem[egg->lang.elem_n] = c;
	}
	if (egg->lang.elem_n < size) {
		egg->lang.elem_n++;
	}
}

static void elem_terminate(RzEgg *egg) {
	egg->lang.elem[RZ_MIN(egg->lang.elem_n, (int)sizeof(egg->lang.elem) - 1)] = '\0';
}

static void elem_clear(RzEgg *egg) {
	egg->lang.elem[0] = '\0';
	egg->lang.elem_n = 0;
}

static void rcc_pushstr(RzEgg *egg, char *str, int filter);
static void rcc_context(RzEgg *egg, int delta);
static int parse_char(RzEgg *egg, char c, int depth);

/**
 * \brief Parse the content of an include, an inline or a syscall body.
 * \param depth Number of these which contain the caller
 * \return false if the statement which caused this must be aborted
 */
static bool parse_nested(RzEgg *egg, const char *text, int depth) {
	if (depth >= EGG_LANG_MAX_DEPTH) {
		eprintf("%s:%d Includes, inlines and syscalls are nested too deeply\n",
			egg->lang.file, egg->lang.line);
		return false;
	}
	for (; *text; text++) {
		if (parse_char(egg, *text, depth + 1) == EGG_LANG_ABORTED ||
			egg->lang.elem_n >= (int)sizeof(egg->lang.elem)) {
			return false;
		}
	}
	return true;
}

enum {
	NORMAL = 0,
	ALIAS,
	INCLUDE,
	DATA,
	INLINE,
	NAKED,
	SYSCALL,
	SYSCALLBODY,
	GOTO,
	LAST
};

static char *find_include(const char *prefix, const char *file) {
	char *pfx = NULL, *ret = NULL, *env = rz_sys_getenv(RZ_EGG_INCDIR_ENV);
	if (!prefix) {
		prefix = "";
	}
	if (*prefix == '$') {
		char *out = rz_sys_getenv(prefix + 1);
		pfx = out ? out : rz_str_dup("");
	} else {
		pfx = rz_str_dup(prefix);
		if (!pfx) {
			free(env);
			return NULL;
		}
	}

	if (env) {
		char *str, *ptr = strchr(env, ':');
		// eprintf ("MUST FIND IN PATH (%s)\n", env);
		str = env;
		while (str) {
			if (ptr) {
				*ptr = 0;
			}
			free(ret);
			ret = rz_str_appendf(NULL, "%s/%s", pfx, file);
			{
				char *filepath = rz_str_appendf(NULL, "%s/%s/%s", str, pfx, file);
				// eprintf ("try (%s)\n", filepath);
				if (rz_file_exists(filepath)) {
					free(env);
					free(pfx);
					free(ret);
					return filepath;
				}
				free(filepath);
			}
			if (!ptr) {
				break;
			}
			str = ptr + 1;
			ptr = strchr(str, ':');
		}
		free(env);
	} else {
		ret = rz_str_appendf(NULL, "%s/%s", pfx, file);
	}
	free(pfx);
	return ret;
}

RZ_API void rz_egg_lang_init(RzEgg *egg) {
	egg->lang.varsize = 'l';
	egg->lang.failed = 0;
	/* do call or inline it ? */ // BOOL
	egg->lang.docall = 1;
	egg->lang.line = 1;
	egg->lang.file = "stdin";
	egg->lang.oc = '\n';
	egg->lang.mode = NORMAL;
}

/**
 * \brief Free everything which the parser owns and reset its state.
 */
RZ_API void rz_egg_lang_free(RzEgg *egg) {
	int i, j;

	// not only nsyscalls, because callers forget the syscalls by setting it to 0
	for (i = 0; i < (int)RZ_ARRAY_SIZE(egg->lang.syscalls); i++) {
		RZ_FREE(egg->lang.syscalls[i].name);
		RZ_FREE(egg->lang.syscalls[i].arg);
	}
	egg->lang.nsyscalls = 0;
	for (i = 0; i < egg->lang.nalias; i++) {
		RZ_FREE(egg->lang.aliases[i].name);
		RZ_FREE(egg->lang.aliases[i].content);
	}
	egg->lang.nalias = 0;
	for (i = 0; i < egg->lang.ninlines; i++) {
		RZ_FREE(egg->lang.inlines[i].name);
		RZ_FREE(egg->lang.inlines[i].body);
	}
	egg->lang.ninlines = 0;
	for (i = 0; i < (int)RZ_ARRAY_SIZE(egg->lang.ctxpush); i++) {
		RZ_FREE(egg->lang.ctxpush[i]);
		RZ_FREE(egg->lang.nested[i]);
		RZ_FREE(egg->lang.nested_callname[i]);
		egg->lang.nestedi[i] = 0;
		for (j = 0; j < (int)RZ_ARRAY_SIZE(egg->lang.ifelse_table[i]); j++) {
			RZ_FREE(egg->lang.ifelse_table[i][j]);
		}
	}
	RZ_FREE(egg->lang.conditionstr);
	RZ_FREE(egg->lang.includefile);
	RZ_FREE(egg->lang.setenviron);
	RZ_FREE(egg->lang.mathline);
	RZ_FREE(egg->lang.callname);
	RZ_FREE(egg->lang.dstvar);
	RZ_FREE(egg->lang.includedir);
	if (egg->lang.dstval != egg->lang.syscallbody) {
		RZ_FREE(egg->lang.dstval);
	} else {
		egg->lang.dstval = NULL;
	}
	RZ_FREE(egg->lang.syscallbody);
	ZERO_FILL(egg->lang);
}

/**
 * \brief Check if an emitter must load \p operand, which rz_egg_lang_mkvar() only gives the address of, before it can use its value
 *
 * This is the case for `*.var0`, `&.var0` and a size as in `.var0:1`.
 */
RZ_IPI bool rz_egg_lang_must_load(const char *operand) {
	operand = skipspaces(operand);
	return *operand == '*' || *operand == '&' || (*operand == '.' && strchr(operand, ':'));
}

RZ_API void rz_egg_lang_include_path(RzEgg *egg, const char *path) {
	char *env = rz_sys_getenv(RZ_EGG_INCDIR_ENV);
	if (!env || !*env) {
		rz_egg_lang_include_init(egg);
		free(env);
		env = rz_sys_getenv(RZ_EGG_INCDIR_ENV);
	}
	char *new_env = rz_str_appendf(NULL, "%s:%s", path, rz_str_get(env));
	free(env);
	if (new_env) {
		rz_sys_setenv(RZ_EGG_INCDIR_ENV, new_env);
		free(new_env);
	}
}

RZ_API void rz_egg_lang_include_init(RzEgg *egg) {
	const char *prefix = rz_path_prefix(egg->sys_path);
	char *s = rz_str_newf(".:%s/%s", prefix, RZ_EGG_INCDIR_PATH);
	rz_sys_setenv(RZ_EGG_INCDIR_ENV, s);
	free(s);
}

static void rcc_set_callname(RzEgg *egg, const char *s) {
	RZ_FREE(egg->lang.callname);
	egg->lang.nargs = 0;
	egg->lang.callname = trim(rz_str_dup(skipspaces(s)));
	egg->lang.pushargs = !((!strcmp(s, "goto")) || (!strcmp(s, "break")));
}

static void rcc_reset_callname(RzEgg *egg) {
	RZ_FREE(egg->lang.callname);
	egg->lang.nargs = 0;
}

#define SYNTAX_ATT 0
#if SYNTAX_ATT
#define FRAME_FMT     ".LC%d_%d_frame%d"
#define FRAME_END_FMT ".LC%d_%d_end_frame%d"
#else
#define FRAME_FMT     "__%d_%d_frame%d"
#define FRAME_END_FMT "__%d_%d_end_frame%d"
#endif

static const char *find_alias(RzEgg *egg, const char *str) {
	// do not forget to free return strings to avoid memory leak
	char *p = (char *)str;
	int i;
	if (*str == '"') {
		return rz_str_dup(str);
	}
	// strings could not means aliases
	while (*p && !is_space(*p)) {
		p++;
	}
	*p = '\x00';
	for (i = 0; i < egg->lang.nalias; i++) {
		if (!strcmp(str, egg->lang.aliases[i].name)) {
			return rz_str_dup(egg->lang.aliases[i].content);
		}
	}
	return NULL;
	// only strings or alias could return valuable data
}

static void rcc_internal_mathop(RzEgg *egg, const char *ptr, char *ep, char op) {
	char *oldp = rz_str_dup(ptr);
	if (!oldp) {
		free(ep);
		return;
	}
	char *p = oldp;
	char *q = oldp;
	char *allocated_p = NULL;
	char type = ' ';
	char buf[64]; // may cause stack overflow
	if (get_op(&q)) {
		*q = '\x00';
	}
	RzEggEmit *e = egg->remit;
	while (*p && is_space(*p)) {
		p++;
	}
	if (is_var(p)) {
		allocated_p = rz_egg_lang_mkvar(egg, buf, p, 0);
		p = allocated_p;
		if (p && egg->lang.varxs == '*') {
			e->load(egg, p, egg->lang.varsize);
			free(allocated_p);
			allocated_p = rz_str_dup(e->regs(egg, 0));
			p = allocated_p;
			// XXX: which will go wrong in arm
			// for reg used in emit.load in arm is r7 not r0
		} else if (p && egg->lang.varxs == '&') {
			e->load_ptr(egg, p);
			free(allocated_p);
			allocated_p = rz_str_dup(e->regs(egg, 0));
			p = allocated_p;
		}
		type = ' ';
	} else {
		type = '$';
	}
	if (RZ_STR_ISNOTEMPTY(p)) {
		e->mathop(egg, op, egg->lang.varsize, type, p, ep);
	}
	free(allocated_p);
	free(oldp);
	free(ep);
}

/*
 * level 2: + -
 * level 3: * /
 * level 4: ^ $ |
 */
static void rcc_mathop(RzEgg *egg, char **pos, int level) {
	RzEggEmit *e = egg->remit;
	int op_ret = level;
	char op, *next_pos;

	while (**pos && is_space(**pos)) {
		(*pos)++;
	}
	if (!**pos) {
		return;
	}
	next_pos = *pos + 1;

	do {
		op = (is_op(**pos) && !(is_var(*pos))) ? **pos : '=';
		*pos = (is_op(**pos) && !(is_var(*pos))) ? *pos + 1 : *pos;
		op_ret = get_op(&next_pos);
		if (op_ret > level) {
			rcc_mathop(egg, pos, op_ret);
			rcc_internal_mathop(egg, e->regs(egg, op_ret - 1),
				rz_str_dup(e->regs(egg, level - 1)), op);
			next_pos = *pos + 1;
		} else {
			rcc_internal_mathop(egg, *pos, rz_str_dup(e->regs(egg, level - 1)), op);
			*pos = next_pos;
			next_pos++;
		}
	} while (**pos && op_ret >= level);

	/* following code block sould not handle '-' and '/' well
    if (op_ret < level) {
	rcc_internal_mathop(egg, p, rz_str_dup(e->regs(egg, level-1)) ,'=');
	return;
    }
    op = *pos, *pos = '\x00', (*pos)++;
    rcc_mathop(egg, pos, op_ret);
    if (op_ret > level) {
	rcc_internal_mathop(egg, p, rz_str_dup(e->regs(egg, op_ret-1)), op);
	rcc_internal_mathop(egg, (char *)e->regs(egg, op_ret-1)
			    , rz_str_dup(e->regs(egg, level-1)), '=');
    }
    else rcc_internal_mathop(egg, p, rz_str_dup(e->regs(egg, level-1)), op);
*/
}

static void rcc_pusharg(RzEgg *egg, char *str) {
	RzEggEmit *e = egg->remit;
	char buf[64], *p = rz_egg_lang_mkvar(egg, buf, str, 0);
	if (!p) {
		return;
	}
	RZ_FREE(egg->lang.ctxpush[CTX]);
	egg->lang.ctxpush[CTX] = rz_str_dup(p); // INDEX IT WITH NARGS OR CONTEXT?!?
	egg->lang.nargs++;
	if (egg->lang.pushargs) {
		e->push_arg(egg, egg->lang.varxs, egg->lang.nargs, p);
	}
	// egg->lang.ctxpush[context+egg->lang.nbrackets] = rz_str_dup(str); // use egg->lang.nargs??? (in callname)
	free(p);
}

static void rcc_element(RzEgg *egg, char *str) {
	if (!egg || !str) {
		return;
	}
	RzEggEmit *e = egg->remit;
	char *ptr, *p = str + strlen(str);
	int inside = 0;
	int num, num2;
	int i;

	if (CTX) {
		if (egg->lang.slurp == '"') {
			if (egg->lang.mode == NORMAL) {
				if (!egg->lang.dstvar) {
					egg->lang.dstvar = rz_str_dup(".fix0");
				}
				rcc_pushstr(egg, str, 1);
			}
		} else {
			if (egg->lang.callname) {
				if (strstr(egg->lang.callname, "while") || strstr(egg->lang.callname, "if")) {
					free(egg->lang.conditionstr);
					egg->lang.conditionstr = rz_str_dup(str);
					// the emitters negate the comparison with 0
					char *operand = (char *)skipspaces(str);
					if (*operand == '!') {
						str = operand + 1;
					}
					// only the left side is an argument, the branch reads the other one
					if (*skipspaces(str) != '"') {
						str[strcspn(str, "<>=!")] = '\0';
					}
				}
			}
			egg->lang.nargs = 0;
			egg->lang.strings_end = 0;
			if (egg->lang.mode == GOTO) {
				egg->lang.mode = NORMAL; // XXX
			}
			while (p-- != str) {
				if (*p == '"') {
					inside ^= 1;
				} else if (*p == ',' && !inside) {
					*p = '\0';
					p = (char *)skipspaces(p + 1);
					rcc_pusharg(egg, p);
				}
			}
			rcc_pusharg(egg, str);
		}
	} else {
		switch (egg->lang.mode) {
		case ALIAS:
			if (!egg->lang.dstvar) {
				eprintf("does not set name or content for alias\n");
				break;
			}
			e->equ(egg, egg->lang.dstvar, str);
			if (egg->lang.nalias > 255) {
				eprintf("global-buffer-overflow in aliases\n");
				break;
			}
			for (i = 0; i < egg->lang.nalias; i++) {
				if (!strcmp(egg->lang.dstvar, egg->lang.aliases[i].name)) {
					RZ_FREE(egg->lang.aliases[i].name);
					RZ_FREE(egg->lang.aliases[i].content);
					break;
				}
			}
			egg->lang.aliases[i].name = rz_str_dup(egg->lang.dstvar);
			egg->lang.aliases[i].content = rz_str_dup(str);
			egg->lang.nalias = (i == egg->lang.nalias) ? (egg->lang.nalias + 1) : egg->lang.nalias;
			// allow alias overwrite
			RZ_FREE(egg->lang.dstvar);
			egg->lang.mode = NORMAL;
			break;
		case SYSCALL:
			if (!egg->lang.dstvar) {
				eprintf("does not set name or arg for syscall\n");
				break;
			}
			if (egg->lang.nsyscalls > 255) {
				eprintf("global-buffer-overflow in syscalls\n");
				break;
			}
			{
				bool found = false;
				int idx = egg->lang.nsyscalls;
				for (i = 0; i < egg->lang.nsyscalls; i++) {
					if (!strcmp(egg->lang.dstvar, egg->lang.syscalls[i].name)) {
						idx = i;
						found = true;
						break;
					}
				}
				// XXX the mem for name and arg are not freed - MEMLEAK
				RZ_FREE(egg->lang.syscalls[idx].name);
				RZ_FREE(egg->lang.syscalls[idx].arg);
				egg->lang.syscalls[idx].name = rz_str_dup(egg->lang.dstvar);
				egg->lang.syscalls[idx].arg = rz_str_dup(str);
				if (!found) {
					egg->lang.nsyscalls++;
				}
				RZ_FREE(egg->lang.dstvar);
			}
			break;
		case GOTO:
			elem_terminate(egg);
			e->jmp(egg, egg->lang.elem, 0);
			break;
		case INCLUDE:
			RZ_FREE(egg->lang.includedir);
			str = ptr = (char *)find_alias(egg, skipspaces(str));
			if (ptr) {
				if (strchr(ptr, '"')) {
					ptr = strchr(ptr, '"') + 1;
					if ((p = strchr(ptr, '"'))) {
						*p = '\x00';
					} else {
						eprintf("loss back quote in include directory\n");
					}
					egg->lang.includedir = rz_str_dup(ptr);
				} else {
					eprintf("wrong include syntax\n");
					// for must use string to symbolize directory
					egg->lang.includedir = NULL;
				}
			} else {
				egg->lang.includedir = NULL;
			}
			RZ_FREE(str);
			break;
		default:
			p = strchr(str, ',');
			if (p) {
				*p = '\0';
				num2 = atoi(p + 1);
			} else {
				num2 = 0;
			}
			num = add_wrapping(atoi(str), num2);
			egg->lang.stackframe = num;
			egg->lang.stackfixed = num2;
			if (egg->lang.mode != NAKED) {
				e->frame(egg, add_wrapping(egg->lang.stackframe, egg->lang.stackfixed));
			}
		}
		egg->lang.elem[0] = 0;
		egg->lang.elem_n = 0;
	}
}

static void rcc_pushstr(RzEgg *egg, char *str, int filter) {
	size_t dotrim;
	int i, j, len, ch;
	RzEggEmit *e = egg->remit;

	e->comment(egg, "encode %s string (%s) (%s)",
		filter ? "filtered" : "unfiltered", str, egg->lang.callname);

	// fixed by izhuer
	if (filter) {
		for (i = 0; str[i]; i++) {
			dotrim = 0;
			if (str[i] == '\\') {
				switch (str[i + 1]) {
				case 't':
					str[i] = '\t';
					dotrim = 1;
					break;
				case 'n':
					str[i] = '\n';
					dotrim = 1;
					break;
				case 'e':
					str[i] = '\x1b';
					dotrim = 1;
					break;
				case 'x':
					ch = rz_hex_pair2bin(str + i + 2);
					if (ch == -1) {
						eprintf("%s:%d Error string format\n",
							egg->lang.file, egg->lang.line);
					}
					str[i] = (char)ch;
					dotrim = 3;
					break;
				default:
					break;
				}
				if (dotrim) {
					// the string can end inside of the escape sequence
					dotrim = RZ_MIN(dotrim, strlen(str + i + 1));
					memmove(str + i + 1, str + i + dotrim + 1,
						strlen(str + i + dotrim + 1) + 1);
				}
				// DO NOT forget the '\x00' terminate char
			}
		}
	}

	len = strlen(str);
	j = (len - len % e->size) + e->size;
	e->set_string(egg, egg->lang.dstvar, str, j);
	RZ_FREE(egg->lang.dstvar);
}

/**
 * \brief Get the operand for a variable, a string or anything else.
 * \param out Buffer of at least 32 bytes for the operand of a variable. It is empty if there is none.
 * \param _str Expression, for example `.var4:1`, `*.arg0` or `"string"`
 * \param delta Offset which is added to the one of a variable
 * \return The operand, which the caller must free, or NULL if \p _str is NULL
 *
 * Emits the code which stores a string in the stack. Sets the size and the prefix of the variable
 * in the state of the parser.
 */
RZ_API char *rz_egg_lang_mkvar(RzEgg *egg, char *out, const char *_str, int delta) {
	int i, len, qi;
	char *oldstr = NULL, *str = NULL, foo[32], *q, *ret = NULL;

	delta = add_wrapping(delta, egg->lang.stackfixed); // XXX can be problematic
	if (!_str) {
		return NULL; /* fix segfault, but not badparsing */
	}
	/* XXX memory leak */
	ret = str = oldstr = rz_str_dup(skipspaces(_str));
	// if (num || str[0]=='0') { sprintf(out, "$%d", num); ret = out; }
	if ((q = strchr(str, ':'))) {
		*q = '\0';
		qi = atoi(q + 1);
		egg->lang.varsize = (qi == 1) ? 'b' : 'l';
	} else {
		egg->lang.varsize = 'l';
	}
	if (*str == '*' || *str == '&') {
		egg->lang.varxs = *str;
		str++;
	} else {
		egg->lang.varxs = 0;
	}
	if (str[0] == '.') {
		RzEggEmit *e = egg->remit;
		*out = '\0';
		if (!strncmp(str + 1, "ret", 3)) {
			rz_str_ncpy(out, e->retvar ? e->retvar : "", 32);
		} else if (!strncmp(str + 1, "fix", 3)) {
			int idx = add_wrapping((int)strtol(str + 4, NULL, 0), add_wrapping(delta, e->size));
			e->get_var(egg, 0, out, (int)((ut32)idx - (ut32)egg->lang.stackfixed));
			// sprintf(out, "%d(%%"RZ_BP")", -(atoi(str+4)+delta+RZ_SZ-egg->lang.stackfixed));
		} else if (!strncmp(str + 1, "var", 3)) {
			int idx = add_wrapping((int)strtol(str + 4, NULL, 0), add_wrapping(delta, e->size));
			e->get_var(egg, 0, out, idx);
			// sprintf(out, "%d(%%"RZ_BP")", -(atoi(str+4)+delta+RZ_SZ));
		} else if (!strncmp(str + 1, "rarg", 4)) {
			if (e->get_ar) {
				int idx = (int)strtol(str + 5, NULL, 0);
				e->get_ar(egg, out, idx);
			}
		} else if (!strncmp(str + 1, "arg", 3)) {
			if (str[4]) {
				// the fixed part of the frame is only for variables
				int idx = add_wrapping((int)strtol(str + 4, NULL, 0), (int)((ut32)delta - (ut32)egg->lang.stackfixed));
				if (egg->lang.stackframe == 0) {
					// behind the return address
					e->get_var(egg, egg->lang.mode == NAKED ? 3 : 1, out, add_wrapping(idx, e->size));
				} else {
					// behind the saved frame pointer and the return address
					e->get_var(egg, 2, out, add_wrapping(idx, 2 * e->size));
				}
			} else {
				/* TODO: return size of syscall */
				if (egg->lang.callname) {
					for (i = 0; i < egg->lang.nsyscalls; i++) {
						if (!strcmp(egg->lang.syscalls[i].name, egg->lang.callname)) {
							free(oldstr);
							return rz_str_dup(egg->lang.syscalls[i].arg);
						}
					}
					eprintf("Unknown arg for syscall '%s'\n", egg->lang.callname);
				} else {
					eprintf("NO CALLNAME\n");
				}
			}
		} else if (!strncmp(str + 1, "reg", 3)) {
			// XXX: can overflow if out is small
			if (egg->lang.attsyntax) {
				snprintf(out, 32, "%%%s", e->regs(egg, atoi(str + 4)));
			} else {
				snprintf(out, 32, "%s", e->regs(egg, atoi(str + 4)));
			}
		} else {
			out = str; /* TODO: show error, invalid var name? */
			eprintf("Something is really wrong\n");
		}
		ret = rz_str_dup(out);
		free(oldstr);
	} else if (*str == '"' || *str == '\'') {
		int mustfilter = *str == '"';
		/* TODO: check for room in egg->lang.stackfixed area */
		str++;
		size_t slen = strlen(str);
		len = slen > 0 ? (int)(slen - 1) : 0;
		// each string has 16 bytes, or more if the emitter puts a longer one on the stack
		const int offset = RZ_MAX(egg->lang.nargs * 16, egg->lang.strings_end);
		if (!egg->lang.stackfixed || egg->lang.stackfixed < offset + len) {
			eprintf("WARNING: No room in the static stackframe! (%d must be %d)\n",
				egg->lang.stackfixed, offset + len);
		}
		str[len] = '\0';
		snprintf(foo, sizeof(foo) - 1, ".fix%d", offset);
		char *saved_dstvar = egg->lang.dstvar;
		egg->lang.dstvar = rz_str_dup(skipspaces(foo));
		rcc_pushstr(egg, str, mustfilter);
		egg->lang.dstvar = saved_dstvar;
		ret = rz_egg_lang_mkvar(egg, out, foo, 0);
		free(oldstr);
	}
	return ret;
}

static void rcc_fun(RzEgg *egg, char *str) {
	char *ptr, *ptr2;
	RzEggEmit *e = egg->remit;
	str = (char *)skipspaces(str);
	if (CTX) {
		ptr = strchr(str, '=');
		if (ptr) {
			*ptr++ = '\0';
			free(egg->lang.dstvar);
			egg->lang.dstvar = rz_str_dup(skipspaces(str));
			ptr2 = (char *)skipspaces(ptr);
			if (*ptr2) {
				rcc_set_callname(egg, skipspaces(ptr));
			}
		} else {
			str = (char *)skipspaces(str);
			rcc_set_callname(egg, skipspaces(str));
			egg->remit->comment(egg, "rcc_fun %d (%s)",
				CTX, egg->lang.callname);
		}
	} else {
		ptr = strchr(str, '@');
		if (ptr) {
			*ptr++ = '\0';
			egg->lang.mode = NORMAL;
			if (strstr(ptr, "env")) {
				// eprintf ("SETENV (%s)\n", str);
				free(egg->lang.setenviron);
				egg->lang.setenviron = rz_str_dup(skipspaces(str));
				egg->lang.slurp = 0;
			} else if (strstr(ptr, "fastcall")) {
				/* TODO : not yet implemented */
			} else if (strstr(ptr, "syscall")) {
				if (*str) {
					egg->lang.mode = SYSCALL;
					free(egg->lang.dstvar);
					egg->lang.dstvar = rz_str_dup(skipspaces(str));
				} else {
					egg->lang.mode = INLINE;
					if (egg->lang.dstval != egg->lang.syscallbody) {
						free(egg->lang.dstval);
					}
					free(egg->lang.syscallbody);
					char *body = calloc(1, EGG_LANG_DSTVAL_SIZE); // XXX hardcoded size
					egg->lang.syscallbody = body;
					egg->lang.dstval = body;
					RZ_FREE(egg->lang.dstvar);
					egg->lang.ndstval = 0;
				}
			} else if (strstr(ptr, "include")) {
				egg->lang.mode = INCLUDE;
				free(egg->lang.includefile);
				egg->lang.includefile = rz_str_dup(skipspaces(str));
				// egg->lang.slurp = 0;
				// try to deal with alias
			} else if (strstr(ptr, "alias")) {
				egg->lang.mode = ALIAS;
				free(egg->lang.dstvar);
				ptr2 = egg->lang.dstvar = rz_str_dup(skipspaces(str));
				while (*ptr2 && !is_space(*ptr2)) {
					ptr2++;
				}
				*ptr2 = '\x00';
				// for aliases must be valid and accurate strings
			} else if (strstr(ptr, "data")) {
				egg->lang.mode = DATA;
				egg->lang.ndstval = 0;
				free(egg->lang.dstvar);
				egg->lang.dstvar = rz_str_dup(skipspaces(str));
				if (egg->lang.dstval != egg->lang.syscallbody) {
					free(egg->lang.dstval);
				}
				egg->lang.dstval = malloc(EGG_LANG_DSTVAL_SIZE);
			} else if (strstr(ptr, "naked")) {
				egg->lang.mode = NAKED;
				/*
				free (egg->lang.dstvar);
				egg->lang.dstvar = rz_str_dup (skipspaces (str));
				egg->lang.dstval = malloc (4096);
				egg->lang.ndstval = 0;
				*/
				rz_egg_printf(egg, "%s:\n", str);
			} else if (strstr(ptr, "inline")) {
				egg->lang.mode = INLINE;
				free(egg->lang.dstvar);
				egg->lang.dstvar = rz_str_dup(skipspaces(str));
				if (egg->lang.dstval != egg->lang.syscallbody) {
					free(egg->lang.dstval);
				}
				egg->lang.dstval = malloc(EGG_LANG_DSTVAL_SIZE);
				egg->lang.ndstval = 0;
			} else {
				// naked label
				if (*ptr) {
					rz_egg_printf(egg, "\n.%s %s\n", ptr, str);
				}
				rz_egg_printf(egg, "%s:\n", str);
			}
		} else {
			// e->jmp (egg, egg->lang.ctxpush[context], 0);
			if (CTX > 0) {
				eprintf("LABEL %d\n", CTX);
				rz_egg_printf(egg, "\n%s:\n", str);
			} else {
				if (!strcmp(str, "goto")) {
					egg->lang.mode = GOTO;
				} else {
					// call() // or maybe jmp?
					e->call(egg, str, 0);
				}
			}
		}
	}
}

static void set_nested(RzEgg *egg, const char *s) {
	int i = 0;
	if (CTX < 1 || CTX >= (int)RZ_ARRAY_SIZE(egg->lang.nested)) {
		return;
	}
	free(egg->lang.nested[CTX]);
	egg->lang.nested[CTX] = rz_str_dup(s);
	// egg->lang.nestedi[c]++;
	// seems not need to increase egg->lang.nestedi[c]
	/** clear inner levels **/
	for (i = 1; i < 10 && CTX + i < (int)RZ_ARRAY_SIZE(egg->lang.nested); i++) {
		// egg->lang.nestedi[context+i] = 0;
		RZ_FREE(egg->lang.nested[CTX + i]);
	}
}

/**
 * \brief Emit the branch to \p label, which is taken if the current condition is false, and forget the condition.
 */
static void rcc_branch(RzEgg *egg, const char *label) {
	char *b = NULL, *g = NULL, *e = NULL, *n = NULL;
	/* TODO: simplify with a single for */
	if (egg->lang.conditionstr) {
		b = strchr(egg->lang.conditionstr, '<'); /* below */
		g = strchr(egg->lang.conditionstr, '>'); /* greater */
		e = strchr(egg->lang.conditionstr, '='); /* equal */
		n = strchr(egg->lang.conditionstr, '!'); /* negate */
	}
	// the emitters pop the left side before they use the right one
	egg->lang.nargs = 0;
	egg->remit->branch(egg, b, g, e, n, egg->lang.varsize, label);
	RZ_FREE(egg->lang.conditionstr);
}

static void rcc_context(RzEgg *egg, int delta) {
	RzEggEmit *emit = egg->remit;
	char str[RZ_EGG_WHILE_END_SIZE];

	if (CTX > EGG_LANG_MAX_CONTEXT || CTX < 0 || CTX + delta > EGG_LANG_MAX_CONTEXT || CTX + delta < 0) {
		return;
	}

	if (delta > 0) {
		egg->lang.nestedi[CTX]++;
		RZ_FREE(egg->lang.nested_callname[CTX]);
		if (egg->lang.callname) {
			egg->lang.nested_callname[CTX] = rz_str_dup(egg->lang.callname);
		}
	}
	if (egg->lang.callname && CTX > 0) { // && delta>0) {
		// set_nested (callname);
		// eprintf (" - - - - - - -  set nested d=%d c=%d (%s)\n", delta, context-1, callname);
		// shownested();
	}
	CTX += delta;
	egg->lang.lastctxdelta = delta;

	if (CTX == 0 && delta < 0) {
		if (egg->lang.mode != NAKED) {
			emit->frame_end(egg, add_wrapping(egg->lang.stackframe, egg->lang.stackfixed), egg->lang.nbrackets);
		}
		if (egg->lang.mode == NORMAL) { /* XXX : commenting this makes hello.r unhappy! TODO: find a cleaner alternative */
			egg->lang.stackframe = 0;
		}
		egg->lang.mode = NORMAL;
	} else {
		/* conditional block */
		// eprintf ("Callname is (%s)\n", callname);
		const char *elm = skipspaces(egg->lang.elem);
		// const char *cn = callname;
		// seems cn is useless in nowadays content
		// if (egg->lang.nested[context-1])
		// eprintf ("ELEM (%s)\n", elm);
		// eprintf ("END BLOCK %d, (%s)\n", context, egg->lang.nested[context-1]);
		// eprintf ("CN = (%s) %d (%s) delta=%d\n", cn, context, egg->lang.nested[context-1], delta);
		if (egg->lang.callname) {
			/* TODO: this must be an array */
			emit->comment(egg, "cond frame %s (%s)", egg->lang.callname, elm);
			if (!strcmp(egg->lang.callname, "while")) {
				char lab[128];
				sprintf(lab, "__begin_%d_%d_%d", egg->lang.nfunctions,
					CTX - 1, egg->lang.nestedi[CTX - 1] - 1);
				// the egg->lang.nestedi[CTX-1] has increased
				// so we should decrease it in label
				emit->get_while_end(egg, str, egg->lang.ctxpush[CTX - 1], lab); // get_frame_label (2));
				// get_frame_label (2));
				// eprintf ("------ (%s)\n", egg->lang.ctxpush[context-1]);
				// free (egg->lang.endframe);
				// XXX: egg->lang.endframe is deprecated, must use set_nested only
				if (delta > 0) {
					set_nested(egg, str);
				}
				rcc_set_callname(egg, "if"); // append 'if' body
			}
			if (!strcmp(egg->lang.callname, "if")) {
				// emit->branch (egg, b, g, e, n, egg->lang.varsize, get_end_frame_label (egg));
				// HACK HACK :D
				// sprintf (str, "__end_%d_%d_%d", egg->lang.nfunctions,
				// CTX-1, egg->lang.nestedi[CTX-1]);
				// nestede[CTX-1] = rz_str_dup (str);
				// where give nestede value
				sprintf(str, "__end_%d_%d_%d", egg->lang.nfunctions, CTX - 1, egg->lang.nestedi[CTX - 1] - 1);
				rcc_branch(egg, str);
				rcc_reset_callname(egg);
			} // else eprintf ("Unknown statement (%s)(%s)\n", cn, elem);
		} // handle '{ ..'
	}
}

static int parsedatachar(RzEgg *egg, char c) {
	char *str;
	int i, j;

	if (!egg->lang.dstval) {
		return 0;
	}
	/* skip until '{' */
	if (c == '{') { /* XXX: repeated code!! */
		rcc_context(egg, 1);
		if (++(egg->lang.inlinectr) == 1) {
			return egg->lang.ndstval = 0;
		}
	} else if (egg->lang.inlinectr == 0) {
		/* capture value between parenthesis foo@data(NNN) { ... } */
		if (c == ')') {
			egg->lang.dstval[egg->lang.ndstval] = '\0';
			egg->lang.stackframe = atoi(egg->lang.dstval);
			egg->lang.ndstval = 0;
		} else if (egg->lang.ndstval < EGG_LANG_DSTVAL_SIZE - 1) {
			egg->lang.dstval[egg->lang.ndstval++] = c;
		}
		return 0;
	}
	/* capture body */
	if (c == '}') { /* XXX: repeated code!! */
		if (CTX < 2) {
			egg->lang.inlinectr = 0;
			rcc_context(egg, -1);
			egg->lang.slurp = 0;
			egg->lang.mode = NORMAL;
			/* register */
			if (egg->lang.dstval && egg->lang.dstvar) {
				egg->lang.dstval[egg->lang.ndstval] = '\0';
				egg->remit->comment(egg, "data (%s)(%s)size=(%d)\n",
					egg->lang.dstvar, egg->lang.dstval, egg->lang.stackframe);
				rz_egg_printf(egg, ".data\n");
				for (str = egg->lang.dstval; is_space(*str); str++) {
					;
				}
				j = (egg->lang.stackframe) ? egg->lang.stackframe : 1;
				/* emit label */
				rz_egg_printf(egg, "%s:\n", egg->lang.dstvar);
				for (i = 1; i <= j; i++) {
					if (*str == '"') {
						rz_egg_printf(egg, ".ascii %s%s\n", egg->lang.dstval, (i == j) ? "\"\\x00\"" : "");
					} else {
						rz_egg_printf(egg, ".long %s\n", egg->lang.dstval);
					}
				}
				rz_egg_printf(egg, ".text\n");
				RZ_FREE(egg->lang.dstvar);
				RZ_FREE(egg->lang.dstval);
				egg->lang.ndstval = 0;
				CTX = 0;
				return 1;
			}
		}
	}
	if (egg->lang.dstval && egg->lang.ndstval < EGG_LANG_DSTVAL_SIZE - 1) {
		egg->lang.dstval[egg->lang.ndstval++] = c;
	}
	return 0;
}

static int parseinlinechar(RzEgg *egg, char c) {
	/* skip until '{' */
	if (c == '{') { /* XXX: repeated code!! */
		rcc_context(egg, 1);
		egg->lang.inlinectr++;
		if (egg->lang.inlinectr == 1) {
			return 0;
		}
	} else if (egg->lang.inlinectr == 0) {
		return 0;
	}

	/* capture body */
	if (c == '}') { /* XXX: repeated code!! */
		if (CTX < 2) {
			rcc_context(egg, -1);
			egg->lang.slurp = 0;
			egg->lang.mode = NORMAL;
			egg->lang.inlinectr = 0;
			if (!egg->lang.dstvar && egg->lang.dstval == egg->lang.syscallbody) {
				egg->lang.dstval = NULL;
				return 1;
			} else /* register */
				if (egg->lang.dstval && egg->lang.dstvar) {
					egg->lang.dstval[egg->lang.ndstval] = '\0';
					// printf(" /* END OF INLINE (%s)(%s) */\n", egg->lang.dstvar, egg->lang.dstval);
					if (egg->lang.ninlines < (int)RZ_ARRAY_SIZE(egg->lang.inlines)) {
						egg->lang.inlines[egg->lang.ninlines].name = rz_str_dup(skipspaces(egg->lang.dstvar));
						egg->lang.inlines[egg->lang.ninlines].body = rz_str_dup(skipspaces(egg->lang.dstval));
						egg->lang.ninlines++;
					}
					RZ_FREE(egg->lang.dstvar);
					RZ_FREE(egg->lang.dstval);
					return 1;
				}
			eprintf("Parse error\n");
		}
	}
	if (egg->lang.dstval && egg->lang.ndstval < EGG_LANG_DSTVAL_SIZE - 1) {
		egg->lang.dstval[egg->lang.ndstval++] = c;
		egg->lang.dstval[egg->lang.ndstval] = 0;
	}
	return 0;
}

/* TODO: split this function into several ones..quite long fun */
/**
 * \brief Handle the end of a statement.
 * \param depth Number of includes, inlines and syscall bodies which contain it
 * \return false if the statement was aborted
 */
static bool rcc_next(RzEgg *egg, int depth) {
	const char *ocn;
	RzEggEmit *e = egg->remit;
	char *str = NULL, *p, *ptr, buf[64];
	int i;

	if (egg->lang.setenviron) {
		if (egg->lang.elem_n > 0) {
			egg->lang.elem[egg->lang.elem_n - 1] = 0;
		}
		rz_sys_setenv(egg->lang.setenviron, egg->lang.elem);
		RZ_FREE(egg->lang.setenviron);
		return true;
	}
	if (egg->lang.includefile) {
		char *text, *path;
		if (egg->lang.elem_n > 0) {
			egg->lang.elem[egg->lang.elem_n - 1] = 0;
		}
		path = find_include(egg->lang.includedir, egg->lang.includefile);
		if (!path) {
			eprintf("Cannot find include file '%s'\n", egg->lang.elem);
			return true;
		}
		RZ_FREE(egg->lang.includefile);
		RZ_FREE(egg->lang.includedir);
		rcc_reset_callname(egg);
		text = rz_file_slurp(path, NULL);
		bool parsed = true;
		if (text) {
			int oline = ++(egg->lang.line);
			egg->lang.elem[0] = 0; // TODO: this must be a separate function
			egg->lang.elem_n = 0;
			egg->lang.line = 0;
			parsed = parse_nested(egg, text, depth);
			free(text);
			egg->lang.line = oline;
		} else {
			eprintf("Cannot find '%s'\n", path);
		}
		free(path);
		return parsed;
	}
	egg->lang.docall = 1;
	if (egg->lang.callname) {
		if (!strcmp(egg->lang.callname, "goto")) {
			if (egg->lang.nargs != 1) {
				eprintf("Invalid number of arguments for goto()\n");
				return true;
			}
			e->jmp(egg, egg->lang.ctxpush[CTX], 0);
			rcc_reset_callname(egg);
			return true;
		}
		if (!strcmp(egg->lang.callname, "break")) {
			e->trap(egg);
			rcc_reset_callname(egg);
			return true;
		}
		ptr = strchr(egg->lang.callname, '=');
		if (ptr) {
			*ptr = '\0';
			// ocn = ptr+1; // what is the point of this?
		}
		ocn = skipspaces(egg->lang.callname);
		if (!ocn) {
			return true;
		}
		str = rz_egg_lang_mkvar(egg, buf, ocn, 0);
		if (!str) {
			eprintf("Cannot mkvar\n");
			return true;
		}
		if (!strcmp(str, "while")) {
			char var[128];
			if (egg->lang.lastctxdelta >= 0 || CTX < 1) {
				eprintf("ERROR: Unsupported while syntax\n");
				free(str);
				return true;
			}
			sprintf(var, "__begin_%d_%d_%d\n", egg->lang.nfunctions, CTX, egg->lang.nestedi[CTX] - 1);
			if (egg->lang.conditionstr && strpbrk(egg->lang.conditionstr, "<>=!")) {
				char end[128];
				rz_strf(end, "__done_%d_%d_%d", egg->lang.nfunctions, CTX, egg->lang.nestedi[CTX] - 1);
				rcc_branch(egg, end);
				e->jmp(egg, var, 0);
				rz_egg_printf(egg, "  %s:\n", end);
			} else {
				e->while_end(egg, var); // get_frame_label (1));
			}
			egg->lang.nargs = 0;
		} else {
			for (i = 0; i < egg->lang.nsyscalls; i++) {
				if (!strcmp(str, egg->lang.syscalls[i].name)) {
					// a copy, because the body can define another one
					p = egg->lang.syscallbody ? rz_str_dup(egg->lang.syscallbody) : NULL;
					e->comment(egg, "set syscall args");
					e->syscall_args(egg, egg->lang.nargs);
					egg->lang.docall = 0;
					e->comment(egg, "syscall");
					parse_char(egg, '\n', depth); /* FIX parsing issue */
					if (!p) {
						p = e->syscall(egg, egg->lang.nargs);
					}
					if (!p) {
						eprintf("Cannot get @syscall payload\n");
					} else if (!parse_nested(egg, p, depth)) {
						free(p);
						free(str);
						rcc_reset_callname(egg);
						return false;
					}
					free(p);
					egg->lang.docall = 0;
					break;
				}
			}
			if (egg->lang.docall) {
				for (i = 0; i < egg->lang.ninlines; i++) {
					if (!strcmp(str, egg->lang.inlines[i].name)) {
						egg->lang.docall = 0;
						e->comment(egg, "inline");
						parse_char(egg, '\n', depth); /* FIX parsing issue */
						if (!parse_nested(egg, egg->lang.inlines[i].body, depth)) {
							free(str);
							rcc_reset_callname(egg);
							return false;
						}
						egg->lang.docall = 0;
						break;
					}
				}
			}
			if (egg->lang.docall && *ocn == '.') {
				e->call(egg, str, 1);
			} else if (egg->lang.docall) {
				e->comment(egg, "call in egg->lang.mode %d", egg->lang.mode);
				e->call(egg, str, 0);
			}
		}
		if (egg->lang.nargs > 0) {
			e->restore_stack(egg, egg->lang.nargs * e->size);
			egg->lang.nargs = 0;
		}

		// fixed by izhuer
		/*
		if (ocn) { // Used to call .var0()
		    // XXX: ocn mustn't be NULL here
		    // XXX: Probably buggy and wrong
		    *buf = 0;
		    free (str);
		    str = rz_egg_lang_mkvar (egg, buf, ocn, 0);
		    if (*buf)
			e->get_result (egg, buf); // Why should get_result into ocn?
		    //else { eprintf("external symbol %s\n", ocn); }
		}
		*/

		/* store result of call */
		if (egg->lang.dstvar) {
			// if (egg->lang.mode != NAKED) {
			*buf = 0;
			free(str);
			str = rz_egg_lang_mkvar(egg, buf, egg->lang.dstvar, 0);
			if (*buf == 0) {
				eprintf("Cannot resolve variable '%s'\n", egg->lang.dstvar);
			} else {
				e->get_result(egg, buf);
			}
			//}
			RZ_FREE(egg->lang.dstvar);
		}
		rcc_reset_callname(egg);
	} else { // handle mathop
		int vs = 'l';
		char type, *eq, *ptr = egg->lang.elem, *tmp;
		elem_terminate(egg);
		ptr = (char *)skipspaces(ptr);
		if (*ptr) {
			eq = strchr(ptr, '=');
			if (eq) {
				*buf = *eq = '\x00';
				e->mathop(egg, '=', vs, '$', "0", e->regs(egg, 1));
				// avoid situation that egg->lang.mathline starts with a single '-'
				egg->lang.mathline = rz_str_dup((char *)skipspaces(eq + 1));
				tmp = egg->lang.mathline;
				rcc_mathop(egg, &tmp, 2);
				RZ_FREE(egg->lang.mathline);
				tmp = NULL;
				// following code block is too ugly, oh noes
				char *p = rz_egg_lang_mkvar(egg, buf, ptr, 0);
				if (is_var(p)) {
					char *q = rz_egg_lang_mkvar(egg, buf, p, 0);
					if (q) {
						free(p);
						p = q;
					}
					if (egg->lang.varxs == '*' || egg->lang.varxs == '&') {
						eprintf("not support for *ptr in egg->lang.dstvar\n");
					}
					// XXX: Not support for pointer
					type = ' ';
				} else {
					type = '$';
				}
				vs = egg->lang.varsize;
				e->mathop(egg, '=', vs, type, e->regs(egg, 1), p);
				free(p);
				/*
				    char str2[64], *p, ch = *(eq-1);
				    *eq = '\0';
				    eq = (char*) skipspaces (eq+1);
				    p = rz_egg_lang_mkvar (egg, str2, ptr, 0);
				    vs = egg->lang.varsize;
				    if (is_var (eq)) {
					eq = rz_egg_lang_mkvar (egg, buf, eq, 0);
					if (egg->lang.varxs=='*')
					    e->load (egg, eq, egg->lang.varsize);
					else
					// XXX this is a hack .. must be integrated with pusharg
					if (egg->lang.varxs=='&')
					    e->load_ptr (egg, eq);
					if (eq) {
					    RZ_FREE (eq);
					}
					type = ' ';
				    } else type = '$';
				    vs = 'l'; // XXX: add support for != 'l' size
				eprintf("Getting into e->mathop with ch: %c\n", ch);
				eprintf("Getting into e->mathop with vs: %c\n", vs);
				eprintf("Getting into e->mathop with type: %c\n", type);
				eprintf("Getting into e->mathop with eq: %s\n", eq);
				eprintf("Getting into e->mathop with p: %s\n", p);
				    e->mathop (egg, ch, vs, type, eq, p);
				    free(p);
				*/
			} else {
				if (!strcmp(ptr, "break")) { // handle 'break;'
					e->trap(egg);
					rcc_reset_callname(egg);
				} else {
					e->mathop(egg, '=', vs, '$', ptr, NULL);
				}
			}
		}
	}
	free(str);
	return true;
}

static int parse_char(RzEgg *egg, char c, int depth) {
	RzEggEmit *e = egg->remit;
	char *ptr, str[64], *tmp_ptr = NULL;
	int i, j;
	if (c == '\n') {
		egg->lang.line++;
		egg->lang.elem_n = 0;
	}
	/* comments */
	if (egg->lang.skipline) {
		if (c != '\n') {
			egg->lang.oc = c;
			return 0;
		}
		egg->lang.skipline = 0;
	}
	if (egg->lang.mode == DATA) {
		return parsedatachar(egg, c);
	}
	if (egg->lang.mode == INLINE) {
		return parseinlinechar(egg, c);
	}
	/* quotes */
	if (egg->lang.quoteline) {
		if (c != egg->lang.quoteline) {
			if (egg->lang.quotelinevar == 1) {
				if (c == '`') {
					elem_terminate(egg);
					egg->lang.elem_n = 0;
					tmp_ptr = rz_egg_lang_mkvar(egg, str, egg->lang.elem, 0);
					rz_egg_printf(egg, "%s", tmp_ptr);
					free(tmp_ptr);
					egg->lang.quotelinevar = 0;
				} else {
					elem_append(egg, c);
				}
			} else {
				if (c == '`') {
					egg->lang.elem_n = 0;
					egg->lang.quotelinevar = 1;
				} else {
					rz_egg_printf(egg, "%c", c);
				}
			}
			egg->lang.oc = c;
			return 0;
		} else {
			rz_egg_printf(egg, "\n");
			egg->lang.quoteline = 0;
		}
	}

	if (egg->lang.commentmode) {
		if (c == '/' && egg->lang.oc == '*') {
			egg->lang.commentmode = 0;
		}
		egg->lang.oc = c;
		return 0;
	} else if (c == '*' && egg->lang.oc == '/') {
		egg->lang.commentmode = 1;
	}
	if (egg->lang.slurp) {
		if (egg->lang.slurp != '"' && c == egg->lang.slurpin) { // only happend when (...(...)...)
			eprintf(
				"%s:%d Nesting of expressions not yet supported\n",
				egg->lang.file, egg->lang.line);
			return -1;
		}
		if (c == egg->lang.slurp && egg->lang.oc != '\\') { // close egg->lang.slurp
			elem_terminate(egg);
			if (egg->lang.elem_n > 0) {
				rcc_element(egg, egg->lang.elem);
			} else if (!CTX) {
				// a function without a frame, and not a call without arguments
				egg->lang.stackframe = 0;
				egg->lang.stackfixed = 0;
				if (egg->lang.mode != NAKED) {
					e->frame(egg, 0);
				}
			}
			egg->lang.elem_n = 0;
			egg->lang.slurp = 0;
		} else {
			elem_append(egg, c);
		}
		elem_terminate(egg);
	} else {
		switch (c) {
		case ';':
			if (!rcc_next(egg, depth)) {
				return EGG_LANG_ABORTED;
			}
			// the next statement can be on the same line
			elem_clear(egg);
			break;
		case '"':
			egg->lang.slurp = '"';
			break;
		case '(':
			egg->lang.slurpin = '(';
			egg->lang.slurp = ')';
			break;
		case '{':
			if (CTX > 0) {
				if (CTX >= EGG_LANG_MAX_CONTEXT || CTX < 0) {
					eprintf("Sinking before overflow\n");
					CTX = 0;
					break;
				}
				// rz_egg_printf (egg, " %s:\n", get_frame_label (0));
				if (egg->lang.nested_callname[CTX] && strstr(egg->lang.nested_callname[CTX], "if") &&
					strstr(egg->lang.elem, "else")) {
					*egg->lang.elem = '\x00';
					egg->lang.elem_n = 0;
					int idx = egg->lang.nestedi[CTX] - 1;
					if (idx >= 0 && idx < 32) {
						RZ_FREE(egg->lang.ifelse_table[CTX][idx]);
						egg->lang.ifelse_table[CTX][idx] =
							rz_str_newf("  __end_%d_%d_%d",
								egg->lang.nfunctions, CTX, egg->lang.nestedi[CTX]);
					}
				}
				rz_egg_printf(egg, "  __begin_%d_%d_%d:\n",
					egg->lang.nfunctions, CTX, egg->lang.nestedi[CTX]); // %s:\n", get_frame_label (0));
			}
			rcc_context(egg, 1);
			elem_clear(egg);
			break;
		case '}':
			if (CTX <= 0 || CTX >= (int)RZ_ARRAY_SIZE(egg->lang.nested)) {
				RZ_LOG_ERROR("egg: unexpected '}'\n");
				break;
			}
			egg->lang.endframe = egg->lang.nested[CTX];
			if (egg->lang.endframe) {
				// XXX: use egg->lang.endframe[context]
				rz_egg_printf(egg, "%s", egg->lang.endframe);
				RZ_FREE(egg->lang.nested[CTX]);
				// RZ_FREE (egg->lang.endframe);
			}
			if (CTX > 1) {
				int idx = egg->lang.nestedi[CTX - 1] - 1;
				if (egg->lang.nested_callname[CTX - 1] && strstr(egg->lang.nested_callname[CTX - 1], "if") && idx >= 0 && idx < 32) {
					tmp_ptr = rz_str_newf("__ifelse_%d_%d", CTX - 1, idx);
					e->jmp(egg, tmp_ptr, 0);
					RZ_FREE(tmp_ptr); // mem leak
					RZ_FREE(egg->lang.ifelse_table[CTX - 1][idx]);
					egg->lang.ifelse_table[CTX - 1][idx] =
						rz_str_newf("__end_%d_%d_%d",
							egg->lang.nfunctions, CTX - 1, idx);
				}
				// if (nestede[CTX]) {
				// rz_egg_printf (egg, "%s:\n", nestede[CTX]);
				////nestede[CTX] = NULL;
				// } else {
				rz_egg_printf(egg, "  __end_%d_%d_%d:\n",
					egg->lang.nfunctions, CTX - 1, egg->lang.nestedi[CTX - 1] - 1);
				// get_end_frame_label (egg));
				// }
			}
			if (CTX > 0) {
				egg->lang.nbrackets++;
			}
			rcc_context(egg, -1);
			elem_clear(egg);
			if (CTX == 0) {
				rz_egg_printf(egg, "\n");
				// snprintf(str, 64, "__end_%d", egg->lang.nfunctions);
				// e->jmp(egg, str, 0);
				// edit this unnessary jmp to bypass tests
				for (i = 0; i < 32; i++) {
					for (j = 0; j < egg->lang.nestedi[i] && j < 32; j++) {
						if (egg->lang.ifelse_table[i][j]) {
							rz_egg_printf(egg, "  __ifelse_%d_%d:\n", i, j);
							e->jmp(egg, egg->lang.ifelse_table[i][j], 0);
							RZ_FREE(egg->lang.ifelse_table[i][j]);
						}
					}
				}
				// rz_egg_printf(egg, "  __end_%d:\n\n", egg->lang.nfunctions);
				// edit this unnessary jmp to bypass tests
				egg->lang.nbrackets = 0;
				egg->lang.nfunctions++;
			}
			break;
		case ':':
			if (egg->lang.oc == '\n' || egg->lang.oc == '}') {
				egg->lang.quoteline = '\n';
			} else {
				elem_append(egg, c);
			}
			break;
		case '#':
			if (egg->lang.oc == '\n') {
				egg->lang.skipline = 1;
			}
			break;
		case '/':
			if (egg->lang.oc == '/') {
				egg->lang.skipline = 1;
			} else {
				elem_append(egg, c);
			}
			break;
		default:
			elem_append(egg, c);
		}
		if (egg->lang.slurp) {
			if (egg->lang.elem_n) {
				ptr = egg->lang.elem;
				elem_terminate(egg);
				while (is_space(*ptr)) {
					ptr++;
				}
				rcc_fun(egg, ptr);
			}
			egg->lang.elem_n = 0;
		}
	}
	if (c != '\t' && c != ' ') {
		egg->lang.oc = c;
	}
	return 0;
}

/**
 * \brief Parse the next character of the program and emit the assembly of what is complete.
 * \return 0 to continue, 1 at the end of a data or inline block, or a negative number if the
 *         current statement is not supported
 */
RZ_API int rz_egg_lang_parsechar(RzEgg *egg, char c) {
	return parse_char(egg, c, 0);
}
