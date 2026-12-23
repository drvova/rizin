// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>
#include <fcntl.h>
#include <ctype.h>
#include <limits.h>
#include "sdb.h"
#include "sdb_private.h"
#include <rz_util.h>

typedef struct {
	char *buf;
	int len;
	int size;
} StrBuf;

static StrBuf *strbuf_new(void) {
	return calloc(sizeof(StrBuf), 1);
}

static StrBuf *strbuf_append(StrBuf *sb, const char *str, const int nl) {
	if (!sb || !str || nl < 0) {
		return sb;
	}
	int len = strlen(str);
	if ((sb->len + len + 2) >= sb->size) {
		int newsize = sb->size + len + 256;
		char *b = realloc(sb->buf, newsize);
		/// TODO perform free and force all callers to update the ref?
		if (!b) {
			return NULL;
		}
		sb->buf = b;
		sb->size = newsize;
	}
	if (sb->buf && str) {
		memcpy(sb->buf + sb->len, str, len);
		sb->len += len;
	}
	if (sb->buf && nl) {
		sb->buf[sb->len++] = '\n';
		len++;
	}
	if (sb->buf) {
		sb->buf[sb->len] = 0;
	}
	return sb;
}

static StrBuf *strbuf_free(StrBuf *sb) {
	free(sb->buf);
	free(sb);
	return NULL;
}

RZ_API int sdb_queryf(Sdb *s, const char *fmt, ...) {
	char string[4096];
	int ret;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(string, sizeof(string), fmt, ap);
	ret = sdb_query(s, string);
	va_end(ap);
	return ret;
}

RZ_API char *sdb_querysf(Sdb *s, char *buf, size_t buflen, const char *fmt, ...) {
	char string[4096];
	char *ret;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(string, sizeof(string), fmt, ap);
	ret = sdb_querys(s, buf, buflen, string);
	va_end(ap);
	return ret;
}

// TODO: Reimplement as a function with optimized concat
#define out_concat(x) \
	if (x && *x) { \
		strbuf_append(out, x, 1); \
	}

typedef struct {
	StrBuf *out;
	int encode;
	const char *root;
} ForeachListUser;

static bool foreach_list_cb(void *user, const SdbKv *kv) {
	ForeachListUser *rlu = user;
	if (!rlu) {
		return false;
	}
	char *line;
	int rlen;
	ut8 *v2 = NULL;
	const char *root = rlu->root;
	const char *k = sdbkv_key(kv);
	ut32 klen = sdbkv_key_len(kv);
	const char *v = sdbkv_value(kv) ? sdbkv_value(kv) : "";
	ut32 vlen = sdbkv_value_len(kv);
	if (rlu->encode) {
		v2 = sdb_decode(v, NULL);
		if (v2) {
			v = (const char *)v2;
			vlen = strlen(v);
		}
	}
	if (root) {
		rlen = strlen(root);
		line = malloc(klen + vlen + rlen + 3);
		if (!line) {
			free(v2);
			return false;
		}
		memcpy(line, root, rlen);
		line[rlen] = '/'; /*append the '/' at the end of the namespace */
		memcpy(line + rlen + 1, k, klen);
		line[rlen + klen + 1] = '=';
		memcpy(line + rlen + klen + 2, v, vlen + 1);
	} else {
		line = malloc(klen + vlen + 2);
		if (!line) {
			free(v2);
			return false;
		}
		memcpy(line, k, klen);
		line[klen] = '=';
		memcpy(line + klen + 1, v, vlen + 1);
	}
	strbuf_append(rlu->out, line, 1);
	free(v2);
	free(line);
	return true;
}

// Append all items of ns and of the namespaces in it. root is the path of ns.
static void walk_namespace(StrBuf *sb, const char *root, const SdbNs *ns, const SdbAncestor *parent, int encode) {
	RzListIter *it;
	SdbNs *n;
	ForeachListUser user = { sb, encode, root };
	if (!ns->sdb || sdb_is_ancestor(parent, ns->sdb)) {
		return;
	}
	const SdbAncestor self = { ns->sdb, parent };
	/*Pick all key=value in the local ns*/
	sdb_foreach(ns->sdb, foreach_list_cb, &user);

	/*Pick "sub"-ns*/
	rz_list_foreach (ns->sdb->ns, it, n) {
		char *path = rz_str_newf("%s/%s", root, n->name);
		if (path) {
			walk_namespace(sb, path, n, &self, encode);
			free(path);
		}
	}
}

// Append a result and put it into the buffer of the caller as well
static void append_result(StrBuf *out, char *buf, size_t len, const char *result) {
	strbuf_append(out, result, 1);
	if (buf) {
		snprintf(buf, len, "%s", result);
	}
}

/**
 * \brief Execute commands which are separated by ';'.
 * \param r Database.
 * \param buf Optional buffer of \p len bytes, which receives numbers and whole arrays or gets empty
 * after a command that stores something. It is the input if \p _cmd is NULL.
 * \param _cmd Commands.
 * \return The output of all commands, which the caller has to free, or NULL if there is none.
 */
RZ_API char *sdb_querys(Sdb *r, char *buf, size_t len, const char *_cmd) {
	int i, ok, is_ref = 0, encode = 0;
	const char *q, *val = NULL;
	char *eq, *p, *next, *quot, *slash, *res,
		*cmd = NULL, *newcmd = NULL, *original_cmd = NULL;
	StrBuf *out;
	Sdb *s = r;
	ut64 n;
	if (!s || (!_cmd && !buf)) {
		return NULL;
	}
	cmd = original_cmd = strdup(_cmd ? _cmd : buf);
	if (!cmd) {
		return NULL;
	}
	if ((int)len < 1) {
		buf = NULL;
	}
	out = strbuf_new();
	if (!out) {
		free(original_cmd);
		return NULL;
	}
	next = NULL;
repeat:
	/* skip spaces */
	while (*cmd && (*cmd == ' ' || *cmd == '\t')) {
		cmd++;
	}
	s = r;
	p = cmd;
	eq = NULL;
	encode = 0;
	is_ref = 0;
	quot = NULL;
	if (*p == '#') {
		p++;
		next = strchr(p, ';');
		if (next) {
			*next = 0;
		}
		char k[12];
		rz_strf(k, "0x%08x\n", sdb_hash(p));
		strbuf_append(out, k, 1);
		if (next) {
			*next = ';';
		}
		goto runNext;
	} else if (*p == '%') {
		encode = 1;
		cmd++;
		p++;
	}
	if (next)
		*next = ';';
	eq = strchr(p, '=');
	next = strchr(p, ';');
	if (eq && next && next < eq) {
		// it belongs to the next command
		eq = NULL;
	}
	if (eq) {
		*eq++ = 0;
		if (*eq == '$') {
			next = strchr(eq + 1, ';');
			if (next)
				*next = 0;
			val = sdb_const_get(s, eq + 1);
			if (!val) {
				eprintf("No value for '%s'\n", eq + 1);
				goto fail;
			}
			if (next)
				*next = ';';
			is_ref = 1; // protect readonly buffer from being processed
		} else {
			val = eq;
		}
	} else {
		val = NULL;
	}
	if (!is_ref) {
		next = (char *)strchr(val ? val : cmd, ';');
	}
	// if (!val) val = eq;
	if (!is_ref && val && *val == '"') {
		val++;
		// TODO: escape \" too
		quot = (char *)val;
	next_quote:
		quot = strchr(quot, '"');
		if (quot) {
			if (*(quot - 1) == '\\') {
				memmove(quot - 1, quot, strlen(quot) + 1);
				goto next_quote;
			}
			*quot++ = 0; // crash on read only mem!!
		} else {
			eprintf("Missing quote\n");
			*eq++ = 0;
			out = strbuf_free(out);
			goto fail;
		}
		next = strchr(quot, ';');
	} else {
		quot = NULL;
	}
	if (next) {
		*next = 0;
	}
	slash = strchr(cmd, '/');
	while (slash) {
		*slash = 0;
		s = sdb_ns(s, cmd, eq ? 1 : 0);
		if (!s) {
			eprintf("Cant find namespace %s\n", cmd);
			out = strbuf_free(out);
			goto fail;
		}
		cmd = slash + 1;
		slash = strchr(cmd, '/');
	}
	if (*cmd == '?') {
		const char *val = sdb_const_get(s, cmd + 1);
		const char *type = sdb_type(val);
		out_concat(type);
	} else if (*cmd == '*') {
		if (!strcmp(cmd, "***")) {
			RzListIter *it;
			SdbNs *ns;
			rz_list_foreach (s->ns, it, ns) {
				walk_namespace(out, ns->name, ns, NULL, encode);
			}
			goto fail;
		} else if (!strcmp(cmd, "**")) {
			RzListIter *it;
			SdbNs *ns;
			rz_list_foreach (s->ns, it, ns) {
				out_concat(ns->name);
			}
			goto fail;
		} else if (!strcmp(cmd, "*")) {
			ForeachListUser user = { out, encode, NULL };
			RzPVector *items = sdb_get_items(s, true);
			void **iter;
			rz_pvector_foreach (items, iter) {
				SdbKv *kv = *iter;
				foreach_list_cb(&user, kv);
			}
			rz_pvector_free(items);
			goto fail;
		}
	}
	if (*cmd == '[') {
		char *tp = strchr(cmd, ']');
		if (!tp) {
			eprintf("Missing ']'.\n");
			goto fail;
		}
		*tp++ = 0;
		p = tp;
	} else {
		p = cmd;
	}
	if (*cmd == '$') {
		free(newcmd);
		char *nc = sdb_get(s, cmd + 1);
		cmd = newcmd = (nc) ? nc : strdup("");
	}
	// cmd = val
	// cmd is key and val is value
	if (*cmd == '.') {
		if (s->options & SDB_OPTION_FS) {
			if (!sdb_query_file(s, cmd + 1)) {
				eprintf("sdb: cannot open '%s'\n", cmd + 1);
				goto fail;
			}
		} else {
			eprintf("sdb: filesystem access disabled in config\n");
		}
	} else if (*cmd == '~') { // delete
		if (cmd[1] == '~') { // grep
			void **it;
			RzPVector *items = sdb_get_items_match(s, cmd + 2, false);
			rz_pvector_foreach (items, it) {
				SdbKv *kv = *it;
				strbuf_append(out, sdbkv_key(kv), 0);
				strbuf_append(out, "=", 0);
				strbuf_append(out, sdbkv_value(kv) ? sdbkv_value(kv) : "", 1);
			}
			fflush(stdout);
			rz_pvector_free(items);
		} else {
			sdb_unset_like(s, cmd + 1);
		}
	} else if (*cmd == '+' || *cmd == '-') {
		if (buf) {
			*buf = 0;
		}
		if (cmd[1] == '[') {
			const char *eb = strchr(cmd, ']');
			if (!eb) {
				eprintf("Missing ']'.\n");
				goto fail;
			}
			int idx = sdb_atoi(cmd + 2);
			/* +[idx]key=n */
			/* -[idx]key=n */
			ut64 curnum = 0;
			if (!sdb_array_get_num(s, eb + 1, idx, &curnum)) {
				goto fail;
			}
			if (eq) {
				/* +[idx]key=n  -->  key[idx] += n */
				/* -[idx]key=n  -->  key[idx] -= n */
				st64 n = sdb_atoi(eq);
				if (*cmd == '+') {
					curnum += n;
				} else if (*cmd == '-') {
					curnum -= n;
				} else {
					// never happens
				}
				sdb_array_set_num(s, eb + 1, idx, curnum);
			} else {
				/* +[idx]key    -->  key[idx] + 1 */
				/* -[idx]key    -->  key[idx] - 1 */
				char *nstr, numstr[128];
				if (*cmd == '+') {
					curnum++;
				} else if (*cmd == '-') {
					curnum--;
				} else {
					// never happens
				}
				nstr = sdb_itoa(curnum, numstr, 10);
				strbuf_append(out, nstr, 1);
			}
		} else if (val) {
			if (sdb_isnum(val)) {
				int op = *cmd;
				ut64 d;
				if (*val == '-') {
					if (*cmd == '-') {
						op = '+';
					} else {
						op = '-';
					}
					d = sdb_atoi(val + 1);
				} else {
					d = sdb_atoi(val);
				}
				if (op == '+') {
					sdb_num_inc(s, cmd + 1, d);
				} else {
					sdb_num_dec(s, cmd + 1, d);
				}
			} else {
				if (*cmd == '+') {
					sdb_concat(s, cmd + 1, val);
				} else {
					sdb_uncat(s, cmd + 1, val);
				}
			}
		} else {
			int base = sdb_num_base(sdb_const_get(s, cmd + 1));
			if (*cmd == '+') {
				n = sdb_num_inc(s, cmd + 1, 1);
			} else {
				n = sdb_num_dec(s, cmd + 1, 1);
			}
			char number[SDB_NUM_BUFSZ];
			// keep base
			append_result(out, buf, len, base == 16 ? rz_strf(number, "0x%" PFMT64x, n) : rz_strf(number, "%" PFMT64u, n));
		}
	} else if (*cmd == '[') {
		// [?] - count elements of array
		if (cmd[1] == '?') {
			// if (!eq) ...
			char count[16];
			append_result(out, buf, len, rz_strf(count, "%d", sdb_array_length(s, p)));
		} else if (cmd[1] == '!') {
			if (cmd[2] == '+') {
				// [!+]key=aa	# add_sorted
				sdb_array_add_sorted(s, p, val);
			} else {
				// [!]key		# sort
				sdb_array_sort(s, p);
			}
		} else if (cmd[1] == '#') {
			// [#+]key=num	# add_sorted_num
			if (cmd[2] == '+') {
				// [#]key		# sort_num
				sdb_array_add_sorted_num(s, p, sdb_atoi(val));
			} else {
				sdb_array_sort_num(s, p);
			}
		} else if (cmd[1] == '+' || cmd[1] == '-') {
			if (cmd[1] == cmd[2]) {
				// stack
				if (cmd[1] == '-' && eq) {
					/* invalid syntax */
				} else if (cmd[1] == '+' && !eq) {
					/* invalid syntax */
				} else {
					if (eq) {
						sdb_array_push(s, p, val);
					} else {
						char *ret = sdb_array_pop(s, p);
						out_concat(ret);
						free(ret);
					}
				}
			} else
				// [+]foo        remove first element */
				// [+]foo=bar    ADD */
				// [-]foo        POP */
				// [-]foo=xx     REMOVE (=xx ignored) */
				if (!cmd[2] || cmd[2] == ']') {
					// insert
					if (eq) {
						if (cmd[1] == '+') {
							// [+]K=1
							sdb_array_add(s, p, val);
						} else {
							// [-]K= = remove first element
							sdb_array_remove(s, p, val);
						}
						// return NULL;
					} else {
						char *ret;
						if (cmd[1] == '+') {
							// [+]K = remove first element
							// XXX: this is a little strange syntax to remove an item
							ret = sdb_array_get(s, p, 0);
							if (ret && *ret) {
								out_concat(ret);
							}
							// (+)foo :: remove first element
							sdb_array_delete(s, p, 0);
						} else {
							// [-]K = remove last element
							ret = sdb_array_get(s, p, -1);
							if (ret && *ret) {
								out_concat(ret);
							}
							// (-)foo :: remove last element
							sdb_array_delete(s, p, -1);
						}
						free(ret);
					}
				} else {
					// get/set specific element in array
					i = RZ_MAX(atoi(cmd + 1), -ST32_MAX);
					if (eq) {
						/* [+3]foo=bla */
						if (i < 0) {
							char *tmp = sdb_array_get(s, p, -i);
							if (tmp) {
								if (encode) {
									char *newtmp = (void *)sdb_decode(tmp, NULL);
									if (!newtmp) {
										free(tmp);
										goto fail;
									}
									free(tmp);
									tmp = newtmp;
								}
								ok = 0;
								out_concat(tmp);
								sdb_array_delete(s, p, -i);
								free(tmp);
							} else
								goto fail;
						} else {
							if (encode) {
								val = sdb_encode((const ut8 *)val, -1);
							}
							ok = cmd[1] ? ((cmd[1] == '+') ? sdb_array_insert(s, p, i, val) : sdb_array_set(s, p, i, val)) : sdb_array_delete(s, p, i);
							if (encode) {
								free((void *)val);
								val = NULL;
							}
						}
						if (ok && buf) {
							*buf = 0;
						}
					} else {
						if (i == 0) {
							/* [-b]foo */
							if (cmd[1] == '-') {
								sdb_array_remove(s, p, cmd + 2);
							} else {
								eprintf("TODO: [b]foo -> get index of b key inside foo array\n");
								//	sdb_array_dels (s, p, cmd+1, 0);
							}
						} else if (i < 0) {
							/* [-3]foo */
							char *tmp = sdb_array_get(s, p, -i);
							if (tmp && *tmp) {
								out_concat(tmp);
								sdb_array_delete(s, p, -i);
							}
							free(tmp);
						} else {
							/* [+3]foo */
							char *tmp = sdb_array_get(s, p, i);
							if (tmp && *tmp) {
								out_concat(tmp);
							}
							free(tmp);
						}
					}
				}
		} else {
			if (eq) {
				/* [3]foo=bla */
				char *sval = (char *)val;
				if (encode) {
					sval = sdb_encode((const ut8 *)val, -1);
				}
				if (cmd[1]) {
					int idx = atoi(cmd + 1);
					ok = sdb_array_set(s, p, idx, sval);
					// TODO: handle when idx > sdb_alen
					if (encode)
						free(sval);
				} else {
					if (encode) {
						ok = sdb_set_owned(s, p, sval);
					} else {
						ok = sdb_set(s, p, sval);
					}
				}
				if (ok && buf) {
					*buf = 0;
				}
			} else {
				/* [3]foo */
				const char *sval = sdb_const_get(s, p);
				char *text;
				if (cmd[1]) {
					i = atoi(cmd + 1);
					text = sdb_array_get(s, p, i);
				} else {
					if (!sval) {
						goto fail;
					}
					text = strdup(sval);
					if (!text) {
						goto fail;
					}
					for (i = 0; text[i]; i++) {
						if (text[i] == SDB_RS && text[i + 1]) {
							text[i] = '\n';
						}
					}
					if (buf && strlen(text) < len) {
						strcpy(buf, text);
					}
				}
				if (encode) {
					char *decoded = (char *)sdb_decode(text, NULL);
					if (decoded) {
						free(text);
						text = decoded;
					}
				}
				out_concat(text);
				free(text);
			}
		}
	} else {
		if (eq) {
			// 1 0 kvpath=value
			if (encode) {
				val = sdb_encode((const ut8 *)val, -1);
			}
			char *trimmed = NULL;
			if (isspace((ut8)*val)) {
				while (isspace((ut8)*val)) {
					val++;
				}
				// The value can be the one which is replaced ("a=$a").
				val = trimmed = strdup(val);
			}
			int i = strlen(cmd) - 1;
			while (i >= 0 && isspace(cmd[i])) {
				cmd[i] = '\0';
				i--;
			}
			ok = sdb_set(s, cmd, val);
			free(trimmed);
			if (encode) {
				free((void *)val);
				val = NULL;
			}
			if (ok && buf) {
				*buf = 0;
			}
		} else {
			// 0 0 kvpath
			// sdbget
			if ((q = sdb_const_get(s, cmd))) {
				if (encode) {
					q = (void *)sdb_decode(q, NULL);
				}
				out_concat(q);
				if (encode) {
					free((void *)q);
				}
			}
		}
	}
runNext:
	if (next) {
		cmd = next + 1;
		encode = 0;
		goto repeat;
	}
fail:
	if (out) {
		res = out->buf;
		free(out);
	} else {
		res = NULL;
	}
	free(original_cmd);
	free(newcmd);
	return res;
}

RZ_API int sdb_query(Sdb *s, const char *cmd) {
	char buf[1024], *out;
	int must_save = ((*cmd == '~') || strchr(cmd, '='));
	out = sdb_querys(s, buf, sizeof(buf) - 1, cmd);
	if (out) {
		if (*out) {
			puts(out);
		}
		if (out != buf) {
			free(out);
		}
	}
	return must_save;
}

RZ_API int sdb_query_lines(Sdb *s, const char *cmd) {
	char *o, *p, *op;
	if (!s || !cmd) {
		return 0;
	}
	op = strdup(cmd);
	if (!op) {
		return 0;
	}
	p = op;
	do {
		o = strchr(p, '\n');
		if (o) {
			*o = 0;
		}
		(void)sdb_query(s, p);
		if (o) {
			p = o + 1;
		}
	} while (o);
	free(op);
	return 1;
}

static char *slurp(const char *file) {
	int ret, fd;
	char *text;
	long sz;
	if (!file || !*file)
		return NULL;
	fd = open(file, O_RDONLY);
	if (fd == -1) {
		return NULL;
	}
	sz = lseek(fd, 0, SEEK_END);
	if (sz < 0 || sz == LONG_MAX) {
		// the end of a directory can be LONG_MAX
		close(fd);
		return NULL;
	}
	lseek(fd, 0, SEEK_SET);
	text = malloc(sz + 1);
	if (!text) {
		close(fd);
		return NULL;
	}
	ret = read(fd, text, sz);
	if (ret != sz) {
		free(text);
		text = NULL;
	} else {
		text[sz] = 0;
	}
	close(fd);
	return text;
}

RZ_API int sdb_query_file(Sdb *s, const char *file) {
	int ret = 0;
	char *txt = slurp(file);
	if (txt) {
		ret = sdb_query_lines(s, txt);
		free(txt);
	}
	return ret;
}
