// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// use the same max depth as pj
#define STRUCT_YAML_MAX_DEPTH   RZ_PRINT_JSON_DEPTH_LIMIT
#define STRUCT_YAML_MAX_PAD_LEN (STRUCT_YAML_MAX_DEPTH << 1)

typedef struct struct_yaml_printer_t {
	RzStrBuf sb;
	size_t depth;
	size_t skipped; ///< Number of open structures which exceed the max depth.
	bool too_deep; ///< The max depth was exceeded, so the output is incomplete.
	bool first; ///< Nothing follows the `-` of the innermost array element yet.
	ut8 stack[STRUCT_YAML_MAX_DEPTH];
	char pad[STRUCT_YAML_MAX_PAD_LEN];
} StructYamlPrinter;

static inline bool builder_yaml_is_array(const StructYamlPrinter *yaml) {
	return yaml->stack[yaml->depth - 1] == RZ_STRUCTURED_DATA_BLOCK_ARRAY;
}

static inline bool builder_yaml_was_array(const StructYamlPrinter *yaml) {
	return yaml->depth > 1 && yaml->stack[yaml->depth - 2] == RZ_STRUCTURED_DATA_BLOCK_ARRAY;
}

static void builder_yaml_add_padding(StructYamlPrinter *yaml) {
	rz_strbuf_append_n(&yaml->sb, yaml->pad, (yaml->depth - 1) << 1);
}

/**
 * \brief Start a key or an array element.
 *
 * The first one of a structure in an array is on the same line as the `-` of
 * the structure.
 */
static void builder_yaml_begin_entry(StructYamlPrinter *yaml) {
	if (yaml->first && builder_yaml_was_array(yaml)) {
		rz_strbuf_append(&yaml->sb, " ");
	} else {
		builder_yaml_add_padding(yaml);
	}
	yaml->first = false;
}

/**
 * \brief Start a value, which continues the line of its key or of its `-`.
 */
static void builder_yaml_begin_value(StructYamlPrinter *yaml) {
	if (builder_yaml_is_array(yaml)) {
		builder_yaml_begin_entry(yaml);
		rz_strbuf_append(&yaml->sb, "-");
	}
}

static void builder_yaml_init_printer(StructYamlPrinter *yaml) {
	memset(yaml, 0, sizeof(StructYamlPrinter));
	rz_strbuf_init(&yaml->sb);
	memset(yaml->pad, ' ', sizeof(yaml->pad));
}

static char *builder_yaml_fini_printer(StructYamlPrinter *yaml) {
	if (yaml->too_deep) {
		rz_strbuf_fini(&yaml->sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&yaml->sb);
}

static void builder_yaml_new_struct(RZ_NULLABLE void *user, RzStructuredDataBlock block, size_t n_elems) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;

	if (yaml->depth >= STRUCT_YAML_MAX_DEPTH) {
		if (!yaml->too_deep) {
			RZ_LOG_ERROR("yaml: maximum depth of %d exceeded\n", STRUCT_YAML_MAX_DEPTH);
		}
		yaml->too_deep = true;
		yaml->skipped++;
		return;
	}

	if (yaml->depth > 0) {
		builder_yaml_begin_value(yaml);
		if (n_elems < 1) {
			rz_strbuf_append(&yaml->sb, block == RZ_STRUCTURED_DATA_BLOCK_ARRAY ? " []\n" : " {}\n");
		} else if (builder_yaml_is_array(yaml)) {
			yaml->first = true;
		} else {
			rz_strbuf_append(&yaml->sb, "\n");
		}
	}
	yaml->depth++;
	yaml->stack[yaml->depth - 1] = (ut8)block;
}

static void builder_yaml_end_struct(RZ_NULLABLE void *user) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;
	if (yaml->skipped > 0) {
		yaml->skipped--;
		return;
	}
	yaml->depth--;
}

static void builder_yaml_key(RZ_NULLABLE void *user, RZ_NONNULL const char *key) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;

	builder_yaml_begin_entry(yaml);
	rz_strbuf_appendf(&yaml->sb, "%s:", key);
}

static void builder_yaml_val_unsigned(RZ_NULLABLE void *user, ut64 n, bool hex) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;

	builder_yaml_begin_value(yaml);
	if (hex) {
		rz_strbuf_appendf(&yaml->sb, " 0x%" PFMT64x "\n", n);
	} else {
		rz_strbuf_appendf(&yaml->sb, " %" PFMT64u "\n", n);
	}
}

static void builder_yaml_val_signed(RZ_NULLABLE void *user, st64 n) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;

	builder_yaml_begin_value(yaml);
	rz_strbuf_appendf(&yaml->sb, " %" PFMT64d "\n", n);
}

/**
 * \brief Append a formatted float using YAML's non-finite spellings.
 *
 * YAML interprets bare `nan` and `inf` as strings rather than numbers.
 */
static void builder_yaml_val_float_str(StructYamlPrinter *yaml, double d, const char *num) {
	if (isnan(d)) {
		num = ".nan";
	} else if (isinf(d)) {
		num = d < 0 ? "-.inf" : ".inf";
	}
	builder_yaml_begin_value(yaml);
	rz_strbuf_appendf(&yaml->sb, " %s\n", num);
}

static void builder_yaml_val_double(RZ_NULLABLE void *user, double d) {
	char num[RZ_NUM_FLOAT_STR_SIZE];
	builder_yaml_val_float_str((StructYamlPrinter *)user, d, rz_num_double_to_str(num, sizeof(num), d));
}

static void builder_yaml_val_float(RZ_NULLABLE void *user, float f) {
	char num[RZ_NUM_FLOAT_STR_SIZE];
	builder_yaml_val_float_str((StructYamlPrinter *)user, f, rz_num_float_to_str(num, sizeof(num), f));
}

static void builder_yaml_val_bool(RZ_NULLABLE void *user, bool b) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;

	builder_yaml_begin_value(yaml);
	rz_strbuf_append(&yaml->sb, b ? " true\n" : " false\n");
}

static bool builder_yaml_val_string_is_multiline(const char *s) {
	const char *current = strchr(s, '\n');
	// a block scalar loses blank lines at its end, so there must be more than that.
	return current && *rz_str_trim_head_ro(current);
}

static void builder_yaml_val_string_multiline(StructYamlPrinter *yaml, const char *s) {
	builder_yaml_begin_value(yaml);
	rz_strbuf_append(&yaml->sb, " |\n");

	do {
		builder_yaml_add_padding(yaml);
		rz_strbuf_append(&yaml->sb, "  ");
		const char *newline = strchr(s, '\n');
		if (!newline) {
			rz_strbuf_appendf(&yaml->sb, "%s\n", s);
			break;
		}
		// we append also the newline.
		newline++;
		rz_strbuf_append_n(&yaml->sb, s, newline - s);
		s = newline;
	} while (*s);
}

static void builder_yaml_val_string_singleline(StructYamlPrinter *yaml, const char *s) {
	char *escaped = rz_str_escape_utf8_for_json(s, -1);

	builder_yaml_begin_value(yaml);
	rz_strbuf_appendf(&yaml->sb, " \"%s\"\n", escaped);

	free(escaped);
}

static void builder_yaml_val_string(RZ_NULLABLE void *user, RZ_NONNULL const char *s) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;

	if (builder_yaml_val_string_is_multiline(s)) {
		builder_yaml_val_string_multiline(yaml, s);
	} else {
		builder_yaml_val_string_singleline(yaml, s);
	}
}

static void builder_yaml_val_null(RZ_NULLABLE void *user) {
	StructYamlPrinter *yaml = (StructYamlPrinter *)user;

	builder_yaml_begin_value(yaml);
	rz_strbuf_append(&yaml->sb, " null\n");
}

static const RzStructuredDataIterator builder_yaml_iterator = {
	.new_struct = builder_yaml_new_struct,
	.end_struct = builder_yaml_end_struct,
	.key = builder_yaml_key,
	.val_unsigned = builder_yaml_val_unsigned,
	.val_signed = builder_yaml_val_signed,
	.val_double = builder_yaml_val_double,
	.val_bool = builder_yaml_val_bool,
	.val_string = builder_yaml_val_string,
	.val_null = builder_yaml_val_null,
	.val_float = builder_yaml_val_float,
};
