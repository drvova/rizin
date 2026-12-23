// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include <rz_bin.h>

typedef struct egg_c_config {
	const char *triplet; ///< `<os>-<arch>-<bits>`
	const char *exe_compiler; ///< special compiler to override the normal one.
	const char *add_cflags; ///< CFLAGS to append
	const char *add_ldflags; ///< LDFLAGS to append
	const char *asm_text_segment; ///< hardcoded `.text` segment name to use for dumping the compiled code.
	const char *asm_text_header; ///< hardcoded header of the assembly.
} egg_c_config_t;

// compilation environment
typedef struct c_env_s {
	const char *asm_text_segment; ///< hardcoded `.text` segment name to use for dumping the compiled code.
	const char *asm_text_header; ///< hardcoded header of the assembly.
	char *exe_objcopy; ///< objcopy as the start of a shell command
	char *exe_compiler; ///< compiler as the start of a shell command
	char *cflags; ///< compiler CFLAGS
	char *ldflags; ///< compiler LDFLAGS
} c_env_t;

const egg_c_config_t c_configs[] = {
	{
		/* triplet          */ "ios-arm-32",
		/* exe_compiler     */ "xcrun --sdk iphoneos gcc -arch armv7 -miphoneos-version-min=0.0",
		/* add_cflags       */ "-shared -c -pie -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-shared -c -pie",
		/* asm_text_segment */ "0.__TEXT.__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "b _main\n",
	},
	{
		/* triplet          */ "ios-arm-64",
		/* exe_compiler     */ "xcrun --sdk iphoneos gcc -arch arm64 -miphoneos-version-min=0.0",
		/* add_cflags       */ "-shared -c -pie -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-shared -c -pie",
		/* asm_text_segment */ "0.__TEXT.__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "b _main\n",
	},
	{
		/* triplet          */ "darwin-arm-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-O1 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-shared -c -pie",
		/* asm_text_segment */ "0..__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "b _main\n",
	},
	{
		/* triplet          */ "darwin-x86-32",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-arch i386 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-arch i386 -shared -c -pie",
		/* asm_text_segment */ "0..__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "jmp _main\n",
	},
	{
		/* triplet          */ "darwin-x86-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-arch x86_64 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-arch x86_64 -shared -c -pie",
		/* asm_text_segment */ "0..__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "jmp _main\n",
	},
	{
		/* triplet          */ "linux-arm-32",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -nostartfiles -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -nostartfiles",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "b main\n",
	},
	{
		/* triplet          */ "linux-arm-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -nostartfiles -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -nostartfiles",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "b main\n",
	},
	{
		/* triplet          */ "linux-x86-32",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -m32 -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -m32",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "jmp main\n",
	},
	{
		/* triplet          */ "linux-x86-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -m64 -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -m64",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "jmp main\n",
	},
};

/**
 * \brief Quotes \p path for the shell, and such that no program takes it for an option or a response file.
 */
static RZ_OWN char *egg_quote_path(RZ_NONNULL const char *path) {
	char *escaped = rz_str_escape_sh(path);
	if (!escaped) {
		return NULL;
	}
	const char *prefix = *path == '-' || *path == '@' ? "." RZ_SYS_DIR : "";
	char *quoted = rz_str_newf("\"%s%s\"", prefix, escaped);
	free(escaped);
	return quoted;
}

/**
 * \brief Finds a program and returns it as the start of a shell command, or NULL.
 *
 * The environment variable has priority over \p exes. It is the path of the program, or the
 * program and its arguments, as in `CC="ccache gcc"`.
 */
static RZ_OWN char *egg_find_executable(const char *env_name, const char *exes[], const size_t length) {
	char *output = rz_sys_getenv(env_name);
	if (RZ_STR_ISNOTEMPTY(output)) {
		if (rz_file_exists(output)) {
			char *quoted = egg_quote_path(output);
			free(output);
			return quoted;
		}
		rz_str_sanitize(output);
		return output;
	}
	free(output);

	for (size_t i = 0; i < length; i++) {
		output = rz_file_path(exes[i]);
		if (!output || RZ_STR_EQ(output, exes[i])) {
			free(output);
			continue;
		}
		char *quoted = egg_quote_path(output);
		free(output);
		return quoted;
	}
	return NULL;
}

static char *egg_find_compiler(const egg_c_config_t *config) {
	if (config->exe_compiler) {
		return rz_str_dup(config->exe_compiler);
	}

	const char *cc_exes[] = { "llvm-gcc", "clang", "gcc" };
	char *found = egg_find_executable("CC", cc_exes, RZ_ARRAY_SIZE(cc_exes));
	if (found) {
		return found;
	}
	RZ_LOG_ERROR("egg: Couldn't find a compiler! Please, set the 'CC' environment variable.\n");
	return NULL;
}

static char *egg_find_objcopy(void) {
	const char *objcopy_exes[] = { "objcopy", "gobjcopy" };
	char *found = egg_find_executable("OBJCOPY", objcopy_exes, RZ_ARRAY_SIZE(objcopy_exes));
	if (found) {
		return found;
	}
	RZ_LOG_WARN("egg: Couldn't find a objcopy! You can set the 'OBJCOPY' environment variable.\n");
	return NULL;
}

static char *egg_find_sflib(RzPath *sys_path, const char *triplet) {
	char *sflib_path = rz_sys_getenv("SFLIBPATH");
	if (RZ_STR_ISNOTEMPTY(sflib_path)) {
		return sflib_path;
	}
	RZ_FREE(sflib_path);
	char *incdir = rz_path_incdir(sys_path);
	sflib_path = rz_str_newf(RZ_JOIN_4_PATHS("%s", "sflib", "%s", "sflib.h"), incdir, triplet);
	free(incdir);

	return sflib_path;
}

static char *egg_get_cflags(const egg_c_config_t *config, RzPath *sys_path, const char *triplet) {
	char *sflib_path = egg_find_sflib(sys_path, triplet);
	char *sflib_quoted = egg_quote_path(rz_str_get(sflib_path));
	char *env_cflags = rz_sys_getenv("CFLAGS");
	char *cflags = rz_str_newf("%s %s"
				   " -fno-stack-protector"
				   " -nostdinc"
				   " -fPIC"
				   " -fPIE"
				   " -include %s"
				   " -S",
		rz_str_get(env_cflags), rz_str_get(config->add_cflags), rz_str_get(sflib_quoted));
	free(sflib_quoted);
	free(sflib_path);
	free(env_cflags);
	return cflags;
}

static char *egg_get_ldflags(const egg_c_config_t *config, RzPath *sys_path) {
	char *env_ldflags = rz_sys_getenv("LDFLAGS");
	char *ldflags = rz_str_newf("%s %s"
				    " -fno-stack-protector"
				    " -nostdlib"
				    " -fPIC"
				    " -fPIE",
		rz_str_get(env_ldflags), rz_str_get(config->add_ldflags));
	free(env_ldflags);
	return ldflags;
}

static void egg_c_env_free(c_env_t *env) {
	if (!env) {
		return;
	}

	free(env->exe_objcopy);
	free(env->exe_compiler);
	free(env->cflags);
	free(env->ldflags);
	free(env);
}

static c_env_t *egg_c_env_new(RzPath *sys_path, const char *arch, const char *os, int bits) {
	char triplet[256] = { 0 };
	const egg_c_config_t *config = NULL;

	rz_strf(triplet, "%s-%s-%d", os, arch, bits);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(c_configs); ++i) {
		config = &c_configs[i];
		if (RZ_STR_EQ(triplet, config->triplet)) {
			break;
		}
		config = NULL;
	}

	if (!config) {
		return NULL;
	}

	c_env_t *env = RZ_NEW0(c_env_t);
	if (!env) {
		return NULL;
	}

	env->asm_text_segment = config->asm_text_segment;
	env->asm_text_header = config->asm_text_header;
	// heap allocated below
	env->exe_objcopy = egg_find_objcopy();
	env->exe_compiler = egg_find_compiler(config);
	env->cflags = egg_get_cflags(config, sys_path, triplet);
	env->ldflags = egg_get_ldflags(config, sys_path);

	if (!env->exe_compiler ||
		!env->cflags ||
		!env->ldflags) {
		egg_c_env_free(env);
		return NULL;
	}

	return env;
}

// strips any line containing the keyword
static void egg_str_strip_line(char *input, size_t input_len, const char *key) {
	size_t klen = strlen(key);
	const char *end = input + input_len;
	const char *cur = input;
	while (cur < end) {
		const char *newline = strchr(cur, '\n');
		if (!newline) {
			newline = end;
		}

		const char *found = (const char *)rz_mem_mem((const ut8 *)cur, newline - cur, (const ut8 *)key, klen);
		if (found) {
			memset((char *)cur, ' ', newline - cur);
		}
		cur = newline + 1;
	}
}

static bool egg_append_tmp_to_assembly_file(const char *outfile_tmp, const char *assembly_file) {
	size_t buffer_size = 0;
	char *buffer = rz_file_slurp(outfile_tmp, &buffer_size);
	if (!buffer) {
		RZ_LOG_ERROR("egg: Could not open '%s'.\n", outfile_tmp);
		goto fail;
	}
	buffer = rz_str_replace(buffer, "rdata", "text", false);
	buffer = rz_str_replace(buffer, "rodata", "text", false);
	buffer = rz_str_replace(buffer, "get_pc_thunk.bx", "__getesp__", true);

	const char *words[] = { ".cstring", "size", "___main", "section", "__alloca", "zero", "cfi" };
	// the replaced words were longer
	buffer_size = strlen(buffer);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(words); i++) {
		egg_str_strip_line(buffer, buffer_size, words[i]);
	}

	if (!rz_file_dump(assembly_file, (const ut8 *)buffer, (int)buffer_size, true)) {
		RZ_LOG_ERROR("egg: Error while opening %s\n", assembly_file);
		goto fail;
	}

	free(buffer);
	return true;

fail:
	free(buffer);
	return false;
}

/**
 * \brief Runs `<program> <options> "<infile>" <out_option> "<outfile>"` in the shell.
 */
static bool egg_run_program(const char *program, const char *options, const char *infile, const char *out_option, const char *outfile) {
	char *infile_quoted = egg_quote_path(infile);
	char *outfile_quoted = egg_quote_path(outfile);
	char *cmd = infile_quoted && outfile_quoted ? rz_str_newf("%s %s %s %s %s", program, options, infile_quoted, out_option, outfile_quoted) : NULL;
	free(infile_quoted);
	free(outfile_quoted);
	if (!cmd) {
		return false;
	}
	RZ_LOG_INFO("egg: executing command: %s\n", cmd);
	int rc = rz_sys_system(cmd);
	free(cmd);
	// when zero, then no error.
	return !rc;
}

/**
 * \brief Writes the bytes of the text section of \p infile_obj to \p outfile_text.
 *
 * \return false when the section is missing, empty or cut short by the end of the file.
 */
static bool egg_link_object_via_rz_bin(const c_env_t *env, const char *infile_obj, const char *outfile_text) {
	bool ok = false;
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_slurp(infile_obj);
	if (!bin || !buf) {
		goto end;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = infile_obj;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	const RzPVector *sections = bf ? rz_bin_object_get_sections_all(bf->o) : NULL;
	if (!sections) {
		goto end;
	}
	void **it;
	rz_pvector_foreach (sections, it) {
		RzBinSection *section = *it;
		if (!RZ_STR_EQ(section->name, env->asm_text_segment)) {
			continue;
		}
		RzBuffer *text = rz_buf_new_slice(bf->buf, section->paddr, section->size);
		// A slice ends with the file, so a shorter one means a truncated section
		ok = text && section->size && rz_buf_size(text) == section->size && rz_buf_dump(text, outfile_text);
		rz_buf_free(text);
		break;
	}
end:
	rz_buf_free(buf);
	rz_bin_free(bin);
	return ok;
}

static bool egg_link_object(const c_env_t *env, const char *infile_obj, const char *outfile_text) {
	if (egg_link_object_via_rz_bin(env, infile_obj, outfile_text)) {
		return true;
	} else if (RZ_STR_ISEMPTY(env->exe_objcopy)) {
		return false;
	}
	RZ_LOG_WARN("egg: cannot dump the '%s' section of %s, using objcopy instead.\n", env->asm_text_segment, infile_obj);
	return egg_run_program(env->exe_objcopy, "-j .text -O binary", infile_obj, "", outfile_text);
}

/**
 * \brief Creates a new directory for temporary files, in which only the current user can create files.
 */
static RZ_OWN char *egg_new_temporary_directory(void) {
	const int attempts = 16;
	for (int i = 0; i < attempts; i++) {
		char *directory = rz_file_temp("rz_egg");
		// fails if anything with this name exists, also a link
		if (!directory || rz_sys_mkdir(directory)) {
			return directory;
		}
		const bool is_used = rz_file_exists(directory);
		free(directory);
		if (!is_used) {
			return NULL;
		}
	}
	return NULL;
}

/**
 * \brief Writes the machine code of \p source_file to the new file \p outfile_text. Creates its other files in \p directory.
 */
static bool egg_compile_c_source(const c_env_t *env, const char *source_file, const char *directory, const char *outfile_text) {
	bool ok = false;
	char *outfile_tmp = rz_file_path_join(directory, "egg.tmp");
	char *outfile_asm = rz_file_path_join(directory, "egg.s");
	char *outfile_obj = rz_file_path_join(directory, "egg.o");
	char *outfile_bin = rz_file_path_join(directory, "egg.text");
	if (!outfile_tmp || !outfile_asm || !outfile_obj || !outfile_bin) {
		RZ_LOG_ERROR("egg: failed to allocate memory\n");
	} else if (!rz_file_dump(outfile_asm, (const ut8 *)env->asm_text_header, strlen(env->asm_text_header), false)) {
		RZ_LOG_ERROR("egg: Error while opening %s\n", outfile_asm);
	} else if (!egg_run_program(env->exe_compiler, env->cflags, source_file, "-o", outfile_tmp)) {
		RZ_LOG_ERROR("egg: failed to compile source file: %s\n", source_file);
	} else if (!egg_append_tmp_to_assembly_file(outfile_tmp, outfile_asm)) {
		RZ_LOG_ERROR("egg: failed to append '%s' to %s\n", outfile_tmp, outfile_asm);
	} else if (!egg_run_program(env->exe_compiler, env->ldflags, outfile_asm, "-o", outfile_obj)) {
		RZ_LOG_ERROR("egg: failed to compile to object file: %s\n", outfile_asm);
	} else if (!egg_link_object(env, outfile_obj, outfile_bin) || !rz_file_copy(outfile_bin, outfile_text)) {
		RZ_LOG_ERROR("egg: failed to link object: %s\n", outfile_obj);
	} else {
		ok = true;
	}

	rz_file_rm(outfile_tmp);
	rz_file_rm(outfile_asm);
	rz_file_rm(outfile_obj);
	rz_file_rm(outfile_bin);
	free(outfile_tmp);
	free(outfile_asm);
	free(outfile_obj);
	free(outfile_bin);
	return ok;
}

/**
 * \brief      Compiles a given C source and returns the path of a file with the raw bytes of the compiled code.
 *
 * All files are created in the directory for temporary files, none next to the source.
 *
 * \param[in]  source_file  The file
 * \param[in]  arch         The arch name
 * \param[in]  os           The operating system
 * \param[in]  bits         The arch bits
 * \param      sys_path     The system path
 *
 * \return     The path of a new temporary file, which the caller has to remove, or NULL on failure.
 */
RZ_API RZ_OWN char *rz_egg_compile_c_source(RZ_NONNULL const char *source_file, RZ_NONNULL const char *arch, RZ_NONNULL const char *os, int bits, RZ_BORROW RZ_NONNULL RzPath *sys_path) {
	rz_return_val_if_fail(sys_path && source_file && arch && os, NULL);

	c_env_t *env = egg_c_env_new(sys_path, arch, os, bits);
	if (!env) {
		RZ_LOG_ERROR("egg: failed to initialize C environment for '%s-%s-%d'\n", os, arch, bits);
		return NULL;
	}

	char *outfile_text = NULL;
	char *directory = egg_new_temporary_directory();
	int fd = directory ? rz_file_mkstemp("egg", &outfile_text) : -1;
	if (fd < 0) {
		RZ_LOG_ERROR("egg: failed to create the temporary files\n");
	} else {
		close(fd);
		if (!egg_compile_c_source(env, source_file, directory, outfile_text)) {
			rz_file_rm(outfile_text);
			RZ_FREE(outfile_text);
		}
	}
	rz_file_rm(directory);
	free(directory);
	egg_c_env_free(env);
	return outfile_text;
}
