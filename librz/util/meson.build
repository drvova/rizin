subdir('sdb/src')

rz_util_common_sources = [
  'alloc.c',
  'asn1_oids.c',
  'assert.c',
  'chmod.c',
  'compression.c',
  'ebcdic_tables.c',
  'file.c',
  'float/float.c',
  'getopt.c',
  'interrupt.c',
  'lib.c',
  'log.c',
  'path.c',
  'print.c',
  'regex.c',
  'signal.c',
  'subprocess.c',
  'sys.c',
  'syscmd.c',
  'table.c',
  'thread.c',
  'thread_cond.c',
  'thread_hash_table.c',
  'thread_iterators.c',
  'thread_lock.c',
  'thread_pool.c',
  'thread_queue.c',
  'thread_ring_buf.c',
  'thread_sem.c',
  'thread_types.c',
  'time.c',
  'unicode_blocks.c',
  'version.c',
  'w32-sys.c',
]
# C sources that have an Odin implementation in odin/. Exactly one of the two is
# built into the library.
rz_util_ported_sources = [
  'annotated_code.c',
  'ascii_table.c',
  'asn1.c',
  'asn1_str.c',
  'axml.c',
  'base16.c',
  'base32.c',
  'base36.c',
  'base64.c',
  'base85.c',
  'base91.c',
  'bits.c',
  'bitvector.c',
  'buf.c',
  'debruijn.c',
  'ebcdic.c',
  'event.c',
  'graph_algorithm.c',
  'graph_drawable.c',
  'graph_impl.c',
  'hex.c',
  'ht/ht_pp.c',
  'ht/ht_pu.c',
  'ht/ht_sp.c',
  'ht/ht_ss.c',
  'ht/ht_su.c',
  'ht/ht_up.c',
  'ht/ht_uu.c',
  'idpool.c',
  'intervaltree.c',
  'iterator.c',
  'itv.c',
  'json_indent.c',
  'json_parser.c',
  'lang_byte_array.c',
  'list.c',
  'luhn.c',
  'math.c',
  'mem.c',
  'mutual_info.c',
  'name.c',
  'pj.c',
  'pkcs7.c',
  'pkcs8.c',
  'protobuf.c',
  'punycode.c',
  'rbtree.c',
  'serialize_spaces.c',
  'set.c',
  'skiplist.c',
  'skyline.c',
  'spaces.c',
  'stack.c',
  'str.c',
  'str_constpool.c',
  'str_search.c',
  'str_trim.c',
  'strbuf.c',
  'strpool.c',
  'structured_data.c',
  'tree.c',
  'trie.c',
  'uleb128.c',
  'unicode.c',
  'unum.c',
  'utf16.c',
  'utf32.c',
  'utf8.c',
  'vector.c',
  'x509.c',
]
rz_util_sources = rz_util_common_sources
if use_odin
  # Tables which the C versions include directly.
  rz_util_sources += ['axml_resources.c', 'unicode_tables.c']
  rz_util_sources += custom_target('rz_util_odin',
    input: files(
      'odin/abi.odin',
      'odin/annotated_code.odin',
      'odin/ascii_table.odin',
      'odin/asn1.odin',
      'odin/asn1_string.odin',
      'odin/axml.odin',
      'odin/base16.odin',
      'odin/base32.odin',
      'odin/base36.odin',
      'odin/base64.odin',
      'odin/base85.odin',
      'odin/base91.odin',
      'odin/bits.odin',
      'odin/bitvector.odin',
      'odin/bitvector_arithmetic.odin',
      'odin/bitvector_convert.odin',
      'odin/buf.odin',
      'odin/buf_bytes.odin',
      'odin/buf_io.odin',
      'odin/buf_ref.odin',
      'odin/buf_sparse.odin',
      'odin/debruijn.odin',
      'odin/ebcdic.odin',
      'odin/event.odin',
      'odin/graph.odin',
      'odin/graph_algorithm.odin',
      'odin/graph_drawable.odin',
      'odin/graph_list.odin',
      'odin/graph_matrix.odin',
      'odin/hex.odin',
      'odin/ht.odin',
      'odin/ht_pp.odin',
      'odin/ht_pu.odin',
      'odin/ht_sp.odin',
      'odin/ht_ss.odin',
      'odin/ht_su.odin',
      'odin/ht_up.odin',
      'odin/ht_uu.odin',
      'odin/idpool.odin',
      'odin/intervaltree.odin',
      'odin/iterator.odin',
      'odin/itv.odin',
      'odin/json_indent.odin',
      'odin/json_parser.odin',
      'odin/lang_byte_array.odin',
      'odin/leb128.odin',
      'odin/list.odin',
      'odin/luhn.odin',
      'odin/math.odin',
      'odin/mem.odin',
      'odin/mutual_info.odin',
      'odin/name.odin',
      'odin/num.odin',
      'odin/num_format.odin',
      'odin/pj.odin',
      'odin/pkcs7.odin',
      'odin/pkcs8.odin',
      'odin/protobuf.odin',
      'odin/punycode.odin',
      'odin/rbtree.odin',
      'odin/rbtree_cont.odin',
      'odin/serialize_spaces.odin',
      'odin/set.odin',
      'odin/skiplist.odin',
      'odin/skyline.odin',
      'odin/spaces.odin',
      'odin/stack.odin',
      'odin/str.odin',
      'odin/str_ansi.odin',
      'odin/str_compare.odin',
      'odin/str_constpool.odin',
      'odin/str_convert.odin',
      'odin/str_encoding.odin',
      'odin/str_escape.odin',
      'odin/str_find.odin',
      'odin/str_replace.odin',
      'odin/str_search.odin',
      'odin/str_split.odin',
      'odin/str_trim.odin',
      'odin/str_utf8.odin',
      'odin/strbuf.odin',
      'odin/strpool.odin',
      'odin/structured_data.odin',
      'odin/structured_data_json.odin',
      'odin/structured_data_yaml.odin',
      'odin/tree.odin',
      'odin/trie.odin',
      'odin/unicode.odin',
      'odin/utf16.odin',
      'odin/utf32.odin',
      'odin/utf8.odin',
      'odin/vector.odin',
      'odin/x509.odin',
    ),
    output: 'rz_util_odin.o',
    command: [
      odin_exe, 'build', meson.current_source_dir() / 'odin',
      odin_args,
      '-define:HAVE_SSE2=@0@'.format((userconf.get('HAVE_SSE2') == 1).to_string()),
      '-define:HAVE_ARC4RANDOM_UNIFORM=@0@'.format((userconf.get('HAVE_ARC4RANDOM') == 1 and userconf.get('HAVE_ARC4RANDOM_UNIFORM') == 1).to_string()),
      '-define:RZ_BUILD_DEBUG=@0@'.format((userconf.get('RZ_BUILD_DEBUG') == 1).to_string()),
      '-out:@OUTPUT@',
    ],
  )
else
  rz_util_sources += rz_util_ported_sources
endif

# The RzNum tree-sitter evaluator. It needs the tree-sitter runtime and
# the generated math grammar, so it is kept apart from the common
# sources: the regular library builds it (rz_util_sources below), but
# the build-machine variant used only for sdb_gen does not (sdb_gen
# never evaluates expressions), which keeps tree-sitter out of the
# native toolchain. See the native block for the small shim that
# satisfies unum.c's two references in that configuration.
rz_util_evaluator_sources = [
  'num/parser.c',
  'num/evaluator.c',
  'num/value_print.c',
  'num/expr.c',
]
rz_util_sources += rz_util_evaluator_sources

# tree-sitter and the RzNum math grammar are pulled in so that the
# rz_num_math_value() evaluator (introduced in a subsequent commit)
# can drive a real grammar-based parser.
math_parser_dep = dependency('rizin-math-parser')
rz_util_deps = [ldl, lrt, mth, th, utl, pcre2_dep, softfloat_dep, math_parser_dep] + platform_deps
rz_util_public_deps = []
rz_util_public_cmake_deps = []
if zlib_dep.found()
  rz_util_deps += [zlib_dep]
endif
if liblzma_dep.found()
  rz_util_deps += [liblzma_dep]
endif
if ['freebsd', 'netbsd', 'haiku', 'dragonfly'].contains(host_machine.system())
  # backtrace_symbols_fd requires -lexecinfo
  rz_util_deps += [cc.find_library('execinfo', static: is_static_build)]
endif
if meson.is_cross_build()
  execinfo_native = disabler()
  if ['freebsd', 'netbsd', 'haiku', 'dragonfly'].contains(build_machine.system())
    # backtrace_symbols_fd requires -lexecinfo
    execinfo_native = cc_native.find_library('execinfo', static: is_static_build)
  endif
endif

if sys_openssl.found()
  rz_util_deps += [sys_openssl]
  rz_util_public_deps += [sys_openssl]
  rz_util_public_cmake_deps += ['OpenSSL|OpenSSL::Crypto']
  rz_util_sources += ['big-ssl.c']
else
  rz_util_sources += ['big.c', 'big_decimal.c']
endif

rz_util_includes = [platform_inc, include_directories('sdb/src')]

rz_util = library('rz_util', rz_util_sources, libsdb_sources,
  include_directories: rz_util_includes,
  dependencies: rz_util_deps,
  install: true,
  implicit_include_directories: false,
  install_rpath: rpath_lib,
  soversion: rizin_libversion,
  version: rizin_version,
  name_suffix: lib_name_suffix,
  name_prefix: lib_name_prefix,
)

rz_util_dep = declare_dependency(
  link_with: rz_util,
  dependencies: rz_util_public_deps,
  include_directories: rz_util_includes,
)
meson.override_dependency('rz_util', rz_util_dep)

if meson.is_cross_build()
  # this is a bit messy, it duplicates most of the code required to get the
  # regular dependencies but for the build_system. This is required to build
  # sdb_gen natively, used at build time to compile .sdb.txt files into .sdb
  # ones.
  platform_native_deps = []
  if build_machine.system() == 'windows'
    platform_native_deps = [
      cc_native.find_library('ws2_32'),
      cc_native.find_library('wininet'),
      cc_native.find_library('psapi'),
    ]
  endif
  rz_util_native_deps = [ldl_native, lrt_native, mth_native, th_native, utl_native, pcre2_native_dep, softfloat_cross_native_dep] + platform_native_deps
  if execinfo_native.found()
    rz_util_native_deps += [execinfo_native]
  endif
  # do not use external libs, we do not need them
  userconf_native.set10('HAVE_LIB_MAGIC', false)
  userconf_native.set10('USE_LIB_MAGIC', false)
  userconf_native.set10('HAVE_LIB_XXHASH', false)
  userconf_native.set10('USE_LIB_XXHASH', false)
  userconf_native.set10('HAVE_OPENSSL', false)
  userconf_native.set10('HAVE_LZMA', false)
  userconf_native.set10('HAVE_ZLIB', false)

  rz_userconf_native_h = configure_file(
    input: rz_userconf_h_in,
    output: 'rz_userconf.h',
    configuration: userconf_native,
    install_dir: rizin_incdir
  )
  rz_util_native_includes = [include_directories('.'), rz_util_includes]
  # No num/* here: the evaluator is replaced by native_shim.c,
  # which provides the two entry points unum.c links against without
  # pulling in tree-sitter. sdb_gen does not evaluate expressions, so the
  # shim's degenerate "every expression is 0" behaviour is all the native
  # build ever needs (there is no longer a legacy calculator to fall back on).
  rz_util_native_sources = rz_util_common_sources + rz_util_ported_sources + ['big.c', 'big_decimal.c', 'num/native_shim.c']

  rz_util_native = static_library('rz_util_native', rz_util_native_sources, libsdb_sources,
    include_directories: rz_util_native_includes,
    dependencies: rz_util_native_deps,
    implicit_include_directories: false,
    install_rpath: rpath_lib,
    install: false,
    native: true,
  )

  rz_util_native_dep = declare_dependency(
    link_with: rz_util_native,
    include_directories: rz_util_native_includes,
  )
else
  rz_util_native_dep = rz_util_dep
endif

modules += { 'rz_util': {
    'target': rz_util,
    'dependencies': [],
    'cmake_external_deps': rz_util_public_cmake_deps,
    'include_subdirs_extra': ['librz/sdb']
}}

sdb_exe = executable('sdb_gen', 'sdb/src/main.c',
  dependencies: rz_util_native_dep,
  install: false,
  native: meson.is_cross_build(),
  implicit_include_directories: false,
  install_rpath: rpath_exe,
)

sdb_gen_cmd = [
  sdb_exe,
  '@OUTPUT@',
  '==',
  '@INPUT@'
]
