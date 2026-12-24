rz_egg_odin_files = [
  'abi.odin',
  'compile_c.odin',
  'egg.odin',
  'emit.odin',
  'emit_arm.odin',
  'emit_trace.odin',
  'emit_x86.odin',
  'lang.odin',
  'lang_operand.odin',
  'lang_statement.odin',
  'payload.odin',
  'plugin_exec.odin',
  'plugin_xor.odin',
]

rz_egg_odin = custom_target('rz_egg_odin',
  input: files(rz_egg_odin_files),
  output: 'rz_egg_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: [
    rz_bin_odin_bindings,
    rz_cons_odin_bindings,
    rz_crypto_odin_bindings,
    rz_demangler_odin_bindings,
    rz_hash_odin_bindings,
    rz_io_odin_bindings,
    rz_magic_odin_bindings,
    rz_search_odin_bindings,
    rz_socket_odin_bindings,
    rz_syscall_odin_bindings,
    rz_type_odin_bindings,
    rz_util_odin_bindings,
  ],
)

# The Odin code of other libraries imports this package as `rz:egg/odin`.
rz_egg_odin_bindings = custom_target('rz_egg_odin_bindings',
  input: files(rz_egg_odin_files),
  output: rz_egg_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
