# The C files of rz_core whose Odin version is complete.
rz_core_ported_sources = [
  'cflag.c',
  'clang.c',
  'cparser.c',
]

rz_core_odin_files = [
  'abi.odin',
  'command_abi.odin',
  'flag_print.odin',
  'plugin_list.odin',
]

rz_core_odin = custom_target('rz_core_odin',
  input: files(rz_core_odin_files),
  output: 'rz_core_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-define:RZ_SDB=@0@'.format(rizin_sdb),
    '-out:@OUTPUT@',
  ],
  depends: [
    capstone_odin_bindings,
    rz_arch_odin_bindings,
    rz_bin_odin_bindings,
    rz_config_odin_bindings,
    rz_cons_odin_bindings,
    rz_crypto_odin_bindings,
    rz_debug_odin_bindings,
    rz_demangler_odin_bindings,
    rz_diff_odin_bindings,
    rz_egg_odin_bindings,
    rz_flag_odin_bindings,
    rz_hash_odin_bindings,
    rz_il_odin_bindings,
    rz_inquiry_odin_bindings,
    rz_io_odin_bindings,
    rz_lang_odin_bindings,
    rz_magic_odin_bindings,
    rz_mark_odin_bindings,
    rz_reg_odin_bindings,
    rz_search_odin_bindings,
    rz_sign_odin_bindings,
    rz_socket_odin_bindings,
    rz_syscall_odin_bindings,
    rz_type_odin_bindings,
    rz_util_odin_bindings,
    zydis_odin_bindings,
  ],
)

# The Odin code of rz_main imports this package as `rz:core/odin`.
rz_core_odin_bindings = custom_target('rz_core_odin_bindings',
  input: files(rz_core_odin_files),
  output: rz_core_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
