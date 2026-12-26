# The architectures under the GPL, whose code must not be in builds without it.
arch_odin_gnu_plugins = [
  'lanai_gnu',
]

rz_arch_odin_gnu_files = [
  'lanai.odin',
]

rz_arch_odin_gnu = custom_target('rz_arch_odin_gnu',
  input: files(rz_arch_odin_gnu_files),
  output: 'rz_arch_odin_gnu.o',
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
    rz_diff_odin_bindings,
    rz_flag_odin_bindings,
    rz_hash_odin_bindings,
    rz_il_odin_bindings,
    rz_io_odin_bindings,
    rz_reg_odin_bindings,
    rz_search_odin_bindings,
    rz_syscall_odin_bindings,
    rz_type_odin_bindings,
    rz_util_odin_bindings,
    zydis_odin_bindings,
  ],
)
