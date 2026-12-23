rz_syscall_odin = custom_target('rz_syscall_odin',
  input: files(
    'syscall.odin',
  ),
  output: 'rz_syscall_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-define:RZ_SDB=@0@'.format(rizin_sdb),
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)
