rz_syscall_odin_files = [
  'syscall.odin',
]

rz_syscall_odin = custom_target('rz_syscall_odin',
  input: files(rz_syscall_odin_files),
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

# The Odin code of other libraries imports this package as `rz:syscall/odin`.
rz_syscall_odin_bindings = custom_target('rz_syscall_odin_bindings',
  input: files(rz_syscall_odin_files),
  output: rz_syscall_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
