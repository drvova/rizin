rz_magic_odin = custom_target('rz_magic_odin',
  input: files(
    'load.odin',
    'magic.odin',
    'match.odin',
    'number.odin',
    'types.odin',
  ),
  output: 'rz_magic_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)
