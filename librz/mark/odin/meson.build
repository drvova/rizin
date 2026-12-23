rz_mark_odin = custom_target('rz_mark_odin',
  input: files(
    'mark.odin',
    'serialize_mark.odin',
  ),
  output: 'rz_mark_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)
