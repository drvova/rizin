rz_diff_odin = custom_target('rz_diff_odin',
  input: files(
    'diff.odin',
    'distance.odin',
    'fastcdc.odin',
    'matches.odin',
    'operations.odin',
    'unified.odin',
  ),
  output: 'rz_diff_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)
