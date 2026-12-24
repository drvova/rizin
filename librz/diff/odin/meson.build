rz_diff_odin_files = [
  'diff.odin',
  'distance.odin',
  'fastcdc.odin',
  'matches.odin',
  'operations.odin',
  'unified.odin',
]

rz_diff_odin = custom_target('rz_diff_odin',
  input: files(rz_diff_odin_files),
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

# The Odin code of other libraries imports this package as `rz:diff/odin`.
rz_diff_odin_bindings = custom_target('rz_diff_odin_bindings',
  input: files(rz_diff_odin_files),
  output: rz_diff_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
