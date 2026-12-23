rz_flag_odin_files = [
  'flag.odin',
  'flag_item.odin',
  'flag_lookup.odin',
  'flag_modify.odin',
  'serialize_flag.odin',
  'tags.odin',
  'zones.odin',
]

rz_flag_odin = custom_target('rz_flag_odin',
  input: files(rz_flag_odin_files),
  output: 'rz_flag_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:flag/odin`.
rz_flag_odin_bindings = custom_target('rz_flag_odin_bindings',
  input: files(rz_flag_odin_files),
  output: rz_flag_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
