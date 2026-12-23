rz_lang_odin = custom_target('rz_lang_odin',
  input: files(
    'c.odin',
    'c_source.odin',
    'cpipe.odin',
    'lang.odin',
    'lib.odin',
    'pipe.odin',
  ),
  output: 'rz_lang_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)
