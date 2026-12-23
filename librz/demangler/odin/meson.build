rz_demangler_odin = custom_target('rz_demangler_odin',
  input: files(
    'demangler.odin',
    'plugins.odin',
  ),
  output: 'rz_demangler_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)
