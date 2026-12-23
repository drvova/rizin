rz_socket_odin_files = [
  'abi.odin',
  'run.odin',
  'run_profile.odin',
  'run_redirect.odin',
  'rzpipe.odin',
  'socket.odin',
  'socket_http.odin',
  'socket_http_server.odin',
  'socket_io.odin',
  'socket_proc.odin',
  'socket_serial.odin',
  'stop_pipe.odin',
]

rz_socket_odin = custom_target('rz_socket_odin',
  input: files(rz_socket_odin_files),
  output: 'rz_socket_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:socket/odin`.
rz_socket_odin_bindings = custom_target('rz_socket_odin_bindings',
  input: files(rz_socket_odin_files),
  output: rz_socket_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
