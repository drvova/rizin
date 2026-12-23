# Only used by rz_io and the libraries which import its bindings.
foreach name : [
  'DEBUGGER',
  'HAVE_SHM_OPEN',
  'USE_PTRACE_WRAP',
  'WITH_GPL',
]
  odin_config += '-define:@0@=@1@'.format(name, (userconf.get(name).to_string() in ['1', 'true']).to_string())
endforeach

rz_io_odin_files = [
  'abi.odin',
  'abi_debug.odin',
  'access.odin',
  'bounds.odin',
  'cache.odin',
  'descriptor.odin',
  'descriptor_cache.odin',
  'fd.odin',
  'interval.odin',
  'io.odin',
  'map.odin',
  'memory.odin',
  'plugin.odin',
  'plugin_ar.odin',
  'plugin_ar_abi.odin',
  'plugin_bochs.odin',
  'plugin_debug.odin',
  'plugin_default.odin',
  'plugin_dmp.odin',
  'plugin_download.odin',
  'plugin_fd.odin',
  'plugin_gdb.odin',
  'plugin_gzip.odin',
  'plugin_ihex.odin',
  'plugin_mach.odin',
  'plugin_malloc.odin',
  'plugin_null.odin',
  'plugin_procpid.odin',
  'plugin_ptrace.odin',
  'plugin_qnx.odin',
  'plugin_remote.odin',
  'plugin_self.odin',
  'plugin_shm.odin',
  'plugin_sparse.odin',
  'plugin_sparse_file.odin',
  'plugin_srec.odin',
  'plugin_titxt.odin',
  'plugin_uri.odin',
  'plugin_winedbg.odin',
  'plugin_winkd.odin',
  'plugin_zip.odin',
  'plugin_zip_abi.odin',
  'ptrace.odin',
  'serialize.odin',
]

rz_io_odin = custom_target('rz_io_odin',
  input: files(rz_io_odin_files),
  output: 'rz_io_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: [
    rz_socket_odin_bindings,
    rz_util_odin_bindings,
  ],
)

# The Odin code of other libraries imports this package as `rz:io/odin`.
rz_io_odin_bindings = custom_target('rz_io_odin_bindings',
  input: files(rz_io_odin_files),
  output: rz_io_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
