#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

r"""
Runs a rizin tool with a symbol server on 127.0.0.1, which has only the given file, and with an empty
symbol store. Prints the output of the tool, the requests to the server and whether the file in the
store is equal to the one of the server.

usage:
    python3 symbol_server.py <file> <name>/<GUID and age>/<name> <tool> [arguments]...

{server} and {store} in the arguments of the tool are replaced by the URL and the directory.
"""

import filecmp
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

LIMIT = 30


class SymbolServer(HTTPServer):
    """Server of one file"""

    def __init__(self, file, path):
        super().__init__(("127.0.0.1", 0), SymbolRequest)
        self.path = f"/{path}"
        with open(file, "rb") as content:
            self.content = content.read()
        self.requests = []


class SymbolRequest(BaseHTTPRequestHandler):
    """Request of a client of the symbol server"""

    def do_GET(self):  # pylint: disable=invalid-name
        """Answers with the file or with 404"""
        found = self.path == self.server.path
        self.server.requests.append(f"GET {self.path} {200 if found else 404}")
        content = self.server.content if found else b""
        self.send_response(200 if found else 404)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """Keeps the log out of the output"""


def main():
    """Runs the tool given by the arguments"""
    file, path, *command = sys.argv[1:]
    server = SymbolServer(file, path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as store:
        url = f"http://127.0.0.1:{server.server_port}"
        command = [
            arg.replace("{server}", url).replace("{store}", store) for arg in command
        ]
        env = {
            **os.environ,
            "NO_PROXY": "127.0.0.1",
            "no_proxy": "127.0.0.1",
            "RZ_BIN_SYMSTORE": store,
        }
        out = subprocess.run(
            command,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=LIMIT,
            check=False,
        ).stdout.decode()
        print(out.replace(store, "<store>").rstrip("\n"))
        print("\n".join(server.requests))
        stored = os.path.join(store, *path.split("/"))
        print(
            "same file:",
            os.path.isfile(stored) and filecmp.cmp(file, stored, shallow=False),
        )
    server.shutdown()


if __name__ == "__main__":
    main()
