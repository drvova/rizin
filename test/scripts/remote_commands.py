#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

r"""
Runs rizin as a server or as a client of the remote commands (R) and prints what each side received.
All connections stay on 127.0.0.1, with ports chosen by the system.

usage:
    python3 remote_commands.py http|allow|directories|proxy|tcp-server|clients|changed-connection|gone-peer|session|visual|gdb|gdb-end|gdb-errors|gdb-client|gdb-output|addresses
"""

import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

LIMIT = 30


def free_port():
    """Port which no one listens on"""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_rizin(*args):
    """Starts rizin without a config file, its output can be read from stdout"""
    return subprocess.Popen(
        ["rizin", "-N", "-q", "-e", "scr.color=0", *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )


def finish(popen, data=b""):
    """Waits for the end of rizin and returns its output"""
    try:
        out = popen.communicate(data, timeout=LIMIT)[0].decode()
        return out if popen.returncode == 0 else f"{out}exit code {popen.returncode}\n"
    except subprocess.TimeoutExpired:
        popen.kill()
        popen.communicate()
        return "timeout\n"


def connect(port, popen):
    """Connects as soon as the server listens"""
    end = time.monotonic() + LIMIT
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=LIMIT)
        except ConnectionError:
            if popen.poll() is not None or time.monotonic() > end:
                raise
            time.sleep(0.02)


def exchange(port, popen, data):
    """Sends data and returns all bytes until the server closes the connection"""
    try:
        with connect(port, popen) as sock:
            sock.sendall(data)
            answer = b""
            while True:
                part = sock.recv(65536)
                if not part:
                    return answer
                answer += part
    except OSError as error:
        return type(error).__name__.encode()


def http(port, popen, method, path, body=None):
    """Sends a request, returns the status, the headers with a type or a place, and the body"""
    request = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n"
    if body is not None:
        request += f"Content-Length: {len(body)}\r\n"
    answer = exchange(port, popen, request.encode() + b"\r\n" + (body or b""))
    head, _, content = answer.partition(b"\r\n\r\n")
    lines = head.replace(b"\r", b"").split(b"\n")
    wanted = [
        x for x in lines[1:] if not x.startswith((b"Content-Length", b"Connection"))
    ]
    return b" | ".join([*lines[:1], *wanted, content.strip()]).decode().rstrip()


def test_http():
    """The files and the commands of the HTTP server"""
    port = free_port()
    with tempfile.TemporaryDirectory() as root:
        for name in ("page.html", "text"):
            with open(os.path.join(root, name), "w", encoding="ascii") as file:
                file.write(f"content of {name}")
        os.mkdir(os.path.join(root, "up"))
        settings = {
            "http.port": port,
            "http.root": root,
            "http.homeroot": "",
            "http.uproot": os.path.join(root, "up"),
            "http.upload": "true",
            "http.allow": "127.0.0.1",
        }
        args = [x for key, value in settings.items() for x in ("-e", f"{key}={value}")]
        popen = start_rizin(*args, "-c", "Rh", "=")
        for method, path, body in (
            ("GET", "/text", None),
            ("GET", "/page.html", None),
            ("GET", "/none", None),
            ("GET", "/cmd/s%208", None),
            ("GET", "/cmd/s", None),
            ("POST", "/cmd/", b"echo posted"),
            ("POST", "/cmd/", None),
            ("POST", "/upload/file", b"no parts"),
            ("GET", "/cmd/Rh--", None),
        ):
            print(method, path, "->", http(port, popen, method, path, body))
        print(finish(popen), end="")


def test_allow():
    """A command of a client can change http.allow for the next one"""
    port = free_port()
    args = ("-e", f"http.port={port}", "-e", "http.allow=127.0.0.1", "-c", "Rh", "=")
    popen = start_rizin(*args)
    for addresses in ("10.0.0.1,127.0.0.1", "", "127.0.0.1", "10.0.0.1"):
        setting = f"e http.allow={addresses}".encode()
        print(http(port, popen, "POST", "/cmd/", setting))
        print(http(port, popen, "POST", "/cmd/", b"e http.allow"))
    popen.send_signal(signal.SIGINT)
    print(finish(popen), end="")


def test_directories():
    """http.dirlist only shows directories below http.root and http.uproot"""
    port = free_port()
    with tempfile.TemporaryDirectory() as root:
        for name in ("www/sub", "up/dir", "other"):
            os.makedirs(os.path.join(root, name))
        for name in ("www/sub/file", "up/dir/upload", "other/secret"):
            with open(os.path.join(root, name), "w", encoding="ascii") as file:
                file.write(f"content of {name}")
        settings = {
            "http.port": port,
            "http.root": os.path.join(root, "www"),
            "http.homeroot": "",
            "http.uproot": os.path.join(root, "up"),
            "http.upget": "true",
            "http.dirlist": "true",
        }
        args = [x for key, value in settings.items() for x in ("-e", f"{key}={value}")]
        popen = start_rizin(*args, "-c", "Rh", "=")
        for path in ("/", "/sub", "/sub/", "/sub/file", "/up/", "/up/dir", "/up/dir/"):
            print(path, "->", repr(http(port, popen, "GET", path)))
        print(repr(http(port, popen, "GET", os.path.join(root, "other"))))
        print(repr(http(port, popen, "GET", os.path.join(root, "other/"))))
        print(http(port, popen, "GET", "/cmd/Rh--"))
        print(finish(popen), end="")


def test_proxy():
    """The HTTP server with http.uri answers with the result of another server"""
    ports = [free_port(), free_port()]
    peer = start_rizin("-e", f"http.port={ports[0]}", "-c", "s 0x20", "-c", "Rh", "=")
    connect(ports[0], peer).close()
    uri = f"http.uri=http://127.0.0.1:{ports[0]}/cmd"
    popen = start_rizin("-e", f"http.port={ports[1]}", "-e", uri, "-c", "Rh", "=")
    print(http(ports[1], popen, "GET", "/cmd/s"))
    print(http(ports[0], peer, "GET", "/cmd/Rh--"))
    print(finish(peer), end="")
    print(http(ports[1], popen, "GET", "/cmd/s"))
    popen.send_signal(signal.SIGINT)
    print(finish(popen), end="")


def test_tcp_server():
    """The server of Rt runs one command for each connection, until SIGINT"""
    port = free_port()
    popen = start_rizin("-c", f"Rt {port}", "-c", "echo stopped", "=")
    print(exchange(port, popen, b"s 0x10\n"))
    print(exchange(port, popen, b"s\nignored\n"))
    client = start_rizin("-c", f"Rt 127.0.0.1:{port} s", "=")
    print(finish(client), end="")
    popen.send_signal(signal.SIGINT)
    print(finish(popen), end="")


class Peer(threading.Thread):
    """Server which answers each connection with a part of what it received"""

    def __init__(self, answer, family=socket.AF_INET, address=("127.0.0.1", 0)):
        super().__init__(daemon=True)
        self.answer = answer
        self.received = []
        self.sock = socket.socket(family)
        self.sock.bind(address)
        self.sock.listen(8)
        self.sock.settimeout(LIMIT)
        self.start()

    @property
    def port(self):
        """Port of a TCP peer"""
        return self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                sock = self.sock.accept()[0]
            except OSError:
                return
            with sock:
                sock.settimeout(LIMIT)
                data = b""
                while not data.endswith((b"\n", b"\0")):
                    part = sock.recv(4096)
                    if not part:
                        break
                    data += part
                if data:
                    self.received.append(data)
                    answer = self.answer(data)
                    if answer:
                        sock.sendall(answer)


def http_answer(request):
    """Answers with the path of the request"""
    path = request.split(b" ")[1]
    head = b"HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"
    return head % len(path) + path


def test_clients():
    """The commands which send a command to a peer"""
    peer = Peer(lambda data: b"got " + data.strip(b"\n") + b"." * 5000)
    popen = start_rizin(
        "-c", f"R+ tcp://127.0.0.1:{peer.port}/", "-c", "R 0 echo a b", "-c", "s 4", "="
    )
    out = finish(popen)
    print(out[:20].strip(), len(out), peer.received)
    peer = Peer(http_answer)
    popen = start_rizin(
        "-c", f"R+ http://127.0.0.1:{peer.port}/x", "-c", "R 0 echo a%41b; s", "="
    )
    print(finish(popen))
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "sock")
        peer = Peer(lambda _: b"", socket.AF_UNIX, path)
        popen = start_rizin(
            "-c",
            f"R+ unix://{path}",
            "-c",
            "R",
            "-c",
            "R< echo pushed",
            "-c",
            "R-",
            "=",
        )
        print(finish(popen).replace(directory, "DIR").split(" ", 2)[2].strip())
        peer.join(0.01)
        end = time.monotonic() + LIMIT
        while not peer.received and time.monotonic() < end:
            time.sleep(0.02)
        print(peer.received)


def test_changed_connection():
    """R< sends the output to the connection which was current before the command"""
    peers = [Peer(lambda data: b""), Peer(lambda data: b"")]
    first, second = (f"R+ tcp://127.0.0.1:{peer.port}/" for peer in peers)
    popen = start_rizin("-c", first, "-c", f'R< "{second}; echo out"', "=")
    print(finish(popen), end="")
    end = time.monotonic() + LIMIT
    while not any(peer.received for peer in peers) and time.monotonic() < end:
        time.sleep(0.02)
    print(*(peer.received for peer in peers))


def test_gone_peer():
    """A command for a peer which has stopped reports an error, and the connection can be removed"""
    with socket.socket() as sock, tempfile.TemporaryDirectory() as directory:
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(LIMIT)
        closed = os.path.join(directory, "closed")
        address = f"tcp://127.0.0.1:{sock.getsockname()[1]}/"
        wait = f"!while [ ! -e {closed} ]; do sleep 0.02; done"
        popen = start_rizin(
            "-c", f"R+ {address}", "-c", wait, "-c", "R 0 s; R-; R; s 4; s", "="
        )
        sock.accept()[0].close()
        sock.close()
        with open(closed, "w", encoding="ascii"):
            pass
        print(finish(popen), end="")


def test_session():
    """The shell of R= sends to the host of its number"""
    peer = Peer(http_answer)
    popen = start_rizin("-c", f"R+ http://127.0.0.1:{peer.port}/", "-c", "R= 0", "=")
    out = finish(popen, b"s 3\n!sh\nls\nexit\nq\n").replace(str(peer.port), "PORT")
    print("/cmd/s%203" in out, "/cmd/%21ls" in out)


def test_visual():
    """The visual mode of R= sends its commands to the peer and ends with the input"""
    peer = Peer(http_answer)
    popen = start_rizin("-c", f"R+ http://127.0.0.1:{peer.port}/", "-c", "R= 0", "=")
    finish(popen, b"v\nPj+.")
    paths = [x.split(b" ")[1].decode() for x in peer.received]
    print("\n".join(paths[-9:]))
    print(popen.returncode)


def ask(sock, text):
    """Sends a packet to a gdb server and returns the content of the answer"""
    sock.sendall(b"$%s#%02x" % (text, sum(text) & 0xFF))
    answer = b""
    while not re.search(rb"#[0-9a-f]{2}$", answer):
        part = sock.recv(65536)
        if not part:
            return "closed"
        answer += part
    sock.sendall(b"+")
    text = answer.split(b"$")[1].rsplit(b"#", 1)[0].decode()
    # "a*" and a character with the count + 29 repeat the a
    return re.sub(r"(.)\*(.)", lambda m: m[1] * (ord(m[2]) - 28), text)


def test_gdb():
    """The registers and signals of the gdb server, for several clients"""
    port = free_port()
    popen = start_rizin("-c", f"Rg {port} bins/elf/analysis/x64-loop", "=")

    with connect(port, popen) as sock:
        print(ask(sock, b"qAttached"))
    with connect(port, popen) as sock:
        thread = ask(sock, b"qC")[2:]
        registers = ask(sock, b"g")
        print(len(registers), registers.count("x"))
        print(registers[16 * 16 : 17 * 16] == ask(sock, b"p10"))
        print(ask(sock, b"P0=8877665544332211"), ask(sock, b"p0"), ask(sock, b"g")[:16])
        print(ask(sock, b"P28=" + b"01" * 15 + b"02"), ask(sock, b"p28"))
        print(ask(sock, b"Hc" + thread.encode()))
        print(ask(sock, b"qXfer:exec-file:read::0,fffffffffffffffe")[-8:])
        print(ask(sock, b"qXfer:exec-file:read::ffff,1"))
        # A load relative to rbp raises SIGBUS, SIGUSR2 is 12 for Linux but 31 in the protocol
        ask(sock, b"P6=0000000000000080")
        pc = int.from_bytes(bytes.fromhex(ask(sock, b"p10")), "little")
        ask(sock, b"M%x,4:488b4500" % pc)
        print([ask(sock, x).split("thread")[0] for x in (b"c", b"?", b"C1f;0", b"C8f")])
        sock.sendall(b"$C1f#da")
        while sock.recv(4096) == b"+":
            pass
    with connect(port, popen) as sock:
        sock.sendall(b"$k#6b")
        while sock.recv(4096):
            pass
    print(finish(popen), end="")


def stop(sock, text):
    """Resumes the program of a gdb server and returns the reason of the stop"""
    return ask(sock, text).split("thread")[0]


def test_gdb_end():
    """The gdb server tells how the program ends, and passes signals with steps and with vCont"""
    loop = "bins/elf/analysis/x64-loop"
    for program, packets in (
        ("/bin/true", (b"c", b"?", b"c", b"s")),
        ("/bin/false", (b"vCont;c", b"?")),
        (loop, (b"s", b"C0f", b"?", b"c")),
        (loop, (b"vCont?", b"vCont;s", b"vCont;C1f:1", b"?")),
        # The step which passes a signal without a handler ends the program
        (loop, (b"S0f", b"?")),
        (loop, (b"vCont;S0a", b"?")),
        (loop, (b"vCont;S00;c", b"S", b"vCont", b"vCont;x", b"S0f;0", b"s")),
    ):
        port = free_port()
        popen = start_rizin("-c", f"Rg {port} {program}", "=")
        with connect(port, popen) as sock:
            print([stop(sock, x) for x in packets])
            sock.sendall(b"$k#6b")
            while sock.recv(4096):
                pass
        finish(popen)


def test_gdb_errors():
    """A request that fails does not end the connection to the gdb server"""
    port = free_port()
    popen = start_rizin("-c", f"Rg {port} bins/elf/analysis/x64-loop", "=")
    with connect(port, popen) as sock:
        for packet in (
            *(b"p1000", b"pffffffff", b"p80000000", b"pfffffffffffffffff", b"p", b"px"),
            *(b"P1000=00", b"Pffffffff=00", b"P0", b"P0=", b"P0=xy", b"P22=00000000"),
            b"Hg7fffffff",
        ):
            print(packet.decode(), ask(sock, packet))
        print(ask(sock, b"P0=0100000000000000"), ask(sock, b"p0"))
        sock.sendall(b"$k#6b")
        while sock.recv(4096):
            pass
    finish(popen)


def test_gdb_client():
    """rizin as a client of its own gdb server, with both ways to connect"""
    for args, commands in (
        (("-D", "gdb"), ""),
        ((), "oodf gdb://127.0.0.1:%d;"),
    ):
        port = free_port()
        server = start_rizin("-c", f"Rg {port} bins/elf/analysis/x64-loop", "=")
        connect(port, server).close()
        commands = commands and commands % port
        for command in (
            "dr rbp=0x1122334455667788;dr rbp",
            "dr eflags=0x246;dr eflags",
            "dr xmm3=0x1122334455667788;dr xmm3",
            "dr st0=0x1122334455667788;dr st0",
            "dr nosuch=1",
            "dr fctrl=0x37e",
        ):
            commands += f"{command};"
        name = f"gdb://127.0.0.1:{port}" if args else "="
        popen = subprocess.run(
            ["rizin", "-N", "-q", "-e", "scr.color=0", *args, "-c", commands, name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=LIMIT,
            check=False,
        )
        wanted = re.compile("^(?:[a-z0-9]+ = |ERROR: (?:No such|Failed))")
        lines = popen.stdout.decode(errors="replace").splitlines()
        print("\n".join(x for x in lines if wanted.match(x)))
        server.kill()
        server.communicate()


class GdbStub(threading.Thread):
    """GDB server of a program that prints a text before it stops, with the description of lldb-server"""

    def __init__(self):
        super().__init__(daemon=True)
        # The order of the registers in the reply to g is not the one of their numbers
        self.registers = """<?xml version="1.0"?>
<target version="1.0">
<architecture>i386:x86-64</architecture>
<feature>
<reg name="rax" bitsize="64" regnum="0" offset="8" generic="arg1"/>
<reg name="eax" bitsize="32" regnum="1" offset="8"/>
<reg name="rip" bitsize="64" regnum="2" offset="0" generic="pc"/>
</feature>
</target>"""
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.sock.settimeout(LIMIT)
        self.port = self.sock.getsockname()[1]
        self.start()

    def run(self):
        try:
            self.serve(self.sock.accept()[0])
        except OSError:
            pass  # rizin has ended

    def serve(self, sock):
        """Answers all packets of a client"""
        data = b""
        answers = {
            b"qSupported": [b"PacketSize=1000;qXfer:features:read+"],
            b"qXfer": [b"l" + self.registers.encode()],
            b"?": [b"T05thread:1;"],
            b"vCont?": [b"vCont;c;C;s;S"],
            b"g": [b"1100000000000000" b"8877665544332211"],
            b"qC": [b"QC1"],
            b"Hg1": [b"OK"],
            b"Hc1": [b"OK"],
            b"vCont;c": [
                b"O" + b"first line\n".hex().encode(),
                b"O" + b"x".hex().encode(),
                b"T0bthread:1;",
            ],
        }
        with sock:
            while part := sock.recv(4096):
                data += part
                while packet := re.search(rb"\$([^#]*)#..", data):
                    data = data[packet.end() :]
                    for answer in answers.get(packet[1].split(b":")[0], [b""]):
                        checksum = sum(answer) & 0xFF
                        sock.sendall(b"+$%s#%02x" % (answer, checksum))


def test_gdb_output():
    """The text of the program is shown and is not taken for a stop, and registers have the offsets of the server"""
    stub = GdbStub()
    popen = subprocess.run(
        ["rizin", "-N", "-q", "-D", "gdb", "-b", "64", "-e", "scr.color=0"]
        + ["-c", "dr;dr PC;dr rax;dr eax;dc;di~^signal=", f"gdb://127.0.0.1:{stub.port}"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=LIMIT,
        check=False,
    )
    print("first line\nx" in popen.stderr.decode(errors="replace"))
    print(popen.stdout.decode(errors="replace"), end="")


def test_addresses():
    """The host can be an IPv6 address in brackets. The port x does not exist, so nothing connects."""
    wanted = re.compile("Cannot connect to .*|address '.*|Missing port|Port not specified|Wrong format")
    with tempfile.TemporaryDirectory() as directory:
        profile = os.path.join(directory, "profile.rz")
        with open(profile, "w", encoding="ascii") as file:
            file.write("program=/bin/true\nconnect=[::1]:0\n")
        for command in (
            *("R+ tcp://[::1]:x/", "R+ http://[::1]:x/", "wfs [::1]:1:2", "wfs [::1]"),
            *("oodf gdb://[::1]:0/1", "on tcp://[::1]", "on tcp://[::1]:0", "Rt [::1]:0 s"),
            *("on qnx://[::1]", "on qnx://[::1]:0/", profile),
        ):
            start = ["rizin", "-N", "-q", "-e", "scr.color=0", "-c", command, "="]
            popen = subprocess.run(
                ["rz-run", command] if command == profile else start,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=LIMIT,
                check=False,
            )
            messages = wanted.findall(popen.stdout.decode(errors="replace"))
            name = "rz-run" if command == profile else command
            print(name, "->", ", ".join(dict.fromkeys(messages)))


TESTS = {
    "http": test_http,
    "allow": test_allow,
    "directories": test_directories,
    "proxy": test_proxy,
    "tcp-server": test_tcp_server,
    "clients": test_clients,
    "changed-connection": test_changed_connection,
    "gone-peer": test_gone_peer,
    "session": test_session,
    "visual": test_visual,
    "gdb": test_gdb,
    "gdb-end": test_gdb_end,
    "gdb-errors": test_gdb_errors,
    "gdb-client": test_gdb_client,
    "gdb-output": test_gdb_output,
    "addresses": test_addresses,
}

if __name__ == "__main__":
    TESTS[sys.argv[1]]()
