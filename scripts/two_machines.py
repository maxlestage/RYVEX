#!/usr/bin/env python3
"""Distributed builds between separate network stacks.

    python3 scripts/two_machines.py [RYVEX]

Three machines, as far as the network can tell: one that runs `ryvex worker`
and two that build, each a network namespace of Linux with its own
interfaces, addresses and loopback, joined to the worker's by a pair of
virtual Ethernet cards (veth). Each has its own directory, its own
RYVEX_HOME and its own copy of ryvex. What crosses the cards is recorded.

Checked: a worker for other machines refuses to start without a key; a build
without the key sends nothing at all; with the key, the build is that of one
machine, byte for byte, by IPv4 and by IPv6 (where the system has it), and no name of a function
crosses the network; the second machine finds all that the first compiled;
a cable pulled out leaves the work to the build, within its deadline; with
--trusted-network, the names do cross (so the recording sees them). Each
machine that builds has a key of its own.

The same for a file of C (`ryvex cc --workers`), whose header is on the
machine that builds and nowhere else: the worker makes the object of one
machine, byte for byte, gives it to the second, and with the cable pulled out
the file is compiled where it is.

It needs Linux, the right to make namespaces (root) and nsenter; status 77
when they are missing here. Nothing of the network of this machine changes:
the namespaces go with the script.
"""

import ctypes
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

FUNCTIONS = 60
PORT = 7070
NAME = b"secret_function_"
IPV6 = os.path.exists("/proc/net/if_inet6")
libc = ctypes.CDLL(None, use_errno=True)


def cannot(why):
    print(f"two_machines: cannot be tried here: {why}")
    sys.exit(77)


def system(result, what):
    if result != 0:
        raise OSError(ctypes.get_errno(), f"{what}: {os.strerror(ctypes.get_errno())}")


def set_namespace(fd):
    system(libc.setns(fd, 0x40000000), "setns")


class Netlink:
    """The interfaces of the namespace this thread is in."""

    def __init__(self):
        self.socket = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.socket.bind((0, 0))

    @staticmethod
    def attribute(kind, data):
        size = 4 + len(data)
        return struct.pack("HH", size, kind) + data + b"\0" * (-size % 4)

    def ask(self, kind, flags, body):
        # NLM_F_REQUEST | NLM_F_ACK
        self.socket.send(struct.pack("IHHII", 16 + len(body), kind, flags | 5, 1, 0) + body)
        error = struct.unpack_from("i", self.socket.recv(65536), 16)[0]
        if error:
            raise OSError(-error, os.strerror(-error))

    def cable(self, name, peer, peer_namespace):
        """A pair of cards: `name` here, `peer` in the other namespace."""
        attribute, info = self.attribute, struct.pack("BxHiII", 0, 0, 0, 0, 0)
        other = info + attribute(3, peer.encode() + b"\0") + attribute(28, struct.pack("i", peer_namespace))
        kind = attribute(1, b"veth") + attribute(2, attribute(1, other))
        self.ask(16, 0x600, info + attribute(3, name.encode() + b"\0") + attribute(18, kind))

    def up(self, name, on=True):
        self.ask(16, 0, struct.pack("BxHiII", 0, 0, socket.if_nametoindex(name), int(on), 1))

    def address(self, name, address):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        data = socket.inet_pton(family, address)
        # IFA_F_NODAD: an address of IPv6 serves at once.
        head = struct.pack("BBBBi", family, 64 if len(data) == 16 else 24, 2, 0, socket.if_nametoindex(name))
        self.ask(20, 0x600, head + self.attribute(2, data) + self.attribute(1, data))


class Machine:
    def __init__(self, name, root, ryvex):
        self.name = name
        self.directory = os.path.join(root, name)
        os.mkdir(self.directory)
        self.ryvex = shutil.copy2(ryvex, os.path.join(self.directory, "ryvex"))
        here = os.open("/proc/self/ns/net", os.O_RDONLY)
        system(libc.unshare(0x40000000), "unshare")
        self.namespace = os.open("/proc/self/ns/net", os.O_RDONLY)
        set_namespace(here)
        os.close(here)
        with self:
            Netlink().up("lo")

    def __enter__(self):
        self.outside = os.open("/proc/self/ns/net", os.O_RDONLY)
        set_namespace(self.namespace)

    def __exit__(self, *_):
        set_namespace(self.outside)
        os.close(self.outside)

    def start(self, *args, key=None, **options):
        env = {k: v for k, v in os.environ.items() if not k.startswith("RYVEX_")}
        env["RYVEX_HOME"] = os.path.join(self.directory, "home")
        if key:
            env["RYVEX_WORKER_KEY"] = key
        enter = ["nsenter", f"--net=/proc/{os.getpid()}/fd/{self.namespace}", "--"]
        return subprocess.Popen(
            [*enter, self.ryvex, *args], cwd=self.directory, env=env, text=True, stderr=subprocess.PIPE, **options
        )

    def run(self, *args, key=None):
        process = self.start(*args, key=key)
        _, said = process.communicate(timeout=120)
        return process.returncode, said

    def path(self, name):
        return os.path.join(self.directory, name)


class Recording:
    """What crosses the cards of a machine."""

    def __init__(self, machine):
        with machine:
            self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.socket.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
        self.socket.settimeout(0.2)

    def __enter__(self):
        self.packets, self.over = [], False
        self.thread = threading.Thread(target=self.read)
        self.thread.start()
        return self

    def read(self):
        while True:
            try:
                self.packets.append(self.socket.recv(1 << 17))
            except TimeoutError:
                if self.over:
                    return

    def __exit__(self, *_):
        self.over = True
        self.thread.join()

    def to_worker(self):
        """The packets of TCP to or from the port of the worker."""
        out = []
        for p in self.packets:
            kind = p[12:14]
            at = 14 + (p[14] & 15) * 4 if kind == b"\x08\x00" else 54 if kind == b"\x86\xdd" else None
            if at and len(p) >= at + 4 and PORT in struct.unpack_from(">HH", p, at):
                out.append(p)
        return out

    def names(self):
        return sum(NAME in p for p in self.to_worker())


def module():
    """A module of functions that differ, and a main that calls them all."""
    text = ""
    for k in range(FUNCTIONS):
        text += f"fn @secret_function_{k}(i64) -> i64 noinline {{\nb0:\n  v0:i64 = param 0\n"
        for i in range(1, 4 + k % 9, 2):
            text += f"  v{i}:i64 = iconst {k * 1000 + i + 7}\n  v{i + 1}:i64 = mul v{i - 1}, v{i}\n"
        text += f"  ret v{i + 1}\n}}\n"
    text += "export fn @main() -> i64 {\nb0:\n  v0:i64 = iconst 3\n"
    for k in range(FUNCTIONS):
        text += f"  v{k + 1}:i64 = call @secret_function_{k}(v{k})\n"
    last = FUNCTIONS
    return text + f"  v{last + 1}:i64 = iconst 63\n  v{last + 2}:i64 = and v{last}, v{last + 1}\n  ret v{last + 2}\n}}\n"


def unit():
    """A file of C with functions of the same names, and its header."""
    functions = "".join(
        f"SAVED long secret_function_{k}(long x) {{ return x * {k + 3} + MORE; }}\n" for k in range(FUNCTIONS)
    )
    return '#include "more.h"\n' + functions, "#define MORE 11\n#define SAVED __attribute__((noinline))\n"


def number(said, what):
    line = next(l for l in said.splitlines() if "ryvex distributed:" in l)
    return int(line[: line.index(" " + what)].split()[-1])


def check(right, what, said=""):
    if not right:
        print(f"two_machines: WRONG: {what}\n{said}")
        raise SystemExit(1)
    print(f"two_machines: {what}")


def start_worker(machine, *options):
    # [::] takes the connections of IPv4 too.
    listen = f"[::]:{PORT}" if IPV6 else f"0.0.0.0:{PORT}"
    worker = machine.start("worker", "--listen", listen, *options)
    line = worker.stderr.readline()
    check("listening on" in line, f"a worker: {line.strip()}", line)
    # What it says later is read, so that it never waits for a reader.
    threading.Thread(target=worker.stderr.read, daemon=True).start()
    return worker


def stop(worker):
    worker.send_signal(signal.SIGTERM)
    worker.wait(timeout=30)


def trial(root, ryvex):
    far = Machine("worker", root, ryvex)
    one, two = Machine("one", root, ryvex), Machine("two", root, ryvex)
    for i, machine in ((1, one), (2, two)):
        with far:
            net = Netlink()
            net.cable(f"to-{machine.name}", "eth0", machine.namespace)
            net.address(f"to-{machine.name}", f"10.77.{i}.1")
            if IPV6:
                net.address(f"to-{machine.name}", f"fd77:{i}::1")
            net.up(f"to-{machine.name}")
        with machine:
            net = Netlink()
            net.address("eth0", f"10.77.{i}.2")
            if IPV6:
                net.address("eth0", f"fd77:{i}::2")
            net.up("eth0")
        with open(machine.path("many.ry-ir"), "w") as f:
            f.write(module())
        for name, text in zip(("many.c", "more.h"), unit()):
            with open(machine.path(name), "w") as f:
                f.write(text)
    build = ["ir", "build", "many.ry-ir", "-O2", "-o"]
    status, said = one.run(*build, "local")
    check(status == 0, "a build of one machine", said)
    local = open(one.path("local"), "rb").read()
    ran = subprocess.run([one.path("local")], stdin=subprocess.DEVNULL).returncode

    def same(machine, name):
        remote = open(machine.path(name), "rb").read()
        return remote == local and subprocess.run([machine.path(name)], stdin=subprocess.DEVNULL).returncode == ran

    # Without a key.
    status, said = far.run("worker", "--listen", f"0.0.0.0:{PORT}")
    check(status != 0 and "there is no key" in said, "a worker for other machines does not start without a key", said)
    for machine in (one, two):
        status, said = machine.run("worker", "--new-key", "key")
        check(status == 0, f"a key for {machine.name}", said)
        shutil.copy2(machine.path("key"), far.path(f"key-{machine.name}"))
    recording = Recording(far)
    keys = ["--key", "key-one", "--key", "key-two"]
    worker = start_worker(far, *keys, "--cache", "kept", "--cache-life", "ttl=1h")
    try:
        # The loopback of one machine is not that of the other.
        with one:
            alone = socket.socket()
            check(alone.connect_ex(("127.0.0.1", PORT)) != 0, "the two loopbacks are apart")
        with recording:
            status, said = one.run(*build, "no-key", "--workers", f"10.77.1.1:{PORT}")
        check(
            status == 0 and "nothing is sent in clear" in said and number(said, "used") == 0 and same(one, "no-key"),
            "a build without the key compiles alone",
            said,
        )
        check(not recording.to_worker(), "and sends no packet to the worker")
        # With the key, half in threads of the build, given back at the end.
        with recording:
            status, said = one.run(
                *build, "ipv4", "--workers", f"10.77.1.1:{PORT}", "--jobs", "1", key=one.path("key")
            )
        total = FUNCTIONS + 1
        ok = status == 0 and number(said, "used") == total and "given to it" in said and same(one, "ipv4")
        check(ok, "a build with the key, by IPv4: that of one machine, byte for byte", said)
        size = sum(len(p) for p in recording.to_worker())
        check(size > 5000 and recording.names() == 0, f"no name of a function in the {size} bytes that crossed")
        # The other machine, which has nothing but the key and the module.
        address, name = (f"[fd77:2::1]:{PORT}", "IPv6") if IPV6 else (f"10.77.2.1:{PORT}", "IPv4 (no IPv6 here)")
        with recording:
            status, said = two.run(*build, "second", "--workers", address, "--key", "key")
        ok = status == 0 and number(said, "they held") == total and number(said, "used") == total
        ok = ok and same(two, "second")
        check(ok, f"the second machine, by {name}: the worker holds all that the first compiled", said)
        size = sum(len(p) for p in recording.to_worker())
        check(size > 5000 and recording.names() == 0, f"no name of a function in the {size} bytes that crossed")
        # A file of C.
        plain = ["cc", "-O2", "-c", "many.c", "--explain", "-o"]
        status, said = one.run(*plain, "local.o")
        check(status == 0, "a file of C compiled by one machine", said)
        unit_here = open(one.path("local.o"), "rb").read()
        with recording:
            status, said = one.run(*plain, "far.o", "--workers", f"10.77.1.1:{PORT}", "--key", "key")
            ok = status == 0 and "compiled by" in said and open(one.path("far.o"), "rb").read() == unit_here
            check(ok, "a file of C compiled by the worker: the same object, byte for byte", said)
            status, said = two.run(*plain, "far.o", "--workers", address, "--key", "key")
            ok = status == 0 and "held its object" in said and open(two.path("far.o"), "rb").read() == unit_here
            check(ok, "the second machine: the worker holds its object", said)
        size = sum(len(p) for p in recording.to_worker())
        check(size > 1000 and recording.names() == 0, f"no name of a function in the {size} bytes that crossed")
        status, said = one.run(*plain, "local-g.o", "-g")
        there, said = one.run(*plain, "far-g.o", "-g", "--workers", f"10.77.1.1:{PORT}", "--key", "key")
        same_g = open(one.path("local-g.o"), "rb").read() == open(one.path("far-g.o"), "rb").read()
        check(status == there == 0 and "compiled by" in said and same_g, "with -g too", said)
        # The cable of the first machine pulled out.
        with far:
            Netlink().up("to-one", False)
        started = time.monotonic()
        status, said = one.run(*plain, "alone.o", "--workers", f"10.77.1.1:{PORT}", "--key", "key")
        seconds = time.monotonic() - started
        ok = status == 0 and open(one.path("alone.o"), "rb").read() == unit_here and seconds < 15
        check(ok, f"the cable pulled out: the file of C compiled alone, in {seconds:.1f} s", said)
        started = time.monotonic()
        options = ["--workers", f"10.77.1.1:{PORT}", "--key", "key", "--worker-timeout", "2"]
        status, said = one.run(*build, "unplugged", *options)
        seconds = time.monotonic() - started
        ok = status == 0 and number(said, "compiled here") == total and same(one, "unplugged") and seconds < 15
        check(ok, f"the cable pulled out: compiled alone, in {seconds:.1f} s", said)
        with far:
            Netlink().up("to-one")
    finally:
        stop(worker)
    # In clear, when both sides are told to.
    worker = start_worker(far, "--trusted-network")
    try:
        with recording:
            status, said = two.run(*build, "clear", "--workers", f"10.77.2.1:{PORT}", "--trusted-network")
        ok = status == 0 and number(said, "used") == total and same(two, "clear")
        check(ok, "a build in clear with --trusted-network", said)
        check(recording.names() > 0, "the names of the functions crossed the network then")
    finally:
        stop(worker)


def main():
    if sys.platform != "linux":
        cannot("not Linux")
    if shutil.which("nsenter") is None:
        cannot("no nsenter")
    ryvex = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else shutil.which("ryvex")
    if not ryvex or not os.path.isfile(ryvex):
        sys.exit(__doc__)
    try:
        here = os.open("/proc/self/ns/net", os.O_RDONLY)
        system(libc.unshare(0x40000000), "unshare")
        try:
            # Both ends in a namespace that goes at once.
            Netlink().cable("probe", "other", os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC))
        except OSError as e:
            set_namespace(here)
            cannot(f"no virtual cards: {e}")
        set_namespace(here)
    except OSError as e:
        cannot(e)
    root = tempfile.mkdtemp(prefix="ryvex-two-machines-")
    try:
        trial(root, ryvex)
    finally:
        shutil.rmtree(root)
    print("two_machines: all is right")


if __name__ == "__main__":
    main()
