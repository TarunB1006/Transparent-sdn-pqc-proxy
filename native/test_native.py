"""End-to-end and attack tests for pqcproxy (real processes on loopback).

Every test starts its own proxy pair behind an attacker-controlled relay, and
the tests run in parallel on separate ports.

    make test
"""
import concurrent.futures as cf
import errno
import itertools
import json
import hashlib
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPENSSL = Path(os.environ.get("OPENSSL", HERE.parents[1] / "opt" / "openssl-3.5"))
FAST, TEST = HERE / "build/pqcproxy", HERE / "build/pqcproxy-test"
M1 = {"native": 8 + 32 + 1568, "native-kem": 8 + 32 + 1568 + 32 + 1568 + 48,
      "native-hybrid": 8 + 32 + 1568 + 32 + 32 + 1568 + 48}
KEM_MODES = ("native-kem", "native-hybrid")      # static ML-KEM-1024 identities
D = Path(tempfile.mkdtemp(prefix="pqcproxy_"))
_ports = itertools.cycle(range(11000, 32000, 10))      # below the kernel's ephemeral range


class SetupError(Exception):
    """The test bench itself did not start; says nothing about the attack."""


_lock = threading.Lock()


def ossl(*a):
    env = dict(os.environ, LD_LIBRARY_PATH=f"{OPENSSL}/lib64:{OPENSSL}/lib")
    subprocess.run([OPENSSL / "bin/openssl", *map(str, a)], check=True, env=env, capture_output=True)


def material():
    for n in ("ctrl", "sw", "rogue"):
        ossl("genpkey", "-algorithm", "ML-DSA-87", "-out", D / f"{n}.key")
        ossl("pkey", "-in", D / f"{n}.key", "-pubout", "-out", D / f"{n}.pub")
        ossl("genpkey", "-algorithm", "ML-KEM-1024", "-out", D / f"{n}.kem.key")
        ossl("pkey", "-in", D / f"{n}.kem.key", "-pubout", "-out", D / f"{n}.kem.pub")
        (D / f"{n}.psk").write_text(f"{n} {os.urandom(48).hex()}\n")
    for ca, leaf in (("cactrl", "ctrl"), ("casw", "sw")):
        ossl("req", "-x509", "-newkey", "ML-DSA-87", "-nodes", "-keyout", D / f"{ca}.key",
             "-out", D / f"{ca}.crt", "-subj", f"/CN={ca}", "-days", "30")
        (D / f"{leaf}.ext").write_text(f"subjectAltName=DNS:{leaf}\n")
        ossl("req", "-new", "-key", D / f"{leaf}.key", "-subj", f"/CN={leaf}", "-out", D / f"{leaf}.csr")
        ossl("x509", "-req", "-in", D / f"{leaf}.csr", "-CA", D / f"{ca}.crt", "-CAkey", D / f"{ca}.key",
             "-days", "30", "-extfile", D / f"{leaf}.ext", "-out", D / f"{leaf}.crt")


def rx(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise EOFError
        b += d
    return b


class Pair:
    """switch -> sw proxy -> relay (attacker) -> ctrl proxy -> controller"""

    def __init__(self, mode="native", binary=TEST, hook=None, sw_key="sw", ctrl_key="ctrl",
                 sw_trust=("ctrl",), ctrl_trust=("sw",), pad=256, sw_args=(), ctrl_args=(), backend=None):
        self.procs, self.socks = [], []
        try:
            self._setup(mode, binary, hook, sw_key, ctrl_key, sw_trust, ctrl_trust, pad, sw_args, ctrl_args, backend)
        except (OSError, SetupError) as e:
            for q in self.procs:
                q.kill()
                q.wait()
            raise SetupError(str(e))

    def _setup(self, mode, binary, hook, sw_key, ctrl_key, sw_trust, ctrl_trust, pad, sw_args, ctrl_args, backend):
        while True:
            with _lock:
                p = next(_ports)
            try:                                # skip blocks that something else uses
                for q in range(p, p + 4):
                    socket.create_server(("127.0.0.1", q)).close()
                break
            except OSError as e:
                if e.errno != errno.EADDRINUSE:
                    raise
        self.p, self.hook, self.mode = p, hook, mode
        kt = ".kem" if mode in KEM_MODES else ""
        self.wire = {0: bytearray(), 1: bytearray()}     # 0 = towards the controller
        self.dir = Path(tempfile.mkdtemp(dir=D))
        for n, ks in (("sw", sw_trust), ("ctrl", ctrl_trust)):
            (self.dir / f"{n}.trust").write_text("".join((D / f"{k}{kt}.pub").read_text() for k in ks))
        if mode == "tls-psk":       # the switch holds its own key; a rogue controller knows the name but not the key
            (self.dir / "sw.trust").write_text((D / f"{sw_key}.psk").read_text())
            (self.dir / "ctrl.trust").write_text("".join((D / f"{k}.psk").read_text() for k in ctrl_trust)
                                                 if ctrl_key == "ctrl" else f"{sw_key} {os.urandom(48).hex()}\n")
        self.ctrl_l = socket.create_server(("127.0.0.1", p + 3), backlog=256)
        self.relay_l = socket.create_server(("127.0.0.1", p + 1), backlog=256)
        self.logs = {}
        for role, key, li, co, ca, extra in (("ctrl", ctrl_key, p + 2, backend or p + 3, "casw", ctrl_args),
                                             ("sw", sw_key, p, p + 1, "cactrl", sw_args)):
            cmd = [binary, "--role", role, "--mode", mode, "--listen", f"127.0.0.1:{li}",
                   "--connect", f"127.0.0.1:{co}", "--key", D / f"{key}{kt}.key", "--pad", pad,
                   "--trust", self.dir / f"{role}.trust", "--verbose", *extra]
            if mode == "tls-x509":
                cmd += ["--cert", D / f"{role}.crt", "--ca", D / f"{ca}.crt"]
            self.logs[role] = self.dir / f"{role}.log"
            lf = open(self.logs[role], "w")
            self.procs.append(subprocess.Popen(list(map(str, cmd)), stderr=lf))
            lf.close()
        threading.Thread(target=self._relay, daemon=True).start()
        end = time.time() + 10
        while not all("ready" in l.read_text() for l in self.logs.values()):
            if time.time() > end or any(q.poll() is not None for q in self.procs):
                raise SetupError(str(self.log()))
            time.sleep(0.02)

    def _relay(self):
        while True:
            try:
                a, _ = self.relay_l.accept()
                b = socket.create_connection(("127.0.0.1", self.p + 2))
            except OSError:
                return
            self.socks += [a, b]
            for s in (a, b):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.hook:
                threading.Thread(target=self._hooked, args=(a, b), daemon=True).start()
            else:
                threading.Thread(target=self._pump, args=(a, b, 0), daemon=True).start()
            threading.Thread(target=self._pump, args=(b, a, 1), daemon=True).start()

    def _pump(self, x, y, k):
        try:
            while d := x.recv(65536):
                self.wire[k] += d
                y.sendall(d)
        except OSError:
            pass
        for s in (x, y):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _hooked(self, x, y):
        """Pass upstream units (m1, then whole records) through the attack hook."""
        try:
            i, unit = 0, rx(x, M1[self.mode])
            while True:
                for u in self.hook(i, unit):
                    y.sendall(u)
                i += 1
                h = rx(x, 4)
                unit = h + rx(x, struct.unpack("!I", h)[0])
        except (OSError, EOFError):
            pass

    def switch(self):
        s = socket.create_connection(("127.0.0.1", self.p))
        s.settimeout(20)
        self.socks.append(s)
        return s

    def controller(self, t=10):
        self.ctrl_l.settimeout(t)
        try:
            c, _ = self.ctrl_l.accept()
        except socket.timeout:
            raise socket.timeout(f"no controller connection {self.log()}")
        c.settimeout(t)
        self.socks.append(c)
        return c

    def log(self):
        return {k: v.read_text()[-1500:] for k, v in self.logs.items()}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        for q in self.procs:
            q.terminate()
        for q in self.procs:
            q.wait(5)
        for s in self.socks + [self.relay_l, self.ctrl_l]:
            try:
                s.shutdown(socket.SHUT_RDWR)      # wakes threads blocked on it
            except OSError:
                pass
            s.close()
        bad = [l for l in self.log().values() if "Sanitizer" in l or "runtime error" in l]
        assert not bad, bad


def no_contact(pr, t=1.5):
    """The controller must never see a connection from an unauthenticated peer."""
    end = time.time() + t
    while time.time() < end and "closed:" not in pr.logs["sw"].read_text() + pr.logs["ctrl"].read_text():
        time.sleep(0.02)
    try:
        pr.controller(0.25)
    except socket.timeout:
        assert any("closed:" in l for l in pr.log().values()), f"no proxy refused anything {pr.log()}"
        return
    raise AssertionError(f"controller was contacted {pr.log()}")


def drain(c):
    got = b""
    try:
        while d := c.recv(65536):
            got += d
    except OSError:
        pass
    return got


def roundtrip(mode, pad, size, **kw):
    with Pair(mode, pad=pad, **kw) as pr:
        s = pr.switch()
        up, down = os.urandom(size), os.urandom(size)
        s.sendall(up[:8])
        c = pr.controller()
        t = [threading.Thread(target=s.sendall, args=(up[8:],)), threading.Thread(target=c.sendall, args=(down,))]
        got = {}
        t += [threading.Thread(target=lambda: got.update(u=rx(c, size))),
              threading.Thread(target=lambda: got.update(d=rx(s, size)))]
        [x.start() for x in t]
        [x.join(30) for x in t]
        assert got.get("u") == up and got.get("d") == down, pr.log()
        s.close()
        assert c.recv(1) == b"", "close was not propagated"
        return pr.log()


def t_native(): roundtrip("native", 256, 3_000_000)
def t_native_nopad(): roundtrip("native", 0, 300_000)
def t_native_2048(): roundtrip("native", 2048, 300_000)
def t_rpk(): roundtrip("tls-rpk", 256, 3_000_000)
def t_rpk_nopad(): roundtrip("tls-rpk", 0, 300_000)
def t_x509(): roundtrip("tls-x509", 256, 300_000)


def rekey(mode):
    """Under full load in both directions, and in a dialogue, where the number of rekeys is known."""
    log = roundtrip(mode, 256, 3_000_000, sw_args=("--rekey-records", "10"))
    n = [l.count("rekeyed") for l in log.values()]
    assert min(n) >= 1, n
    with Pair(mode, sw_args=("--rekey-records", "10")) as pr:
        s = pr.switch()
        c = None
        for i in range(100):
            m = os.urandom(100)
            s.sendall(m)
            c = c or pr.controller()
            assert rx(c, 100) == m
            c.sendall(m[::-1])
            assert rx(s, 100) == m[::-1]
        n = [l.count("rekeyed") for l in pr.log().values()]
        assert min(n) >= 3, n


def t_rekey(): rekey("native")
def t_rekey_hybrid(): rekey("native-hybrid")


def t_storm():
    with Pair(binary=FAST) as pr:
        ss = [pr.switch() for _ in range(125)]
        for i, s in enumerate(ss):
            s.sendall(struct.pack("!I", i))
        seen = {struct.unpack("!I", rx(pr.controller(), 4))[0] for _ in ss}
        assert seen == set(range(125))


def attacked(hook, mode="native", want=b"A" * 60, binary=TEST):
    """Send five messages; only an untouched prefix may reach the controller."""
    with Pair(mode, hook=hook, binary=binary) as pr:
        s = pr.switch()
        for k in range(5):
            try:
                s.sendall(bytes([65 + k]) * 60)
            except OSError:
                break       # the proxy already failed closed
            time.sleep(0.15)
        got = drain(pr.controller())
        full = b"".join(bytes([65 + k]) * 60 for k in range(5))
        assert got != full and full.startswith(got) and got == want, (got, pr.log())


def flip(at):
    def h(i, u):
        if i == 3:      # m1, AUTH, 'A', then 'B'
            b = bytearray(u)
            b[at] ^= 1
            return [bytes(b)]
        return [u]
    return h


def at(i, f):
    """Hook that applies f to unit i only (0 = m1, 1 = AUTH, 2 = 'A', 3 = 'B')."""
    return lambda k, u: f(u) if k == i else [u]


def replay_hook():
    old = []

    def h(i, u):
        if i == 2:
            old.append(u)
        return [old[0]] if i == 3 else [u]
    return h


def reorder_hook():
    held = []

    def h(i, u):
        if i == 3:
            held.append(u)
            return []
        return [u, held[0]] if i == 4 else [u]
    return h


def truncate(mode="native", binary=TEST):
    with Pair(mode, binary=binary) as pr:
        s = pr.switch()
        s.sendall(b"x" * 60)
        c = pr.controller()
        rx(c, 60)
        pr.procs[1].kill()
        assert drain(c) == b""
        time.sleep(0.3)
        assert "truncated" in pr.logs["ctrl"].read_text(), pr.log()


def refused(mode="native", **kw):
    if mode.startswith("tls-"):           # the mode must work with the right keys
        roundtrip(mode, 256, 1000)
    with Pair(mode, **kw) as pr:
        s = pr.switch()
        try:
            s.sendall(b"x" * 60)
        except OSError:
            pass                          # already refused
        no_contact(pr)


def passive(mode="native", binary=TEST):
    """No plaintext and no switch identifier in the recorded traffic."""
    mark = b"LEGIT-OPENFLOW-PAYLOAD"
    with Pair(mode, binary=binary) as pr:
        s = pr.switch()
        s.sendall(mark * 20)
        c = pr.controller()
        rx(c, len(mark) * 20)
        c.sendall(mark * 20)
        rx(s, len(mark) * 20)
        wire = bytes(pr.wire[0] + pr.wire[1])
        assert len(wire) > 5000 and mark not in wire


def auth_replay(mode="native", binary=TEST, unit=1):
    """A recorded m1 (unit 0) or AUTH (unit 1) must not authenticate another session."""
    rec = []

    def h(i, u):
        if i == unit:
            rec.append(u)
            return [rec[0]]
        return [u]
    with Pair(mode, hook=h, binary=binary) as pr:
        a = pr.switch()
        a.sendall(b"x" * 60)
        rx(pr.controller(), 60)
        b = pr.switch()
        b.sendall(b"y" * 60)
        no_contact(pr)


def m1_flip(off):
    return lambda u: [u[:off] + bytes([u[off] ^ 1]) + u[off + 1:]]


def m2_flip(mode, binary, off):
    """Flip a byte of the controller's reply (downstream direction)."""
    pr = Pair(mode, binary=binary)
    pump = pr._pump

    def bad(x, y, k):
        if k == 1:
            b = bytearray(rx(x, off + 1))
            b[off] ^= 1
            y.sendall(b)
        pump(x, y, k)
    pr._pump = bad
    with pr:
        pr.switch().sendall(b"x" * 60)
        no_contact(pr)


# name: (defence, function of mode and binary); each raises if the attack works
ATTACKS = {
    "passive capture": ("ML-KEM and AEAD", lambda m, b: passive(m, b)),
    "record length changed": ("length is authenticated", lambda m, b: attacked(at(3, lambda u: [u[:3] + bytes([u[3] ^ 1]) + u[4:]]), m, binary=b)),
    "ciphertext bit flip": ("AEAD tag", lambda m, b: attacked(at(3, m1_flip(40)), m, binary=b)),
    "tag bit flip": ("AEAD tag", lambda m, b: attacked(at(3, lambda u: [u[:-1] + bytes([u[-1] ^ 1])]), m, binary=b)),
    "forged record": ("AEAD tag", lambda m, b: attacked(at(3, lambda u: [struct.pack("!I", 272) + os.urandom(272)]), m, binary=b)),
    "record replay": ("implicit sequence number", lambda m, b: attacked(replay_hook(), m, binary=b)),
    "record reordering": ("implicit sequence number", lambda m, b: attacked(reorder_hook(), m, binary=b)),
    "record removal": ("implicit sequence number", lambda m, b: attacked(at(3, lambda u: []), m, binary=b)),
    "truncation": ("authenticated close", lambda m, b: truncate(m, b)),
    "m1 ephemeral key changed": ("transcript", lambda m, b: refused(m, hook=at(0, m1_flip(100)), binary=b)),
    "m2 ciphertext changed": ("transcript", lambda m, b: m2_flip(m, b, 100)),
    "suite or version changed": ("fixed suite", lambda m, b: refused(m, hook=at(0, m1_flip(6)), binary=b)),
    "m1 replay": ("fresh transcript", lambda m, b: auth_replay(m, b, 0)),
    "AUTH replay": ("transcript", lambda m, b: auth_replay(m, b, 1)),
    "AUTH removed": ("mandatory AUTH", lambda m, b: refused(m, hook=at(1, lambda u: []), binary=b)),
    "rogue controller": ("pinned key", lambda m, b: refused(m, ctrl_key="rogue", binary=b)),
    "rogue switch": ("allowlist", lambda m, b: refused(m, sw_key="rogue", binary=b)),
}
for _m in M1:
    for _n, (_, _f) in ATTACKS.items():
        globals()[f"t_{_m}: {_n}"] = lambda f=_f, m=_m: f(m, TEST)


def t_rogue_switch_rpk(): refused("tls-rpk", sw_key="rogue")
def t_rogue_controller_rpk(): refused("tls-rpk", ctrl_key="rogue")
def t_empty_trust(): refused(ctrl_trust=())
def t_kem(): roundtrip("native-kem", 256, 3_000_000)
def t_kem_nopad(): roundtrip("native-kem", 0, 300_000)
def t_revoke_kem(): revoke("native-kem")
def t_hybrid(): roundtrip("native-hybrid", 256, 3_000_000)
def t_hybrid_nopad(): roundtrip("native-hybrid", 0, 300_000)
def t_revoke_hybrid(): revoke("native-hybrid")
def t_bind_hybrid(): bind_ok("native-hybrid")
def t_bind_spoof_hybrid(): bind_spoof("native-hybrid")
def t_hybrid_x25519_up_changed(): refused("native-hybrid", hook=at(0, m1_flip(8 + 32 + 1568 + 3)))
def t_hybrid_x25519_down_changed(): m2_flip("native-hybrid", TEST, 32 + 1568 + 3)


def t_hybrid_suites_do_not_mix():
    """No downgrade: a controller side in one KEM suite refuses a switch side in the other."""
    for sw, ctrl in (("native-kem", "native-hybrid"), ("native-hybrid", "native-kem")):
        with Pair(ctrl) as pr:
            log = pr.dir / "other.log"
            with _lock:
                port = next(_ports)
            with open(log, "w") as lf:
                q = subprocess.Popen(list(map(str, [TEST, "--role", "sw", "--mode", sw, "--listen", f"127.0.0.1:{port}",
                                     "--connect", f"127.0.0.1:{pr.p + 2}", "--key", D / "sw.kem.key",
                                     "--trust", pr.dir / "sw.trust"])), stderr=lf)
            try:
                end = time.time() + 10
                while "ready" not in log.read_text() and time.time() < end:
                    time.sleep(0.02)
                with socket.create_connection(("127.0.0.1", port)) as s:
                    s.sendall(b"x" * 60)
                    no_contact(pr)
                assert "unknown protocol, version or suite" in pr.logs["ctrl"].read_text(), pr.log()
            finally:
                q.terminate()
                q.wait(5)


def t_rotation_kem():
    """native-kem names one pinned key per attempt and moves on after a failure."""
    with Pair("native-kem", ctrl_key="rogue", sw_trust=("ctrl", "rogue")) as pr:
        for _ in range(2):
            pr.switch().sendall(b"x" * 60)
            time.sleep(0.3)
        rx(pr.controller(), 60)


def ovsdb(mode):
    """The proxy is protocol independent: real OVSDB tools work through it."""
    d = Path(tempfile.mkdtemp(dir=D))
    with _lock:
        port = next(_ports)
    subprocess.run(["ovsdb-tool", "create", d / "db", "/usr/share/openvswitch/vswitch.ovsschema"], check=True)
    srv = subprocess.Popen(["ovsdb-server", d / "db", f"--remote=ptcp:{port}:127.0.0.1", f"--unixctl={d}/ctl"],
                           stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        with Pair(mode, backend=port) as pr:
            def tr(*ops):
                q = json.dumps(["Open_vSwitch", *ops])
                return json.loads(subprocess.run(["ovsdb-client", "transact", f"tcp:127.0.0.1:{pr.p}", q],
                                                 check=True, capture_output=True, timeout=20).stdout)
            tr({"op": "insert", "table": "Open_vSwitch", "row": {"ovs_version": "via-proxy"}})
            rows = tr({"op": "select", "table": "Open_vSwitch", "where": [], "columns": ["ovs_version"]})
            assert rows[0]["rows"] == [{"ovs_version": "via-proxy"}], rows
            schema = subprocess.run(["ovsdb-client", "get-schema", f"tcp:127.0.0.1:{pr.p}"], check=True,
                                    capture_output=True, timeout=20).stdout
            assert len(schema) > 10000
            assert b"via-proxy" not in pr.wire[0] + pr.wire[1]
    finally:
        srv.terminate()
        srv.wait(5)


def t_ovsdb(): ovsdb("native")
def t_ovsdb_kem(): ovsdb("native-kem")


def t_control_rogue_switch():
    with Pair(sw_key="rogue", ctrl_args=("--insecure-skip-peer-auth",)) as pr:
        pr.switch().sendall(b"x" * 60)
        assert rx(pr.controller(), 60) == b"x" * 60


def t_control_rogue_controller():
    with Pair(ctrl_key="rogue", sw_args=("--insecure-skip-peer-auth",)) as pr:
        pr.switch().sendall(b"x" * 60)
        assert rx(pr.controller(), 60) == b"x" * 60


def revoke(mode):
    with Pair(mode, ctrl_trust=("sw", "rogue")) as pr:
        s = pr.switch()
        s.sendall(b"x" * 60)
        c = pr.controller()
        rx(c, 60)
        new = pr.dir / "new"
        new.write_text((D / ("rogue.psk" if mode == "tls-psk" else "rogue.pub")).read_text())
        new.rename(pr.dir / "ctrl.trust")
        t = time.time()
        assert s.recv(1) == b"" and time.time() - t < 3, pr.log()
        assert "revoked" in pr.logs["ctrl"].read_text()


def t_revoke(): revoke("native")
def t_revoke_rpk(): revoke("tls-rpk")
def t_revoke_psk(): revoke("tls-psk")
def t_psk(): roundtrip("tls-psk", 256, 3_000_000)
def t_psk_nopad(): roundtrip("tls-psk", 0, 300_000)
def t_rogue_switch_psk(): refused("tls-psk", sw_key="rogue")
def t_rogue_controller_psk(): refused("tls-psk", ctrl_key="rogue")


def t_empty_trust_psk():
    with Pair("tls-psk", ctrl_trust=()) as pr:
        try:
            pr.switch().sendall(b"x" * 60)
        except OSError:
            pass
        no_contact(pr)


def t_psk_replay():
    """A recorded client flight is answered but never reaches the controller."""
    with Pair("tls-psk") as pr:
        s = pr.switch()
        s.sendall(b"x" * 60)
        rx(pr.controller(), 60)
        first = bytes(pr.wire[0])
        a = socket.create_connection(("127.0.0.1", pr.p + 2))
        a.sendall(first)
        a.settimeout(3)
        drain(a)
        a.close()
        no_contact(pr)


def t_psk_several_switches():
    """The controller finds the key by its identity, and unusable lines are ignored."""
    for k in ("sw", "rogue"):
        with Pair("tls-psk", sw_key=k, ctrl_trust=("ctrl", "sw", "rogue")) as pr:
            with open(pr.dir / "ctrl.trust", "a") as f:
                f.write("# comment\nshort abcd\n\n")
            pr.switch().sendall(b"x" * 60)
            assert rx(pr.controller(), 60) == b"x" * 60


def t_rotation():
    """Overlapping pins: the switch accepts the old and the new controller key."""
    for k in ("ctrl", "rogue"):
        with Pair(ctrl_key=k, sw_trust=("ctrl", "rogue")) as pr:
            pr.switch().sendall(b"x" * 60)
            rx(pr.controller(), 60)


def t_rate_limit():
    with Pair(binary=FAST, ctrl_args=("--hs-rate", "5")) as pr:
        ss = [pr.switch() for _ in range(40)]
        for s in ss:
            s.sendall(b"x" * 8)
        n = 0
        try:
            while True:
                pr.controller(1)
                n += 1
        except socket.timeout:
            pass
        assert 1 <= n <= 12, n


def t_pending_share():
    """One address that opens connections and stays silent cannot lock out another."""
    with Pair(binary=TEST, ctrl_args=("--max-pending", "8", "--hs-timeout", "30")) as pr:
        idle = [socket.create_connection(("127.0.0.1", pr.p + 2), source_address=("127.0.0.9", 0)) for _ in range(20)]
        time.sleep(0.3)
        refused = 0
        for s in idle:
            s.setblocking(False)
            try:
                refused += s.recv(1) == b""
            except BlockingIOError:
                pass
        assert refused == 14, refused
        s = pr.switch()                                       # arrives from 127.0.0.1
        s.sendall(b"x" * 60)
        assert rx(pr.controller(), 60) == b"x" * 60
        [x.close() for x in idle]


def t_constant_size():
    """With 2048-byte blocks every record on the wire has the same size."""
    for mode, size in (("native", 2068), ("native-kem", 2068), ("native-hybrid", 2068), ("tls-rpk", 2069), ("tls-psk", 2069)):
        with Pair(mode, pad=2048) as pr:
            s = pr.switch()
            s.sendall(b"q" * 8)
            c = pr.controller()
            rx(c, 8)
            mark = len(pr.wire[0])
            for n in (8, 60, 600, 1500, 2000):
                s.sendall(b"z" * n)
                rx(c, n)
            time.sleep(0.2)
            assert len(pr.wire[0]) - mark == 5 * size, (mode, len(pr.wire[0]) - mark)


# ---- DSCP priority (controller side)
def packet_in(tag, dscp, port=1, vlan=False, v6=False):
    ip = (struct.pack("!IHBB", 6 << 28 | dscp << 22, 40, 17, 64) + bytes(32) if v6 else
          struct.pack("!BBHHHBBH", 0x45, dscp << 2, 60, 0, 0, 64, 17, 0) + bytes(8))
    f = bytes(12) + (b"\x81\0\0\x05" if vlan else b"") + (b"\x86\xdd" if v6 else b"\x08\0") + ip + struct.pack("!I", tag)
    body = struct.pack("!IHBBQ", 0xffffffff, len(f), 0, 0, 0) + struct.pack("!HHII", 1, 12, 0x80000004, port) + bytes(6) + f
    return struct.pack("!BBHI", 4, 10, 8 + len(body), tag) + body


PACKET_OUT = struct.pack("!BBHI", 4, 13, 8, 0)


def of_msg(c):
    h = rx(c, 8)
    return h + rx(c, struct.unpack_from("!H", h, 2)[0] - 8)


def tags(c, n, answer=True):
    out = []
    for _ in range(n):
        out.append(struct.unpack("!I", of_msg(c)[4:8])[0])
        if answer:
            c.sendall(PACKET_OUT)
    return out


def prio(*extra, **kw):
    return Pair(kw.pop("mode", "native-kem"), ctrl_args=("--priority", "--window", "1", *map(str, extra)), **kw)


def fill(s, msgs):
    s.sendall(b"".join(msgs))
    time.sleep(0.02)


def t_prio_order():
    """Urgent first, then video, then the rest; order inside a class is kept."""
    for mode in ("native", "native-kem", "tls-rpk", "tls-psk"):
        with prio("--urgent-rate", 0, mode=mode) as pr:
            s = pr.switch()
            fill(s, [packet_in(1, 0), packet_in(2, 0), packet_in(3, 34), packet_in(4, 46), packet_in(5, 0, vlan=True),
                     packet_in(6, 46, vlan=True), packet_in(7, 46, v6=True), packet_in(8, 36), packet_in(9, 48)])
            got = tags(pr.controller(), 9)
            assert got == [1, 4, 6, 7, 9, 3, 8, 2, 5], (mode, got)


def t_prio_across_switches():
    """The queues are shared, so one switch's urgent flow passes another's backlog."""
    with prio("--urgent-rate", 0) as pr:
        a = pr.switch()
        a.sendall(packet_in(1, 0))
        ca = pr.controller()
        assert tags(ca, 1, answer=False) == [1]
        b = pr.switch()
        b.sendall(struct.pack("!BBHI", 4, 0, 8, 77))          # HELLO, so that the connection is up
        cb = pr.controller()
        assert tags(cb, 1, answer=False) == [77]
        ca.sendall(PACKET_OUT)
        a.sendall(b"".join(packet_in(i, 0) for i in range(2, 2002)))
        b.sendall(packet_in(5000, 46))
        seen, lock = [], threading.Lock()

        def app(c, n):
            for _ in range(n):
                t = tags(c, 1, answer=False)
                with lock:
                    seen.extend(t)
                    time.sleep(0.0005)
                c.sendall(PACKET_OUT)
        t = [threading.Thread(target=app, args=x) for x in ((ca, 2000), (cb, 1))]
        [x.start() for x in t]
        [x.join(30) for x in t]
        assert len(seen) == 2001 and seen.index(5000) < 1500, (len(seen), seen.index(5000))
        assert [x for x in seen if x != 5000] == list(range(2, 2002))


def t_prio_answer_elsewhere():
    """An answer that leaves through another switch frees the slot of the request."""
    with prio("--urgent-rate", 0) as pr:
        a = pr.switch()
        a.sendall(packet_in(1, 0))
        ca = pr.controller()
        first = of_msg(ca)
        b = pr.switch()
        b.sendall(struct.pack("!BBHI", 4, 0, 8, 77))
        cb = pr.controller()
        assert tags(cb, 1, answer=False) == [77]
        a.sendall(packet_in(2, 0))
        cb.sendall(packet_out(first))
        t0 = time.time()
        for i in range(2, 40):
            m = of_msg(ca)
            assert struct.unpack_from("!I", m, 4)[0] == i
            a.sendall(packet_in(i + 1, 0))
            cb.sendall(packet_out(m))
        assert time.time() - t0 < 1, time.time() - t0         # 2 s if every slot had to time out


def lldp(tag, port=1):
    m = packet_in(tag, 0, port)
    return m[:54] + b"\x88\xcc" + m[56:]


def t_prio_lldp():
    """Topology discovery passes at once, a host that floods LLDP does not."""
    with prio("--urgent-rate", 10) as pr:
        s = pr.switch()
        fill(s, [packet_in(1, 0), packet_in(2, 0)] + [lldp(100 + i, port=10 + i) for i in range(50)])
        c = pr.controller()
        got = tags(c, 51, answer=False)
        assert got == [1, *range(100, 150)], got              # 2 waits for the answer to 1
        s.sendall(b"".join(lldp(1000 + i, port=3) for i in range(300)) + packet_in(5, 46))
        got = tags(c, 25)
        assert 5 in got, got


def t_prio_port_limit():
    """A host that marks everything urgent loses its privilege, other ports keep it."""
    with prio("--urgent-rate", 10) as pr:
        s = pr.switch()
        fill(s, [packet_in(0, 0)] + [packet_in(i, 46, port=3) for i in range(1, 201)] + [packet_in(999, 46, port=1)])
        got = tags(pr.controller(), 202)
        assert sorted(got) == [*range(201), 999] and got.index(999) <= 24, got.index(999)


def t_prio_class_budgets():
    """Video that exceeds its budget does not use up the budget of voice."""
    with prio("--urgent-rate", 10) as pr:
        s = pr.switch()
        fill(s, [packet_in(0, 0)] + [packet_in(i, 34) for i in range(1, 201)] + [packet_in(999, 46)])
        got = tags(pr.controller(), 202)
        assert got.index(999) <= 2, got.index(999)


def t_prio_silent_app():
    """An application that never sends PACKET_OUT is not slowed to the window."""
    with prio() as pr:
        s = pr.switch()
        t0 = time.time()
        s.sendall(b"".join(packet_in(i, 0) for i in range(3000)))
        assert tags(pr.controller(), 3000, answer=False) == list(range(3000))
        assert time.time() - t0 < 5, time.time() - t0


def packet_out(m):
    """The answer of a controller to a PACKET_IN: the same frame comes back."""
    return struct.pack("!BBHIIIH6x", 4, 13, 24 + len(m) - 42, 0, 0xffffffff, 1, 0) + m[42:]


def overload(pr, pause, seconds=2.5, rate=2600, service=0.0005, reply=packet_out):
    """One slow controller thread that pauses once. Returns {tag: (sent at, delay)} of urgent requests."""
    s = pr.switch()
    s.sendall(packet_in(0, 0))
    c = pr.controller()
    c.sendall(reply(of_msg(c)))
    n, sent, done = int(seconds * rate), {}, {}

    def app():
        start, paused, due = time.time(), False, time.perf_counter()
        for _ in range(n):
            m = of_msg(c)
            if not paused and time.time() - start > 0.5:
                time.sleep(pause)
                paused = True
            due = max(due, time.perf_counter()) + service
            while time.perf_counter() < due:
                time.sleep(0.0001)
            done[struct.unpack_from("!I", m, 4)[0]] = time.time()
            if a := reply(m):
                c.sendall(a)
    t = threading.Thread(target=app, daemon=True)
    t.start()
    t0 = time.time()
    for i in range(1, n + 1):
        while time.time() < t0 + i / rate:
            time.sleep(0.0005)
        sent[i] = time.time()
        s.sendall(packet_in(i, 0 if i % 20 else 46))
    t.join(30)
    assert len(done) == n, (len(done), n)
    return {i: (sent[i] - t0, done[i] - sent[i]) for i in range(20, n + 1, 20)}


def t_prio_controller_pause():
    """After the controller pauses, urgent requests pass the ordinary backlog again."""
    for pause in (0.2, 0.6):
        with prio("--window", 8, "--urgent-rate", 0, binary=FAST) as pr:
            r = overload(pr, pause)
            late = sorted(d for at, d in r.values() if at > 0.5 + pause + 0.4)
            print(f"     pause {pause} s: urgent median {late[len(late) // 2] * 1e3:.1f} ms, max {late[-1] * 1e3:.1f} ms")
            assert late[len(late) // 2] < 0.03 and late[int(len(late) * 0.95)] < 0.06, (pause, late[len(late) // 2], late[-1])


def t_prio_mixed_answers():
    """Requests that are never answered neither slow the others nor cost them priority."""
    def some(m):
        return packet_out(m) if struct.unpack_from("!I", m, 4)[0] % 10 == 0 else b""
    with prio("--window", 8, "--urgent-rate", 0, binary=FAST) as pr:
        t0 = time.time()
        r = overload(pr, 0, reply=some)
        late = sorted(d for at, d in r.values() if at > 0.5)
        print(f"     mixed: urgent median {late[len(late) // 2] * 1e3:.1f} ms, {time.time() - t0:.1f} s")
        assert time.time() - t0 < 6 and late[len(late) // 2] < 0.1, (time.time() - t0, late[len(late) // 2])


def t_prio_rewritten_answers():
    """A controller that changes the packet in its answer still frees the slots."""
    with prio("--window", 8, "--urgent-rate", 0, binary=FAST) as pr:
        r = overload(pr, 0.2, reply=lambda m: packet_out(m)[:-1] + b"!")
        late = sorted(d for at, d in r.values() if at > 1.1)
        print(f"     rewritten: urgent median {late[len(late) // 2] * 1e3:.1f} ms")
        assert late[len(late) // 2] < 0.1, late[len(late) // 2]


def t_prio_queue_limit():
    """A full queue drops ordinary requests, never urgent ones."""
    with prio("--urgent-rate", 0, "--queue-max", 50) as pr:
        s = pr.switch()
        fill(s, [packet_in(i, 0) for i in range(1, 501)] + [packet_in(900, 46)])
        c = pr.controller()
        got = tags(c, 40)
        assert 900 in got[:15], got
        c.settimeout(1)
        rest = got
        try:
            while True:
                rest += tags(c, 1)
        except (socket.timeout, EOFError):
            pass
        assert len(rest) < 501 and "queue full" in pr.log()["ctrl"], len(rest)


def t_prio_other_messages():
    """Everything except PACKET_IN passes at once, unchanged and in order."""
    with prio() as pr:
        s = pr.switch()
        other = [struct.pack("!BBHI", 4, t, 8 + n, 10 + n) + os.urandom(n) for n, t in enumerate((0, 2, 3, 6, 19, 21, 1) * 40)]
        fill(s, [packet_in(1, 0), packet_in(2, 0)] + other)
        c = pr.controller()
        got = [of_msg(c) for _ in range(len(other) + 1)]
        assert [m for m in got if m[1] != 10] == other


def t_prio_malformed():
    """Hosts choose the inner packet: no content may crash the proxy or be lost."""
    import random
    r = random.Random(7)
    ms = []
    for i in range(1500):
        m = bytearray(packet_in(i, 46, vlan=bool(i % 2), v6=bool(i % 3)))
        for _ in range(r.randint(0, 6)):
            m[r.randrange(8, len(m))] = r.randrange(256)
        m = m[:r.randint(8, len(m))] if i % 2 else m
        m[0] = r.choice((1, 4, 4, 4, 6))
        struct.pack_into("!H", m, 2, len(m))
        ms.append(bytes(m))
    with prio() as pr:
        s = pr.switch()
        s.sendall(b"".join(ms))
        c = pr.controller()
        got = []
        for _ in ms:
            got.append(of_msg(c))
            c.sendall(PACKET_OUT)
        assert sorted(got) == sorted(ms)
    with prio() as pr:                                        # impossible length: fail closed
        s = pr.switch()
        s.sendall(b"\x04\x0a\0\x03aaaa")
        end = time.time() + 10
        while "invalid OpenFlow length" not in pr.log()["ctrl"]:
            assert time.time() < end, pr.log()
            time.sleep(0.02)
        pr.ctrl_l.settimeout(0.5)
        try:                                                  # refused before or after Ryu was connected
            assert drain(pr.ctrl_l.accept()[0]) == b""
        except socket.timeout:
            pass


def t_prio_disconnect():
    """A switch that leaves with requests waiting does not block the others."""
    with prio() as pr:
        a = pr.switch()
        a.sendall(b"".join(packet_in(i, 46) for i in range(500)))
        pr.controller()
        a.close()
        b = pr.switch()
        b.sendall(packet_in(7, 0))
        assert tags(pr.controller(), 1) == [7]


# ---------------------------------------------------------------- --bind and --upstream-window
def key_id(name, mode):
    """Hex SHA-256 of the raw public key, as the proxy computes it; the PSK identity for tls-psk."""
    if mode == "tls-psk":
        return name
    kt, n = (".kem", 1568) if mode in KEM_MODES else ("", 2592)
    env = dict(os.environ, LD_LIBRARY_PATH=f"{OPENSSL}/lib64:{OPENSSL}/lib")
    der = subprocess.run([OPENSSL / "bin/openssl", "pkey", "-pubin", "-in", D / f"{name}{kt}.pub", "-outform", "DER"],
                         check=True, env=env, capture_output=True).stdout
    return hashlib.sha256(der[-n:]).hexdigest()


def features(dpid, xid=7):
    """OFPT_FEATURES_REPLY of OpenFlow 1.3."""
    return struct.pack("!BBHIQIBB2xII", 4, 6, 32, xid, dpid, 256, 254, 0, 0x4f, 0)


def bound(mode, lines, **kw):
    pr = Pair(mode, ctrl_args=("--bind", str(D / f"bind_{mode}_{os.getpid()}_{next(_ports)}")), **kw)
    path = Path(pr.procs[0].args[pr.procs[0].args.index("--bind") + 1])
    path.write_text("".join(f"{key_id(k, mode)} {d}\n" for k, d in lines))
    return pr, path


def bind_ok(mode):
    pr, _ = bound(mode, [("sw", "00:00:00:00:00:00:00:01")])
    with pr:
        s = pr.switch()
        s.sendall(features(1))
        assert rx(pr.controller(), 32) == features(1), pr.log()


def bind_spoof(mode):
    """An authorized switch announces the datapath ID of another switch."""
    pr, _ = bound(mode, [("sw", "0000000000000001"), ("rogue", "0000000000000002")])
    with pr:
        s = pr.switch()
        s.sendall(features(2))
        try:            # refused before or after the controller was contacted, never forwarded
            c = pr.controller(2)
            assert features(2) not in drain(c), "the spoofed FEATURES_REPLY reached the controller"
        except socket.timeout:
            pass
        assert "not bound to this key" in pr.logs["ctrl"].read_text(), pr.log()


def t_bind_kem(): bind_ok("native-kem")
def t_bind_rpk(): bind_ok("tls-rpk")
def t_bind_psk(): bind_ok("tls-psk")
def t_bind_spoof_kem(): bind_spoof("native-kem")
def t_bind_spoof_rpk(): bind_spoof("tls-rpk")
def t_bind_spoof_psk(): bind_spoof("tls-psk")


def t_bind_unbound():
    """Fail-closed: a trusted key without a binding never reaches the controller."""
    pr, _ = bound("native-kem", [("rogue", "0000000000000002")])
    with pr:
        pr.switch().sendall(features(1))
        no_contact(pr)
        assert "no datapath ID is bound" in pr.logs["ctrl"].read_text(), pr.log()


def t_bind_second_features():
    """A later FEATURES_REPLY with another datapath ID is refused as well."""
    pr, _ = bound("native-kem", [("sw", "0000000000000001")])
    with pr:
        s = pr.switch()
        s.sendall(features(1))
        c = pr.controller()
        assert rx(c, 32) == features(1)
        s.sendall(features(9, xid=8))
        assert features(9, xid=8) not in drain(c), pr.log()
        assert "not bound to this key" in pr.logs["ctrl"].read_text()


def t_bind_change():
    """Binding the key to another datapath ID closes the live channel within about a second."""
    pr, path = bound("native-kem", [("sw", "0000000000000001")])
    with pr:
        s = pr.switch()
        s.sendall(features(1))
        rx(pr.controller(), 32)
        new = path.with_suffix(".new")
        new.write_text(f"{key_id('sw', 'native-kem')} 0000000000000005\n")
        new.rename(path)
        t = time.time()
        assert s.recv(1) == b"" and time.time() - t < 3, pr.log()


def t_bind_invalid_lines():
    pr, path = bound("native-kem", [("sw", "0000000000000001")])
    with pr:
        with open(path, "a") as f:
            f.write("# comment\nzz 0000000000000001\nabcd 12\n\n")
        pr.switch().sendall(features(1))
        assert rx(pr.controller(), 32) == features(1), pr.log()


def t_bind_options():
    for args in (("--role", "sw", "--bind", "x"), ("--role", "ctrl", "--mode", "tls-x509", "--bind", "x"),
                 ("--role", "sw", "--upstream-window", "4"), ("--role", "ctrl", "--upstream-window", "-1")):
        r = subprocess.run([str(FAST), *args, "--listen", "127.0.0.1:1", "--connect", "127.0.0.1:2"],
                           capture_output=True, text=True, timeout=10)
        assert r.returncode != 0 and "is for the controller side" in r.stderr, (args, r.stderr)


def t_upstream_window():
    """With a window of 1, the second connection to the controller waits until the
    controller has answered the first one, and after one second at most."""
    with Pair("native-kem", ctrl_args=("--upstream-window", "1")) as pr:
        a, b = pr.switch(), pr.switch()
        a.sendall(b"a" * 8)
        b.sendall(b"b" * 8)
        c1 = pr.controller()
        t = time.time()
        try:
            pr.controller(0.4)
            raise AssertionError("second connection was not held back")
        except socket.timeout:
            pass
        c1.sendall(b"h" * 8)                     # the controller answers: the gate opens
        c2 = pr.controller(2)
        assert time.time() - t < 1.0, "released by the timeout, not by the answer"
        assert {rx(c1, 8), rx(c2, 8)} == {b"a" * 8, b"b" * 8}


def t_upstream_window_timeout():
    """A controller that never speaks first only delays the next connection by about 1 s."""
    with Pair("native-kem", ctrl_args=("--upstream-window", "1")) as pr:
        a, b = pr.switch(), pr.switch()
        a.sendall(b"a" * 8)
        b.sendall(b"b" * 8)
        pr.controller()
        t = time.time()
        pr.controller(3)
        assert 0.6 < time.time() - t < 2.0, time.time() - t


def sizes():
    """Handshake bytes without application data, unpadded."""
    out = {}
    for mode in ("native-kem", "native-hybrid", "native", "tls-psk", "tls-rpk", "tls-x509"):
        with Pair(mode, binary=FAST, pad=0) as pr:
            pr.switch()
            pr.controller()
            time.sleep(0.3)
            out[mode] = (len(pr.wire[0]), len(pr.wire[1]))
    return out


def main():
    material()
    tests = [(k[2:], v) for k, v in sorted(globals().items()) if k.startswith("t_")]
    bad = 0

    def run(t):
        a = time.time()
        try:
            t[1]()
            return t[0], None, time.time() - a
        except Exception:
            return t[0], traceback.format_exc()[-2500:], time.time() - a
    # These measure delays, and the other tests would slow their controller thread down.
    alone = [t for t in tests if t[0] in ("prio_controller_pause", "prio_mixed_answers", "prio_rewritten_answers")]
    with cf.ThreadPoolExecutor(10) as ex:
        results = ex.map(run, [t for t in tests if t not in alone])
        for name, err, dt in itertools.chain(results, map(run, alone)):
            print(f"{'FAIL' if err else 'ok  '} {name} ({dt:.1f}s)" + (f"\n{err}" if err else ""), flush=True)
            bad += err is not None
    print(f"{len(tests) - bad}/{len(tests)} passed")
    for m, (u, d) in sizes().items():
        print(f"handshake bytes {m:10s} switch->controller {u:6d}  controller->switch {d:6d}  total {u + d}")
    sys.exit(bad > 0)


if __name__ == "__main__":
    main()
