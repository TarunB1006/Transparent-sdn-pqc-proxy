"""ONOS 2.7.0 as a second, unmodified controller, and an instrumented OpenFlow 1.3 switch that
answers what ONOS asks for. ONOS runs from a pristine copy for every start, so no device
from an earlier run is remembered. It must run in a network namespace of its own: its admin
ports use default credentials."""
import base64
import json
import os
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from evaluation import channel_bench as cb       # noqa: E402

OPT = HERE.parents[1] / "opt"
APPS = "openflow-base,hostprovider,fwd"          # OpenFlow, host tracking and reactive forwarding
JAVA_OPTS = ("-Xms2G -Xmx2G -XX:+UseG1GC -Dkaraf.log.console=INFO -Dds.lock.timeout.milliseconds=10000 "
             "-Djdk.util.zip.disableZip64ExtraFieldValidation=true")   # JDK 11.0.20+ rejects an ONOS bundle otherwise
PORT_REST = 8181


def rest(method, path, body=None, timeout=5):
    r = urllib.request.Request(f"http://127.0.0.1:{PORT_REST}/onos/v1/{path}", method=method,
                               data=json.dumps(body).encode() if body is not None else None,
                               headers={"Authorization": "Basic " + base64.b64encode(b"onos:rocks").decode(),
                                        **({"Content-Type": "application/json"} if body is not None else {})})
    with urllib.request.urlopen(r, timeout=timeout) as f:
        d = f.read()
    return json.loads(d) if d else None


def command(work):
    """Fresh copy of ONOS in work/onos and the command and environment that start it."""
    # The storage lock holds the address of the node that wrote it, so a template in which ONOS
    # once ran does not start in another namespace.
    if (OPT / "onos/apache-karaf-4.2.9/data/db").exists():
        raise RuntimeError(f"{OPT}/onos was started in place, unpack it again")
    subprocess.run(["rsync", "-a", "--delete", "--chmod=u+w", f"{OPT}/onos/", f"{work}/onos/"], check=True)
    return [f"{work}/onos/bin/onos-service"], {"JAVA_HOME": str(OPT / "jdk11"), "ONOS_APPS": APPS, "JAVA_OPTS": JAVA_OPTS,
                                               "ONOS_HOME": f"{work}/onos"}


# OpenFlow 1.3 message types that EmuSwitch does not know
ROLE_REQ, ROLE_REP, ASYNC_REQ, ASYNC_REP = 24, 25, 26, 27


class OnosSwitch(cb.EmuSwitch):
    """Ready at the first FLOW_MOD, as with Ryu: ONOS sends it once the device is registered
    and this node is its master."""
    MARK = 41234            # priority of the rules that the DPID experiment sends through ONOS

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.marked, self.seen = 0, {}

    def _handle(self, msg):
        t, xid, w = msg[1], struct.unpack_from("!I", msg, 4)[0], self.writer
        self.seen[t] = self.seen.get(t, 0) + 1
        if t == ROLE_REQ:
            role, gen = struct.unpack_from("!I4xQ", msg, 8)
            w.write(cb._of(ROLE_REP, struct.pack("!I4xQ", role or 1, gen), xid))
        elif t == ASYNC_REQ:
            w.write(cb._of(ASYNC_REP, b"", xid))
        elif t == cb.OFP_MP_REQ:
            kind = struct.unpack_from("!H", msg, 8)[0]
            self.seen[f"mp{kind}"] = self.seen.get(f"mp{kind}", 0) + 1
            body = b""
            if kind == 0:       # description
                body = b"".join(x.encode().ljust(n, b"\0") for x, n in
                                (("emu", 256), ("Open vSwitch", 256), ("2.17.9", 256), ("None", 32), ("emu", 256)))
            elif kind == 8:     # group features
                body = struct.pack("!II4I4I", 0xF, 0, *[0] * 8)
            elif kind == 11:    # meter features
                body = struct.pack("!IIIBB2x", 0, 0, 0, 0, 0)
            elif kind == 13:    # one port
                body = struct.pack("!I4x6s2x16sIIIIIIII", 1, self.dpid.to_bytes(6, "big"), b"p1", 0, 4, 0, 0, 0, 0, 10**7, 10**7)
            w.write(cb._of(cb.OFP_MP_REP, struct.pack("!HHI", kind, 0, 0) + body, xid))
        else:
            if t == cb.OFP_FLOW_MOD and struct.unpack_from("!H", msg, 30)[0] == self.MARK:
                self.marked += 1
            super()._handle(msg)
