#!/usr/bin/env python3
"""End-to-end protocol tests for valgrind-rewind --dap and --gdb."""
import base64
import json
import re
import socket
import subprocess
import sys
import time


def dap_send(proc, seq, cmd, args=None):
    msg = {"seq": seq, "type": "request", "command": cmd}
    if args is not None:
        msg["arguments"] = args
    raw = json.dumps(msg).encode("ascii")
    proc.stdin.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    proc.stdin.flush()


def dap_recv(proc):
    clen = None
    while True:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("EOF from DAP server")
        if line in (b"\r\n", b"\n"):
            break
        if line.lower().startswith(b"content-length:"):
            clen = int(line.split(b":", 1)[1].strip())
    body = proc.stdout.read(clen)
    return json.loads(body.decode("utf-8"))


def dap_req(proc, seq, cmd, args=None):
    dap_send(proc, seq, cmd, args)
    events = []
    while True:
        m = dap_recv(proc)
        if m.get("type") == "response" and m.get("request_seq") == seq:
            return m, events
        events.append(m)


def test_dap(viewer, trace):
    proc = subprocess.Popen(
        [viewer, "--dap"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        r, _ = dap_req(proc, 1, "initialize", {"adapterID": "valgrind-rewind"})
        assert r["success"] and r["body"]["supportsStepBack"] is True
        assert r["body"]["supportsDataBreakpoints"] is True
        assert r["body"]["supportsReadMemoryRequest"] is True
        ev = dap_recv(proc)
        assert ev["type"] == "event" and ev["event"] == "initialized"

        r, _ = dap_req(proc, 2, "launch", {"trace": trace})
        assert r["success"]

        r, _ = dap_req(proc, 3, "configurationDone")
        assert r["success"]
        ev = dap_recv(proc)
        assert ev["type"] == "event" and ev["event"] == "stopped"
        assert ev["body"]["reason"] == "exception"

        r, _ = dap_req(proc, 4, "threads")
        assert r["success"] and len(r["body"]["threads"]) >= 1

        r, _ = dap_req(proc, 5, "stackTrace", {"threadId": 1})
        frames = r["body"]["stackFrames"]
        assert frames[0]["name"] == "crash_use"
        assert frames[0]["line"] == 41
        sref = frames[0]["source"]["sourceReference"]
        assert sref >= 1

        r, _ = dap_req(proc, 6, "source", {"sourceReference": sref})
        assert "rw_target = 0x00000000deadbeefULL" in r["body"]["content"]

        r, _ = dap_req(proc, 7, "variables", {"variablesReference": 1})
        vmap = {v["name"]: v for v in r["body"]["variables"]}
        assert "rw_target" in vmap
        assert "0xdeadbeef" in vmap["rw_target"]["value"]
        mref = vmap["rw_target"]["memoryReference"]

        r, _ = dap_req(proc, 8, "dataBreakpointInfo", {"name": "rw_target"})
        did = r["body"]["dataId"]
        assert did and did.startswith("0x")

        r, _ = dap_req(proc, 9, "setDataBreakpoints",
                       {"breakpoints": [{"dataId": did, "accessType": "write"}]})
        assert r["success"] and r["body"]["breakpoints"][0]["verified"]

        r, _ = dap_req(proc, 10, "reverseContinue", {"threadId": 1})
        assert r["success"]
        ev = dap_recv(proc)
        assert ev["event"] == "stopped" and ev["body"]["reason"] == "data breakpoint"

        r, _ = dap_req(proc, 11, "variables", {"variablesReference": 1})
        vmap = {v["name"]: v for v in r["body"]["variables"]}
        assert "0x3333333344444444" in vmap["rw_target"]["value"]

        r, _ = dap_req(proc, 12, "readMemory", {"memoryReference": mref, "count": 8})
        mem = base64.b64decode(r["body"]["data"])
        assert mem == bytes.fromhex("3333333344444444")

        r, _ = dap_req(proc, 13, "evaluate", {"expression": "blame 0xdeadbeef", "context": "repl"})
        assert "step_corrupt" in r["body"]["result"]

        r, _ = dap_req(proc, 14, "stepBack", {"threadId": 1})
        assert r["success"]
        ev = dap_recv(proc)
        assert ev["event"] == "stopped"

        r, _ = dap_req(proc, 15, "disconnect")
        assert r["success"]
        proc.wait(timeout=5)
        assert proc.returncode == 0
        print("DAP OK")
    finally:
        if proc.poll() is None:
            proc.kill()


def gdb_pkt(payload):
    cs = sum(payload.encode("ascii")) & 0xFF
    return f"${payload}#{cs:02x}".encode("ascii")


def gdb_recv(sock):
    while True:
        ch = sock.recv(1)
        if not ch:
            raise RuntimeError("EOF from GDB server")
        if ch == b"$":
            break
    payload = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise RuntimeError("EOF in GDB packet")
        if ch == b"#":
            break
        payload += ch
    cs = b""
    while len(cs) < 2:
        chunk = sock.recv(2 - len(cs))
        if not chunk:
            raise RuntimeError("EOF in GDB checksum")
        cs += chunk
    sock.sendall(b"+")
    return payload.decode("ascii")


def gdb_req(sock, payload):
    sock.sendall(gdb_pkt(payload))
    return gdb_recv(sock)


def test_gdb(viewer, trace):
    proc = subprocess.Popen(
        [viewer, "--gdb=0", trace],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        line = proc.stdout.readline()
        m = re.search(r"127\.0\.0\.1:(\d+)", line)
        assert m, f"unexpected gdb banner: {line!r}"
        port = int(m.group(1))

        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            sup = gdb_req(sock, "qSupported")
            assert "ReverseContinue+" in sup and "ReverseStep+" in sup

            stop = gdb_req(sock, "?")
            assert stop.startswith("T0b")

            regs = gdb_req(sock, "g")
            assert len(regs) == 680

            # monitor p &rw_target -> find rw_target address
            cmd_hex = "p &rw_target".encode("ascii").hex()
            sock.sendall(gdb_pkt("qRcmd," + cmd_hex))
            mon_out = ""
            while True:
                p = gdb_recv(sock)
                if p == "OK":
                    break
                assert p.startswith("O")
                mon_out += bytes.fromhex(p[1:]).decode("ascii")
            am = re.search(r"0x([0-9a-fA-F]+)", mon_out)
            assert am, f"no addr in monitor output: {mon_out!r}"
            addr_hex = am.group(1)

            mem0 = gdb_req(sock, f"m{addr_hex},8")
            assert mem0 == "00000000deadbeef", f"got {mem0}"

            assert gdb_req(sock, f"Z2,{addr_hex},8") == "OK"
            hit = gdb_req(sock, "bc")
            assert "watch:" in hit, f"unexpected bc reply: {hit}"

            mem1 = gdb_req(sock, f"m{addr_hex},8")
            assert mem1 == "3333333344444444", f"got {mem1}"

            bs = gdb_req(sock, "bs")
            assert bs.startswith("T05")

            assert gdb_req(sock, "D") == "OK"
        finally:
            sock.close()
        proc.wait(timeout=5)
        assert proc.returncode == 0
        print("GDB OK")
    finally:
        if proc.poll() is None:
            proc.kill()


def test_dap_v8(viewer, trace):
    proc = subprocess.Popen(
        [viewer, "--dap"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        r, _ = dap_req(proc, 1, "initialize", {"adapterID": "valgrind-rewind"})
        assert r["success"]
        dap_recv(proc)  # initialized

        r, _ = dap_req(proc, 2, "launch", {"trace": trace})
        assert r["success"]
        r, _ = dap_req(proc, 3, "configurationDone")
        assert r["success"]
        dap_recv(proc)  # stopped

        # Hover on chained struct pointer expression & array element
        r, _ = dap_req(proc, 4, "evaluate", {"expression": "g_head->next->val", "context": "hover"})
        assert r["success"] and "242" in r["body"]["result"], r
        r, _ = dap_req(proc, 5, "evaluate", {"expression": "g_arr[2]", "context": "hover"})
        assert r["success"] and "333" in r["body"]["result"], r

        # Data breakpoint directly on struct field expression!
        r, _ = dap_req(proc, 6, "dataBreakpointInfo", {"name": "g_head->next->val"})
        did = r["body"]["dataId"]
        assert did and did.startswith("0x"), r
        r, _ = dap_req(proc, 7, "setDataBreakpoints",
                       {"breakpoints": [{"dataId": did, "accessType": "write"}]})
        assert r["success"] and r["body"]["breakpoints"][0]["verified"]

        # Reverse-continue into already-returned callee helper_mutate()
        r, _ = dap_req(proc, 8, "reverseContinue", {"threadId": 1})
        assert r["success"]
        ev = dap_recv(proc)
        assert ev["body"]["reason"] == "data breakpoint"

        # Hover now reflects pre-mutation value (200) AND Variables shows historical locals (local_acc = 777)
        r, _ = dap_req(proc, 9, "evaluate", {"expression": "g_head->next->val", "context": "hover"})
        assert r["success"] and "200" in r["body"]["result"], r
        r, _ = dap_req(proc, 10, "variables", {"variablesReference": 1})
        vmap = {v["name"]: v for v in r["body"]["variables"]}
        assert "local_acc" in vmap and "777" in vmap["local_acc"]["value"], vmap

        # Expandable pointer->struct tree: g_head -> next -> val (200) & label ("tail")
        assert "g_head" in vmap and vmap["g_head"]["variablesReference"] >= 10000, vmap.get("g_head")
        r, _ = dap_req(proc, 11, "variables", {"variablesReference": vmap["g_head"]["variablesReference"]})
        n1_fields = {v["name"]: v for v in r["body"]["variables"]}
        assert "next" in n1_fields and n1_fields["next"]["variablesReference"] >= 10000, n1_fields
        r, _ = dap_req(proc, 12, "variables", {"variablesReference": n1_fields["next"]["variablesReference"]})
        n2_fields = {v["name"]: v for v in r["body"]["variables"]}
        assert "val" in n2_fields and "200" in n2_fields["val"]["value"], n2_fields
        assert "label" in n2_fields and "tail" in n2_fields["label"]["value"], n2_fields

        # Expandable array tree: g_arr -> [0..3]
        assert "g_arr" in vmap and vmap["g_arr"]["variablesReference"] >= 10000, vmap.get("g_arr")
        r, _ = dap_req(proc, 13, "variables", {"variablesReference": vmap["g_arr"]["variablesReference"]})
        arr_elems = {v["name"]: v for v in r["body"]["variables"]}
        assert "[0]" in arr_elems and "10" in arr_elems["[0]"]["value"], arr_elems

        # Caller frame switching via stackTrace + scopes(frameId=2) -> main's locals
        r, _ = dap_req(proc, 14, "stackTrace", {"threadId": 1})
        frames = r["body"]["stackFrames"]
        assert len(frames) >= 2 and frames[0]["name"] == "helper_mutate" and frames[1]["name"] == "main", frames
        r, _ = dap_req(proc, 15, "scopes", {"frameId": 2})
        f2_vref = r["body"]["scopes"][0]["variablesReference"]
        r, _ = dap_req(proc, 16, "variables", {"variablesReference": f2_vref})
        f2_vmap = {v["name"]: v for v in r["body"]["variables"]}
        assert "r" in f2_vmap and "local_acc" not in f2_vmap, f2_vmap

        r, _ = dap_req(proc, 17, "disconnect")
        assert r["success"]
        proc.wait(timeout=5)
        assert proc.returncode == 0
        print("DAP_V8 OK")
    finally:
        if proc.poll() is None:
            proc.kill()


if __name__ == "__main__":
    if len(sys.argv) < 3 or len(sys.argv) > 4:
        sys.exit("usage: test_rewind_proto.py <valgrind-rewind> <crash.rw> [v8.rw]")
    test_dap(sys.argv[1], sys.argv[2])
    test_gdb(sys.argv[1], sys.argv[2])
    if len(sys.argv) == 4:
        test_dap_v8(sys.argv[1], sys.argv[3])
