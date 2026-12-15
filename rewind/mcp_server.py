#!/usr/bin/env python3
"""Zero-dependency MCP (Model Context Protocol) stdio server for Valgrind Rewind.

Exposes z/OS time-travel (.rw) traces, MVS dataset/COMP-3/S0C7 diagnostics,
and static IBM LE CEEDUMP / IPCS 4160B FBS dump analysis to AI coding agents.

Environment:
  VALGRIND_REWIND_BIN  Path to valgrind-rewind binary (default: valgrind-rewind)
"""
import json
import os
import shutil
import subprocess
import sys

VIEWER = os.environ.get("VALGRIND_REWIND_BIN") or shutil.which("valgrind-rewind") or "valgrind-rewind"

TOOLS = [
    {
        "name": "rewind_info",
        "description": "Summarize a Valgrind Rewind (.rw) trace or z/OS CEEDUMP/IPCS dump: abend classification, Auto-blame / Auto-S0C7, backtrace, and recent MVS dataset & syscall events.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to .rw trace, CEEDUMP, or IPCS dump file"},
                "is_dump": {"type": "boolean", "description": "Set true to force --dump mode (optional; auto-detected)"}
            },
            "required": ["path"]
        }
    },
    {
        "name": "rewind_exec",
        "description": "Run one or more semicolon-separated Valgrind Rewind commands on a .rw trace or dump (e.g. 'dsn 20; rdsn 1708; pdec g_comp3; rw g_comp3; bt; caa; dsa; ipcs').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to .rw trace, CEEDUMP, or IPCS dump file"},
                "commands": {"type": "string", "description": "Semicolon-separated rewind commands (e.g. 'abend; dsn 20; pdec g_comp3')"},
                "is_dump": {"type": "boolean", "description": "Set true to force --dump mode"}
            },
            "required": ["path", "commands"]
        }
    },
    {
        "name": "rewind_blame_var",
        "description": "Reverse-watchpoint a variable, C expression, or hex address in a .rw trace, showing its current value, IBM COMP-3/Zoned decode (pdec), write history (who), and the exact store/source line that wrote it (rw + bt).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to .rw trace file"},
                "expr": {"type": "string", "description": "Variable name, C expression (e.g. g_comp3, head->next->val), or hex address"},
                "steps": {"type": "integer", "description": "Number of reverse watchpoint hops (default 1, max 8)"}
            },
            "required": ["path", "expr"]
        }
    },
    {
        "name": "rewind_dump_analyze",
        "description": "Analyze a static IBM z/OS LE CEEDUMP or IPCS 4160-byte FBS TDUMP/SYSMDUMP file (abend, IPCS storage map, XPLINK-64 DSA chain, LE CAA, backtrace, and GPRs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to CEEDUMP or IPCS dump file"}
            },
            "required": ["path"]
        }
    }
]


def run_viewer(path: str, commands: str, is_dump: bool = False, quiet: bool = False) -> str:
    if not path or not os.path.exists(path):
        return f"Error: file not found: {path}"
    argv = [VIEWER]
    if quiet:
        argv.append("-q")
    if is_dump:
        argv.extend(["--dump", path])
    else:
        argv.append(path)
    cmd = commands.strip()
    if cmd and not cmd.rstrip().endswith(("; q", "; quit", ";q", "q", "quit")):
        cmd = f"{cmd}; q"
    elif not cmd:
        cmd = "q"
    argv.extend(["-c", cmd])
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=60,
        )
        return proc.stdout
    except Exception as exc:
        return f"Error running {VIEWER}: {exc}"


def handle_tool(name: str, args: dict) -> str:
    path = str(args.get("path", ""))
    is_dump = bool(args.get("is_dump", False))
    if name == "rewind_info":
        return run_viewer(path, "abend; bt; dsn 16; syscalls 16", is_dump=is_dump, quiet=False)
    if name == "rewind_exec":
        cmds = str(args.get("commands", ""))
        return run_viewer(path, cmds, is_dump=is_dump, quiet=True)
    if name == "rewind_blame_var":
        expr = str(args.get("expr", "")).strip()
        steps = max(1, min(8, int(args.get("steps", 1))))
        rw_seq = "; ".join([f"rw {expr}"] * steps)
        cmds = f"p {expr}; pdec {expr}; who {expr}; {rw_seq}; bt; pdec {expr}"
        return run_viewer(path, cmds, is_dump=False, quiet=True)
    if name == "rewind_dump_analyze":
        return run_viewer(path, "abend; ipcs; dsa; caa; bt; regs", is_dump=True, quiet=True)
    return f"Unknown tool: {name}"


def send(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        mid = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}
        if method == "initialize":
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "valgrind-rewind-mcp", "version": "0.14.0"}
                }
            })
        elif method.startswith("notifications/"):
            continue
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            out = handle_tool(tname, targs)
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"content": [{"type": "text", "text": out}]}
            })
        elif mid is not None:
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "error": {"code": -32601, "message": f"Method not found: {method}"}
            })
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
