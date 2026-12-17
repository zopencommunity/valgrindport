#!/usr/bin/env python3
"""Zero-dependency MCP (Model Context Protocol) stdio server for Valgrind Rewind.

Exposes z/OS time-travel (.rw) traces, MVS dataset/COMP-3/S0C7 diagnostics,
and static IBM LE CEEDUMP / IPCS 4160B FBS dump analysis to AI coding agents.

Environment:
  VALGRIND_REWIND_BIN  Path to valgrind-rewind binary (default: valgrind-rewind)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

VIEWER = os.environ.get("VALGRIND_REWIND_BIN") or shutil.which("valgrind-rewind") or "valgrind-rewind"
ALLOWED_ROOT = os.environ.get("VALGRIND_REWIND_ROOT", "").strip()
MAX_TRACE_BYTES = 256 * 1024 * 1024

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
    if not path:
        return "Error: path is required"
    real = os.path.realpath(path)
    if ALLOWED_ROOT:
        root_real = os.path.realpath(ALLOWED_ROOT)
        if real != root_real and not real.startswith(root_real + os.sep):
            return f"Error: path outside VALGRIND_REWIND_ROOT ({root_real})"
    if not os.path.isfile(real):
        return f"Error: file not found: {path}"
    try:
        if os.path.getsize(real) > MAX_TRACE_BYTES:
            return f"Error: file exceeds {MAX_TRACE_BYTES // (1024 * 1024)} MiB MCP safety cap"
    except OSError as exc:
        return f"Error stating file: {exc}"
    argv = [VIEWER]
    if quiet:
        argv.append("-q")
    if is_dump:
        argv.extend(["--dump", real])
    else:
        argv.append(real)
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


def _sanitize_commands(cmds: str) -> tuple[str, str | None]:
    """Block file-writing commands (save <path>, cdump, ceedump <path>) from MCP callers."""
    if len(cmds) > 4096:
        return "", "Error: commands string exceeds 4096 characters"
    if "\r" in cmds or "\x00" in cmds:
        return "", "Error: control characters are not allowed in MCP commands"
    # valgrind-rewind splits -c scripts on both ';' and '\n'
    for part in cmds.replace("\n", ";").split(";"):
        toks = part.strip().split()
        if not toks:
            continue
        verb = toks[0].lower()
        if verb in ("save", "cdump"):
            return "", f"Error: '{verb}' command is disabled in MCP read-only mode"
        if verb == "ceedump" and len(toks) > 1:
            return "", "Error: 'ceedump <file>' file output is disabled in MCP read-only mode (use 'ceedump' without a path)"
    return cmds, None


def handle_tool(name: str, args: dict) -> str:
    if not isinstance(args, dict):
        return "Error: tool arguments must be a JSON object"
    path = str(args.get("path", ""))
    is_dump = bool(args.get("is_dump", False))
    if name == "rewind_info":
        return run_viewer(path, "abend; bt; dsn 16; syscalls 16", is_dump=is_dump, quiet=False)
    if name == "rewind_exec":
        cmds, err = _sanitize_commands(str(args.get("commands", "")))
        if err:
            return err
        return run_viewer(path, cmds, is_dump=is_dump, quiet=True)
    if name == "rewind_blame_var":
        expr = str(args.get("expr", "")).strip()
        if not expr:
            return "Error: 'expr' is required"
        if any(ch in expr for ch in (";", "\n", "\r", "\x00")):
            return "Error: 'expr' must be a single expression without ';' or newlines"
        if len(expr) > 256:
            return "Error: 'expr' exceeds 256 characters"
        try:
            steps = max(1, min(8, int(args.get("steps", 1))))
        except (TypeError, ValueError):
            return "Error: 'steps' must be an integer between 1 and 8"
        rw_seq = "; ".join([f"rw {expr}"] * steps)
        cmds = f"p {expr}; pdec {expr}; who {expr}; {rw_seq}; bt; pdec {expr}"
        cmds, err = _sanitize_commands(cmds)
        if err:
            return err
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
        except Exception as exc:
            send({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"}
            })
            continue
        if not isinstance(req, dict):
            send({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"}
            })
            continue
        mid = req.get("id")
        method = req.get("method", "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        if method == "initialize":
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "valgrind-rewind-mcp", "version": "0.15.0"}
                }
            })
        elif method.startswith("notifications/"):
            continue
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            tname = str(params.get("name", ""))
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            try:
                out = handle_tool(tname, targs)
            except Exception as exc:
                out = f"Error executing tool '{tname}': {exc}"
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
