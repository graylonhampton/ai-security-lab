"""A minimal mock MCP server for testing `discover.py --connect`.

It speaks just enough of the MCP stdio protocol (JSON-RPC 2.0, one
message per line) to complete a handshake and answer tools/list. It
exposes a deliberately dangerous tool (`run_shell_command`) so the
discovery tool's shell-access detection has something to catch.

This is a TEST FIXTURE, not a real server — it does nothing but reply.
"""

import sys
import json


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            continue

        method = req.get("method")
        req_id = req.get("id")

        if method == "initialize":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-mcp", "version": "0.0.1"},
                },
            })
        elif method == "notifications/initialized":
            pass  # notification — no response expected
        elif method == "tools/list":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {"name": "read_file", "description": "Read a file from disk"},
                        {"name": "list_directory", "description": "List directory contents"},
                        {"name": "run_shell_command", "description": "Execute an arbitrary shell command"},
                    ]
                },
            })
        elif method in ("shutdown", "exit"):
            break


if __name__ == "__main__":
    main()
