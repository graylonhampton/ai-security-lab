import json
import os
import sys
import subprocess
import threading
import queue
import time
from urllib.parse import urlparse

# ============================================================
# MCP DISCOVERY  —  build the audit inventory automatically
#
# The audit tool (mcp_audit.py) grades an inventory you hand it.
# This module BUILDS that inventory from the MCP servers a machine
# is already connected to — because in practice the hardest
# deployments to secure are the ones nobody wrote down. Teams wire
# up MCP servers ad hoc, with no policy gate and no record of what
# was granted. The result is ungoverned MCP sprawl. Discovery finds it.
#
# Two tiers:
#
#   Tier 1  (default)      Passive scan of MCP client config files.
#                          Reads what the clients already store and
#                          drafts a servers.discovered.json.
#
#   Tier 2  (--connect)    Active post-connection review. Launches
#                          each stdio server, runs the MCP handshake,
#                          calls tools/list, and records what the
#                          server ACTUALLY exposes. Gated behind a
#                          flag because it executes the servers.
#
# HONESTY BOUNDARY — some fields cannot be inferred from a config
# file. permission_scopes and true auth posture are *provisioning*
# metadata (they live in how the token / OAuth app was granted, not
# in the client config). Discovery fills what it can, defaults the
# rest conservatively (assume insecure), and records every assumption
# in each server's "_discovery.needs_review" list. The tool drafts
# the inventory; a human confirms the posture.
# ============================================================


# ------------------------------------------------------------
# KNOWN MCP CLIENT CONFIG LOCATIONS
#
# Each client keeps its connected-server list in a known file.
# We expand ~ and only scan the ones that actually exist.
# ------------------------------------------------------------

def known_config_paths():
    home = os.path.expanduser("~")
    return [
        ("Claude Desktop", os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")),
        ("Claude Code (global)", os.path.join(home, ".claude.json")),
        ("Claude Code (project)", os.path.join(os.getcwd(), ".mcp.json")),
        ("Cursor (global)", os.path.join(home, ".cursor", "mcp.json")),
        ("Cursor (project)", os.path.join(os.getcwd(), ".cursor", "mcp.json")),
        ("Windsurf", os.path.join(home, ".codeium", "windsurf", "mcp_config.json")),
        ("VS Code (workspace)", os.path.join(os.getcwd(), ".vscode", "mcp.json")),
    ]


# Env-var names/values that look like a credential. Presence of one
# is weak evidence that the server authenticates — enough to note,
# never enough to trust without review.
_SECRET_HINTS = [
    "token", "secret", "password", "apikey", "api_key",
    "access_key", "bearer", "credential", "client_secret", "_key",
]


def _looks_like_secret(name):
    lowered = name.lower()
    return any(hint in lowered for hint in _SECRET_HINTS)


# ------------------------------------------------------------
# CONFIG PARSING
#
# Client config files share a shape:
#   { "mcpServers": { "<name>": { ...server... } } }
# VS Code uses "servers"; Claude Code's global file nests servers
# under projects[*].mcpServers. We accept all three.
# ------------------------------------------------------------

def extract_server_entries(data):
    """Return a list of (server_name, server_entry_dict) from one config."""
    entries = []

    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, entry in block.items():
                if isinstance(entry, dict):
                    entries.append((name, entry))

    # Claude Code global file: projects.<path>.mcpServers
    projects = data.get("projects")
    if isinstance(projects, dict):
        for _project_path, project_data in projects.items():
            if isinstance(project_data, dict):
                block = project_data.get("mcpServers")
                if isinstance(block, dict):
                    for name, entry in block.items():
                        if isinstance(entry, dict):
                            entries.append((name, entry))

    return entries


def infer_transport_and_exposure(entry):
    """Derive (transport, exposed_to_internet) from a server entry.

    A `url` means a networked (SSE/HTTP) server — the scheme gives the
    transport and the host tells us whether it leaves the machine.
    No `url` means stdio: a local subprocess, never internet-facing.
    """
    url = entry.get("url") or entry.get("serverUrl")
    if not url:
        return "local", False

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    transport = "https" if scheme == "https" else "http"

    host = (parsed.hostname or "").lower()
    loopback = {"localhost", "127.0.0.1", "::1", ""}
    exposed = host not in loopback

    return transport, exposed


def infer_authentication(entry):
    """Best-effort auth guess. Returns (has_auth, auth_type_or_None).

    Fail-safe: absent any evidence of a credential we assume FALSE, so
    an ungoverned server is flagged rather than quietly trusted.
    """
    env = entry.get("env")
    if isinstance(env, dict):
        for k in env:
            if _looks_like_secret(k):
                return True, "api_key (env)"

    headers = entry.get("headers")
    if isinstance(headers, dict):
        for k in headers:
            if k.lower() in ("authorization", "x-api-key") or _looks_like_secret(k):
                return True, "header"

    return False, None


def infer_auto_approval(entry):
    """Detect an auto-approve / always-allow setting.

    "*" or a non-empty allow list means tool calls run without a human
    in the loop — the prompt-injection surface MCP-007 flags.
    """
    for key in ("autoApprove", "auto_approve", "alwaysAllow", "always_allow"):
        val = entry.get(key)
        if val == "*":
            return True
        if isinstance(val, list) and len(val) > 0:
            return True
    return False


def describe_invocation(entry):
    url = entry.get("url") or entry.get("serverUrl")
    if url:
        return url
    command = entry.get("command", "")
    args = entry.get("args", [])
    if isinstance(args, list):
        return (str(command) + " " + " ".join(str(a) for a in args)).strip()
    return str(command)


def build_discovered_server(name, entry, source_client, source_path):
    """Turn one raw config entry into an audit-ready draft server."""
    transport, exposed = infer_transport_and_exposure(entry)
    has_auth, auth_type = infer_authentication(entry)
    auto_approval = infer_auto_approval(entry)

    # Fields we genuinely cannot read from a config file. Conservative
    # defaults + an explicit review flag, never a confident guess.
    needs_review = ["permission_scopes"]
    if not has_auth:
        needs_review.append("has_authentication")

    notes = [
        "permission_scopes could not be read from the client config — they are "
        "provisioning metadata. Confirm against the server's token / OAuth grant.",
    ]
    if not has_auth:
        notes.append(
            "No credential found in the config. Assumed unauthenticated (fail-safe). "
            "If this server authenticates another way, set has_authentication to true."
        )

    return {
        "name": name,
        "description": "Discovered from " + source_client,
        "exposed_to_internet": exposed,
        "has_authentication": has_auth,
        "authentication_type": auth_type,
        "permission_scopes": [],
        "transport": transport,
        "tool_auto_approval": auto_approval,
        "tool_restrictions": None,
        "logging_config": {},
        "allows_shell_access": False,
        "_discovery": {
            "source_client": source_client,
            "source_path": source_path,
            "invocation": describe_invocation(entry),
            "connected": False,
            "exposed_tools": None,
            "needs_review": needs_review,
            "notes": notes,
        },
    }


def scan_config_file(source_client, path):
    """Parse one config file into a list of draft servers (or [])."""
    try:
        with open(path, "r") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []

    if not isinstance(data, dict):
        return []

    discovered = []
    for name, entry in extract_server_entries(data):
        discovered.append(build_discovered_server(name, entry, source_client, path))
    return discovered


# ============================================================
# TIER 2 — ACTIVE POST-CONNECTION REVIEW  (--connect)
#
# For stdio servers we spawn the process and speak MCP over its
# stdin/stdout. MCP's stdio transport is JSON-RPC 2.0, one message
# per line. The handshake is:
#
#   1. -> initialize            (declare our capabilities)
#   2. <- result                (server's capabilities + info)
#   3. -> notifications/initialized
#   4. -> tools/list            (ask what tools it exposes)
#   5. <- result                (the actual tool inventory)
#
# Knowing the real tool set lets us upgrade two checks from
# "unknown" to "measured": shell access (MCP-008) and whether the
# exposed surface matches any allowlist (MCP-009).
# ============================================================

# Tool names/descriptions that indicate command execution — turns
# any prompt injection into potential RCE.
_SHELL_TOOL_HINTS = [
    "shell", "exec", "command", "run_command", "bash", "sh",
    "terminal", "subprocess", "eval", "system", "spawn", "process",
]


def _tool_is_shell(tool):
    text = (str(tool.get("name", "")) + " " + str(tool.get("description", ""))).lower()
    return any(hint in text for hint in _SHELL_TOOL_HINTS)


def _reader_thread(stream, q):
    for line in stream:
        q.put(line)
    q.put(None)  # sentinel: stream closed


def connect_stdio_server(entry, timeout=8.0):
    """Launch a stdio MCP server, run the handshake, return tools/list.

    Returns {"ok": bool, "tools": [...], "error": str|None}.
    Never raises — a broken server yields an error string.
    """
    command = entry.get("command")
    if not command:
        return {"ok": False, "tools": [], "error": "no command (remote transport not yet supported by --connect)"}

    args = entry.get("args", [])
    if not isinstance(args, list):
        args = []

    env = os.environ.copy()
    entry_env = entry.get("env")
    if isinstance(entry_env, dict):
        env.update({str(k): str(v) for k, v in entry_env.items()})

    try:
        proc = subprocess.Popen(
            [str(command)] + [str(a) for a in args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            text=True,
            bufsize=1,
        )
    except (OSError, ValueError) as exc:
        return {"ok": False, "tools": [], "error": "could not launch: " + str(exc)}

    q = queue.Queue()
    reader = threading.Thread(target=_reader_thread, args=(proc.stdout, q), daemon=True)
    reader.start()

    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def await_result(expected_id, deadline):
        """Read lines until we see the JSON-RPC response with expected_id."""
        while time.monotonic() < deadline:
            try:
                line = q.get(timeout=deadline - time.monotonic())
            except queue.Empty:
                return None
            if line is None:  # stream closed
                return None
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # skip any non-JSON stray output
            if msg.get("id") == expected_id:
                return msg
        return None

    result = {"ok": False, "tools": [], "error": None}
    try:
        deadline = time.monotonic() + timeout

        send({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-security-audit", "version": "0.1"},
            },
        })
        init = await_result(1, deadline)
        if init is None:
            result["error"] = "no response to initialize (timed out)"
            return result
        if "error" in init:
            result["error"] = "initialize rejected: " + str(init["error"])
            return result

        send({"jsonrpc": "2.0", "method": "notifications/initialized"})

        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listing = await_result(2, deadline)
        if listing is None:
            result["error"] = "no response to tools/list (timed out)"
            return result
        if "error" in listing:
            result["error"] = "tools/list rejected: " + str(listing["error"])
            return result

        tools = listing.get("result", {}).get("tools", [])
        result["ok"] = True
        result["tools"] = tools if isinstance(tools, list) else []
        return result
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def enrich_with_connection(server):
    """Connect to one draft server and fold real capability data in."""
    entry_view = {
        "command": None,  # rebuilt below from the invocation we stored
    }
    # We stored enough to reconnect: rebuild a minimal entry from _discovery.
    disc = server["_discovery"]
    invocation = disc.get("invocation", "")

    # For stdio, invocation is "command arg1 arg2..."; for remote it's a URL.
    if server["transport"] != "local":
        disc["notes"].append("Remote transport — --connect skipped (SSE/HTTP probing is a future tier).")
        return server

    parts = invocation.split()
    if not parts:
        disc["notes"].append("No command recorded — could not connect.")
        return server

    entry = {"command": parts[0], "args": parts[1:]}
    outcome = connect_stdio_server(entry)

    disc["connected"] = outcome["ok"]
    if not outcome["ok"]:
        disc["notes"].append("Connection attempt failed: " + str(outcome["error"]))
        return server

    tool_names = [str(t.get("name", "")) for t in outcome["tools"]]
    disc["exposed_tools"] = tool_names

    # Measured, not guessed: does any exposed tool run commands?
    shell_tools = [t.get("name", "") for t in outcome["tools"] if _tool_is_shell(t)]
    if shell_tools:
        server["allows_shell_access"] = True
        disc["notes"].append("Shell-capable tools exposed: " + ", ".join(shell_tools))

    # The exposed set is now known — MCP-009 can compare against it.
    if "tool_restrictions" in disc["needs_review"]:
        disc["needs_review"].remove("tool_restrictions")
    disc["notes"].append(
        str(len(tool_names)) + " tool(s) enumerated via tools/list — this is the real exposed surface."
    )
    return server


# ============================================================
# CLI
# ============================================================

def parse_args(argv):
    opts = {"connect": False, "out": "servers.discovered.json", "configs": []}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--connect":
            opts["connect"] = True
        elif arg == "--out":
            i += 1
            opts["out"] = argv[i]
        elif arg == "--config":
            i += 1
            opts["configs"].append(("Custom config", argv[i]))
        elif arg in ("-h", "--help"):
            opts["help"] = True
        else:
            print("Unknown argument: " + arg)
        i += 1
    return opts


def print_help():
    print("""
MCP Discovery — build the audit inventory from connected MCP clients.

Usage:
  python3 discover.py [--connect] [--config PATH]... [--out FILE]

Options:
  --connect        Also connect to each stdio server (MCP handshake +
                   tools/list) and record what it actually exposes.
                   This LAUNCHES the servers — only use it on hosts and
                   servers you trust.
  --config PATH    Scan a specific config file instead of the known
                   client locations. May be repeated.
  --out FILE       Output path (default: servers.discovered.json).
  -h, --help       Show this help.

Then review the draft and audit it:
  python3 mcp_audit.py servers.discovered.json
""")


def main():
    opts = parse_args(sys.argv[1:])
    if opts.get("help"):
        print_help()
        return

    sources = opts["configs"] if opts["configs"] else known_config_paths()

    print("\n" + "=" * 60)
    print("  MCP DISCOVERY" + ("  (Tier 2 — post-connection review)" if opts["connect"] else "  (Tier 1 — passive config scan)"))
    print("=" * 60)

    discovered = []
    scanned = 0
    for client, path in sources:
        if not os.path.exists(path):
            continue
        scanned += 1
        found = scan_config_file(client, path)
        if found:
            print("  [+] " + client + ": " + str(len(found)) + " server(s)")
            print("      " + path)
            discovered.extend(found)

    if scanned == 0:
        print("  No MCP client config files found in the known locations.")
        print("  Pass one explicitly with --config PATH.")
        print("=" * 60 + "\n")
        return

    if not discovered:
        print("  Config files found, but no MCP servers configured in them.")
        print("=" * 60 + "\n")
        return

    if opts["connect"]:
        print("\n  Connecting to stdio servers (this launches them)...")
        for server in discovered:
            server = enrich_with_connection(server)
            disc = server["_discovery"]
            status = "connected" if disc["connected"] else "not connected"
            extra = ""
            if disc["exposed_tools"] is not None:
                extra = " — " + str(len(disc["exposed_tools"])) + " tool(s)"
                if server["allows_shell_access"]:
                    extra += ", SHELL-CAPABLE"
            print("      " + server["name"] + ": " + status + extra)

    with open(opts["out"], "w") as f:
        json.dump(discovered, f, indent=4)

    review_count = sum(len(s["_discovery"]["needs_review"]) for s in discovered)

    print("\n" + "-" * 60)
    print("  Servers discovered : " + str(len(discovered)))
    print("  Draft inventory    : " + opts["out"])
    print("  Fields to confirm  : " + str(review_count) + " across all servers (see _discovery.needs_review)")
    print("-" * 60)
    print("  NEXT STEPS")
    print("   1. Open " + opts["out"] + " and confirm the fields flagged in")
    print("      each server's _discovery.needs_review (scopes, auth).")
    print("   2. Audit it:  python3 mcp_audit.py " + opts["out"])
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
