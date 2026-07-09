# Discovery example

Files here demonstrate `src/discover.py` — the tool that builds an audit
inventory from the MCP servers a machine is already connected to.

| File | What it is |
|------|-----------|
| `sample_client_config.json` | A fake MCP client config (Claude-Desktop shape) with three servers: a local stdio server, a token-authenticated stdio server, and an unauthenticated internet-facing HTTP server. |
| `mock_mcp_server.py` | A minimal stub MCP server used to test `--connect`. It completes the MCP handshake and reports three tools — one of which (`run_shell_command`) is deliberately shell-capable. |
| `sample_discovered.json` | Committed output of a `--connect` run against the config above, so you can see the draft-inventory shape without running anything. |

## Try it

Run **from this directory** so the mock server's relative command resolves:

```bash
cd examples/discovery

# Tier 1 — passive scan (no servers are launched)
python3 ../../src/discover.py --config sample_client_config.json

# Tier 2 — post-connection review (LAUNCHES the stdio servers)
python3 ../../src/discover.py --config sample_client_config.json --connect

# Then audit the draft it produced
python3 ../../src/mcp_audit.py servers.discovered.json
```

In the `--connect` run, `local-files` connects to the mock server, its tools
are enumerated via `tools/list`, and `run_shell_command` trips shell-access
detection (`allows_shell_access` flips to `true`). When that draft is audited,
`local-files` comes back **HIGH** for unauthenticated shell access and
`internal-api` comes back **CRITICAL** for exposed-HTTP-with-no-auth — findings
that started from nothing but a config file.
