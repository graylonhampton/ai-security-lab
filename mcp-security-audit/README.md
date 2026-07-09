# MCP Security Audit Tool

A Python-based security auditing tool for Model Context Protocol (MCP) server configurations. Designed for security engineers and enterprise teams deploying AI assistants with MCP integrations.

> **Learning by building:** the 6 VVAH-aligned checks in this tool are also a hands-on lab. See [`labs/lab_01_mcp_checks/`](labs/lab_01_mcp_checks/) — implement them yourself against guided stubs, with the finished tool as the solution. The `src/` version is the reference implementation.

---

## Background

The Model Context Protocol (MCP) allows AI assistants like Claude to connect to external tools and systems — file storage, GitHub, Slack, Jira, internal APIs, and more. Each integration is a potential attack surface. Without a structured review process, MCP deployments commonly have:

- Servers with no authentication accepting any client connection
- Excessive permission scopes violating least privilege
- Admin and write access granted without justification
- Internet-exposed endpoints with no access controls
- Write access on unauthenticated servers

This tool automates that review across your full MCP server inventory.

---

## What It Checks

The tool runs **11 checks** per server. The first five are core misconfiguration checks; the remaining six are aligned with the MCP security ruleset used by Visa's open-source [Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness), covering AI-agent-specific attack surface.

| ID | Check | What It Flags |
|----|-------|---------------|
| MCP-001 | Authentication | Server has no authentication configured |
| MCP-002 | Internet Exposure | Server is internet-facing, especially without auth |
| MCP-003 | Privileged Scopes | Any `admin:*` or `delete:*` permissions present |
| MCP-004 | Scope Count | More than 5 scopes — likely violates least privilege |
| MCP-005 | Write Without Auth | Write access on an unauthenticated server |
| MCP-006 | Insecure Transport | HTTP instead of HTTPS (critical if internet-facing) |
| MCP-007 | Wildcard Tool Approval | All tool calls auto-approved — prompt injection risk |
| MCP-008 | Shell Access | Server exposes shell/command execution (RCE risk) |
| MCP-009 | No Tool Restrictions | No tool allowlist — agent can call any exposed tool |
| MCP-010 | Secrets in Logs | Logging enabled without sensitive-field redaction |
| MCP-011 | Scope Chain Risk | Dangerous *combination* of scopes (e.g. write + delete, admin + write + no auth) |

Each check produces a `PASS`, `WARN`, `FAIL`, or `CRITICAL` result. A composite risk score (1–10) and rating (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) are calculated per server.

The scope-chain check (MCP-011) is the most interesting: rather than judging each scope in isolation, it looks at how capabilities combine into attack chains — the same "exploit chaining" idea VVAH applies to code-level findings.

---

## Building the Inventory Automatically (Discovery)

You can hand-write the server inventory (below), or let `discover.py` build a
draft from the MCP servers a machine is **already connected to** — because the
hardest deployments to secure are the ones nobody wrote down. It runs in two tiers.

**Tier 1 — passive config scan.** Reads the config files MCP clients already keep
(Claude Desktop, Claude Code, Cursor, Windsurf, VS Code) and drafts a
`servers.discovered.json`. It fills what it can read reliably — name, transport,
internet exposure, and an auth guess from any credential in the config — and
records everything it *can't* infer (scopes, true auth posture) in each server's
`_discovery.needs_review` list. No servers are launched.

```bash
# Scan the known client config locations on this machine
python3 discover.py

# Or point it at a specific config file
python3 discover.py --config /path/to/claude_desktop_config.json
```

**Tier 2 — post-connection review** (`--connect`). For teams that wired up MCP
servers ad hoc and never vetted them. It launches each stdio server, runs the MCP
`initialize` handshake, calls `tools/list`, and records what the server *actually*
exposes — turning the shell-access check (MCP-008) from a guess into a measurement.

```bash
# LAUNCHES each stdio server — only run against hosts/servers you trust
python3 discover.py --connect
```

> **Honesty boundary:** `permission_scopes` and true auth posture are *provisioning*
> metadata — they live in how the token/OAuth app was granted, not in the client
> config. Discovery never fabricates them; it defaults conservatively (assume
> insecure) and flags them for a human to confirm. The tool drafts the inventory;
> the analyst confirms the posture.

The draft is already audit-ready — feed it straight in:

```bash
python3 discover.py --connect            # → servers.discovered.json
python3 mcp_audit.py servers.discovered.json
```

A worked example (fixture config + a mock server + committed sample output) lives
in [`examples/discovery/`](examples/discovery/). Discovery output
(`servers.discovered.json`) is gitignored — a real scan describes internal
infrastructure and should never be committed.

---

## Usage

**1. Define your MCP server inventory**

Edit `sample_servers.json` or create your own input file with this structure:

```json
[
    {
        "name": "github-mcp",
        "description": "GitHub integration",
        "exposed_to_internet": true,
        "has_authentication": true,
        "authentication_type": "oauth",
        "transport": "https",
        "permission_scopes": ["read:repo", "write:repo"],
        "tool_auto_approval": false,
        "tool_restrictions": ["create_pr", "review_pr"],
        "logging_config": { "enabled": true, "redact_sensitive": true },
        "allows_shell_access": false
    }
]
```

The six newer checks read the added fields (`transport`, `tool_auto_approval`, `tool_restrictions`, `logging_config`, `allows_shell_access`). All are optional — the tool uses safe defaults via `.get()` when a field is absent, so older input files without them still run.

**2. Run the audit**

```bash
# Uses defaults: sample_servers.json → audit_report.json + audit_report.sarif
python3 mcp_audit.py

# Or pass your own paths (input, JSON output, SARIF output)
python3 mcp_audit.py my_servers.json my_report.json my_report.sarif
```

**3. Review the output**

Terminal summary is printed immediately. Two report files are written:
- `audit_report.json` — full human-readable findings with all check details
- `audit_report.sarif` — **SARIF 2.1.0**, the industry-standard security findings format. Import it into GitHub Advanced Security (Code Scanning), VS Code's SARIF viewer, or most SIEMs.

Committed sample output for the bundled `sample_servers.json` lives in [`examples/`](examples/) — look there to see the report shape without running the tool. The default runtime output paths (`src/audit_report.*`) are gitignored so generated files don't clutter the repo.

---

## Sample Output

```
============================================================
  MCP SECURITY AUDIT REPORT  (v2.0 — VVAH-aligned)
============================================================
  Servers audited : 6
  Checks per server: 11
  CRITICAL        : 3
  HIGH            : 0
  MEDIUM          : 1
  LOW             : 2
============================================================

  [CRITICAL] jira-mcp
       Score        : 10/10
       Failed checks: 8 of 11
       Action       : IMMEDIATE ACTION REQUIRED: No authentication configured...

  [LOW] wiz-mcp
       Score        : 1/10
       Failed checks: 0 of 11
       Action       : No critical issues found. Continue monitoring.
```

---

## Input Schema

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Unique identifier for the MCP server |
| `description` | string | What this server does |
| `exposed_to_internet` | boolean | Whether the server is internet-facing |
| `has_authentication` | boolean | Whether authentication is configured |
| `authentication_type` | string or null | `oauth`, `api_key`, `service_account`, etc. |
| `permission_scopes` | list | All scopes granted to this server |
| `transport` | string | `local`, `http`, or `https` (used by MCP-006) |
| `tool_auto_approval` | boolean | Whether tool calls run without human approval (MCP-007) |
| `tool_restrictions` | list or null | Allowlist of permitted tools; `null` = unrestricted (MCP-009) |
| `logging_config` | object | `{ "enabled": bool, "redact_sensitive": bool }` (MCP-010) |
| `allows_shell_access` | boolean | Whether the server exposes shell/command execution (MCP-008) |

All fields beyond `permission_scopes` are optional; the tool applies safe defaults when they are omitted.

---

## Risk Scoring

Scores are additive based on check results:

| Condition | Points Added |
|-----------|-------------|
| No authentication | +3 |
| Internet-facing + no auth | +3 |
| Internet-facing (with auth) | +1 |
| Admin or delete scopes present | +2 |
| More than 5 scopes | +1 |
| Write access + no auth | +2 |
| Insecure transport — internet-facing HTTP | +2 |
| Insecure transport — internal HTTP | +1 |
| Wildcard tool auto-approval | +3 |
| Shell access + no auth | +3 |
| Shell access (authenticated) | +2 |
| No tool restrictions | +1 |
| Secrets in logs (no redaction) | +1 |
| Dangerous scope chain (critical) | +3 |
| Dangerous scope chain (non-critical) | +2 |

Final score capped at 10. Rating thresholds: CRITICAL ≥9, HIGH ≥7, MEDIUM ≥4, LOW <4.

---

## Roadmap

- [x] Positional CLI arguments (input / JSON output / SARIF output paths)
- [x] SARIF 2.1.0 output for CI/CD and SIEM integration
- [x] `discover` — auto-build the inventory from connected MCP clients (Tier 1)
- [x] `discover --connect` — post-connection review of live **stdio** servers (Tier 2)
- [ ] `discover --connect` for **remote** (SSE / streamable-HTTP) servers
- [ ] **Tier 3 — provider introspection.** Recover *real* `permission_scopes` by
      authenticating to the upstream provider (e.g. GitHub token-scope
      introspection) rather than the MCP server, since MCP itself never exposes
      granted scopes. Per-provider and credential-handling — a distinct build.
- [ ] Named CLI flags (`--input`, `--output`, `--min-severity`) via `argparse`
- [ ] HTML report output
- [ ] YAML input support
- [ ] Scope allowlist / baseline comparison
- [ ] GitHub Actions workflow that fails the build on CRITICAL findings

---

## How Discovery Works

The audit grades an inventory; discovery **builds** it — because the hardest MCP
deployments to secure are the ones nobody wrote down. Teams move fast and wire up
MCP servers ad hoc, with no policy gate and no record of what was granted. The
result is **ungoverned MCP sprawl**: integrations that are live and privileged but
were never vetted. Discovery targets exactly that gap, in two tiers
([`src/discover.py`](src/discover.py)).

### Tier 1 — passive config scan

Reads the config files MCP clients already keep and drafts a `servers.discovered.json`:

| Client | Config path |
|--------|-------------|
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Claude Code | project `.mcp.json` + `~/.claude.json` |
| Cursor | `~/.cursor/mcp.json` (+ project `.cursor/mcp.json`) |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| VS Code | `.vscode/mcp.json` |

What it fills reliably from those files:

- `name` and the invocation (`command`/`args` or `url`) — read directly
- `transport` — `local` (stdio command) vs `http`/`https` (a `url` is present)
- `exposed_to_internet` — inferred from whether the `url` host is loopback vs remote
- `has_authentication` — a guess: `true` only if a credential is present in the
  config `env`/`headers`, otherwise `false` (fail-safe)
- `tool_auto_approval` — inferred from an `autoApprove` / `alwaysAllow` setting
- provenance — which client each server came from

**What it deliberately will _not_ guess:** `permission_scopes` and true auth posture
are *provisioning* metadata — they live in how the token / OAuth app was granted, not
in the client config file. Rather than fabricate them, discovery uses conservative
defaults (empty scopes, assume unauthenticated) and records every unconfirmed field
in each server's `_discovery.needs_review` list, with a plain-English note explaining
why. The tool drafts the inventory; the analyst confirms the posture. Never claiming
to know a scope it can't see is the point — a security audience trusts the tool *more*
for admitting the boundary.

The `_discovery` block is metadata only; the surrounding fields are real types, so
the draft feeds straight into `mcp_audit.py` with no editing required (`mcp_audit.py`
ignores keys it doesn't recognize).

### Tier 2 — `--connect` (active post-connection review)

Opt-in, gated behind a flag because it **launches** each server. For stdio servers it
runs the MCP `initialize` handshake and calls `tools/list` to enumerate what the
already-connected server *actually exposes*, then folds that measured capability set
back into the audit:

- **MCP-008 (shell access)** — flips `allows_shell_access` to `true` when any exposed
  tool looks like command execution (`run_shell_command`, `exec`, `bash`, …)
- **MCP-009 (tool restrictions)** — the real exposed tool list is recorded so the
  declared allowlist can be compared against it

Remote (SSE / streamable-HTTP) servers are recorded but not probed yet — that's the
next roadmap item. This is the **post-connection security review**: point it at an
environment where MCPs were connected without vetting, and get a scored report of
what's live, what it can do, and what should never have been approved.

---

## Context

Built by a CISSP-certified security engineer with hands-on experience governing enterprise MCP deployments, including AI/LLM risk assessments and MCP integration security for Claude Enterprise rollouts.
