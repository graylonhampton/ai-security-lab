# What is MCP and Why Does It Need Auditing?

## Model Context Protocol (MCP)

MCP is an open standard developed by Anthropic that allows AI assistants like Claude to connect to external tools and data sources. Instead of an AI being isolated to what it knows from training, MCP lets it interact with live systems — reading files, querying databases, calling APIs, posting to Slack, creating Jira tickets.

Think of MCP servers as plugins that extend what an AI can do:

| MCP Server | What It Can Do |
|------------|---------------|
| filesystem-mcp | Read, write, delete files on the host machine |
| github-mcp | Read repos, create PRs, push code |
| slack-mcp | Read messages, post to channels |
| jira-mcp | Create and edit issues, manage projects |
| wiz-mcp | Query cloud security posture data |

## The Security Problem

Every MCP server is a potential attack surface. When an enterprise deploys Claude Enterprise with MCP integrations, each server represents a set of permissions that an AI agent — or an attacker using prompt injection — can exercise.

Common risks that go unreviewed:

- **No authentication** — any client can connect to the server
- **Excessive permission scopes** — the server has far more access than it needs
- **Admin-level scopes** — write and admin permissions granted without justification
- **Internet exposure without auth** — a server reachable from the internet with no authentication
- **Overpermissioned combinations** — filesystem access + network access together is dangerous

## Why This Tool Exists

Most organizations deploying MCP have no structured way to review the security posture of their integrations. This tool provides:

1. A consistent set of security checks across all MCP servers
2. Risk scoring to prioritize what needs attention first
3. A machine-readable findings report for tracking and remediation
4. A human-readable summary for executive or team reporting

This is the same gap-analysis and control-framework work done manually in enterprise AI governance programs — automated.
