# ai-security-lab

A collection of open-source security tools built at the intersection of AI governance, cloud security, and enterprise automation.

## Purpose

As AI assistants and large language models move into enterprise environments, they introduce a new class of security risk that most existing tooling wasn't designed to address. This repo is where I build and publish tools that help security teams assess, govern, and automate controls in AI-integrated environments.

Projects here are built by a CISSP-certified security engineer with hands-on experience governing enterprise AI deployments — including LLM risk assessments, MCP integration security, and AI acceptable use policy development.

## Projects

| Tool | Description | Status |
|------|-------------|--------|
| [mcp-security-audit](./mcp-security-audit/) | Audits Model Context Protocol (MCP) server configurations across 11 checks — authentication, internet exposure, privileged/excessive scopes, insecure transport, wildcard tool auto-approval (prompt-injection risk), shell access, missing tool restrictions, secrets in logs, and dangerous scope-combination chains. Outputs JSON and SARIF 2.1.0 for CI/CD and SIEM integration. | Active |
| ai-llm-risk-framework | Structured templates and control mappings for enterprise AI/LLM risk assessments — STRIDE adapted for LLM systems, an OWASP LLM Top 10 mapping, and a Mean-Time-to-Adapt (MTTA) governance metric. | In progress |
| claude-security-toolkit | Python automation toolkit using the Anthropic SDK for security operations workflows — starting with a finder + adversarial-verifier pipeline (multi-role agents, structured JSON output, false-positive reduction). | In progress |

## Design Approach

The MCP audit tool's check set is aligned with the MCP security ruleset used by Visa's open-source [Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness), so its findings map to the same categories enterprise AI-security tooling uses. The toolkit projects apply the same agentic patterns (specialized roles, adversarial verification) that production AI vulnerability pipelines rely on.

## Background

These tools reflect real problems encountered while building and operating enterprise security programs in fintech environments — not academic exercises. Each one is designed to be practical, lightweight, and usable without a complex setup.

## Contact

[graylonhampton.me](https://graylonhampton.me)
