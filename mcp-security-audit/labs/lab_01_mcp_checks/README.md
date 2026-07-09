# Lab 01 — Implement the 6 VVAH-Aligned MCP Checks

## What You're Building

This is the retrofit lab for your flagship tool. The finished tool in [`../../src/`](../../src/) runs 11 security checks against MCP server configurations. Here you **implement the 6 newer checks yourself** — so you can explain and defend the tool from first-hand knowledge, not just point at generated code.

The 5 original checks (MCP-001–005) are already implemented in `exercise.py` as **worked examples** of the pattern. You fill in the 6 that were added in the VVAH-aligned upgrade:

| ID | Check | Difficulty | Concept it teaches |
|----|-------|-----------|--------------------|
| MCP-006 | Insecure transport (HTTP vs HTTPS) | easy | multi-branch `if/elif`, escalation by context |
| MCP-007 | Wildcard tool auto-approval | easy | single boolean → verdict |
| MCP-008 | Shell access | easy–medium | nested condition + escalation (like write-without-auth) |
| MCP-009 | No tool restrictions | medium | `None` vs empty list; building a detail string |
| MCP-010 | Secrets in logs | medium | reading a **nested** dict |
| MCP-011 | Scope chain risk | **hard** | set intersections, list building, composite verdict |

They're ordered easy → hard on purpose. Do them top to bottom.

## Why This Matters

You already know the check *pattern* from Project 00 and the 5 base checks here: a function takes one `server` dict and returns `{"check", "status", "detail"}`. This lab is where you internalize the **security reasoning** behind each check — why unauthenticated shell access is worse than authenticated shell access, why a combination of scopes is more dangerous than any single scope. That reasoning is what an interviewer or teammate will actually ask you about.

## How to Work It

```bash
python exercise.py
```

Run it right now, before writing anything. It works — it just reports `Checks implemented : 5 of 11`. Unimplemented checks return `None` and are skipped, so the tool stays runnable the whole time.

Then, one check at a time:

1. Find the next `# TODO` (they're in order, MCP-006 first).
2. Read the `LEARNING NOTE` above it — that's the *why*.
3. Implement the function. The TODO spells out every `status` value and the exact `detail` string expected, so you're writing logic, not guessing wording.
4. Re-run `python exercise.py`. Watch `Checks implemented` climb and new findings light up on the sample servers.
5. Stuck? Compare against the matching function in `solution.py` — but give it a real attempt first.

When all 6 are done, `exercise.py` produces the same result as `solution.py`:

```
Checks implemented : 11 of 11
CRITICAL           : 3
HIGH               : 0
MEDIUM             : 1
LOW                : 2
```

(Note the count shifts from 2 CRITICAL to 3 as you implement — the scope-chain and transport checks escalate `internal-api-mcp` and others once they're live.)

## The Pattern (reference)

Every check is a function shaped like this — the 5 completed ones are your templates:

```python
def check_something(server):
    # read a field or two off `server`
    if <dangerous condition>:
        return {"check": "something", "status": "CRITICAL", "detail": "why it's bad"}
    return {"check": "something", "status": "PASS", "detail": "why it's fine"}
```

Status values, worst to best: `CRITICAL` → `FAIL` → `WARN` → `PASS`.

## Files

- `exercise.py` — your working copy (5 checks done, 6 `# TODO`)
- `solution.py` — the finished tool; check against it after a real attempt
- `sample_servers.json` — six test servers (safe, misconfigured, and mixed)

## After the Lab

Once you've implemented all 6, you understand every line of `src/mcp_audit.py` — because you wrote the interesting half. That's the point of the whole project structure ([`../../README.md`](../../README.md)).

## Stretch Goals

1. **Add a 12th check of your own.** Pick a real MCP risk not covered (rate limiting? version pinning?), add a rule to the SARIF catalog, implement the check, wire its score. Now you're extending the tool, not just completing it.
2. **Write a test.** Given the sample servers, assert that `jira-mcp` scores 10 and `wiz-mcp` scores 1. This is your first taste of testing security logic.
