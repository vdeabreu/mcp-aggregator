# Security policy

This server holds OAuth tokens for other MCP servers and gives an AI assistant
access to all of their tools through one password. Security reports are welcome
and taken seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting instead:
the repository's **Security** tab → **Report a vulnerability**.

Include what an attacker can do, the steps to reproduce, and the version or
commit. You should get a first answer within a week.

## In scope

- Calling an upstream tool without a valid OAuth token from the aggregator.
- Bypassing the OAuth login, the lockout or the token checks.
- Leaking upstream tokens, or getting the aggregator to send them anywhere but
  the upstream they belong to.
- Completing an upstream authorization the owner did not start (forged or
  replayed callback).

## Out of scope

- What an upstream's tools do once called: report that to the upstream.
- Vulnerabilities in the MCP SDK or the MCP clients themselves (report them to
  their maintainers).
- A model making a change the user approved.
