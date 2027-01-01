# shell-warden-preflight-mcp — agent instructions

Follow the [organization rules](https://github.com/agent-guardrails/.github/blob/main/AGENTS.md).
The [preflight design](https://github.com/agent-guardrails/docs/blob/issue-51-preflight-mcp/design/shell-warden-preflight-mcp.md)
and canonical schemas in the documentation repository define the contract.
Sync contract changes with the documentation repository.

- `src/`: stdio MCP entry point and checker lifecycle. Do not execute proposed
  commands or add shell parsing, policy evaluation, or native authorization.
- `src/vendor/` and `test/fixtures/`: pinned verdict parser and shared vectors.
  Update only as an explicit upstream sync with provenance and integrity checks.
- `schemas/`: local copies of the canonical tool, letter, and verdict contracts.
- Node.js 24+; install with `npm ci`. Verify with `npm run typecheck`,
  `npm run build`, and `npm test`.
