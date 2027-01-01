# shell-warden-preflight-mcp

Read-only, advisory shell checks over MCP. The server calls **your existing
Shell Warden executable with your policy files**, without running the proposed
command. It does not bundle or download a checker or introduce another policy
evaluator.

**Version:** 0.1.1. npm publication is performed by the release workflow below.
Tracking: https://github.com/agent-guardrails/.github/issues/51.
The [proposed design](https://github.com/agent-guardrails/docs/blob/issue-51-preflight-mcp/design/shell-warden-preflight-mcp.md)
defines the interface and outstanding acceptance checks.

## Installation

Requires Node.js 24 or later on a POSIX platform and a separately installed
Shell Warden supporting policy v4, letter v1, and verdict v3.

### npm package

The public npm package name is `@agent-guardrails/shell-warden-preflight-mcp`.
Install the published version with:

```sh
npm install --global @agent-guardrails/shell-warden-preflight-mcp@0.1.1
```

The executable remains `shell-warden-preflight-mcp`; the npm scope does not
change the MCP server name or the `check_shell` method. Configure an absolute
path to the installed executable, with the same checker and policy arguments
shown below. Do not download packages at server launch.

### Install from a checkout

```sh
npm ci
npm run build
npm test
npm run typecheck
```

Start the compiled server with absolute operator-selected paths:

```sh
node /absolute/path/to/checkout/dist/cli.js \
  --checker /absolute/path/to/shell-warden \
  --config /absolute/path/to/policy.jsonc \
  --config /absolute/path/to/additional-policy.jsonc
```

Supply at least one `--config`; repeat it only for the files you actually use.
An optional `--sha256` takes a 64-digit hexadecimal digest of the checker.
There is no PATH search, default policy discovery, shell expansion, automatic
installation, or configuration through tool arguments. Diagnostics do not go to
MCP stdout.

### Use the same checker as the hook

Set `--checker` to the same executable used by `opencode-shell-warden-hook`,
and supply the same complete, ordered set of `--config` paths. Resolve paths on
the operator side. The MCP does not read or alter the hook's configuration and
cannot attest that the two configurations match.

Protect the executable, policies, and their parent directories against
untrusted modification. The optional digest is checked before each invocation;
it is not atomic hash-to-exec protection and does not pin policy contents.
Policies are reread by the checker for every check. This adapter is not a
sandbox for a malicious checker.

## OpenCode V2 configuration

Merge an entry into `mcp.servers` in your operator-controlled configuration;
replace all example paths with your own absolute paths. Use your installed Node
executable and built server, not a package download at launch.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "shell-warden-preflight-mcp": {
        "type": "local",
        "command": [
          "/absolute/path/to/node",
          "/absolute/path/to/checkout/dist/cli.js",
          "--checker",
          "/absolute/path/to/shell-warden",
          "--config",
          "/absolute/path/to/policy.jsonc"
        ],
        "codemode": true
      }
    }
  }
}
```

OpenCode watches configuration changes. Check the connection with `opencode mcp
list`; use `/reload` if needed. Leave existing hook and native permission
configuration unchanged. Code Mode discovers the server's `check_shell` method;
use the exact tool path returned by discovery rather than guessing its prefix.

## Method: `check_shell`

```json
{ "command": "git status", "cwd": "/absolute/path/to/project" }
```

Both fields are required. The server preserves the entire command verbatim and
passes it as one checker request. `cwd` is a hypothetical lexical POSIX path,
not an attestation of filesystem identity or the eventual execution directory.
The server does not use it as its subprocess working directory.

A successful evaluation has this structured shape (the actual checker envelope
is retained under `evaluation`):

```text
{ advisory: true, executed: false, evaluation: { protocol, result } }
```

The checker may return `allow`, `ask`, or `deny`. All three are successful
evaluations (`isError: false`). A failed evaluation instead returns:

```text
{ advisory: true, executed: false, error: { code, message } }
```

Failures set `isError: true` and contain no evaluation. Stable codes distinguish
`invalid_arguments`, `busy`, `pin_mismatch`, `checker_unavailable`, `timeout`,
`cancelled`, `checker_exit`, `output_limit`, `invalid_response`, and
`shutting_down`. SDK cancellation suppresses the response to the cancelled
request. Checker stderr and exception details are never returned.

### Safe agent guidance

- Use preflight to understand the selected policy, not to obtain permission.
- On `ask`, `deny`, or an error: defer the proposed action, report the reason,
  and continue independent permitted work. Do not retry with another spelling,
  tool, or execution route to evade a restriction.
- On `allow`: actual execution still needs native permission and a fresh hook
  check. Changed input, cwd, policy, or checker can change the decision.
- Isolation requires an independently granted execution profile; it does not
  override a prohibition on external effects.

No preflight result answers permission requests, spends hook rejection budgets,
suppresses approval dialogs, or changes enforcement. Preflight alone does not
promise globally unattended execution.

## Bounds

The initial limits are fixed: command 8 KiB UTF-8, cwd 4 KiB, serialized letter
64 KiB, input frame 128 KiB, checker stdout 64 KiB, discarded stderr 16 KiB,
and final tool result 1 MiB. Inputs reject empty strings, NUL, lone surrogates,
and unknown fields. Eight checks may be admitted concurrently; excess calls
fail without queuing. The deadline is two seconds including pin verification,
with a 250 ms termination grace. Cancellation and shutdown stop admitted
checker work; a late result cannot turn a failure into `allow`.

## Publishing a release

Configure the npm Trusted Publisher for this GitHub repository with workflow
filename `publish.yml` and no environment. Publication uses GitHub OIDC and
provenance; no long-lived npm token is required.

After the release commit passes CI on `main`, create a tag `vX.Y.Z` at that
commit and publish its GitHub Release. The tag must match `package.json`'s
version. The workflow checks out the tag, verifies the package identity,
installs dependencies, runs typecheck and tests, then creates the release
archive. The `prepack` lifecycle builds the compiled CLI before packaging.
The workflow installs that archive into a clean temporary prefix and verifies
MCP startup through the installed executable before publishing the same
archive to npm. The compiled CLI and local schemas are included; the external
Shell Warden checker is not.

A maintainer can also dispatch `publish.yml` with an existing tag. Do this only
when its version has not already been published: npm versions cannot be
overwritten. A GitHub Release alone does not prove npm publication; confirm
that the workflow's publish step succeeded before announcing availability.

## Development and verification

```sh
npm ci
npm run typecheck
npm run test:package
npm test
npm run build
npm pack --dry-run
```

Tests exercise the shipped stdio entry point, process boundaries, failure
handling, and shared verdict conformance vectors. Test temporary directories
require an existing, non-empty `TMPDIR`; no repository or `/tmp` fallback is
used. Genuine-checker and installed OpenCode/Code Mode verification are separate
acceptance checks: unit tests alone do not prove them.

`npm run test:package` packs the project, installs it with lifecycle scripts
disabled into a temporary prefix, and checks the installed CLI's MCP
initialization and tool interface. CI runs it before the other build steps to
verify packing from a clean checkout. Set `PACKAGE_TARBALL` to an existing
archive to check that exact artifact instead of packing the checkout.

Run the opt-in genuine-checker comparison with explicit local paths:

```sh
node scripts/check-real-checker.mjs \
  /absolute/path/to/shell-warden \
  /absolute/path/to/opencode-shell-warden-hook/src/checker.ts
```

This uses a temporary test-owned policy, the shipped MCP entry point, and the
uncached hook invoker. It checks matching decisions, policy refresh, and absence
of filesystem/network effects even for allowed commands. It neither edits your
policy nor executes the proposed operations. Under this fixture, the standalone
`gh project item-list` example is allowed. With Shell Warden 0.8.0 the compound
capture returns `ask`, with opaque classification and reasons
`opaque-expansion` and `parameter-expansion`; the fixture's default is `ask`.
Your policy can produce different decisions. These checks do not execute `gh`,
`mktemp`, or the redirect.

The vendored verdict validator is a consumer-side wire validator, not a shell
parser or policy matcher. Its provenance and conformance fixtures are pinned;
updates require integrity checks and review.
