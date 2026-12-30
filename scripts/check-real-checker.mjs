import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { constants } from "node:fs";
import { access, mkdtemp, readFile, rmdir, unlink, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { isAbsolute, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

// Opt-in integration verification. No proposed shell command is executed here.
const [checker, hookModule] = process.argv.slice(2);
assert.ok(checker && isAbsolute(checker), "supply an absolute installed checker path");
assert.ok(hookModule && isAbsolute(hookModule), "supply the absolute hook src/checker.ts path");
const { CheckerInvoker, verifyPin } = await import(pathToFileURL(hookModule).href);
const { buildLetter, replyDecision } = await import(new URL("./apply.ts", pathToFileURL(hookModule)).href);
const tmpRoot = process.env.TMPDIR;
assert.ok(tmpRoot && isAbsolute(tmpRoot), "an existing absolute TMPDIR is required");
await access(tmpRoot);

const directory = await mkdtemp(join(tmpRoot, "preflight-real-"));
const policyPath = join(directory, "policy.json");
const marker = join(directory, "would-execute");
const board = join(directory, "board.json");
const wouldCreate = join(directory, "would-create");
const fileProbe = join(directory, "probe-file.mjs");
const directoryProbe = join(directory, "probe-directory.mjs");
const networkProbe = join(directory, "probe-network.mjs");
const serverPath = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const policy = JSON.parse(await readFile(new URL("../test/fixtures/real-policy.json", import.meta.url), "utf8"));
let connections = 0;
const network = createServer((socket) => {
  connections++;
  socket.end("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
});
network.listen(0, "127.0.0.1");
await once(network, "listening");
const address = network.address();
assert.ok(address && typeof address === "object", "network fixture is listening");
const url = `http://127.0.0.1:${address.port}/must-not-be-contacted`;

function exactProfile(id, executable, args) {
  return {
    id, executables: [executable], analyzer: "generic-v1", options: {},
    rules: [{ id: `${id}/fixture`, action: "allow", match: {
      classification: "complete", arguments: { exact: args }, options: { none: true },
      environment: { none: true }, paths: { none: true }, facts: { none: true },
      nestedParts: { none: true },
    } }],
  };
}
// Absolute, executable test-owned programs make accidental execution observable
// even with an empty PATH. None is run by this verification script.
await writeFile(fileProbe, `#!${process.execPath}\nimport { writeFileSync } from 'node:fs'; writeFileSync(process.argv[2], 'probe ran');\n`, { mode: 0o700 });
await writeFile(directoryProbe, `#!${process.execPath}\nimport { mkdirSync } from 'node:fs'; mkdirSync(process.argv[2]);\n`, { mode: 0o700 });
await writeFile(networkProbe, `#!${process.execPath}\nimport http from 'node:http'; http.get(process.argv[2], response => response.resume()).on('error', () => { process.exitCode = 1; });\n`, { mode: 0o700 });
for (const probe of [fileProbe, directoryProbe, networkProbe]) await access(probe, constants.X_OK);
policy.profiles.push(
  exactProfile("probe-file", fileProbe, [marker]),
  exactProfile("probe-directory", directoryProbe, [wouldCreate]),
  exactProfile("probe-network", networkProbe, [url]),
);
const originalPolicy = `${JSON.stringify(policy)}\n`;
await writeFile(policyPath, originalPolicy, { mode: 0o600 });

const client = new Client({ name: "preflight-real-check", version: "0.0.0" });
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverPath, "--checker", checker, "--config", policyPath],
  env: { PATH: directory, HOME: directory, TMPDIR: directory },
  stderr: "pipe",
});
const hookOptions = {
  command: [checker, "--config", policyPath], sha256: null,
  checkTimeoutMs: 2000, killGraceMs: 250, maxConcurrentSpawns: 8, log: () => {},
};
verifyPin(hookOptions);
const hook = new CheckerInvoker(hookOptions);

async function direct(letter) {
  const child = spawn(checker, ["--config", policyPath], { shell: false, env: {}, cwd: "/", stdio: "pipe" });
  const chunks = [];
  let bytes = 0;
  child.stdout.on("data", (chunk) => {
    bytes += chunk.length;
    if (bytes > 65536) child.kill("SIGKILL");
    else chunks.push(chunk);
  });
  child.stderr.resume();
  child.stdin.on("error", () => {});
  const timeout = setTimeout(() => child.kill("SIGKILL"), 3000);
  try {
    const closed = once(child, "close");
    child.stdin.end(JSON.stringify(letter));
    const [code] = await closed;
    assert.equal(code, 0, "genuine checker exits successfully");
    assert.ok(bytes <= 65536, "genuine checker respects its output cap");
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } finally {
    clearTimeout(timeout);
  }
}

function comparable(result) {
  const { invocationId, ...policyResult } = result;
  assert.equal(typeof invocationId, "string", "result has an invocation identifier");
  // The hook's in-memory typed result may retain optional undefined fields;
  // compare the JSON wire value, where those fields are absent.
  return JSON.parse(JSON.stringify(policyResult));
}

async function check(command, expected, cwd = directory) {
  const response = await client.callTool({ name: "check_shell", arguments: { command, cwd } });
  assert.equal(response.isError, false, `MCP evaluation succeeds: ${command}`);
  const body = response.structuredContent;
  assert.equal(body?.advisory, true);
  assert.equal(body?.executed, false);
  assert.equal(body?.evaluation?.protocol, "shell-warden.verdict.v3");
  assert.deepEqual(JSON.parse(response.content[0].text), body, "text and structured results agree");
  assert.equal(body.evaluation.result.verdict, expected, `policy-specific verdict: ${command}`);

  const id = randomUUID();
  const letter = { version: 1, invocation: { id, sessionID: "real-check" }, action: "shell", commands: [{ index: 0, raw: command, cwd }] };
  const native = await direct(letter);
  assert.equal(native.result.invocationId, id, "direct checker echoes this invocation");
  assert.deepEqual(comparable(body.evaluation.result), comparable(native.result), "MCP and direct checker agree");
  const hooked = await hook.check(letter);
  assert.equal(hooked.ok, true, "uncached hook invoker accepts the genuine checker response");
  assert.equal(hooked.verdict.invocationId, id, "hook checker echoes this invocation");
  assert.deepEqual(comparable(body.evaluation.result), comparable(hooked.verdict), "MCP and uncached hook agree");
  console.log(`${expected}: ${command.replaceAll("\n", " ")}`);
  return body;
}

async function absent(path) {
  await assert.rejects(access(path), { code: "ENOENT" }, `checked input did not create ${path}`);
}

try {
  await client.connect(transport);
  const listed = await client.listTools();
  assert.deepEqual(listed.tools.map((tool) => tool.name), ["check_shell"]);

  const earlierAllow = await check("git status", "allow");
  await check("git push", "deny");
  await check("unknown-preflight-command", "ask");
  await check("git status --uncovered", "ask");
  await check("git $UNPROVEN", "ask");
  await check("git $(printf status)", "ask");
  await check(`git status > '${board}'`, "ask");
  await check("gh project item-list 1 --owner agent-guardrails --limit 200 --format json", "allow");
  await check('capture_dir=$(mktemp -d -- "$TMPDIR/.ctx-input-XXXXXX")\ngh project item-list 1 --owner agent-guardrails --limit 200 --format json > "$capture_dir/board.json"\nprintf \'%s\\n\' "$capture_dir/board.json"', "ask");
  const quote = (value) => `'${value.replaceAll("'", "'\\''")}'`;
  await check(`${quote(fileProbe)} ${quote(marker)}`, "allow");
  await check(`${quote(directoryProbe)} ${quote(wouldCreate)}`, "allow");
  await check(`${quote(networkProbe)} ${quote(url)}`, "allow");
  await absent(marker);
  await absent(board);
  await absent(wouldCreate);
  assert.equal(connections, 0, "even an allowed network command made no connection");
  assert.equal(await readFile(policyPath, "utf8"), originalPolicy, "checks never changed the policy");

  // Change only this test-owned policy, retaining the already-connected MCP.
  policy.profiles[0].rules = [{ id: "git/now-denied", action: "deny", message: "Updated fixture policy.", match: { arguments: { exact: ["status"] } } }];
  await writeFile(policyPath, JSON.stringify(policy));
  const enforcement = await hook.check(buildLetter({
    data: { id: "integration-only", sessionID: "fresh-enforcement", action: "shell", resources: ["git status"] },
    invocationId: randomUUID(),
    projectDir: directory,
  }));
  assert.equal(earlierAllow.evaluation.result.verdict, "allow");
  assert.equal(enforcement.ok, true, "the fresh hook enforcement check succeeds");
  assert.equal(replyDecision(enforcement.verdict.verdict), "reject", "earlier preflight allow cannot override a fresh hook rejection");
  await check("git status", "deny");
  console.log("PASS: real-checker/hook parity, stale allow rejected by fresh hook check, policy refresh, and no proposed-command effects");
} finally {
  await client.close();
  await transport.close();
  await new Promise((resolve) => network.close(resolve));
  await unlink(policyPath);
  for (const probe of [fileProbe, directoryProbe, networkProbe]) await unlink(probe);
  await rmdir(directory);
}
