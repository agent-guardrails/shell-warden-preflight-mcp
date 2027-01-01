import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { on, once } from "node:events"
import { watch } from "node:fs"
import { mkdtemp, readFile, rmdir, unlink, writeFile } from "node:fs/promises"
import { isAbsolute, join } from "node:path"
import { createInterface } from "node:readline"
import { fileURLToPath } from "node:url"
import { Client } from "@modelcontextprotocol/client"
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio"

const cli = fileURLToPath(new URL("../../dist/cli.js", import.meta.url))

const checkerFixture = String.raw`
const { spawn } = require("node:child_process")
const fs = require("node:fs")
const { join } = require("node:path")
const { performance } = require("node:perf_hooks")
const capture = join(__dirname, "capture.ndjson")
const argv = process.argv.slice(2)
const settings = JSON.parse(fs.readFileSync(argv[1], "utf8"))
const letterBytes = fs.readFileSync(0)
const letter = JSON.parse(letterBytes)
const holdPipe = settings.pipeHolder?.forCommand === letter.commands[0].raw
const stall = settings.stall && !holdPipe
const verdict = settings.verdict ?? "allow"
const commands = [{
  index: 0,
  classification: "static",
  match: "argv",
  verdict,
  ...(verdict === "deny" ? { ruleId: "fixture/deny" } : {}),
}]
const result = {
  invocationId: letter.invocation.id,
  verdict,
  message: settings.message ?? "fixture policy message",
  commands,
}
const record = (data) => fs.appendFileSync(capture, JSON.stringify({
  ...data, pid: process.pid, now: performance.timeOrigin + performance.now(),
}) + "\n")
const encode = () => JSON.stringify({ protocol: "shell-warden.verdict.v3", result })

if (stall) {
  process.on("SIGTERM", () => {
    record({ event: "term" })
    process.stdout.write(encode())
  })
}
record({
  event: "request",
  cwd: process.cwd(),
  env: process.env,
  argv,
  letter,
  bytes: letterBytes.length,
})
if (holdPipe) {
  const { script, gate } = settings.pipeHolder
  const holder = spawn(process.execPath, [script, gate, capture], {
    env: {},
    cwd: "/",
    stdio: ["ignore", "inherit", "ignore"],
  })
  holder.unref()
  process.stdout.write(encode())
} else if (stall) {
  setInterval(() => {}, 1_000)
} else {
  if (settings.wrongID) result.invocationId = "PRIVATE WRONG ID"
  if (settings.badAggregate) commands[0].verdict = "ask"
  const text = encode()
  if (settings.stderrBytes) process.stderr.write("secret!".repeat(settings.stderrBytes).slice(0, settings.stderrBytes))
  if (settings.stdoutBytes) process.stdout.write(text + " ".repeat(settings.stdoutBytes - Buffer.byteLength(text)))
  else if (settings.response === "malformed") process.stdout.write("PRIVATE malformed verdict")
  else if (settings.response === "utf8") {
    const bytes = Buffer.from(text)
    bytes[bytes.indexOf("fixture policy message")] = 0xff
    process.stdout.write(bytes)
  } else if (settings.response !== "empty") process.stdout.write(text)
  process.exitCode = settings.exitCode ?? 0
}
`

export async function makeFixture(t) {
  const tmp = process.env.TMPDIR
  assert.ok(tmp && isAbsolute(tmp), "an existing absolute TMPDIR is required")
  const directory = await mkdtemp(join(tmp, "preflight-test-"))
  const files = new Set()
  t.after(async () => {
    for (const path of files) {
      await unlink(path).catch((error) => { if (error.code !== "ENOENT") throw error })
    }
    await rmdir(directory)
  })
  const path = (name) => {
    const file = join(directory, name)
    files.add(file)
    return file
  }
  const checker = path("checker.cjs")
  const policy = path("first policy.json")
  const secondPolicy = path("second policy.json")
  const capture = path("capture.ndjson")
  const settings = (spec) => writeFile(policy, JSON.stringify(spec))
  await writeFile(checker, `#!${process.execPath}\n${checkerFixture}`, { mode: 0o700 })
  await settings({})
  await writeFile(secondPolicy, "{}")
  await writeFile(capture, "")
  const records = async () => (await readFile(capture, "utf8")).trim().split("\n").filter(Boolean).map((line) => JSON.parse(line))

  return {
    checker, policy, secondPolicy, capture, path, settings, records,
    args: ["--checker", checker, "--config", policy, "--config", secondPolicy],
    async waitFor(condition) {
      const watcher = watch(capture)
      const events = on(watcher, "change", { signal: AbortSignal.timeout(6_000) })
      try {
        for (;;) {
          const current = await records()
          if (condition(current)) return current
          await events.next()
        }
      } finally {
        await events.return()
        watcher.close()
      }
    },
  }
}

export async function connect(t, args, { nodeArgs = [], versionNegotiation } = {}) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [...nodeArgs, cli, ...args],
    stderr: "pipe",
  })
  const client = new Client({ name: "preflight-fixture", version: "1.0.0" },
    versionNegotiation === undefined ? undefined : { versionNegotiation })
  transport.stderr.resume()
  t.after(() => client.close())
  await client.connect(transport, { timeout: 5_000 })
  return { client, transport }
}

export function rawWire(t, args, { nodeArgs = [] } = {}) {
  const processHandle = spawn(process.execPath, [...nodeArgs, cli, ...args], {
    stdio: ["pipe", "pipe", "pipe"],
    timeout: 8_000,
  })
  const closed = once(processHandle, "close")
  const stderr = []
  processHandle.stderr.on("data", (chunk) => stderr.push(chunk))
  processHandle.stdin.on("error", () => {})
  const output = createInterface({ input: processHandle.stdout })[Symbol.asyncIterator]()
  t.after(async () => {
    processHandle.stdin.end()
    await closed
  })
  return {
    processHandle,
    closed,
    stderr: () => Buffer.concat(stderr).toString("utf8"),
    send: (bytes) => processHandle.stdin.write(bytes),
    async next() {
      const next = await output.next()
      assert.equal(next.done, false, "expected another JSON-RPC response")
      return JSON.parse(next.value)
    },
    remaining: async () => {
      const messages = []
      for await (const line of output) messages.push(JSON.parse(line))
      return messages
    },
  }
}

export function frame(id, method, params, bytes) {
  const json = JSON.stringify({ jsonrpc: "2.0", id, method, params })
  return json + (bytes === undefined ? "" : " ".repeat(bytes - Buffer.byteLength(json))) + "\n"
}

export async function initialize(wire) {
  wire.send(frame(1, "initialize", {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "raw-fixture", version: "1" },
  }) + frame(undefined, "notifications/initialized"))
  const initialized = await wire.next()
  assert.equal(initialized.result.serverInfo.name, "shell-warden-preflight-mcp")
}

export function check(client, args = { command: "printf x", cwd: "/" }, options) {
  return client.callTool({ name: "check_shell", arguments: args }, { timeout: 5_000, ...options })
}

export function assertFailure(result, code) {
  const content = result.structuredContent
  assert.equal(result.isError, true)
  assert.deepEqual(Object.keys(content).sort(), ["advisory", "error", "executed"])
  assert.deepEqual(Object.keys(content.error).sort(), ["code", "message"])
  assert.equal(content.advisory, true)
  assert.equal(content.executed, false)
  assert.equal(content.error.code, code)
  assert.ok(content.error.message.length >= 1 && content.error.message.length <= 512)
  assert.deepEqual(result.content, [{ type: "text", text: JSON.stringify(content) }])
}
