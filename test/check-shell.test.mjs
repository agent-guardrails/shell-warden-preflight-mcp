import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { appendFile, readFile, stat, writeFile } from "node:fs/promises"
import { pathToFileURL } from "node:url"
import { test } from "node:test"
import Ajv from "ajv"
import { assertFailure, check, connect, frame, initialize, makeFixture, rawWire } from "./helpers/stdio.mjs"

const LETTER_LIMIT = 64 * 1024
const STDOUT_LIMIT = 64 * 1024
const STDERR_LIMIT = 16 * 1024
const FRAME_LIMIT = 128 * 1024

test("SDK discovery advertises only check_shell with self-contained input and output schemas", async (t) => {
  const fixture = await makeFixture(t)
  const { client } = await connect(t, fixture.args)

  const { tools } = await client.listTools()
  const result = await check(client)

  assert.deepEqual(tools.map((tool) => tool.name), ["check_shell"])
  const ajv = new Ajv({ strict: false })
  const input = ajv.compile(tools[0].inputSchema)
  const output = ajv.compile(tools[0].outputSchema)
  assert.equal(input({ command: "printf x", cwd: "/" }), true, JSON.stringify(input.errors))
  assert.equal(input({ command: "printf x", cwd: "/", checker: "/elsewhere" }), false)
  assert.equal(output(result.structuredContent), true, JSON.stringify(output.errors))
  assert.equal(output({ ...result.structuredContent, executed: true }), false)
})

test("SDK checks pass verbatim letters to one root-cwd empty-env checker and preserve all verdicts", async (t) => {
  const fixture = await makeFixture(t)
  const spawnLog = fixture.path("spawn-options.ndjson")
  const preload = fixture.path("observe-spawn.mjs")
  await writeFile(spawnLog, "")
  await writeFile(preload, `
    import childProcess from "node:child_process"
    import { appendFileSync } from "node:fs"
    import { syncBuiltinESMExports } from "node:module"
    const spawn = childProcess.spawn
    process.env.PREFLIGHT_TEST_SECRET = "must-not-be-inherited"
    childProcess.spawn = function (exe, args, options) {
      if (exe === ${JSON.stringify(fixture.checker)}) {
        appendFileSync(${JSON.stringify(spawnLog)}, JSON.stringify({ exe, args, options }) + "\\n")
      }
      return spawn(exe, args, options)
    }
    syncBuiltinESMExports()
  `)
  const { client } = await connect(t, fixture.args, { nodeArgs: ["--import", pathToFileURL(preload).href] })
  const marker = fixture.path("must-not-execute")
  const command = ` printf 'marker' > '${marker}';\n printf '  second command\\n'  `
  const cwd = "//hypothetical/../not-present/🙂"
  const invocationIDs = new Set()
  const sessionIDs = new Set()

  for (const verdict of ["allow", "ask", "deny"]) {
    const message = `Fixture ${verdict} message`
    await fixture.settings({ verdict, message })

    const result = await check(client, { command, cwd })

    const { env, argv, cwd: processCwd, letter } = (await fixture.records()).at(-1)
    assert.deepEqual(argv, ["--config", fixture.policy, "--config", fixture.secondPolicy])
    const spawns = (await readFile(spawnLog, "utf8")).trim().split("\n").map(JSON.parse)
    assert.deepEqual(spawns.at(-1), {
      exe: fixture.checker,
      args: ["--config", fixture.policy, "--config", fixture.secondPolicy],
      options: { shell: false, env: {}, cwd: "/", stdio: ["pipe", "pipe", "pipe"] },
    }, "the exec boundary receives an empty environment, not the server's environment")
    assert.equal(env.PREFLIGHT_TEST_SECRET, undefined)
    // On macOS CoreFoundation can add this process-local metadata after exec.
    // It is not inherited: the independently observed spawn options above are {}.
    if (process.platform === "darwin" && Object.hasOwn(env, "__CF_USER_TEXT_ENCODING")) {
      assert.match(env.__CF_USER_TEXT_ENCODING, /^0x[0-9a-f]+:0x[0-9a-f]+:0x[0-9a-f]+$/i)
      delete env.__CF_USER_TEXT_ENCODING
    }
    assert.deepEqual(env, {})
    assert.equal(processCwd, "/")
    assert.deepEqual(letter, {
      version: 1,
      invocation: { id: letter.invocation.id, sessionID: letter.invocation.sessionID },
      action: "shell",
      commands: [{ index: 0, raw: command, cwd }],
    })
    assert.match(letter.invocation.id, /.+/)
    assert.match(letter.invocation.sessionID, /.+/)
    invocationIDs.add(letter.invocation.id)
    sessionIDs.add(letter.invocation.sessionID)
    const expected = {
      advisory: true,
      executed: false,
      evaluation: {
        protocol: "shell-warden.verdict.v3",
        result: {
          invocationId: letter.invocation.id,
          verdict,
          message,
          commands: [{
            index: 0, verdict, classification: "static", match: "argv",
            ...(verdict === "deny" ? { ruleId: "fixture/deny" } : {}),
          }],
        },
      },
    }
    assert.equal(result.isError, false)
    assert.deepEqual(result.structuredContent, expected)
    assert.deepEqual(result.content.map(({ type, text }) => [type, JSON.parse(text)]), [["text", expected]])
  }
  assert.equal(invocationIDs.size, 3)
  assert.equal(sessionIDs.size, 1)
  assert.equal((await readFile(spawnLog, "utf8")).trim().split("\n").length, 3)
  assert.equal((await fixture.records()).length, 3)
  await assert.rejects(stat(marker), { code: "ENOENT" })
})

test("invalid arguments return sanitized tool errors without starting the checker", async (t) => {
  const fixture = await makeFixture(t)
  const wire = rawWire(t, fixture.args)
  await initialize(wire)
  const valid = { command: "NOT IN ERROR", cwd: "/not-in-error" }
  const cases = [
    ["missing arguments", undefined],
    ["non-object arguments", ["NOT IN ERROR"]],
    ["null arguments", null],
    ["missing cwd", { command: "NOT IN ERROR" }],
    ["unknown field", { ...valid, checker: "/not-in-error" }],
    ["prototype-named unknown field", JSON.parse('{"command":"x","cwd":"/","__proto__":{}}')],
    ["wrong command type", { ...valid, command: 42 }],
    ["relative cwd", { ...valid, cwd: "not-in-error" }],
    ["empty command", { ...valid, command: "" }],
    ["NUL command", { ...valid, command: "x\0" }],
    ["NUL cwd", { ...valid, cwd: "/x\0" }],
    ["lone high surrogate", { ...valid, command: "x\uD800" }],
    ["lone low surrogate", { ...valid, cwd: "/x\uDC00" }],
    ["command one byte over limit", { ...valid, command: "😀".repeat(2048) + "x" }],
    ["cwd one byte over limit", { ...valid, cwd: "/" + "é".repeat(2048) }],
    ["oversize serialized letter", { command: "\x01".repeat(8192), cwd: "/" + "\x01".repeat(4095) }],
  ]

  for (const [label, args] of cases) {
    await t.test(label, async () => {
      wire.send(frame(2, "tools/call", { name: "check_shell", arguments: args }))
      const { result } = await wire.next()

      assertFailure(result, "invalid_arguments")
      assert.doesNotMatch(JSON.stringify(result), /not.in.error/i)
    })
  }
  assert.deepEqual(await fixture.records(), [])
})

test("valid command and cwd at their UTF-8 byte limit reach the checker unchanged", async (t) => {
  const fixture = await makeFixture(t)
  const { client } = await connect(t, fixture.args)
  const command = "😀".repeat(2048)
  const cwd = "/" + "é".repeat(2047) + "x"

  const result = await check(client, { command, cwd })

  assert.equal(result.isError, false)
  assert.deepEqual((await fixture.records())[0].letter.commands, [{ index: 0, raw: command, cwd }])
})

test("a letter of exactly 64 KiB is sent, and a one-byte-larger letter is not", async (t) => {
  const fixture = await makeFixture(t)
  const { client } = await connect(t, fixture.args)
  assert.equal((await check(client, { command: "x", cwd: "/" })).isError, false)
  const overhead = (await fixture.records())[0].bytes - 2
  const command = "\x01".repeat(8192)
  const cwdBytes = LETTER_LIMIT - overhead - 8192 * 6 - 1
  const cwd = "/" + "\x01".repeat(Math.floor(cwdBytes / 6)) + "x".repeat(cwdBytes % 6)

  const exact = await check(client, { command, cwd })
  const over = await check(client, { command, cwd: cwd + "x" })

  assert.equal(exact.isError, false)
  assert.equal((await fixture.records()).at(-1).bytes, LETTER_LIMIT)
  assertFailure(over, "invalid_arguments")
  assert.equal((await fixture.records()).length, 2)
})

test("two individually valid stdio frames are accepted even when combined size exceeds 128 KiB", async (t) => {
  const fixture = await makeFixture(t)
  const wire = rawWire(t, fixture.args)
  await initialize(wire)
  const exact = frame(2, "tools/list", {}, FRAME_LIMIT)
  const following = frame(3, "tools/list", {}, FRAME_LIMIT)

  wire.send(exact + following)
  const replies = [await wire.next(), await wire.next()]

  assert.deepEqual(replies.map(({ id, result }) => [id, result.tools[0].name]), [
    [2, "check_shell"], [3, "check_shell"],
  ])
})

test("an over-limit stdio frame closes the transport before the newline or checker spawn", async (t) => {
  const fixture = await makeFixture(t)
  const wire = rawWire(t, fixture.args)
  await initialize(wire)
  const oversized = frame(2, "tools/call", {
    name: "check_shell", arguments: { command: "printf x", cwd: "/" },
  }, FRAME_LIMIT + 1)

  wire.send(oversized.slice(0, -1))
  const [code] = await wire.closed

  assert.equal(code, 1)
  assert.deepEqual(await wire.remaining(), [])
  assert.deepEqual(await fixture.records(), [])
})

for (const [condition, settings, code] of [
  ["empty stdout", { response: "empty" }, "invalid_response"],
  ["malformed JSON", { response: "malformed" }, "invalid_response"],
  ["invalid UTF-8 inside a JSON string", { response: "utf8" }, "invalid_response"],
  ["an unrelated invocation ID", { wrongID: true }, "invalid_response"],
  ["a permissive aggregate over an ask command", { badAggregate: true }, "invalid_response"],
  ["nonzero exit after a valid-looking allow", { exitCode: 7 }, "checker_exit"],
  ["stdout one byte over its cap", { stdoutBytes: STDOUT_LIMIT + 1, message: "🙂" }, "output_limit"],
  ["stderr one byte over its cap", { stderrBytes: STDERR_LIMIT + 1 }, "output_limit"],
]) {
  test(`check_shell fails closed on ${condition}`, async (t) => {
    const fixture = await makeFixture(t)
    await fixture.settings(settings)
    const { client } = await connect(t, fixture.args)

    const result = await check(client, { command: "PRIVATE command", cwd: "/PRIVATE cwd" })

    assertFailure(result, code)
    assert.doesNotMatch(JSON.stringify(result), /private|secret!|fixture policy message/i)
  })
}

for (const [stream, settings] of [
  ["stdout", { stdoutBytes: STDOUT_LIMIT, message: "🙂" }],
  ["discarded stderr", { stderrBytes: STDERR_LIMIT }],
]) {
  test(`check_shell accepts exactly the ${stream} byte limit`, async (t) => {
    const fixture = await makeFixture(t)
    await fixture.settings(settings)
    const { client } = await connect(t, fixture.args)

    const result = await check(client)

    assert.equal(result.isError, false)
    assert.equal(result.structuredContent.evaluation.result.verdict, "allow")
    assert.doesNotMatch(JSON.stringify(result), /secret!/)
  })
}

test("a matching pin permits fresh policy reads but a changed checker cannot spawn", async (t) => {
  const fixture = await makeFixture(t)
  const sha256 = createHash("sha256").update(await readFile(fixture.checker)).digest("hex")
  const { client } = await connect(t, [...fixture.args, "--sha256", sha256.toUpperCase()])

  const initial = await check(client)
  await fixture.settings({ verdict: "deny" })
  const changedPolicy = await check(client)
  await appendFile(fixture.checker, "\n// changed checker bytes\n")
  const changedChecker = await check(client)

  assert.equal(initial.structuredContent.evaluation.result.verdict, "allow")
  assert.equal(changedPolicy.structuredContent.evaluation.result.verdict, "deny")
  assertFailure(changedChecker, "pin_mismatch")
  assert.equal((await fixture.records()).length, 2)
})

for (const [condition, checkerMissing, pin, code] of [
  ["a mismatching pin", false, "0".repeat(64), "pin_mismatch"],
  ["a missing checker with a pin", true, "0".repeat(64), "checker_unavailable"],
  ["a missing checker without a pin", true, undefined, "checker_unavailable"],
]) {
  test(`check_shell cannot run with ${condition}`, async (t) => {
    const fixture = await makeFixture(t)
    const args = [...fixture.args]
    if (checkerMissing) args[1] = fixture.path("PRIVATE missing checker")
    if (pin !== undefined) args.push("--sha256", pin)
    const { client } = await connect(t, args)

    const result = await check(client)

    assertFailure(result, code)
    assert.doesNotMatch(JSON.stringify(result), /private/i)
    assert.deepEqual(await fixture.records(), [])
  })
}

for (const [condition, options] of [
  ["no options", []],
  ["missing config", ["--checker", "/abs"]],
  ["relative checker", ["--checker", "PRIVATE", "--config", "/abs"]],
  ["relative config", ["--checker", "/abs", "--config", "PRIVATE"]],
  ["duplicate checker", ["--checker", "/abs", "--config", "/abs", "--checker", "/PRIVATE"]],
  ["unknown option", ["--checker", "/abs", "--config", "/abs", "--PRIVATE", "/abs"]],
  ["malformed pin", ["--checker", "/abs", "--config", "/abs", "--sha256", "PRIVATE"]],
  ["duplicate pin", ["--checker", "/abs", "--config", "/abs", "--sha256", "0".repeat(64), "--sha256", "1".repeat(64)]],
]) {
  test(`startup rejects ${condition} before serving`, async (t) => {
    const wire = rawWire(t, options)
    wire.processHandle.stdin.end()

    const [exit] = await wire.closed

    assert.notEqual(exit, 0)
    assert.match(wire.stderr(), /^Usage: shell-warden-preflight-mcp /)
    assert.doesNotMatch(wire.stderr(), /private/i)
    assert.deepEqual(await wire.remaining(), [])
  })
}
