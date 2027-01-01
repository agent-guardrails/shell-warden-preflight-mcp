import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFile, writeFile } from "node:fs/promises"
import { pathToFileURL } from "node:url"
import { test } from "node:test"
import { assertFailure, check, connect, frame, initialize, makeFixture, rawWire } from "./helpers/stdio.mjs"

const request = (id, command = "printf x") => frame(id, "tools/call", {
  name: "check_shell",
  arguments: { command, cwd: "/" },
})
const cancel = (requestId) => frame(undefined, "notifications/cancelled", { requestId })
const requests = (records) => records.filter(({ event }) => event === "request")
const terminated = (records) => records.some(({ event }) => event === "term")
const assertNotRunning = (pid) => assert.throws(() => process.kill(pid, 0), { code: "ESRCH" })

test("timeout wins over a late allow from a checker that ignores SIGTERM, then the child is killed", async (t) => {
  const fixture = await makeFixture(t)
  await fixture.settings({ stall: true })
  const wire = rawWire(t, fixture.args)
  await initialize(wire)
  const started = performance.now()

  wire.send(request(2))
  const { id, result } = await wire.next()
  const records = await fixture.waitFor(terminated)

  assert.equal(id, 2)
  assertFailure(result, "timeout")
  assert.ok(performance.now() - started >= 1_950, "the admitted deadline did not expire early")
  wire.processHandle.stdin.end()
  assert.deepEqual(await wire.closed, [0, null])
  const [{ pid }] = requests(records)
  assertNotRunning(pid)
  assert.deepEqual(await wire.remaining(), [])
})

test("SDK cancellation stops the checker and does not send its late verdict or an error reply", async (t) => {
  const fixture = await makeFixture(t)
  await fixture.settings({ stall: true })
  const wire = rawWire(t, fixture.args)
  await initialize(wire)
  wire.send(request(2))
  const [{ pid }] = requests(await fixture.waitFor((records) => requests(records).length === 1))

  wire.send(cancel(2))
  await fixture.waitFor(terminated)
  wire.send(frame(3, "ping"))

  assert.deepEqual(await wire.next(), { jsonrpc: "2.0", id: 3, result: {} })
  wire.processHandle.stdin.end()
  assert.deepEqual(await wire.closed, [0, null])
  assertNotRunning(pid)
  assert.deepEqual(await wire.remaining(), [])
})

for (const [condition, stop] of [
  ["the stdio connection closes", (child) => child.stdin.end()],
  ["the server receives SIGTERM", (child) => assert.ok(child.kill("SIGTERM"))],
]) {
  test(`in-flight checking is stopped when ${condition}`, async (t) => {
    const fixture = await makeFixture(t)
    await fixture.settings({ stall: true })
    const wire = rawWire(t, fixture.args)
    await initialize(wire)
    wire.send(request(2))
    const [{ pid }] = requests(await fixture.waitFor((records) => requests(records).length === 1))

    stop(wire.processHandle)
    const [exit, signal] = await wire.closed

    assert.deepEqual([exit, signal], [0, null])
    assert.ok(terminated(await fixture.records()), "the checker received graceful termination")
    assertNotRunning(pid)
    assert.deepEqual(await wire.remaining(), [])
  })
}

// Delay only delivery of close to the server. The child still receives real
// signals, exits, and has its pipes closed by Node and the server as usual.
async function gateCheckerCloses(fixture) {
  const gate = fixture.path("close-release")
  const preload = fixture.path("gate-checker-close.mjs")
  await writeFile(gate, "")
  await writeFile(preload, `
    import childProcess from "node:child_process"
    import { appendFileSync, readFileSync, watch } from "node:fs"
    import { syncBuiltinESMExports } from "node:module"
    const record = (data) => appendFileSync(${JSON.stringify(fixture.capture)}, JSON.stringify(data) + "\\n")
    const pending = new Map()
    let release = ""
    const gate = ${JSON.stringify(gate)}
    const watcher = watch(gate, () => {
      const target = readFileSync(gate, "utf8")
      if (!target) return
      release = target
      if (release === "all") watcher.close()
      for (const [pid, deliver] of pending) {
        if (release === "all" || release === String(pid)) {
          pending.delete(pid)
          deliver()
        }
      }
    }).unref()
    const spawn = childProcess.spawn
    childProcess.spawn = function (exe, ...args) {
      const child = spawn(exe, ...args)
      if (exe !== ${JSON.stringify(fixture.checker)}) return child
      const pid = child.pid
      record({ event: "spawn", pid })
      if (release) return child // The retry is not part of the held batch.
      const emit = child.emit.bind(child)
      child.emit = function (event, ...args) {
        if (event !== "close" || release === "all" || release === String(pid)) return emit(event, ...args)
        pending.set(pid, () => {
          emit(event, ...args)
          record({ event: "close-delivered", pid })
        })
        const [code, signal] = args
        record({ event: "close-held", pid, code, signal })
        return true
      }
      return child
    }
    syncBuiltinESMExports()
  `)
  return {
    nodeArgs: ["--import", pathToFileURL(preload).href],
    release: (pid) => writeFile(gate, String(pid)),
    releaseAll: () => writeFile(gate, "all"),
  }
}

test("a ninth request is rejected until an admitted checker's close is delivered", async (t) => {
  const fixture = await makeFixture(t)
  const gate = await gateCheckerCloses(fixture)
  await fixture.settings({ stall: true })
  const wire = rawWire(t, fixture.args, { nodeArgs: gate.nodeArgs })
  const cancelledCommand = "fixture request to cancel"
  const otherIds = Array.from({ length: 7 }, (_, index) => index + 3)
  const spawns = (records) => records.filter(({ event }) => event === "spawn")

  try {
    await initialize(wire)
    wire.send(request(2, cancelledCommand) + otherIds.map((id) => request(id)).join("") + request(10))
    const admitted = requests(await fixture.waitFor((records) => requests(records).length >= 8))
    assert.equal(admitted.length, 8)
    const cancelled = admitted.find(({ letter }) => letter.commands[0].raw === cancelledCommand)
    assert.ok(cancelled, "the checker received the request to cancel")

    wire.send(cancel(2))
    const firstBusy = await wire.next()
    assert.equal(firstBusy.id, 10)
    assertFailure(firstBusy.result, "busy")

    // Exercise the worst case for the harness: the cancelled checker and
    // all seven timed-out checkers have terminated before the next request.
    const closes = await fixture.waitFor((records) =>
      admitted.every(({ pid }) => records.some((record) => record.event === "close-held" && record.pid === pid)))
    assert.ok(closes.some(({ event, pid }) => event === "term" && pid === cancelled.pid),
      "the cancelled checker received SIGTERM before being killed")
    assert.deepEqual(closes.find(({ event, pid }) => event === "close-held" && pid === cancelled.pid),
      { event: "close-held", pid: cancelled.pid, code: null, signal: "SIGKILL" })
    for (const { pid } of admitted) assertNotRunning(pid)
    const awaitingTimeout = new Set(otherIds)
    while (awaitingTimeout.size > 0) {
      const { id, result } = await wire.next()
      assert.ok(awaitingTimeout.delete(id), `unexpected timeout reply to request ${id}`)
      assertFailure(result, "timeout")
    }

    wire.send(request(11))
    const busyBeforeClose = await wire.next()
    assert.equal(busyBeforeClose.id, 11)
    assertFailure(busyBeforeClose.result, "busy")
    assert.equal(spawns(await fixture.records()).length, 8)

    // Leave the timed-out attempts gated: only the cancelled slot can free up.
    await fixture.settings({})
    await gate.release(cancelled.pid)
    await fixture.waitFor((records) =>
      records.some(({ event, pid }) => event === "close-delivered" && pid === cancelled.pid))
    wire.send(request(12, "fixture retry after cancelled close"))
    const retry = await wire.next()

    assert.equal(retry.id, 12)
    assert.equal(retry.result.isError, false)
    assert.equal(retry.result.structuredContent.evaluation.result.verdict, "allow")
    assert.equal(spawns(await fixture.records()).length, 9)
  } finally {
    try {
      await gate.releaseAll()
    } finally {
      wire.processHandle.stdin.end()
      await wire.closed
    }
  }
  assert.deepEqual(await wire.closed, [0, null])
  assert.deepEqual(await wire.remaining(), [])
})

test("an exited checker holds its slot until its inherited stdout pipe closes", async (t) => {
  const fixture = await makeFixture(t)
  const gate = fixture.path("stdout-release")
  const holder = fixture.path("hold-stdout.mjs")
  const observer = fixture.path("observe-checker.mjs")
  const holdCommand = "fixture request with inherited stdout"
  await writeFile(gate, "")
  await writeFile(holder, `
    import { appendFileSync, readFileSync, watch } from "node:fs"
    const [gate, capture] = process.argv.slice(2)
    const record = (event) => appendFileSync(capture, JSON.stringify({ event, pid: process.pid }) + "\\n")
    let released = false
    const watcher = watch(gate, () => {
      if (readFileSync(gate).length) release()
    })
    // Backstop only if the harness dies before releasing its gate.
    const backstop = setTimeout(release, 8_000)
    function release() {
      if (released) return
      released = true
      watcher.close()
      clearTimeout(backstop)
      record("stdout-holder-released")
      process.stdout.end()
    }
    record("stdout-holder-ready")
    if (readFileSync(gate).length) release()
  `)
  await writeFile(observer, `
    import childProcess from "node:child_process"
    import { appendFileSync } from "node:fs"
    import { syncBuiltinESMExports } from "node:module"
    const spawn = childProcess.spawn
    childProcess.spawn = function (exe, ...args) {
      const child = spawn(exe, ...args)
      if (exe === ${JSON.stringify(fixture.checker)}) {
        for (const event of ["exit", "close"]) {
          child.once(event, (code, signal) => {
            appendFileSync(${JSON.stringify(fixture.capture)},
              JSON.stringify({ event, pid: child.pid, code, signal }) + "\\n")
          })
        }
      }
      return child
    }
    syncBuiltinESMExports()
  `)
  await fixture.settings({ stall: true, pipeHolder: { forCommand: holdCommand, gate, script: holder } })
  const wire = rawWire(t, fixture.args, { nodeArgs: ["--import", pathToFileURL(observer).href] })
  const release = () => writeFile(gate, "release")

  try {
    await initialize(wire)
    wire.send(request(2, holdCommand) + Array.from({ length: 7 }, (_, i) => request(i + 3)).join(""))
    const admitted = await fixture.waitFor((records) =>
      requests(records).length === 8 &&
      records.some(({ event }) => event === "exit") &&
      records.some(({ event }) => event === "stdout-holder-ready"))
    const direct = requests(admitted).find(({ letter }) => letter.commands[0].raw === holdCommand)
    assert.ok(direct, "the checker received the held-pipe request")
    const processEvent = (records, name) => records.find(({ event, pid }) => event === name && pid === direct.pid)
    assert.deepEqual(processEvent(admitted, "exit"), { event: "exit", pid: direct.pid, code: 0, signal: null })
    assert.equal(processEvent(admitted, "close"), undefined)

    wire.send(request(10))
    const busy = await wire.next()

    assert.equal(busy.id, 10)
    assertFailure(busy.result, "busy")
    assert.equal(processEvent(await fixture.records(), "close"), undefined)
    assert.equal(requests(await fixture.records()).length, 8)

    await fixture.settings({})
    await release()
    const closed = await fixture.waitFor((records) => processEvent(records, "close") !== undefined)
    assert.ok(closed.some(({ event }) => event === "stdout-holder-released"))
    const original = await wire.next()
    assert.equal(original.id, 2)
    assert.equal(original.result.isError, false)

    wire.send(request(11, "fixture retry after close"))
    const retry = await wire.next()

    assert.equal(retry.id, 11)
    assert.equal(retry.result.isError, false)
    assert.equal(retry.result.structuredContent.evaluation.result.verdict, "allow")
    assert.equal(requests(await fixture.records()).length, 9)
  } finally {
    // The test owns the holder. Release it even if an assertion fails, then
    // close stdio so the server terminates and reaps any remaining checkers.
    try {
      await release()
    } finally {
      wire.processHandle.stdin.end()
      await wire.closed
    }
  }
})

// Hold open() in the server process only, leaving the real lifecycle, SDK,
// executable and hashing path intact. The test explicitly releases the gate
// after cancellation or deadline instead of racing a large file read.
async function gatePin(fixture) {
  const gate = fixture.path("pin-gate")
  const preload = fixture.path("gate-pin.mjs")
  await writeFile(gate, "")
  await writeFile(preload, `
    import { appendFileSync, readFileSync, watch } from "node:fs"
    import fs from "node:fs/promises"
    import { once } from "node:events"
    import { syncBuiltinESMExports } from "node:module"
    const realOpen = fs.open
    const gate = ${JSON.stringify(gate)}
    const record = (event) => appendFileSync(${JSON.stringify(fixture.capture)}, JSON.stringify({ event }) + "\\n")
    fs.open = async function (path, ...args) {
      if (path === ${JSON.stringify(fixture.checker)}) {
        const watcher = watch(gate)
        const changed = once(watcher, "change")
        try {
          record("pin-waiting")
          if (!readFileSync(gate).length) await changed
        } finally {
          watcher.close()
        }
        record("pin-released")
      }
      return realOpen(path, ...args)
    }
    syncBuiltinESMExports()
  `)
  const hash = createHash("sha256").update(await readFile(fixture.checker)).digest("hex")
  return {
    nodeArgs: ["--import", pathToFileURL(preload).href],
    args: [...fixture.args, "--sha256", hash],
    release: () => writeFile(gate, "go"),
  }
}

test("the deadline includes pinning; a matching pin that finishes late cannot start its checker", async (t) => {
  const fixture = await makeFixture(t)
  const gate = await gatePin(fixture)
  const { client } = await connect(t, gate.args, { nodeArgs: gate.nodeArgs })

  const first = check(client, { command: "late-pin-only", cwd: "/" })
  await fixture.waitFor((records) => records.some(({ event }) => event === "pin-waiting"))
  assertFailure(await first, "timeout")
  await gate.release()
  const fresh = await check(client, { command: "fresh-check", cwd: "/" })

  assert.equal(fresh.isError, false)
  assert.deepEqual(requests(await fixture.records()).map(({ letter }) => letter.commands[0].raw), ["fresh-check"])
})

test("SDK cancellation during pinning prevents every late spawn and does not consume the next call", async (t) => {
  const fixture = await makeFixture(t)
  const gate = await gatePin(fixture)
  const { client } = await connect(t, gate.args, { nodeArgs: gate.nodeArgs })
  const abort = new AbortController()
  const first = assert.rejects(check(client, { command: "cancelled-pin-only", cwd: "/" }, {
    signal: abort.signal,
  }), /abort|cancel/i)
  await fixture.waitFor((records) => records.some(({ event }) => event === "pin-waiting"))

  abort.abort(new Error("fixture cancellation"))
  await first
  // The SDK sends cancellation and ping in order on the same connection.
  await client.ping()
  await gate.release()
  const fresh = await check(client, { command: "fresh-check", cwd: "/" })

  assert.equal(fresh.isError, false)
  assert.deepEqual(requests(await fixture.records()).map(({ letter }) => letter.commands[0].raw), ["fresh-check"])
})

test("a checker pipe write failure is sanitized and cannot produce an evaluation", async (t) => {
  const fixture = await makeFixture(t)
  const preload = fixture.path("fail-stdin.mjs")
  await writeFile(preload, `
    import childProcess from "node:child_process"
    import { syncBuiltinESMExports } from "node:module"
    const realSpawn = childProcess.spawn
    childProcess.spawn = function (exe, ...args) {
      const child = realSpawn(exe, ...args)
      if (exe === ${JSON.stringify(fixture.checker)}) {
        child.stdin.end = () => child.stdin.destroy(Object.assign(new Error("PRIVATE EPIPE"), { code: "EPIPE" }))
      }
      return child
    }
    syncBuiltinESMExports()
  `)
  const { client } = await connect(t, fixture.args, { nodeArgs: ["--import", pathToFileURL(preload).href] })

  const result = await check(client)

  assertFailure(result, "checker_unavailable")
  assert.doesNotMatch(JSON.stringify(result), /private|EPIPE/i)
})

test("a valid verdict that exceeds the deadline during synchronous serialization fails closed", async (t) => {
  const fixture = await makeFixture(t)
  const preload = fixture.path("slow-serialization.mjs")
  await writeFile(preload, `
    const stringify = JSON.stringify
    JSON.stringify = function (value, ...args) {
      if (value?.structuredContent?.evaluation) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2_050)
      }
      return stringify(value, ...args)
    }
  `)
  const { client } = await connect(t, fixture.args, { nodeArgs: ["--import", pathToFileURL(preload).href] })

  const result = await check(client)

  assertFailure(result, "timeout")
  assert.equal(requests(await fixture.records()).length, 1)
})
