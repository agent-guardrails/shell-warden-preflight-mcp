import { isUtf8 } from "node:buffer"
import { spawn } from "node:child_process"
import { createHash, randomUUID } from "node:crypto"
import { constants } from "node:fs"
import { open } from "node:fs/promises"
import type { CallToolResult } from "@modelcontextprotocol/server"
import type { CheckerOptions } from "./startup.ts"
import { MAX_COMMAND_BYTES, MAX_LETTER_BYTES, MAX_VERDICT_BYTES, type Letter } from "./vendor/types.ts"
import { parseV3Envelope, V3_PROTOCOL } from "./vendor/verdict-v3.ts"

const MAX_CWD_BYTES = 4 * 1024
const MAX_STDERR_BYTES = 16 * 1024
const MAX_RESULT_BYTES = 1024 * 1024
const CONCURRENCY = 8
const DEADLINE_MS = 2_000
const KILL_GRACE_MS = 250

const FAILURE_MESSAGES = {
  invalid_arguments: "Invalid check_shell arguments.",
  busy: "All checker slots are busy.",
  pin_mismatch: "The checker does not match the configured digest.",
  checker_unavailable: "The checker could not be opened, started, or supplied its request.",
  timeout: "The checker request exceeded its deadline.",
  cancelled: "The checker request was cancelled.",
  checker_exit: "The checker did not exit successfully.",
  output_limit: "Checker output or the tool result exceeded its size limit.",
  invalid_response: "The checker did not provide a valid verdict.",
  shutting_down: "The server is shutting down.",
} as const

type Failure = keyof typeof FAILURE_MESSAGES

function toolResult(structuredContent: NonNullable<CallToolResult["structuredContent"]>, isError: boolean): CallToolResult {
  return {
    structuredContent,
    isError,
    content: [{ type: "text", text: JSON.stringify(structuredContent) }],
  }
}

export function failureResult(code: Failure): CallToolResult {
  return toolResult({ advisory: true, executed: false, error: { code, message: FAILURE_MESSAGES[code] } }, true)
}

function validString(value: unknown, limit: number): value is string {
  return typeof value === "string" && value.length > 0 && value.isWellFormed() &&
    !value.includes("\0") && Buffer.byteLength(value, "utf8") <= limit
}

function checkArguments(value: unknown): value is { command: string; cwd: string } {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false
  const fields = value as Record<string, unknown>
  return Object.keys(fields).length === 2 && Object.hasOwn(fields, "command") && Object.hasOwn(fields, "cwd") &&
    validString(fields.command, MAX_COMMAND_BYTES) && validString(fields.cwd, MAX_CWD_BYTES) &&
    fields.cwd.startsWith("/")
}

class Attempt {
  readonly #deadline = performance.now() + DEADLINE_MS
  readonly #pin = new AbortController()
  readonly #response = Promise.withResolvers<CallToolResult>()
  readonly #cancel = () => this.fail("cancelled")
  readonly #clock = setTimeout(() => this.fail("timeout"), DEADLINE_MS)
  #failed = false
  #terminate: (() => void) | undefined

  constructor(readonly signal: AbortSignal) {
    signal.addEventListener("abort", this.#cancel, { once: true })
  }

  get result(): Promise<CallToolResult> {
    return this.#response.promise
  }

  get pinSignal(): AbortSignal {
    return this.#pin.signal
  }

  checkpoint(): boolean {
    if (this.signal.aborted) this.fail("cancelled")
    if (performance.now() >= this.#deadline) this.fail("timeout")
    return !this.#failed
  }

  fail(code: Failure): void {
    if (this.#failed) return
    this.#failed = true
    clearTimeout(this.#clock)
    this.#pin.abort()
    this.#terminate?.()
    this.#response.resolve(failureResult(code))
  }

  setTerminator(terminate: (() => void) | undefined): void {
    this.#terminate = terminate
  }

  succeed(result: CallToolResult): void {
    if (this.checkpoint()) this.#response.resolve(result)
  }

  dispose(): void {
    clearTimeout(this.#clock)
    this.signal.removeEventListener("abort", this.#cancel)
  }
}

async function checkerDigest(path: string, signal: AbortSignal): Promise<string> {
  // Avoid blocking on a FIFO opened in place of the expected executable.
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK)
  try {
    signal.throwIfAborted()
    if (!(await file.stat()).isFile()) throw new Error("Not a regular checker file")
    signal.throwIfAborted()
    const hash = createHash("sha256")
    const stream = file.createReadStream({ autoClose: false, signal })
    for await (const bytes of stream) hash.update(bytes as Buffer)
    return hash.digest("hex")
  } finally {
    await file.close()
  }
}

async function invokeChecker(
  options: CheckerOptions,
  letter: Buffer,
  attempt: Attempt,
): Promise<Buffer | undefined> {
  const child = spawn(options.checker, options.configs.flatMap((path) => ["--config", path]), {
    shell: false,
    env: {},
    cwd: "/",
    stdio: ["pipe", "pipe", "pipe"],
  })

  return new Promise((resolve) => {
    const stdout: Buffer[] = []
    let stdoutBytes = 0
    let stderrBytes = 0
    let suppliedLetter = false
    let killTimer: NodeJS.Timeout | undefined
    attempt.setTerminator(() => {
      stdout.length = 0
      killTimer = setTimeout(() => {
        child.kill("SIGKILL")
        // A terminated checker's inherited descriptors must not keep its
        // discarded pipes open. The slot still waits for ChildProcess close.
        child.stdin.destroy()
        child.stdout.destroy()
        child.stderr.destroy()
      }, KILL_GRACE_MS)
      child.kill("SIGTERM")
    })

    child.once("close", (code) => {
      clearTimeout(killTimer)
      attempt.setTerminator(undefined)
      if (!attempt.checkpoint()) return resolve(undefined)
      if (code !== 0) {
        attempt.fail("checker_exit")
        return resolve(undefined)
      }
      if (!suppliedLetter) {
        attempt.fail("checker_unavailable")
        return resolve(undefined)
      }
      resolve(Buffer.concat(stdout, stdoutBytes))
    })
    child.on("error", () => attempt.fail("checker_unavailable"))
    child.stdin.on("error", () => attempt.fail("checker_unavailable"))
    child.stdout.on("error", () => attempt.fail("invalid_response"))
    child.stderr.on("error", () => attempt.fail("invalid_response"))
    child.stdout.on("data", (chunk: Buffer) => {
      if (!attempt.checkpoint()) return
      stdoutBytes += chunk.length
      if (stdoutBytes > MAX_VERDICT_BYTES) attempt.fail("output_limit")
      else stdout.push(chunk)
    })
    child.stderr.on("data", (chunk: Buffer) => {
      if (!attempt.checkpoint()) return
      stderrBytes += chunk.length
      if (stderrBytes > MAX_STDERR_BYTES) attempt.fail("output_limit")
    })

    try {
      child.stdin.end(letter, (error?: Error | null) => {
        if (error) attempt.fail("checker_unavailable")
        else suppliedLetter = true
      })
    } catch {
      attempt.fail("checker_unavailable")
    }
  })
}

export class Checker {
  readonly #sessionID = randomUUID()
  readonly #active = new Set<Attempt>()
  #stopping = false

  constructor(readonly options: CheckerOptions) {}

  check(args: unknown, signal: AbortSignal): Promise<CallToolResult> | CallToolResult {
    if (this.#stopping) return failureResult("shutting_down")
    if (!checkArguments(args)) return failureResult("invalid_arguments")

    const letter: Letter = {
      version: 1,
      invocation: { id: randomUUID(), sessionID: this.#sessionID },
      action: "shell",
      commands: [{ index: 0, raw: args.command, cwd: args.cwd }],
    }
    const serialized = Buffer.from(JSON.stringify(letter), "utf8")
    if (serialized.length > MAX_LETTER_BYTES) return failureResult("invalid_arguments")
    if (this.#active.size >= CONCURRENCY) return failureResult("busy")

    const attempt = new Attempt(signal)
    this.#active.add(attempt)
    void this.#checkAdmitted(letter, serialized, attempt)
    return attempt.result
  }

  shutdown(): void {
    this.#stopping = true
    for (const attempt of this.#active) attempt.fail("shutting_down")
  }

  async #checkAdmitted(letter: Letter, serialized: Buffer, attempt: Attempt): Promise<void> {
    try {
      if (!attempt.checkpoint()) return
      if (this.options.sha256 !== undefined) {
        let digest: string
        try {
          digest = await checkerDigest(this.options.checker, attempt.pinSignal)
        } catch {
          if (attempt.checkpoint()) attempt.fail("checker_unavailable")
          return
        }
        if (!attempt.checkpoint()) return
        if (digest !== this.options.sha256) return attempt.fail("pin_mismatch")
      }
      let output: Buffer | undefined
      try {
        output = await invokeChecker(this.options, serialized, attempt)
      } catch {
        if (attempt.checkpoint()) attempt.fail("checker_unavailable")
        return
      }
      if (!attempt.checkpoint() || output === undefined) return
      if (!isUtf8(output)) return attempt.fail("invalid_response")
      const verdict = parseV3Envelope(letter, output.toString("utf8"))
      if (!attempt.checkpoint()) return
      if (!verdict.ok) return attempt.fail("invalid_response")
      const result = toolResult({
        advisory: true,
        executed: false,
        evaluation: { protocol: V3_PROTOCOL, result: verdict.value },
      }, false)
      const resultBytes = Buffer.byteLength(JSON.stringify(result), "utf8")
      if (!attempt.checkpoint()) return
      if (resultBytes > MAX_RESULT_BYTES) return attempt.fail("output_limit")
      attempt.succeed(result)
    } catch {
      if (attempt.checkpoint()) attempt.fail("invalid_response")
    } finally {
      attempt.dispose()
      this.#active.delete(attempt)
    }
  }
}
