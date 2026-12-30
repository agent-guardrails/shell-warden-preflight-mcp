import { isUtf8 } from "node:buffer"
import { Transform, type TransformCallback } from "node:stream"
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio"

const MAX_FRAME_BYTES = 128 * 1024

// Bound each physical frame before the SDK decodes any of it. Feeding the SDK
// one complete frame at a time avoids applying its accumulator limit to the
// combined size of multiple individually valid frames in the same chunk.
class FrameInput extends Transform {
  readonly #frame = Buffer.allocUnsafe(MAX_FRAME_BYTES + 1)
  #length = 0

  override _transform(chunk: Buffer, _encoding: BufferEncoding, done: TransformCallback): void {
    let start = 0
    while (start < chunk.length && !this.destroyed) {
      const newline = chunk.indexOf(0x0a, start)
      const end = newline === -1 ? chunk.length : newline
      if (this.#length + end - start > MAX_FRAME_BYTES) {
        return done(new Error("MCP input frame exceeds its size limit"))
      }
      this.#length += chunk.copy(this.#frame, this.#length, start, end)
      if (newline === -1) break
      if (!isUtf8(this.#frame.subarray(0, this.#length))) {
        return done(new Error("Invalid UTF-8 in MCP input frame"))
      }
      this.#frame[this.#length] = 0x0a
      this.push(Buffer.from(this.#frame.subarray(0, this.#length + 1)))
      this.#length = 0
      start = end + 1
    }
    done()
  }
}

export class BoundedStdio extends StdioServerTransport {
  readonly #input: FrameInput
  #closed = false
  readonly #stdinError = () => this.#input.destroy(new Error("MCP input stream failure"))

  constructor(readonly stop: () => void) {
    const input = new FrameInput()
    super(input, process.stdout, { maxBufferSize: MAX_FRAME_BYTES + 1 })
    this.#input = input
    input.on("error", () => {
      process.exitCode = 1
      void this.close()
    })
  }

  override async start(): Promise<void> {
    await super.start()
    if (this.#closed) return
    process.stdin.on("error", this.#stdinError)
    process.stdin.pipe(this.#input)
  }

  override async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    this.stop()
    process.stdin.unpipe(this.#input)
    process.stdin.off("error", this.#stdinError)
    process.stdin.pause()
    process.stdin.destroy()
    await super.close()
    this.#input.destroy()
  }
}
