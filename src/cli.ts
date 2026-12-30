#!/usr/bin/env node
import { readFileSync } from "node:fs"
import { fromJsonSchema, Server, type Tool } from "@modelcontextprotocol/server"
import { serveStdio } from "@modelcontextprotocol/server/stdio"
import { Checker, failureResult } from "./checker.ts"
import { parseStartup, type CheckerOptions } from "./startup.ts"
import { BoundedStdio } from "./stdio.ts"

const NAME = "shell-warden-preflight-mcp"
const TOOL_NAME = "check_shell"

function readLocalJson(path: string) {
  return JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"))
}

function createToolSpec(): Tool {
  const inputSchema = readLocalJson("../schemas/shell-warden-preflight.input.schema.json")
  const output = readLocalJson("../schemas/shell-warden-preflight.output.schema.json")
  // Keep the canonical files untouched; advertise an equivalent self-contained
  // schema so the SDK and clients never have to fetch the relative verdict ref.
  const { $id, $schema, definitions, ...verdict } = readLocalJson("../schemas/shell-warden.verdict.v3.schema.json")
  output.definitions = { ...definitions, Verdict: verdict }
  output.oneOf[0].properties.evaluation = { $ref: "#/definitions/Verdict" }
  return {
    name: TOOL_NAME,
    description: "Advisory only: check a hypothetical whole shell command and lexical cwd using the configured Shell Warden checker. Never executes or authorizes the command; native permission checks still apply.",
    inputSchema,
    outputSchema: output,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  }
}

function serve(options: CheckerOptions): void {
  const checker = new Checker(options)
  const tool = createToolSpec()
  const version: string = readLocalJson("../package.json").version
  const wire = new BoundedStdio(() => checker.shutdown())
  const handle = serveStdio(() => {
    const server = new Server({ name: NAME, version }, { capabilities: { tools: {} } })
    server.setRequestHandler("tools/list", () => ({ tools: [tool] }))
    // The SDK validates the JSON-RPC envelope. Guard non-object arguments
    // before its tools/call validation can turn them into a raw InvalidParams
    // error; valid envelopes still use the SDK's normal request handling.
    server.use("tools/call", (request, ctx, next) => {
      const args = request.params?.arguments
      if (request.params?.name !== TOOL_NAME || typeof args !== "object" || args === null || Array.isArray(args)) {
        return failureResult("invalid_arguments")
      }
      return next(request, ctx)
    })
    server.setRequestHandler(
      "tools/call",
      { params: fromJsonSchema<Record<string, unknown>>({ type: "object" }) },
      (params, ctx) => checker.check(params.arguments, ctx.mcpReq.signal),
    )
    return server
  }, { transport: wire })

  const shutdown = () => {
    checker.shutdown()
    void handle.close()
  }
  process.on("SIGINT", shutdown)
  process.on("SIGTERM", shutdown)
}

const options = parseStartup(process.argv.slice(2))
if (options === undefined) {
  process.stderr.write(`Usage: ${NAME} --checker ABSOLUTE --config ABSOLUTE [--config ABSOLUTE ...] [--sha256 HEX]\n`)
  process.exitCode = 2
} else {
  try {
    serve(options)
  } catch {
    process.stderr.write(`${NAME}: unable to start the server.\n`)
    process.exitCode = 1
  }
}
