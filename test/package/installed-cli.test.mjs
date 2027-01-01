import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm, stat } from "node:fs/promises"
import { basename, isAbsolute, join, normalize, resolve } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { Client } from "@modelcontextprotocol/client"
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio"
import Ajv from "ajv"

const execFileAsync = promisify(execFile)
const project = fileURLToPath(new URL("../../", import.meta.url))
const bin = "shell-warden-preflight-mcp"
const npmTimeout = 45_000
const requestOptions = { timeout: 5_000 }

async function packageArchive(npm, directory) {
  const supplied = process.env.PACKAGE_TARBALL
  if (supplied !== undefined) {
    assert.ok(supplied.endsWith(".tgz"), "PACKAGE_TARBALL must point to an existing .tgz file")
    const archive = resolve(supplied)
    const info = await stat(archive).catch((cause) => {
      throw new Error(`unable to read PACKAGE_TARBALL (${archive})`, { cause })
    })
    assert.ok(info.isFile(), `PACKAGE_TARBALL must be a regular file: ${archive}`)
    return archive
  }

  // Keep lifecycle scripts enabled, but keep their stdout out of the pack JSON.
  const { stdout } = await execFileAsync(process.execPath, [
    npm, "pack", "--json", "--no-foreground-scripts", "--pack-destination", directory,
  ], { cwd: project, timeout: npmTimeout, killSignal: "SIGKILL" })
  const report = JSON.parse(stdout)
  // npm returns either an array or a package-name-keyed object.
  const packages = Array.isArray(report) ? report : Object.values(report)
  assert.equal(packages.length, 1, "npm pack must produce one archive")
  const [{ filename }] = packages
  assert.ok(filename.endsWith(".tgz"), "npm pack must report an archive filename")
  assert.equal(basename(filename), filename, "npm pack must report a filename, not a path")
  return join(directory, filename)
}

test("npm archive installs a CLI that initializes and advertises only check_shell", async (t) => {
  const npm = process.env.npm_execpath
  assert.ok(npm && isAbsolute(npm), "run npm run test:package to supply an absolute npm_execpath")
  const tmp = process.env.TMPDIR
  assert.ok(tmp && isAbsolute(tmp), "an existing absolute TMPDIR is required")
  const directory = await mkdtemp(join(tmp, "preflight-package-")).catch((cause) => {
    throw new Error(`unable to create a package test fixture under TMPDIR (${tmp})`, { cause })
  })
  t.after(() => rm(directory, { recursive: true, force: true }))

  const archive = await packageArchive(npm, directory)
  const { stdout } = await execFileAsync("tar", ["-tzf", archive], {
    cwd: directory, timeout: 10_000, killSignal: "SIGKILL",
  })
  const paths = new Set(stdout.split("\n"))
  const required = [
    "package/dist/cli.js",
    "package/schemas/shell-warden-preflight.input.schema.json",
    "package/schemas/shell-warden-preflight.output.schema.json",
    "package/schemas/shell-warden.verdict.v3.schema.json",
  ]
  assert.deepEqual(required.filter((path) => !paths.has(path)), [], "missing files in npm archive")

  await execFileAsync(process.execPath, [
    npm, "install", "--prefix", directory, "--ignore-scripts", "--no-audit", "--no-fund", archive,
  ], { cwd: directory, timeout: npmTimeout, killSignal: "SIGKILL" })
  const modules = join(directory, "node_modules")
  const manifest = JSON.parse(await readFile(join(modules, "@agent-guardrails", bin, "package.json"), "utf8"))
  assert.equal(normalize(manifest.bin?.[bin] ?? ""), "dist/cli.js", "installed bin target")

  const transport = new StdioClientTransport({
    command: join(modules, ".bin", bin),
    args: ["--checker", join(directory, "checker"), "--config", join(directory, "policy.json")],
    cwd: directory,
  })
  const client = new Client({ name: "preflight-package-test", version: "1.0.0" })
  try {
    await client.connect(transport, requestOptions)
    const { tools, nextCursor } = await client.listTools(undefined, requestOptions)
    assert.deepEqual(tools.map((tool) => tool.name), ["check_shell"])
    assert.equal(nextCursor, undefined, "there must be no additional tools page")

    // Compile without loading any other schemas, including the verdict schema.
    const ajv = new Ajv({ strict: false })
    const input = ajv.compile(tools[0].inputSchema)
    const output = ajv.compile(tools[0].outputSchema)
    assert.equal(input({ command: "hypothetical command", cwd: directory }), true, JSON.stringify(input.errors))
    assert.equal(input({}), false, "check_shell requires command and cwd")

    const result = await client.callTool({ name: "check_shell", arguments: {} }, requestOptions)

    assert.equal(result.isError, true)
    assert.equal(result.structuredContent?.error?.code, "invalid_arguments")
    assert.equal(output(result.structuredContent), true, JSON.stringify(output.errors))
    assert.equal(output({ ...result.structuredContent, executed: true }), false)
  } finally {
    await client.close()
  }
})
