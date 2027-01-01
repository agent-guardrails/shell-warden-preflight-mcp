import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { readFileSync, readdirSync } from "node:fs"
import { join, relative } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { parseV3Envelope } from "../dist/vendor/verdict-v3.js"

const root = new URL("../", import.meta.url)
const vectorDir = new URL("./fixtures/verdict-v3/", import.meta.url)
const provenance = JSON.parse(readFileSync(new URL("./fixtures/provenance.json", import.meta.url)))
const { fixtures } = JSON.parse(readFileSync(new URL("manifest.json", vectorDir)))

test("vendored protocol files match pinned byte digests and the exact vector inventory", () => {
  const tree = readdirSync(vectorDir, { recursive: true, withFileTypes: true })
  const inventory = tree.filter((entry) => !entry.isDirectory()).map((entry) => {
    assert.ok(entry.isFile(), `Not a regular fixture: ${entry.name}`)
    return relative(fileURLToPath(vectorDir), join(entry.parentPath, entry.name))
  }).sort()
  const expectedVectors = ["manifest.json", ...fixtures.map(({ path }) => path)].sort()

  assert.equal(fixtures.length, 62)
  assert.equal(new Set(expectedVectors).size, expectedVectors.length)
  assert.deepEqual(inventory, expectedVectors)
  assert.deepEqual(provenance.files.map(({ path }) => path).sort(), [
    "schemas/shell-warden-preflight.input.schema.json",
    "schemas/shell-warden-preflight.output.schema.json",
    "schemas/shell-warden.letter.v1.schema.json",
    "schemas/shell-warden.verdict.v3.schema.json",
    "src/vendor/types.ts",
    "src/vendor/verdict-v3.ts",
    ...expectedVectors.map((path) => `test/fixtures/verdict-v3/${path}`),
  ].sort())
  for (const { path, sha256, source, upstream } of provenance.files) {
    assert.match(provenance.upstream[upstream].commit, /^[\da-f]{40}$/)
    const actual = createHash("sha256").update(readFileSync(new URL(path, root))).digest("hex")
    assert.equal(actual, sha256, `${path} differs from ${upstream}:${source}`)
  }
})

for (const { path, valid, expectedInvocationId, positionalIndexes } of fixtures) {
  test(`verdict v3 ${valid ? "accepts" : "rejects"} shared vector ${path}`, () => {
    const payload = readFileSync(new URL(path, vectorDir), "utf8")
    const letter = {
      version: 1,
      invocation: { id: expectedInvocationId, sessionID: "test-session" },
      action: "shell",
      commands: positionalIndexes.map((index) => ({ index, raw: "printf x", cwd: "/" })),
    }

    const actual = parseV3Envelope(letter, payload)

    assert.equal(actual.ok, valid, actual.reason)
    if (valid) assert.deepEqual(JSON.parse(JSON.stringify(actual.value)), JSON.parse(payload).result)
  })
}
