export interface CheckerOptions {
  checker: string
  configs: readonly string[]
  sha256?: string
}

function isAbsolutePath(value: string): boolean {
  return value.startsWith("/") && value.isWellFormed() && !value.includes("\0")
}

export function parseStartup(args: readonly string[]): CheckerOptions | undefined {
  let checker: string | undefined
  let sha256: string | undefined
  const configs: string[] = []

  for (let i = 0; i < args.length; i += 2) {
    const name = args[i]
    const value = args[i + 1]
    if (value === undefined) return
    switch (name) {
      case "--checker":
        if (checker !== undefined || !isAbsolutePath(value)) return
        checker = value
        break
      case "--config":
        if (!isAbsolutePath(value)) return
        configs.push(value)
        break
      case "--sha256":
        if (sha256 !== undefined || value.length !== 64 || !/^[0-9a-f]+$/i.test(value)) return
        sha256 = value.toLowerCase()
        break
      default:
        return
    }
  }
  if (checker === undefined || configs.length === 0) return
  return { checker, configs, ...(sha256 !== undefined && { sha256 }) }
}
