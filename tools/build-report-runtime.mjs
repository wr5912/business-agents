import { readFileSync, writeFileSync } from 'node:fs'
import ts from 'typescript'

for (const name of ['security-report-runtime', 'inspection-preparation-runtime']) {
  const source = new URL(`../agents/security-operations-expert/dsh/managed/${name}.ts`, import.meta.url)
  const output = new URL(`../agents/security-operations-expert/dsh/managed/${name}.mjs`, import.meta.url)
  const result = ts.transpileModule(readFileSync(source, 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, strict: true },
    reportDiagnostics: true,
  })
  const errors = result.diagnostics?.filter(diagnostic => diagnostic.category === ts.DiagnosticCategory.Error) ?? []
  if (errors.length) throw new Error(ts.formatDiagnosticsWithColorAndContext(errors, {
    getCurrentDirectory: () => process.cwd(), getCanonicalFileName: name => name, getNewLine: () => '\n',
  }))
  if (process.argv.includes('--check')) {
    if (readFileSync(output, 'utf8') !== result.outputText) throw new Error(`${name}.mjs 已过期，请运行 pnpm build`)
  } else writeFileSync(output, result.outputText)
}
