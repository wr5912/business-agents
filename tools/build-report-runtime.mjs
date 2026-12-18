import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import ts from 'typescript'

const reports = ['security-report-runtime', 'inspection-preparation-runtime']
const check = process.argv.includes('--check')
for (const id of ['security-operations-expert', 'business-agent-research']) {
  const directory = new URL(`../agents/${id}/dsh-home/profiles/web/harness-bundle/plugins/`, import.meta.url)
  for (const name of reports) {
    buildReport(id, directory, name)
  }
}

function buildReport(id, directory, name) {
  const source = new URL(name + '.ts', directory)
  const output = new URL(name + '.mjs', directory)
  if (!existsSync(source)) throw new Error(`${id} 缺少报告运行源码 ${name}.ts`)
  const result = ts.transpileModule(readFileSync(source, 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, strict: true },
    reportDiagnostics: true,
  })
  const errors = result.diagnostics?.filter(diagnostic => diagnostic.category === ts.DiagnosticCategory.Error) ?? []
  if (errors.length) throw new Error(ts.formatDiagnosticsWithColorAndContext(errors, {
    getCurrentDirectory: () => process.cwd(), getCanonicalFileName: name => name, getNewLine: () => '\n',
  }))
  if (check) {
    if (!existsSync(output) || readFileSync(output, 'utf8') !== result.outputText) {
      throw new Error(`${id} 的 ${name}.mjs 缺失或已过期，请运行 pnpm build`)
    }
  } else writeFileSync(output, result.outputText)
}
