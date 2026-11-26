import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import ts from 'typescript'

const reports = ['security-report-runtime', 'inspection-preparation-runtime']
const check = process.argv.includes('--check')
const primary = 'security-operations-expert'
for (const id of [primary, primary + '-mock']) {
  const directory = new URL(`../agents/${id}/dsh/managed/`, import.meta.url)
  const files = reports.map(name => ({
    name, source: new URL(name + '.ts', directory), output: new URL(name + '.mjs', directory),
  }))
  // 仍在 Git 中的旧 Mock 版本只有模拟资产入口。
  const usesReportRuntime = existsSync(new URL('security-operations-guard.mjs', directory))
    || files.some(({ source, output }) => existsSync(source) || existsSync(output))
  if (id !== primary && !usesReportRuntime) continue
  for (const { name, source, output } of files) {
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
}
