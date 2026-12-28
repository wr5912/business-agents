import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { DEFAULT_SCHEMA, Type, load } from 'js-yaml'
import ts from 'typescript'

const reportPlugins = new Set(['security-report-runtime', 'inspection-preparation-runtime'])
const dshMount = '/var/lib/dsh/'
const cordisSchema = DEFAULT_SCHEMA.extend(new Type('tag:yaml.org,2002:js', { kind: 'scalar', construct: source => ({ source }) }))
const { values: options } = parseArgs({ options: { check: { type: 'boolean' }, list: { type: 'boolean' } } })
const root = fileURLToPath(new URL('../', import.meta.url))

function localPath(candidate, parent, ref) {
  if (typeof ref !== 'string') return undefined
  const reference = ref.startsWith('file:') ? fileURLToPath(ref) : ref
  const fromHome = reference.startsWith(dshMount)
  if (!fromHome && !reference.startsWith('./')) return undefined
  const path = fromHome ? join(candidate, 'dsh-home', reference.slice(dshMount.length)) : resolve(parent, reference)
  const rel = relative(candidate, path)
  if (!rel || rel === '..' || rel.startsWith('../') || isAbsolute(rel)) throw Error('装配文件路径越过业务候选')
  let next = candidate
  for (const name of rel.split('/')) {
    next = join(next, name)
    if (lstatSync(next, { throwIfNoEntry: false })?.isSymbolicLink()) throw Error('业务装配不接受文件或目录链接')
  }
  return path
}

function* enabledEntries(document) {
  const pending = [document], seen = new Set()
  while (pending.length) {
    const entry = pending.pop()
    if (!entry || typeof entry !== 'object' || entry.disabled === true || seen.has(entry)) continue
    seen.add(entry)
    if (Array.isArray(entry)) pending.push(...entry)
    else {
      yield entry
      pending.push(...Object.values(entry))
    }
  }
}

function includeFile(candidate, dir, entry) {
  return entry.name === 'cordis:include' ? localPath(candidate, dir, entry.config?.path) : undefined
}

function collectReport(reports, candidate, dir, entry) {
  if (!reportPlugins.has(entry.id)) return
  const output = localPath(candidate, dir, entry.name)
  if (!output?.endsWith('.mjs')) throw Error(`报告插件 ${entry.id} 缺少候选内的 ESM 入口`)
  const previous = reports.get(entry.id)
  if (previous && previous !== output) throw Error(`报告插件 ${entry.id} 的启用入口不唯一`)
  reports.set(entry.id, output)
}

function reportEntries(candidate, declaration) {
  const { loadable_assets: assets } = declaration
  if (declaration.schema_version !== '3.0' || assets?.home !== 'dsh-home') return []
  if (!['web', 'sdk'].includes(assets.profile)) throw Error('业务报告构建需要原生 Web 或 SDK Profile')
  const profile = join(candidate, assets.home, 'profiles', assets.profile)
  const pending = [join(profile, 'cordis.patch.yml'), join(profile, 'harness-bundle/cordis.patch.yml')]
  const loaded = new Set(), reports = new Map()
  while (pending.length) {
    const file = pending.pop()
    if (loaded.has(file)) continue
    loaded.add(file)
    const dir = resolve(file, '..')
    const patch = load(readFileSync(file, 'utf8'), { schema: cordisSchema })
    for (const entry of enabledEntries(patch)) {
      const include = includeFile(candidate, dir, entry)
      if (include) pending.push(include)
      collectReport(reports, candidate, dir, entry)
    }
  }
  return [...reports.values()]
}

function readHarness(candidate) {
  const filename = join(candidate, 'harness.yaml')
  if (!lstatSync(filename, { throwIfNoEntry: false })?.isFile()) throw Error('业务候选缺少实体 harness.yaml')
  return load(readFileSync(filename, 'utf8'))
}

function candidateVariants(directory) {
  if (!existsSync(directory)) return []
  if (!lstatSync(directory).isDirectory()) throw Error('variants 须为普通目录')
  return readdirSync(directory, { withFileTypes: true }).map(entry => {
    if (!entry.isDirectory() || !/^VAR-[A-Za-z0-9_-]+$/.test(entry.name)) throw Error('业务变体目录无效')
    return join(directory, entry.name)
  })
}

function activeCandidates() {
  const manifest = load(readFileSync(join(root, 'manifest.yaml'), 'utf8'))
  return manifest.agents.filter(asset => asset.status === 'active').flatMap(({ agent_id: id, path }) => {
    if (!/^[a-z][a-z0-9-]*$/.test(id) || path !== `agents/${id}`) throw Error('业务清单的 Agent 路径与身份不符')
    const current = join(root, path)
    if (realpathSync(current) !== resolve(current)) throw Error('业务候选不得使用目录链接')
    return [current, ...candidateVariants(join(current, 'variants'))]
  })
}

function buildReport(candidate, output) {
  const location = relative(root, candidate)
  const name = relative(candidate, output)
  const source = output.replace(/\.mjs$/, '.ts')
  if (!lstatSync(source, { throwIfNoEntry: false })?.isFile()) throw Error(`${location} 缺少报告运行源码 ${relative(candidate, source)}`)
  const result = ts.transpileModule(readFileSync(source, 'utf8'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, strict: true },
    reportDiagnostics: true,
  })
  const errors = result.diagnostics?.filter(diagnostic => diagnostic.category === ts.DiagnosticCategory.Error) ?? []
  if (errors.length) throw Error(ts.formatDiagnosticsWithColorAndContext(errors, {
    getCurrentDirectory: () => process.cwd(), getCanonicalFileName: name => name, getNewLine: () => '\n',
  }))
  if (options.check) {
    if (!existsSync(output) || readFileSync(output, 'utf8') !== result.outputText) throw Error(`${location} 的 ${name} 缺失或已过期，请运行 pnpm build`)
  } else writeFileSync(output, result.outputText)
}

const targets = activeCandidates().flatMap(candidate => reportEntries(candidate, readHarness(candidate)).map(output => ({ candidate, output })))
if (options.list) console.log(JSON.stringify(targets.map(({ output }) => relative(root, output))))
else for (const { candidate, output } of targets) buildReport(candidate, output)
