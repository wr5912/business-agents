import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const source = readFileSync(join(root, 'shared/task-runtime.mjs'), 'utf8')
const output = '// 此文件由 tools/build-task-runtime.mjs 从 shared/task-runtime.mjs 生成。\n' + source
for (const id of ['daily-inspection-assistant', 'inspection-delivery-demo', 'multi-step-research-analyst', 'autonomous-training-researcher']) {
  const target = join(root, 'agents', id, 'dsh/managed/task-runtime.mjs')
  if (process.argv.includes('--check')) {
    if (readFileSync(target, 'utf8') !== output) throw new Error(`${id} 的任务运行产物已过期，请运行 pnpm build`)
  } else writeFileSync(target, output)
}
