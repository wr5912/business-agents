import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const executeFile = promisify(execFile)

export async function pythonExecutable(env = process.env, execute = executeFile) {
  const executable = env.HEP_PYTHON || env.HARNESS_PYTHON || 'python3'
  let version
  try {
    const { stdout } = await execute(executable, ['--version'], { timeout: 5000 })
    version = stdout.trim()
  } catch (error) {
    throw new Error(`无法运行 Python 解释器 ${executable}（${error.code ?? error.message}）；请检查运行环境的 Python 安装或解释器配置`, { cause: error })
  }
  const match = /^Python (\d+)\.(\d+)\./.exec(version)
  if (!match || Number(match[1]) < 3 || Number(match[1]) === 3 && Number(match[2]) < 10) {
    throw new Error(`Python 解释器 ${executable} 版本不满足要求：需要 3.10+，实际 ${version || '未返回版本'}`)
  }
  return executable
}
