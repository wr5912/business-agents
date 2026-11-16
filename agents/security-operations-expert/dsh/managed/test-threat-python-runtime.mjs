import assert from 'node:assert/strict'
import test from 'node:test'
import { pythonExecutable } from './threat-analysis/python-runtime.mjs'

test('标准 Runtime 使用 PATH 中的 Python，接受 3.10 及更高版本', async () => {
  for (const version of ['3.10.20', '3.11.2', '3.12.10', '3.14.0']) {
    assert.equal(await pythonExecutable({}, async (executable, args) => {
      assert.equal(executable, 'python3')
      assert.deepEqual(args, ['--version'])
      return { stdout: `Python ${version}\n` }
    }), 'python3')
  }
})

test('显式解释器优先，失效配置给出具体原因，不静默换用其他解释器', async () => {
  assert.equal(await pythonExecutable({ HEP_PYTHON: '/custom/python', HARNESS_PYTHON: '/other/python' }, async executable => {
    assert.equal(executable, '/custom/python')
    return { stdout: 'Python 3.11.2\n' }
  }), '/custom/python')
  await assert.rejects(pythonExecutable({ HARNESS_PYTHON: '/missing/python' }, async () => {
    throw Object.assign(new Error('not found'), { code: 'ENOENT' })
  }), /\/missing\/python（ENOENT）/)
})

test('低于最低版本或异常输出说明实际版本', async () => {
  for (const version of ['Python 3.9.18', 'Python 2.7.18', 'unknown']) {
    await assert.rejects(pythonExecutable({}, async () => ({ stdout: version })), error =>
      error.message.includes('需要 3.10+') && error.message.includes(version))
  }
})
