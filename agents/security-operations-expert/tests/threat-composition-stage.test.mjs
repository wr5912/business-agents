import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve, sep } from 'node:path'
import test from 'node:test'

const pkg = new URL('../dsh/managed/threat-analysis/', import.meta.url)
const { exports } = JSON.parse(await readFile(new URL('package.json', pkg), 'utf8'))
const { initialThreatRun, threatPython, threatStageAdmission, threatStageFailureStatus, threatStageTimeout } = await import(new URL(exports['./composition-stage-v1'], pkg).href)
const fixtureRun = {
  schema_version: '1.0', run_id: 'run-11111111-1111-4111-8111-111111111111',
  incident_id: 'INC-20261015-000001', status: 'claim_failed', model: null, llm_invoked: false,
}

test('研判阶段公开导出约定 stdin、stdout 和落盘结果', async t => {
  const temp = await mkdtemp(join(tmpdir(), 'threat-stage-contract-'))
  t.after(() => rm(temp, { recursive: true, force: true }))
  const fixed = JSON.parse(await readFile(new URL(exports['./composition-source-v1'], pkg), 'utf8'))
  for (const [name, file] of Object.entries(fixed.files)) {
    const path = resolve(temp, 'implementation', name)
    assert.ok(path.startsWith(join(temp, 'implementation') + sep))
    await mkdir(dirname(path), { recursive: true })
    await writeFile(path, Buffer.from(file.content, 'base64'))
  }
  const source = join(temp, 'implementation', fixed.entrypoints.root)
  const python = process.env.HEP_PYTHON || process.env.HARNESS_PYTHON || 'python3'
  async function execute(stage) {
    const output = await mkdtemp(join(temp, stage + '-'))
    const reply = execFileSync(python, ['-c', threatPython], {
      encoding: 'utf8', timeout: 5_000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', THREAT_MODEL_BRIDGE_KEY: 'fixture-key' },
      input: JSON.stringify({
        stage, source, output, run: fixtureRun, analysis_deadline: 0,
        config: { connections: { runtime: { bridgeUrl: 'http://127.0.0.1:1/runtime', bridgeKey: 'fixture-key' } },
          analysisModel: { model: 'fixture-model', baseURL: 'http://127.0.0.1:1/model' } },
      }),
    })
    const result = JSON.parse(reply)
    assert.deepEqual(JSON.parse(await readFile(join(output, 'result.json'), 'utf8')), result.result)
    return result
  }
  assert.deepEqual(await execute('report'), { phase_status: 'skipped', result: fixtureRun })
  assert.deepEqual(await execute('collect'), { phase_status: 'failed', result: { ...fixtureRun, error_type: 'TimeoutError' } })
})

test('阶段准入沿用取证、推理和回写的先后约束', () => {
  const initial = { phases: {}, result: { status: 'created' } }
  const collected = { phases: { collect: 'completed' }, result: { status: 'evidence_ready', route: 'quick' } }
  assert.equal(threatStageAdmission('collect', initial), 'run')
  assert.throws(() => threatStageAdmission('infer', initial), { message: 'threat_collect_required' })
  assert.throws(() => threatStageAdmission('writeback', collected), { message: 'threat_inference_required' })
  assert.throws(() => threatStageAdmission('report', collected), { message: 'threat_writeback_required' })
  assert.equal(threatStageAdmission('infer', collected), 'skipped')
  assert.equal(threatStageAdmission('infer', { ...collected, inference_attempted: true }), 'unknown')
  assert.equal(threatStageAdmission('infer', { ...collected, result: { ...collected.result, route: 'five_source' } }), 'run')
})

test('初始回执、剩余分析预算与进程失败保留既有研判口径', () => {
  assert.deepEqual(initialThreatRun(fixtureRun.run_id, fixtureRun.incident_id, 100.125),
    { analysis_deadline: 1900.125, result: fixtureRun })
  assert.equal(threatStageTimeout('collect', 10.125, 10), 120_125)
  assert.equal(threatStageTimeout('infer', 10, 130), 1000)
  assert.equal(threatStageTimeout('writeback', 10, 130), 150_000)
  assert.equal(threatStageTimeout('report', 10, 130), 150_000)
  assert.equal(threatStageFailureStatus('collect', 'fixture-id'), 'evidence_failed')
  assert.equal(threatStageFailureStatus('collect', undefined), undefined)
  assert.equal(threatStageFailureStatus('infer', undefined), 'model_failed')
  assert.equal(threatStageFailureStatus('writeback', 'fixture-id'), undefined)
  assert.equal(threatStageFailureStatus('report', 'fixture-id'), undefined)
})
