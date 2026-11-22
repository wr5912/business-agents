import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildState, createWorkbenchHandlers, createWorkbenchStore } from '../lib/index.js'

const fixedRoot = fileURLToPath(new URL('../../../workspace/references/demo-pack', import.meta.url))

async function temporaryProject(t) {
  const path = await mkdtemp(join(tmpdir(), 'ai-proposal-workbench-'))
  t.after(() => rm(path, { recursive: true, force: true }))
  return path
}

test('固定 Demo Pack 解析出完整要求、证据、评审发现和证据缺口', async t => {
  const state = buildState({ projectRoot: await temporaryProject(t), fixedRoot })
  assert.equal(state.stateMode, 'fixture')
  assert.ok(state.requirements.length >= 10)
  assert.deepEqual(state.requirements.slice(0, 10).map(row => row.id), [
    'REQ-001', 'REQ-002', 'REQ-003', 'REQ-004', 'REQ-005', 'REQ-006', 'REQ-007', 'REQ-008', 'REQ-009', 'REQ-010',
  ])
  assert.deepEqual(state.evidence.map(row => row.id), ['E-001', 'E-002', 'E-003', 'E-004'])
  assert.equal(state.evidenceGaps.length, 2)
  assert.equal(state.review.findings.length, 5)
  assert.equal(state.publish.status, 'blocked')
  assert.equal(state.publish.export.status, 'available')
})

test('项目工作副本按 JSONL、CSV 和 Markdown 合并记录并保留来源定位', async t => {
  const projectRoot = await temporaryProject(t)
  await mkdir(join(projectRoot, 'inputs'))
  await writeFile(join(projectRoot, 'inputs', 'requirements.jsonl'), [
    JSON.stringify({ id: 'REQ-101', type: 'mandatory', text: '统一接入', source: 'brief.md#L3', expected_status: 'covered' }),
    JSON.stringify({ id: 'REQ-102', type: 'scored', text: '容量验证', source: 'brief.md#L4', expected_status: 'evidence_required' }),
  ].join('\n'))
  await writeFile(join(projectRoot, 'inputs', 'evidence-links.csv'), [
    'claim_id,claim,allowed_evidence,forbidden_inference,expected_status',
    'CLM-101,统一接入,E-101身份材料,不得扩大协议范围,covered',
    'CLM-102,容量验证,E-102压测报告,不得当作实测,needs_verification',
  ].join('\n'))
  await writeFile(join(projectRoot, 'inputs', 'brief.md'), '# 项目草案\n当前版本 | v1\n')
  const state = buildState({ projectRoot, fixedRoot })
  assert.equal(state.stateMode, 'live')
  assert.equal(state.document.requirementCount, 2)
  assert.equal(state.requirements.find(row => row.id === 'REQ-102').status, 'needs_verification')
  assert.equal(state.evidence.find(row => row.id === 'E-102').claimId, 'CLM-102')
  assert.equal(state.evidenceGaps.length, 1)
  assert.ok(state.evidence.find(row => row.id === 'E-102').source.includes('evidence-links.csv'))
})

test('工作台事件写入 state.json 和 events.jsonl，重载后仍可读取序号与最后事件', async t => {
  const projectRoot = await temporaryProject(t)
  const first = createWorkbenchStore(projectRoot)
  const result = first.persistEvent('evidence.select', { evidenceId: 'E-102' }, '2026-11-14T00:00:00.000Z')
  assert.equal(result.ok, true)
  assert.equal(result.persistence.eventCount, 1)
  const stateFile = JSON.parse(await readFile(first.statePath, 'utf8'))
  const eventLines = (await readFile(first.eventsPath, 'utf8')).trim().split('\n')
  assert.equal(stateFile.lastEvent.name, 'evidence.select')
  assert.equal(JSON.parse(eventLines[0]).sequence, 1)
  const second = createWorkbenchStore(projectRoot)
  assert.equal(second.snapshot().eventCount, 1)
  assert.equal(second.snapshot().lastEvent.payload.evidenceId, 'E-102')
})

test('Host 路由返回真实持久化标记，并对提交/导出保持门禁语义', async t => {
  const projectRoot = await temporaryProject(t)
  await writeFile(join(projectRoot, 'proposal.md'), '# 待发布方案\nNO-GO：证据仍需核对\n')
  const store = createWorkbenchStore(projectRoot)
  const handlers = createWorkbenchHandlers(store)
  const response = () => {
    const headers = {}
    return { headers, setHeader(name, value) { headers[name] = value }, end(value) { this.body = JSON.parse(value) } }
  }
  const request = body => ({ method: 'POST', headers: { 'content-type': 'application/json' }, async *[Symbol.asyncIterator]() { yield Buffer.from(JSON.stringify(body)) } })
  const eventResponse = response()
  await handlers.handleEvent(request({ name: 'review.submit', payload: { view: 'publish' } }), eventResponse)
  assert.equal(eventResponse.body.persisted, true)
  assert.equal(eventResponse.body.outcome.status, 'blocked')
  assert.equal(eventResponse.body.persistence.eventCount, 1)
  const stateResponse = response()
  handlers.handle({ method: 'GET', headers: {} }, stateResponse)
  assert.equal(stateResponse.body.state.persistence.eventCount, 1)
  assert.equal(stateResponse.body.state.lastEvent.name, 'review.submit')
  const downloadResponse = response()
  await handlers.handleEvent(request({ name: 'download.request', payload: { format: 'docx' } }), downloadResponse)
  assert.equal(downloadResponse.body.persisted, true)
  assert.equal(downloadResponse.body.outcome.status, 'draft')
  assert.equal(downloadResponse.body.outcome.publishStatus, 'blocked')
})

test('Markdown、DOCX、PDF 导出返回真实字节、来源摘要和产物哈希', async t => {
  const projectRoot = await temporaryProject(t)
  await writeFile(join(projectRoot, 'proposal.md'), '# 可导出方案\n当前版本 | v1\n')
  const handlers = createWorkbenchHandlers(createWorkbenchStore(projectRoot))
  for (const format of ['markdown', 'docx', 'pdf']) {
    const response = { headers: {}, setHeader(name, value) { this.headers[name] = value }, end(value) { this.body = value } }
    handlers.handleExport({ method: 'GET', url: `/plugins/ai-proposal-workbench/export?format=${format}`, headers: {} }, response)
    assert.equal(response.statusCode, 200)
    assert.ok(Buffer.isBuffer(response.body))
    assert.equal(response.headers['x-artifact-sha256'], createHash('sha256').update(response.body).digest('hex'))
    assert.ok(response.headers['x-source-sha256'])
    assert.equal(response.headers['x-publish-status'], '待验证')
    assert.equal(response.headers['x-release-eligible'], 'true')
    if (format === 'markdown') assert.match(response.body.toString('utf8'), /可导出方案/)
    if (format === 'docx') assert.equal(response.body.subarray(0, 2).toString(), 'PK')
    if (format === 'pdf') assert.equal(response.body.subarray(0, 5).toString(), '%PDF-')
  }
})
