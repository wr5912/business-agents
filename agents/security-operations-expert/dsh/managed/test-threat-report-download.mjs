import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { apply, inject, REPORT_ROUTE } from './threat-report-download.mjs'
import { deliveryMarkdown } from './threat-analysis.mjs'
import { createServer } from 'node:http'
import { runInNewContext } from 'node:vm'

test('单次与定时批量只发布已核验运行的按钮，并保留报告原字节', async t => {
  const home = await mkdtemp(join(tmpdir(), 'threat-report-download-'))
  const previous = { DSH_HOME: process.env.DSH_HOME }
  t.after(async () => {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
    await rm(home, { recursive: true, force: true })
  })
  process.env.DSH_HOME = home

  const runId = 'run-dd00cf59-c4a5-48fc-8b22-1e4d4522ebc7'
  const incidentId = 'INC-20261020-000179'
  const bytes = Buffer.from('<!doctype html><title>报告</title>')
  const record = {
    run_id: runId, incident_id: incidentId, status: 'completed',
    delivery: {
      markdown: '**报告下载：** 尚未提供\n',
      storage: { report: {
        status: 'saved', storage: 'local', id: runId, relative_path: 'report.html',
        file_name: `${incidentId}-${runId}.html`, content_type: 'text/html',
        size_bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'),
      } },
    },
  }
  const directory = join(home, 'threat-analysis', runId)
  await mkdir(directory, { recursive: true })
  await writeFile(join(directory, 'report.html'), bytes)
  await writeFile(join(directory, 'result.json'), JSON.stringify(record))

  const output = { render: () => [{ type: 'text', text: '研判完成' }] }
  const tools = new Map([
    ['analyze_threat_incident', { name: 'analyze_threat_incident', output, execute: async () => structuredClone(record) }],
    ['analyze_pending_threat_incidents', { name: 'analyze_pending_threat_incidents', output, execute: async () => ({ results: [
      { run_id: runId, incident_id: incidentId, status: 'completed' },
    ] }) }],
  ])
  const listeners = new Map()
  let handler
  const ctx = {
    webServer: { register: route => { assert.equal(route.path, REPORT_ROUTE); handler = route.handler; return () => {} } },
    connection: { requestRejection: req => req.headers['x-test-denied'] ? 403 : undefined },
    tools: { get: name => tools.get(name) },
    effect: callback => callback(),
    on: (name, callback) => listeners.set(name, callback),
  }
  const agent = { ctx: { tools: { register: wrapper => {
    tools.set(wrapper.name, wrapper)
    return () => {}
  } } } }
  assert.ok(!inject.includes('webStartup'))
  apply(ctx)
  listeners.get('agent/created')({ agent })

  const action = ['```soc-threat-report', `${incidentId} ${runId}`, '```'].join('\n')
  const single = await tools.get('analyze_threat_incident').execute({})
  assert.equal(single.delivery.storage.report.download_ready, true)
  assert.ok(single.delivery.markdown.includes(action))
  const pending = tools.get('analyze_pending_threat_incidents')
  const batch = await pending.execute({})
  assert.equal(batch.results[0].download_ready, true)
  const meta = pending.output.presentationMeta({}, batch)
  assert.ok(deliveryMarkdown([{ type: 'tool/result', data: { turn: 1, meta } }], 1).includes(action))
  const saved = JSON.parse(await readFile(join(directory, 'result.json'), 'utf8'))
  assert.equal(saved.delivery.storage.report.download_ready, true)
  assert.ok((await readFile(join(directory, 'summary.md'), 'utf8')).includes(action))
  assert.doesNotMatch(JSON.stringify(saved.delivery), /download_url|https?:/)
  assert.deepEqual(await readFile(join(directory, 'report.html')), bytes)

  let client
  const source = await readFile(new URL('./security-report-download/client.js', import.meta.url), 'utf8')
  runInNewContext(source, { window: { __ModuleLoader__: { load: entry => { client = entry.factory(name => name === 'react' ? { createElement() {} } : {}) } } }, URL, fetch })
  assert.deepEqual(Array.from(client.threatReportIds(`${incidentId} ${runId}`)), [incidentId, runId])
  assert.equal(client.threatReportIds(`${incidentId} https://example.test/`), undefined)
  const prefix = '/agents/soc/instances/test/'
  const server = createServer((req, res) => {
    if (req.url.startsWith(prefix)) req.url = `/${req.url.slice(prefix.length)}`
    void handler(req, res)
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const origin = `http://127.0.0.1:${server.address().port}`
  for (const basePath of ['/', prefix]) {
    const file = await client.fetchThreatReport(incidentId, runId, origin + basePath, origin, undefined, (url, options) => {
      assert.equal(url.pathname, `${basePath}api/threat-analysis/reports/${runId}/download`)
      assert.equal(options.credentials, 'same-origin')
      return fetch(url, options)
    })
    assert.equal(file.filename, record.delivery.storage.report.file_name)
    assert.deepEqual(Buffer.from(await file.blob.arrayBuffer()), bytes)
  }
  await assert.rejects(client.fetchThreatReport(incidentId, runId, origin + prefix, 'https://other.test'), /threatUnsupported/)
  await assert.rejects(client.fetchThreatReport(incidentId, runId, origin + prefix, origin, undefined,
    (url, options) => fetch(url, { ...options, headers: { 'x-test-denied': 'true' } })), /threatUnavailable/)
  await assert.rejects(client.fetchThreatReport(incidentId, runId, origin + prefix, origin, undefined,
    () => new Response('<html>not a report</html>', { headers: { 'content-type': 'text/html' } })), /threatRetry/)
  await writeFile(join(directory, 'report.html'), 'changed')
  await assert.rejects(client.fetchThreatReport(incidentId, runId, origin + prefix, origin), /threatUnavailable/)
})
