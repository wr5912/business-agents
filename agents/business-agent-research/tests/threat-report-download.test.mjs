import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createReportHandler, REPORT_ROUTE } from '../dsh-home/profiles/web/harness-bundle/plugins/threat-report-download.mjs'
import { createServer } from 'node:http'
import { runInNewContext } from 'node:vm'

test('原历史按钮只读下载原字节，不改历史摘要和回执', async t => {
  const home = await mkdtemp(join(tmpdir(), 'threat-report-download-'))
  t.after(async () => {
    assert.equal(join(tmpdir(), 'threat-report-download-'), home.slice(0, -6))
    await rm(home, { recursive: true, force: true })
  })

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
  const archived = JSON.stringify(record, null, 2) + '\n'
  const summary = ['```soc-threat-report', `${incidentId} ${runId}`, '```', ''].join('\n')
  await writeFile(join(directory, 'result.json'), archived)
  await writeFile(join(directory, 'summary.md'), summary)
  const handler = createReportHandler(home, req => req.headers['x-test-denied'] ? 403 : undefined)

  let client
  const source = await readFile(new URL('../dsh-home/profiles/web/harness-bundle/plugins/security-report-download/client.js', import.meta.url), 'utf8')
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
  assert.deepEqual(await readFile(join(directory, 'report.html')), bytes)
  assert.equal(await readFile(join(directory, 'summary.md'), 'utf8'), summary)
  assert.equal(await readFile(join(directory, 'result.json'), 'utf8'), archived)
  assert.equal((await fetch(`${origin}${REPORT_ROUTE}/${runId}/download`, { method: 'HEAD' })).headers.get('content-length'), String(bytes.length))
  assert.equal((await fetch(`${origin}${REPORT_ROUTE}/${runId}/download`, { method: 'POST' })).status, 405)
  await writeFile(join(directory, 'report.html'), 'changed')
  await assert.rejects(client.fetchThreatReport(incidentId, runId, origin + prefix, origin), /threatUnavailable/)
})
