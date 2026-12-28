import assert from 'node:assert/strict'
import test from 'node:test'
import { apply } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-guard.mjs'

const moduleUrl = '../dsh-home/profiles/web/harness-bundle/plugins/cross-module-evidence.mjs'
const at = '2026-11-22T08:00:00Z'
const time = Date.parse(at)
const actual = (group, raw) => `mcp__${group}__${raw}`
const scope = { requested: { assetIds: [11, 12] }, frozen_at: at }

function journal() {
  const events = []
  let turn = 0
  const add = (type, data) => events.push({ seq: events.length + 1, time, type, data })
  const tool = (name, callId, args, value, changes = {}) => {
    add('tool/call', { name, callId, turn, step: 1, arguments: JSON.stringify(args) })
    add('tool/result', { turn, step: 1, message: { role: 'tool', toolCallId: callId, source: { kind: 'tool', callId },
      content: [{ type: 'text', text: JSON.stringify(value) }], ...changes } })
  }
  const user = (value, source = 'user') => {
    if (turn) add('turn/end', { turn })
    add('turn/start', { turn: ++turn })
    add('user/message', { id: `request-${turn}`, role: 'user', source: { kind: source }, content: [{ type: 'text', text: value }] })
  }
  const inspection = (rows, { name = actual('inspection-compositions', 'get_composition_details'),
    resultRun = 'run-inspection', total = rows.length, error = false, runScope = scope } = {}) => {
    user('核查这两个设备，做常规巡检')
    tool(actual('inspection-compositions', 'inspection_routine'), 'inspection-start', { scope: runScope.requested },
      { ok: true, result: { run_id: 'run-inspection', composition_id: 'inspection-routine', status: 'queued', scope: runScope } })
    tool(name, 'details', { run_id: 'run-inspection', node_id: 'status', offset: 0, limit: 5 },
      { ok: true, result: { run_id: resultRun, node_id: 'status', offset: 0, limit: 5, total, items: rows } }, { isError: error })
  }
  return { events, add, user, inspection, tool, agent: { id: 'local-fixture', session: { header: { delegationDepth: 0 }, snapshotEvents: () => events } } }
}

const offline = { assetId: 11, ip: '192.0.2.11', hostname: 'switch-11', observed_at: at,
  status: 'abnormal', facts: { online: 'offline', lastProbeAt: '2026-11-22T07:59:00Z' } }
const online = { assetId: 12, ip: '192.0.2.12', hostname: 'switch-12', observed_at: at, status: 'normal', facts: { online: 'online' } }
const secondOffline = { ...online, status: 'abnormal', facts: { online: 'offline' } }

test('asset preview digest distinguishes original input and verification scope', async () => {
  const { assetPreviewDigest } = await import(moduleUrl)
  const base = { preview_user_message_id: 'preview-1', assets: [online], source: 'excel', route: 'import' }
  const bound = { ...base, skipped: [], conflicts: [], unverified: [], workbook_rows: [online],
    import_rows: [online], summary: { workbook_scope: { omitted_rows: 1 } } }
  const digest = preview => assetPreviewDigest('local-fixture', preview)
  assert.equal(digest(base), digest({ ...base, summary: { planned: 1 } }))
  assert.notEqual(digest(base), digest(bound))
  for (const change of [{ unverified: [offline] }, { skipped: [offline] }, { conflicts: [offline] },
    { workbook_rows: [offline] }, { import_rows: [offline] }, { summary: { workbook_scope: { omitted_rows: 2 } } }]) {
    assert.notEqual(digest(bound), digest({ ...bound, ...change }))
  }
  assert.notEqual(digest({ ...base, workbook_rows: [online] }), digest({ ...base, import_rows: [online] }))
})

test('inspection handoff keeps the observed asset, prior scope, time and detail reference', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  f.inspection([offline, online])
  f.user('刚才那台设备为什么离线？')
  const selected = inspectionOfflineHandoff(f.events, actual)
  assert.equal(selected.state, 'confirmed')
  assert.deepEqual(selected.candidate, {
    asset: { assetId: 11, ip: '192.0.2.11', hostname: 'switch-11' },
    observed_at: at, anomaly: 'offline', scope,
    source: { tool: 'mcp__inspection-compositions__get_composition_details', call_id: 'details', run_id: 'run-inspection', node_id: 'status' },
  })
})

test('offline follow-up reads the completed run declared status node with its original frozen scope', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const run_id = 'run-inspection', composition_id = 'inspection-routine', node_id = 'root/status'
  const frozen = { ...scope, count: 2, assetIds: [11, 12] }
  for (const [changes, expected, request] of [
    [{}, 'confirmed'],
    [{ detail_nodes: { status: ['other/status'] } }, 'unknown'],
    [{ input: { scope: { assetIds: [11, 13] } } }, 'unknown'],
    [{ scope: { ...frozen, requested: {}, assetIds: [11, 13] } }, 'unknown'],
    [{ scope: { ...frozen, requested: {}, frozen_at: '2026-11-22T08:00:01Z' } }, 'unknown'],
    [{ scope: { ...frozen, requested: { assetIds: [11, 13] } } }, 'unknown'],
    [{}, 'unknown', '刚才巡检为什么 server-99 离线？请排查原因，只用 SOC 已有证据。'],
  ]) {
    const f = journal()
    f.user('对这批全部设备做一次常规巡检，只检查该批设备。')
    f.tool(actual('inspection-compositions', 'inspection_routine'), 'inspection-start', { scope: scope.requested },
      { ok: true, result: { run_id, composition_id, status: 'queued', scope: frozen, input: { scope: scope.requested } } })
    f.user(request ?? '刚才巡检发现离线的那台设备为什么离线？请排查原因，只用 SOC 已有证据。')
    f.tool(actual('inspection-compositions', 'get_composition_run'), 'inspection-result', { run_id },
      { ok: true, result: { run_id, composition_id, status: 'completed', scope: { ...frozen, requested: {} },
        input: { scope: scope.requested }, detail_nodes: { status: [node_id], root: ['root'] }, ...changes } })
    f.tool(actual('inspection-compositions', 'get_composition_details'), 'status-page', { run_id, node_id, offset: 0, limit: 5 },
      { ok: true, result: { run_id, node_id, offset: 0, total: 2, items: [offline, online] } })
    const result = inspectionOfflineHandoff(f.events, actual)
    assert.equal(result.state, expected, JSON.stringify(changes))
    if (expected === 'confirmed') {
      assert.deepEqual(result.candidate.asset, { assetId: 11, ip: offline.ip, hostname: offline.hostname })
      assert.deepEqual(result.candidate.scope, frozen)
      assert.equal(result.candidate.source.node_id, node_id)
      const callbacks = new Map()
      apply({ tools: { guard() {} }, mcpSessionManager: { resolveTool: actual }, on: (event, cb) => callbacks.set(event, cb) })
      const call = { name: actual('troubleshooting-compositions', 'diagnose_device_offline'),
        agent: f.agent, callId: 'offline-follow-up', arguments: { asset: { assetId: 11, ip: offline.ip } } }
      const outcome = await callbacks.get('tools/execute')(Object.freeze(call), () => ({ isError: false }))
      assert.equal(outcome.isError, false)
      assert.deepEqual(outcome.meta.cross_module_evidence, result.candidate)
    }
  }
})

test('a delivered inspection report supplies its verified status to a named offline follow-up', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  const runId = 'run-inspection'
  const frozen = { assetIds: [11, 12], count: 2, frozen_at: at, requested: {} }
  f.user('帮我巡检')
  f.tool(actual('inspection-compositions', 'inspection_routine'), 'inspection-start', {},
    { ok: true, result: { run_id: runId, composition_id: 'inspection-routine', status: 'queued', scope: frozen } })
  f.tool('export_security_report', 'report-call', { kind: 'inspection', run_id: runId },
    { schema_version: 'security-report/v1', kind: 'inspection', session_id: f.agent.id, source: { kind: 'inspection', run_id: runId } })
  f.events.at(-1).data.meta = {
    schema_version: 'security-report/v1', kind: 'inspection', session_id: f.agent.id,
    source: { kind: 'inspection', run_id: runId },
    inspection_handoff: { run_id: runId, composition_id: 'inspection-routine', status: 'completed', scope: frozen,
      detail_nodes: { status: ['root/status'] }, items: [{ ...offline, hostname: '防火墙虚拟机' }, secondOffline] },
  }
  f.user('刚才发现防火墙虚拟机离线，帮我查一下原因')
  const handoff = inspectionOfflineHandoff(f.events, actual)
  assert.equal(handoff.state, 'confirmed')
  assert.equal(handoff.candidate.asset.assetId, 11)
  assert.equal(handoff.candidate.source.call_id, 'report-call')
  const meta = f.events.find(event => event.data.meta).data.meta
  meta.inspection_handoff.items[1] = { ...secondOffline, ip: offline.ip, hostname: '防火墙虚拟机' }
  const callbacks = new Map()
  apply({ tools: { guard() {} }, mcpSessionManager: { resolveTool: actual }, on: (event, cb) => callbacks.set(event, cb) })
  const execute = callbacks.get('tools/execute')
  const call = { name: actual('troubleshooting-compositions', 'diagnose_device_offline'),
    agent: f.agent, callId: 'offline-follow-up', arguments: { asset: { assetId: 11, ip: offline.ip } } }
  const blocked = await execute(call, () => assert.fail('同名同 IP 时不能替用户选择'))
  assert.equal(blocked.isError, true)
  assert.match(blocked.meta.inspection_offline_choice, /防火墙虚拟机.*资产编号 11/u)
  assert.match(blocked.meta.inspection_offline_choice, /防火墙虚拟机.*资产编号 12/u)
  f.user('排查资产编号 11 为什么离线')
  assert.equal(inspectionOfflineHandoff(f.events, actual).candidate?.asset.assetId, 11)
  f.user('排查资产编号 44 为什么离线')
  assert.equal(inspectionOfflineHandoff(f.events, actual).state, 'unknown')
  meta.inspection_handoff.run_id = 'other-run'
  assert.notEqual(inspectionOfflineHandoff(f.events, actual).state, 'confirmed')
})

test('offline evidence points to the exact inspection getters instead of allowing a same-name fault getter', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal(), registered = new Map(), callbacks = new Map()
  apply({ tools: { register: tool => registered.set(tool.name, tool), guard() {} },
    mcpSessionManager: { resolveTool: actual }, on: (event, callback) => callbacks.set(event, callback) })
  const run_id = 'run-inspection', composition_id = 'inspection-routine', node_id = 'root/status'
  const requested = { ...scope.requested, ips: [offline.ip, online.ip] }
  const frozen = { ...scope, requested, assetIds: [11, 12], count: 2 }
  const runTool = actual('inspection-compositions', 'get_composition_run')
  const detailTool = actual('inspection-compositions', 'get_composition_details')
  const available = { ok: true, result: { run_id, composition_id, status: 'completed', scope: { ...frozen, requested: {} },
    input: { scope: scope.requested }, detail_nodes: { status: [node_id] } } }
  f.user('对这批设备做常规巡检')
  f.tool(actual('inspection-compositions', 'inspection_routine'), 'original', { scope: requested },
    { ok: true, result: { run_id, composition_id, status: 'accepted', scope: frozen } })
  f.user('刚才巡检发现离线的那台设备为什么离线？请排查原因，只用 SOC 已有证据。')
  const evidence = () => registered.get('read_cross_module_evidence').execute({ domain: 'inspection-offline' }, { agent: f.agent })
  assert.deepEqual((await evidence()).next_read, { tool: runTool, arguments: { run_id } })
  const wrongRun = { name: actual('troubleshooting-compositions', 'get_composition_run'),
    agent: f.agent, callId: 'wrong-getter', arguments: { run_id } }
  const denied = await callbacks.get('tools/execute')(wrongRun, () => assert.fail('inspection evidence must use its original group'))
  assert.equal(denied.isError, true)
  assert.ok(denied.content[0].text.includes(runTool))
  f.tool(runTool, 'completed', { run_id }, available)
  assert.deepEqual((await evidence()).next_read, { tool: detailTool, arguments: { run_id, node_id, offset: 0, limit: 5 } })
  const page = (row, offset) => f.tool(detailTool, 'canonical-page-' + offset, { run_id, node_id, offset, limit: 1 },
    { ok: true, result: { run_id, node_id, offset, total: 2, items: [row] } })
  page(offline, 0)
  assert.deepEqual((await evidence()).next_read, { tool: detailTool, arguments: { run_id, node_id, offset: 1, limit: 5 } })
  page(online, 1)
  const { candidate } = inspectionOfflineHandoff(f.events, actual)
  assert.equal(candidate.asset.assetId, 11)
  assert.deepEqual(candidate.scope.requested, requested)
})

test('offline diagnosis uses uniquely verified identity and lets its own composition check present facts', async () => {
  const f = journal()
  f.inspection([offline, online])
  f.user('刚才那台设备为什么离线？')
  const callbacks = new Map()
  apply({ tools: { guard() {} }, mcpSessionManager: { resolveTool: actual }, on: (name, cb) => callbacks.set(name, cb) })
  const execute = callbacks.get('tools/execute')
  const name = actual('troubleshooting-compositions', 'diagnose_device_offline')
  for (const asset of [undefined, { ip: offline.ip }, { assetId: 12, ip: secondOffline.ip }, { assetId: 11, ip: online.ip }]) {
    const wrong = await execute({ name, agent: f.agent, callId: 'wrong', arguments: { asset } },
      () => assert.fail('缺项或与巡检记录不一致时不得派发'))
    assert.equal(wrong.isError, true)
    assert.match(wrong.error.message, /请显式提交/u)
  }
  const args = { asset: { assetId: 11, ip: offline.ip } }
  const call = Object.freeze({ name, agent: f.agent, callId: 'valid', arguments: args })
  const result = await execute(call, () => ({ args }))
  assert.equal(result.args, args)
  assert.equal(result.meta.cross_module_evidence.asset.assetId, 11)
})

test('ambiguous, partial, mismatched or foreign inspection details cannot select an offline target', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  for (const [rows, options, expected] of [
    [[offline, secondOffline], {}, 'ambiguous'],
    [[offline], { total: 2 }, 'unknown'],
    [[offline], { resultRun: 'run-other' }, 'unknown'],
    [[offline], { name: 'mcp__other__get_composition_details' }, 'unknown'],
    [[offline], { error: true }, 'unknown'],
  ]) {
    const f = journal()
    f.inspection(rows, options)
    f.user('刚才哪台设备离线，帮我排查为什么离线')
    assert.equal(inspectionOfflineHandoff(f.events, actual).state, expected)
  }
  const f = journal()
  f.inspection([offline, secondOffline])
  f.user('巡检里的 switch-12 为什么离线？')
  assert.equal(inspectionOfflineHandoff(f.events, actual).candidate.asset.assetId, 12)
})

test('a current access failure request cannot consume a prior offline observation as its endpoint scope', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  f.inspection([offline])
  f.user('排查 192.0.2.21 访问 192.0.2.22 的 TCP/443 为什么不通')
  assert.equal(inspectionOfflineHandoff(f.events, actual).state, 'unrelated')
  f.user('巡检的离线设备先不要排查')
  assert.equal(inspectionOfflineHandoff(f.events, actual).state, 'disallowed')
})

test('a targeted successful SOC zero-row read is a lookup candidate with its original scope', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  const f = journal()
  f.user('查一下 192.0.2.11 的身份')
  f.tool(actual('soc-readonly', 'list_soc_asset'), 'inventory-read', { ip: '192.0.2.11', pageNum: 1, pageSize: 20, regionId: 7 },
    { code: 200, data: { total: 0, rows: [] } })
  f.user('这个 IP 帮我看看能不能纳管')
  assert.deepEqual(inventoryGapHandoff(f.events, actual), {
    state: 'candidate', ip: '192.0.2.11', scope: { regionId: 7 }, observed_at: '2026-11-22T08:00:00.000Z',
    source: { tool: 'mcp__soc-readonly__list_soc_asset', call_id: 'inventory-read' },
  })
})

test('a write request, an inferred missing row or an unauthorized read cannot establish a lookup candidate', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  for (const [args, value, request, expected] of [
    [{ ip: '192.0.2.11', pageNum: 1 }, { code: 401, data: { total: 0, rows: [] } }, '帮我看看能不能纳管', 'unknown'],
    [{ ip: '192.0.2.11', pageNum: 2 }, { code: 200, data: { total: 0, rows: [] } }, '帮我看看能不能纳管', 'unknown'],
    [{ pageNum: 1 }, { code: 200, data: { total: 0, rows: [] } }, '帮我看看能不能纳管', 'unknown'],
    [{ ip: '192.0.2.11', pageNum: 1 }, { code: 200, data: { total: 0, rows: [] } }, '确认纳管', 'unrelated'],
  ]) {
    const f = journal()
    f.user('核对资产台账')
    f.tool(actual('soc-readonly', 'list_soc_asset'), 'inventory-read', args, value)
    f.user(request)
    assert.equal(inventoryGapHandoff(f.events, actual).state, expected)
  }
})

test('onboarding readback can be retrieved for current advisory work with batch and source references', async () => {
  const { assetOnboardingBackground } = await import(moduleUrl)
  const f = journal()
  f.user('确认纳管')
  f.tool('asset_onboarding', 'asset-receipt', { action: 'commit' }, { schema_version: 'asset-onboarding/v1',
    group_id: 'asset-management', session_id: 'local-fixture', kind: 'receipt', preview_digest: 'sha256:batch-fixture',
    handoff_assets: [{ assetId: '11', ip: '192.0.2.11', observed_at: at, registration_effect: 'newly_observed' }] })
  f.user('根据这批纳管资产给出策略及处置建议')
  const result = assetOnboardingBackground(f.events, 'local-fixture')
  assert.equal(result.state, 'confirmed')
  assert.deepEqual(result.candidates, [{ asset: { assetId: '11', ip: '192.0.2.11' }, observed_at: at, registration_effect: 'newly_observed',
    scope: { preview_digest: 'sha256:batch-fixture' }, source: { tool: 'asset_onboarding', call_id: 'asset-receipt' } }])
  f.user('根据这批纳管资产执行处置')
  assert.equal(assetOnboardingBackground(f.events, 'local-fixture').state, 'unrelated')
})

test('an ordinal choice refers only to the ambiguity tool exposed in the previous user turn', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  f.inspection([offline, secondOffline])
  f.user('巡检里面的设备为什么离线？')
  const selection = inspectionOfflineHandoff(f.events, actual)
  assert.equal(selection.state, 'ambiguous')
  f.tool('read_cross_module_evidence', 'selection', { domain: 'inspection-offline' }, selection)
  f.user('第二台')
  assert.equal(inspectionOfflineHandoff(f.events, actual).candidate.asset.assetId, 12)
  const other = journal()
  other.inspection([offline, secondOffline])
  other.user('巡检里面的设备为什么离线？')
  other.user('第二台')
  assert.equal(inspectionOfflineHandoff(other.events, actual).state, 'unrelated')
})

test('a bound offline diagnosis identity gap can hand off an IP for independent read-only onboarding checks', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  const f = journal()
  const group = 'troubleshooting-compositions'
  const run_id = 'run-fault'
  const input = { asset: { ip: '192.0.2.11' } }
  f.user('排查 192.0.2.11 为什么离线')
  f.tool(actual(group, 'diagnose_device_offline'), 'fault-start', input,
    { ok: true, result: { run_id, composition_id: 'troubleshooting-device-offline', scope: { requested: input } } })
  f.tool(actual(group, 'get_composition_details'), 'fault-detail', { run_id, node_id: 'resolve', offset: 0, limit: 1 },
    { ok: true, result: { run_id, node_id: 'resolve', offset: 0, total: 1, items: [{
      run_id, node_id: 'resolve', check: 'resolve', status: 'unknown', ready: false, exact_matches: { asset: 0, observer: 0 },
      candidates: { asset: [], observer: [] }, executed: true, execution_status: 'completed', recorded_at: at,
      request_attempts: [{ id: 'resolve:receipt:0', source_id: 'ai-soc-master', name: 'list_soc_asset', status: 'completed', response_received: true }],
      raw_receipt_refs: [{ run_id, node_id: 'resolve', receipt_id: 'resolve:receipt:0' }],
    }] } })
  f.user('这个 IP 帮我看看能不能纳管')
  assert.deepEqual(inventoryGapHandoff(f.events, actual), { state: 'candidate', ip: '192.0.2.11', observed_at: at,
    scope: { requested: input }, source: { tool: 'mcp__troubleshooting-compositions__get_composition_details',
      call_id: 'fault-detail', run_id, node_id: 'resolve', receipt_id: 'resolve:receipt:0' } })
})

test('the same IP in two scoped inventory receipts requires disambiguation', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  const f = journal()
  f.user('核对两个现场的台账')
  const name = actual('soc-readonly', 'list_soc_asset')
  for (const regionId of [7, 8]) {
    f.tool(name, `inventory-${regionId}`, { ip: '192.0.2.11', pageNum: 1, pageSize: 20, regionId },
      { code: 200, data: { total: 0, rows: [] } })
  }
  f.user('核对 192.0.2.11 是否已纳管')
  assert.equal(inventoryGapHandoff(f.events, actual).state, 'ambiguous')
})

test('the actual handoff tool reads root session evidence and rejects a child invocation', async () => {
  const registered = new Map()
  const f = journal()
  f.inspection([offline])
  f.user('巡检发现离线，帮我查原因')
  apply({ tools: { guard() {}, register(tool) { registered.set(tool.name, tool) } },
    mcpSessionManager: { resolveTool: actual }, on() {} })
  const tool = registered.get('read_cross_module_evidence')
  assert.equal((await tool.execute({ domain: 'inspection-offline' }, { agent: f.agent })).state, 'confirmed')
  f.agent.session.header.delegationDepth = 1
  assert.equal((await tool.execute({ domain: 'inspection-offline' }, { agent: f.agent })).state, 'disallowed')
})

test('a bare prohibition cannot create an offline run from an earlier inspection', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  f.inspection([offline])
  f.user('巡检的离线设备不排查')
  assert.equal(inspectionOfflineHandoff(f.events, actual).state, 'disallowed')
})

test('a current business access request cannot be misrouted into offline diagnosis', async () => {
  const f = journal()
  f.inspection([offline])
  f.user('排查 192.0.2.21 访问 192.0.2.22 的 TCP/443 为什么不通')
  const callbacks = new Map()
  apply({ tools: { guard() {} }, mcpSessionManager: { resolveTool: actual }, on: (name, cb) => callbacks.set(name, cb) })
  const result = await callbacks.get('tools/execute')({
    name: actual('troubleshooting-compositions', 'diagnose_device_offline'),
    agent: f.agent, arguments: { asset: { ip: '192.0.2.11' } },
  }, () => assert.fail('cannot launch offline diagnosis for business access request'))
  assert.equal(result.isError, true)
})

test('short business symptoms cannot reuse the offline device from an earlier inspection', async () => {
  const callbacks = new Map(), registered = new Map()
  apply({ tools: { guard() {}, register(tool) { registered.set(tool.name, tool) } },
    mcpSessionManager: { resolveTool: actual }, on: (name, cb) => callbacks.set(name, cb) })
  for (const query of ['业务不通，帮我查原因', '服务时好时坏，帮我排查', '业务服务间歇不可用', '报账业务不通']) {
    const f = journal()
    f.inspection([offline])
    f.user(query)
    const result = await callbacks.get('tools/execute')({
      name: actual('troubleshooting-compositions', 'diagnose_device_offline'),
      agent: f.agent, arguments: { asset: { ip: '192.0.2.11' } },
    }, () => assert.fail(`started the wrong diagnosis for ${query}`))
    assert.equal(result.isError, true)
    const evidence = await registered.get('read_cross_module_evidence').execute({ domain: 'inspection-offline' }, { agent: f.agent })
    assert.equal(evidence.state, 'unrelated')
  }
})

test('v2 inspection receipts can be bound through the registered trusted wrapper without a direct alias', async () => {
  const registered = new Map()
  const marker = Symbol.for('security-operations.inspection.runtime')
  const f = journal()
  f.inspection([offline])
  f.user('巡检发现离线，帮我查原因')
  apply({ tools: { guard() {}, register(tool) { registered.set(tool.name, tool) },
    get(name) { if (name.startsWith('mcp__inspection-compositions__')) return { [marker]: true } } },
    mcpSessionManager: { currentGroup() { return { targetDigest: 'current-group' } } }, on() {} })
  const tool = registered.get('read_cross_module_evidence')
  assert.equal((await tool.execute({ domain: 'inspection-offline' }, { agent: f.agent })).state, 'confirmed')
})

test('an explicit IP in a reference to the just-reported offline device retains the inspection evidence', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  f.inspection([offline, online])
  f.user('你刚才报的 192.0.2.11 离线，帮我查为什么')
  assert.equal(inspectionOfflineHandoff(f.events, actual).candidate.source.run_id, 'run-inspection')
})

test('a follow-up that names the exact IP can use a newly recorded official inventory check', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  const f = journal()
  f.user('帮我看看事件 INC-20261124-000001 中的 192.0.2.11 能不能纳管')
  f.tool(actual('soc-readonly', 'list_soc_asset'), 'targeted-now', { ip: '192.0.2.11', pageNum: 1, pageSize: 20 },
    { code: 200, data: { total: 0, rows: [] } })
  const result = inventoryGapHandoff(f.events, actual)
  assert.equal(result.state, 'candidate')
  assert.equal(result.ip, '192.0.2.11')
  assert.equal(result.source.call_id, 'targeted-now')
})

test('a current inventory lookup cannot bind an unspecified or mismatching threat target to a zero result', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  for (const request of [
    '帮我看看事件 INC-20261124-000001 里的这个 IP 能不能纳管',
    '帮我看看事件 INC-20261124-000001 中的 192.0.2.12 能不能纳管',
  ]) {
    const f = journal()
    f.user(request)
    f.tool(actual('soc-readonly', 'list_soc_asset'), 'targeted-now', { ip: '192.0.2.11', pageNum: 1, pageSize: 20 },
      { code: 200, data: { total: 0, rows: [] } })
    assert.notEqual(inventoryGapHandoff(f.events, actual).state, 'candidate')
  }
})

test('threat evidence can retrieve only the explicitly named asset from an onboarded batch', async () => {
  const { assetOnboardingBackground } = await import(moduleUrl)
  const f = journal()
  f.user('确认纳管')
  f.tool('asset_onboarding', 'asset-receipt', { action: 'commit' }, { schema_version: 'asset-onboarding/v1',
    group_id: 'asset-management', session_id: 'local-fixture', kind: 'receipt', preview_digest: 'sha256:batch-fixture',
    handoff_assets: [offline, online].map(item => ({ assetId: String(item.assetId), ip: item.ip, observed_at: at })) })
  f.user('研判 INC-20261124-000001，参考刚纳管的 192.0.2.11')
  const result = assetOnboardingBackground(f.events, 'local-fixture')
  assert.equal(result.state, 'confirmed')
  assert.deepEqual(result.candidates.map(item => item.asset), [{ assetId: '11', ip: '192.0.2.11' }])
  f.user('研判 INC-20261124-000001，参考刚纳管的资产背景')
  assert.notEqual(assetOnboardingBackground(f.events, 'local-fixture').state, 'confirmed')
  f.user('研判 INC-20261124-000001 和资产背景')
  assert.notEqual(assetOnboardingBackground(f.events, 'local-fixture').state, 'confirmed')
})

test('an explicit threat event yields an authenticated target, and only a matching inventory receipt yields a gap', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  const f = journal()
  const requested = 'INC-20261124-000001', requestedIp = '192.0.2.11'
  f.user(`帮我核对事件 ${requested} 的目标设备是否已纳管`)
  const readCalls = [], registered = new Map()
  const manager = { resolveTool: actual,
    groupUrl(group) { assert.equal(group, 'threat-compositions'); return 'https://example.invalid/mcp/groups/threat-compositions/v2' },
    groupFetch(group, session) { assert.equal(group, 'threat-compositions'); assert.equal(session, 'local-fixture'); return 'authorized-fetch' },
  }
  f.agent.session.id = f.agent.id
  apply({ tools: { register(tool) { registered.set(tool.name, tool) }, guard() {} }, mcpSessionManager: manager, on() {} }, {}, {
    async createIncidentReader({ groupUrl, fetch }) {
      assert.equal(groupUrl, 'https://example.invalid/mcp/groups/threat-compositions/v2')
      assert.equal(fetch, 'authorized-fetch')
      return { targetDigest: 'a'.repeat(64), async read(id) {
        readCalls.push(id)
        return { code: 200, data: { incidentId: id, targetIp: requestedIp, sourceIp: '198.51.100.8' } }
      }, async close() { readCalls.push('closed') } }
    },
  })
  const tool = registered.get('read_cross_module_evidence')
  const value = await tool.execute({ domain: 'threat-inventory-target' }, { agent: f.agent, signal: new AbortController().signal })
  assert.equal(value.state, 'target')
  assert.equal(value.ip, requestedIp)
  assert.deepEqual(readCalls, [requested, 'closed'])
  assert.equal(value.incident_ref.source_id, 'ai-soc-correlate')
  assert.equal(value.incident_ref.incident_id, requested)
  f.tool(tool.name, 'event-evidence', { domain: 'threat-inventory-target' }, value)
  assert.equal(inventoryGapHandoff(f.events, actual).state, 'unknown')
  f.tool(actual('soc-readonly', 'list_soc_asset'), 'unmatched-inventory', { ip: '198.51.100.8', pageNum: 1, pageSize: 20 },
    { code: 200, data: { total: 0, rows: [] } })
  assert.equal(inventoryGapHandoff(f.events, actual).state, 'unknown')
  f.tool(actual('soc-readonly', 'list_soc_asset'), 'event-inventory', { ip: requestedIp, pageNum: 1, pageSize: 20 },
    { code: 200, data: { total: 0, rows: [] } })
  const result = inventoryGapHandoff(f.events, actual)
  assert.equal(result.state, 'candidate')
  assert.equal(result.source.call_id, 'event-inventory')
  assert.equal(result.source.incident_ref.evidence_call_id, 'event-evidence')
  assert.equal(result.source.incident_ref.incident_id, requested)
})

test('unsupported external event scope and a wrong event response cannot authorize an inventory target', async () => {
  const { readThreatInventoryTarget } = await import(moduleUrl)
  const incidentId = 'INC-20261124-000001'
  const request = `帮我核对事件 ${incidentId} 的目标设备是否已纳管`
  for (const reply of [
    { code: 200, data: { incidentId, targetIp: '192.0.2.11', scope: { kind: 'external', site: 'other-site' } } },
    { code: 200, data: { incidentId: 'INC-20261124-000002', targetIp: '192.0.2.11' } },
    { code: 403, data: { incidentId, targetIp: '192.0.2.11' } },
    { code: 200, data: { incidentId, sourceIp: '192.0.2.11' } },
  ]) {
    const f = journal()
    f.user(request)
    assert.notEqual(await readThreatInventoryTarget(f.events, async () => ({ value: reply, digest: 'a'.repeat(64) })).then(r => r.state), 'target')
  }
  const f = journal()
  f.user('刚才那台能否纳管')
  assert.equal((await readThreatInventoryTarget(f.events, () => assert.fail('must not access SOC without explicit event'))).state, 'unrelated')
})

test('the explicit-event lookup plan progresses only through the official read-only receipts', async () => {
  const { threatInventoryPlan } = await import(moduleUrl)
  const f = journal()
  const eventId = 'INC-20261124-000001', ip = '192.0.2.11'
  const domain = 'threat-inventory-target', name = 'read_cross_module_evidence'
  const tool = actual('soc-readonly', 'list_soc_asset')
  f.user(`帮我核对事件 ${eventId} 的目标设备是否已纳管`)
  assert.deepEqual(threatInventoryPlan(f.events, actual),
    { step: 'resolve_incident', tool: name, args: { domain } })
  f.tool(name, 'event-source', { domain }, { state: 'target', ip, scope: {}, incident_ref: {
    incident_id: eventId, source_id: 'ai-soc-correlate', operation: 'get_correlate_incident_by_incident_id', observed_at: at,
    target_digest: 'a'.repeat(64),
  } })
  const args = { ip, pageNum: 1, pageSize: 200 }
  assert.deepEqual(threatInventoryPlan(f.events, actual), { step: 'read_inventory', tool, args })
  f.tool(tool, 'inventory-source', args, { code: 200, data: { total: 0, rows: [] } })
  assert.deepEqual(threatInventoryPlan(f.events, actual),
    { step: 'handoff', tool: 'asset_onboarding', args: { action: 'inventory_lookup' } })
  f.tool('asset_onboarding', 'asset-lookup', { action: 'inventory_lookup' }, { kind: 'inventory_lookup' })
  assert.deepEqual(threatInventoryPlan(f.events, actual), { step: 'stopped', reason: 'handoff_attempted' })
})

test('the event lookup plan stops on a failed incident read or missing inventory binding', async () => {
  const { threatInventoryPlan } = await import(moduleUrl)
  const f = journal()
  const eventId = 'INC-20261124-000001'
  f.user(`帮我核对事件 ${eventId} 的目标设备是否已纳管`)
  f.tool('read_cross_module_evidence', 'event-source', { domain: 'threat-inventory-target' }, { state: 'unknown' })
  assert.deepEqual(threatInventoryPlan(f.events, actual), { step: 'stopped', reason: 'incident_unverified' })
  f.user(`帮我核对事件 ${eventId} 的目标设备是否已纳管`)
  f.tool('read_cross_module_evidence', 'second-event-source', { domain: 'threat-inventory-target' }, { state: 'target',
    ip: '192.0.2.11', scope: {}, incident_ref: { incident_id: eventId, source_id: 'ai-soc-correlate',
      operation: 'get_correlate_incident_by_incident_id', observed_at: at, target_digest: 'a'.repeat(64) } })
  assert.deepEqual(threatInventoryPlan(f.events, () => undefined), { step: 'stopped', reason: 'inventory_source_unavailable' })
})

test('an explicit unobserved hostname or IPv6 address cannot select a different offline asset', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  f.inspection([{ ...offline, ip: '2001:db8::a' }])
  for (const request of ['巡检里的 switch-other 为什么离线？', '巡检里的 备用交换机 为什么离线？', '巡检里的 2001:db8::b 为什么离线？']) {
    f.user(request)
    assert.equal(inspectionOfflineHandoff(f.events, actual).state, 'unknown', request)
  }
  f.user('巡检里的 2001:0db8:0000::a 为什么离线？')
  assert.equal(inspectionOfflineHandoff(f.events, actual).candidate.asset.assetId, 11)
  const other = journal()
  other.inspection([{ ...offline, hostname: '交换机', ip: 'fe80::a%eth0' }])
  other.user('巡检里的备用交换机为什么离线？')
  assert.equal(inspectionOfflineHandoff(other.events, actual).state, 'unknown')
  other.user('巡检里的 fe80:0::a%eth0 为什么离线？')
  assert.equal(inspectionOfflineHandoff(other.events, actual).candidate.asset.assetId, 11)
})

test('an old inventory gap cannot select an explicitly different host or survive an unrelated antecedent', async () => {
  const { inventoryGapHandoff } = await import(moduleUrl)
  const f = journal()
  f.user('核对台账')
  f.tool(actual('soc-readonly', 'list_soc_asset'), 'old-gap', { ip: '192.0.2.11', pageNum: 1, pageSize: 20 },
    { code: 200, data: { total: 0, rows: [] } })
  f.user('帮我看看 FW-other 能不能纳管')
  assert.equal(inventoryGapHandoff(f.events, actual).state, 'unknown')
  f.user('把过往资产情况以中文告诉我')
  f.user('这个 IP 帮我看看能不能纳管')
  assert.equal(inventoryGapHandoff(f.events, actual).state, 'unknown')
  f.user('帮我核实 192.0.2.11 能不能纳管')
  assert.equal(inventoryGapHandoff(f.events, actual).state, 'candidate')
})

test('an offline row outside the canonical frozen inspection scope cannot be handed off', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  for (const { runScope, row, completedScope } of [
    { runScope: { requested: { assetIds: [11] }, assetIds: [11], frozen_at: at }, row: secondOffline },
    { runScope: { requested: { deptIds: [7] }, frozen_at: at }, row: offline },
    { runScope: { requested: { all: true }, frozen_at: at }, row: offline },
    { runScope: { requested: { deptIds: [7] }, frozen_at: at }, row: secondOffline,
      completedScope: { requested: { deptIds: [7] }, assetIds: [11], frozen_at: at, count: 1 } },
    { runScope: { requested: { assetIds: [11] }, frozen_at: at }, row: secondOffline,
      completedScope: { requested: { assetIds: [12] }, assetIds: [12], frozen_at: at, count: 1 } },
  ]) {
    const f = journal()
    f.inspection([row], { runScope })
    if (completedScope) {
      f.tool(actual('inspection-compositions', 'get_composition_run'), 'completed', { run_id: 'run-inspection' },
        { ok: true, result: { run_id: 'run-inspection', composition_id: 'inspection-routine', status: 'completed', scope: completedScope } })
    }
    f.user('刚才那台设备为什么离线？')
    assert.equal(inspectionOfflineHandoff(f.events, actual).state, 'unknown')
  }
})

test('a completed inspection scope can verify identities when the original start supplied a filter', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal()
  const requested = { deptIds: [7] }, complete = { requested, assetIds: [11], frozen_at: at, count: 1 }
  f.inspection([offline], { runScope: { requested } })
  f.tool(actual('inspection-compositions', 'get_composition_run'), 'completed', { run_id: 'run-inspection' },
    { ok: true, result: { run_id: 'run-inspection', composition_id: 'inspection-routine', status: 'completed', scope: complete } })
  f.user('刚才那台设备为什么离线？')
  assert.deepEqual(inspectionOfflineHandoff(f.events, actual).candidate.scope, complete)
})

test('the preceding inspection run anchors a follow-up whose original detail is read during that turn', async () => {
  const { inspectionOfflineHandoff } = await import(moduleUrl)
  const f = journal(), run_id = 'run-inspection'
  f.user('核查两台设备，做常规巡检')
  f.tool(actual('inspection-compositions', 'inspection_routine'), 'inspection-start', { scope: scope.requested },
    { ok: true, result: { run_id, composition_id: 'inspection-routine', status: 'completed', scope } })
  f.user('刚才那台设备为什么离线？')
  f.tool(actual('inspection-compositions', 'get_composition_details'), 'details', { run_id, node_id: 'status', offset: 0, limit: 5 },
    { ok: true, result: { run_id, node_id: 'status', offset: 0, total: 1, items: [offline] } })
  assert.equal(inspectionOfflineHandoff(f.events, actual).candidate.asset.assetId, 11)
})

test('a newly named offline objective is independent of old inspection history and management connection symptoms', async () => {
  const f = journal()
  f.inspection([offline])
  f.user('汇总资产台账')
  f.user('设备 192.0.2.31 离线，来自观察设备 192.0.2.32 的管理端口连接失败，排查设备离线原因')
  const callbacks = new Map()
  apply({ tools: { guard() {} }, mcpSessionManager: { resolveTool: actual }, on: (name, cb) => callbacks.set(name, cb) })
  const args = { asset: { ip: '192.0.2.31' } }
  const outcome = await callbacks.get('tools/execute')({
    name: actual('troubleshooting-compositions', 'diagnose_device_offline'), callId: 'independent',
    agent: f.agent, arguments: args,
  }, () => ({ isError: false }))
  assert.equal(outcome.isError, false)
  assert.equal('cross_module_evidence' in (outcome.meta ?? {}), false)
})
