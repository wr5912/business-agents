import assert from 'node:assert/strict'
import test from 'node:test'
import { render, requestBody, receipt } from './source-tcp-runtime.mjs'

const body = {
  actionKey: 'diagnose-source-tcp',
  params: { sourceIp: '172.16.138.223', targetIp: '172.16.138.228', port: 18120 },
  target: { mode: 'device', value: 'device-223' },
}
const state = {
  user: { data: { id: 'message-1' } },
  candidates: [{ mode: 'device', value: 'device-223', ip: '172.16.138.223', label: '探测设备 · device-223' }],
  pairs: [{ targetIp: '172.16.138.228', port: 18120 }],
}

test('source TCP request is bound to a real selected candidate and current user parameters', () => {
  const request = requestBody(body, state)
  assert.match(request.requestId, /^tcp-[a-f0-9]{40}$/)
  assert.equal(request.params.sourceIp, '172.16.138.223')
  assert.throws(() => requestBody({ ...body, target: { mode: 'device', value: 'other' } }, state), /真实候选/)
})

test('only a matching real execution receipt renders a successful result', () => {
  const request = requestBody(body, state)
  const call = { arguments: JSON.stringify({ body: request }) }
  const result = { data: {
    actionKey: 'diagnose-source-tcp', requestId: request.requestId, finished: true, executionId: 'exec-1',
    resultJson: JSON.stringify({ transcript: 'SOC_TCP_RESULT {"scope":"SOURCE_TO_TARGET","status":"EXECUTED","sourceIp":"172.16.138.223","targetIp":"172.16.138.228","port":18120,"reason":"OPEN"}' }),
  } }
  const observed = receipt(call, result)
  assert.equal(observed.observation.reason, 'OPEN')
  const rendered = render([observed], state.candidates)
  assert.match(rendered, /✅ 连接成功（OPEN）/)
  assert.match(rendered, /\*\*探测结果\*\*/)
  assert.match(rendered, /本次结果仅反映该源端在探测时刻到目标端口的 TCP 连通性。/)
  assert.doesNotMatch(rendered, /回执/)
})
