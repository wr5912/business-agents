import assert from 'node:assert/strict'
import test from 'node:test'
import { createIncidentStateCache, normalizeIncidentState } from '../dsh-home/profiles/web/harness-bundle/plugins/security-operations-ui/incident-state.mjs'
const id = 'INC-20261114-000029'
const row = fields => ({ code: 200, data: { incidentId: id, judgeStatus: null, ...fields } })

test('只允许明确未研判且没有历史记录的事件填写输入框', () => {
  assert.equal(normalizeIncidentState(row({}), id).canDraft, true)
  for (const judgeStatus of ['IN_PROGRESS', 'DONE', 'FAILED', 'STALE', '', 'OTHER'])
    assert.equal(normalizeIncidentState(row({ judgeStatus }), id).canDraft, false)
  assert.equal(normalizeIncidentState({ incidentId: id, status: 'NEW' }, id).canDraft, false)
  for (const history of [{ latestJudgementId: 'JDG-1' }, { judgeTime: '2026-11-14' }, { judgeLeaseUntil: '2026-11-14' }, { judgeBasedEvidenceVersion: 0 }])
    assert.equal(normalizeIncidentState(row(history), id).canDraft, false)
  assert.throws(() => normalizeIncidentState(row({ incidentId: 'other' }), id), /mismatch/)
  assert.throws(() => normalizeIncidentState({ code: 403 }, id), /rejected/)
})

test('并发查询合并，缓存按身份隔离，刷新失败保留最后状态但禁止填写', async () => {
  let now = 1000, calls = 0, release
  const cache = createIncidentStateCache({ now: () => now })
  const gate = new Promise(resolve => { release = resolve })
  const read = async () => { calls++; await gate; return row({ judgeStatus: 'DONE', judgeStateVersion: 2 }) }
  const a = cache.get('alice/group-a', id, true, read)
  const b = cache.get('alice/group-a', id, true, read)
  release()
  assert.deepEqual(await a, await b)
  assert.equal(calls, 1)
  await cache.get('alice/group-a', id, false, read)
  assert.equal(calls, 1)
  await cache.get('bob/group-a', id, false, read)
  assert.equal(calls, 2)
  now += 6000
  const failed = await cache.get('alice/group-a', id, false, async () => { throw new Error('timeout') })
  assert.equal(failed.state, 'completed')
  assert.equal(failed.fresh, false)
  assert.equal(failed.canDraft, false)
  const older = await cache.get('alice/group-a', id, true, async () => row({ judgeStateVersion: 1 }))
  assert.equal(older.state, 'completed')
  assert.equal(older.error, 'older_state')
})

test('通知使在途查询失效，旧查询不能生成草稿', async () => {
  const cache = createIncidentStateCache()
  let release
  const gate = new Promise(resolve => { release = resolve })
  const pending = cache.get('alice', id, true, async () => { await gate; return row({}) })
  cache.invalidate([id]); release()
  const result = await pending
  assert.equal(result.fresh, false)
  assert.equal(result.canDraft, false)
  assert.equal(result.error, 'state_changed')
})

test('限制并发，查询完成后释放等待队列', async () => {
  const cache = createIncidentStateCache({ limit: 2 })
  let active = 0, maximum = 0
  await Promise.all(Array.from({ length: 7 }, (_, n) => cache.get('alice', `INC-${n}`, true, async incidentId => {
    maximum = Math.max(maximum, ++active)
    await new Promise(resolve => setImmediate(resolve))
    active--
    return { incidentId, judgeStatus: null }
  })))
  assert.equal(maximum, 2)
  assert.equal(active, 0)
})
