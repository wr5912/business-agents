import assert from 'node:assert/strict'
import test from 'node:test'
import { chooseDiagnosticCheck } from '../dsh-home/profiles/web/harness-bundle/plugins/diagnostic-proposal/selection.mjs'

const args = { assetId: 20 }
const schema = { type: 'object' }
const mappings = { status: ['master', 'read_status', args] }
const config = { connections: { master: 'fixture' } }

function fixture() {
  const context = { shared: { diagnostic_loop: { round: 2, proposal_budget_ms: 40 }, causes: ['fixed'], facts: { item: 'fact' } }, progress() {} }
  const operations = {
    async readonlyCapability(connection, operation, received) {
      assert.deepEqual([connection, operation, received], ['fixture', 'read_status', args])
      return { inputSchema: schema }
    },
    async propose(input, budget) {
      assert.deepEqual(input, { choices: [{ check: 'status', operation: 'read_status', inputSchema: schema, args }], candidates: ['fixed'], facts: ['fact'] })
      assert.equal(budget, 40)
      return { model: 'fixture', proposal: { check: 'status', reason: '核对状态', args } }
    },
    matches(choice, proposed) { return choice.args === proposed },
  }
  return { context, operations }
}

test('诊断只提交剧本中的受准入候选，保留证据和尝试回执', async () => {
  const { context, operations } = fixture()
  const choice = await chooseDiagnosticCheck(mappings, { available_checks: ['outside', 'status'] }, config, context, operations)
  assert.deepEqual(choice, { check: 'status', reason: '核对状态' })
  assert.deepEqual(context.shared.diagnostic_loop.proposals[0], {
    round: 2, status: 'returned', choices: ['status'], model: 'fixture', proposal: { check: 'status', reason: '核对状态', args },
  })
})

test('无合规能力不提出检查，独立预算失败收口并保留失败尝试', async () => {
  const { context, operations } = fixture()
  const noChoice = await chooseDiagnosticCheck(mappings, { available_checks: ['outside'] }, config, context, operations)
  assert.equal(noChoice.check, null)
  assert.equal(context.shared.diagnostic_loop.proposals, undefined)
  operations.propose = async () => { throw new Error('固定预算失败') }
  const stopped = await chooseDiagnosticCheck(mappings, { available_checks: ['status'] }, config, context, operations)
  assert.equal(stopped.check, null)
  assert.match(stopped.reason, /独立预算 40ms/)
  assert.deepEqual(context.shared.diagnostic_loop.proposals[0], {
    round: 2, status: 'timeout', choices: ['status'], error: '固定预算失败',
  })
})
