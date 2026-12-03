import assert from 'node:assert/strict'
import { speakDshTurn } from '../src/talk-reply.ts'

function harness({ queue = [] } = {}) {
  const abort = new AbortController()
  const spoken = []
  const entries = []
  let change = { kind: 'replace', entries }
  let listener
  let cancelled = 0
  let removed
  const eventSource = {
    getSnapshot: () => ({ entries, change }),
    subscribe(fn) { listener = fn; return () => { listener = undefined } },
  }
  const session = {
    beginSubmission: ({ text, mode }) => {
      assert.equal(text, '检查 API / WAF')
      assert.equal(mode, 'queue')
      return { requestId: 'voice-request', abandon() {} }
    },
    async prompt(content, mode, signal, id) {
      assert.deepEqual(content, [{ type: 'text', text: '检查 API / WAF' }])
      assert.equal(signal, abort.signal)
      assert.equal(id, 'voice-request')
      return { ok: true }
    },
    async cancel() { cancelled++ },
    async updateQueue(id, action) { assert.deepEqual(action, { kind: 'remove' }); removed = id },
    projections: { faceOf: () => ({ getSnapshot: () => ({ 'next-turn': queue }) }) },
  }
  const reply = { signal: abort.signal, write: text => spoken.push(text), end: () => spoken.push('end'), abort: () => abort.abort() }
  const done = speakDshTurn({ eventSource, session }, '检查 API / WAF', reply)
  function emit(type, data, kind = 'append') {
    const entry = { event: { type, seq: entries.length, data } }
    entries.push(entry)
    change = kind === 'settle-assistant' ? { kind, entry } : { kind, entries: [entry] }
    listener?.()
  }
  return { emit, done, spoken, abort, abandoned: () => !listener, cancelled: () => cancelled, removed: () => removed }
}

const start = turn => ['turn/start', { turn }]
const user = rpcId => ['user/message', { source: { kind: 'user', rpcId } }]
const token = (turn, step, text) => ['assistant/live-chunk', { turn, step, chunk: { type: 'text-delta', text } }]
const finish = (turn, step, text) => ['assistant/message', { turn, step, message: { content: [{ type: 'text', text }] } }, 'settle-assistant']

const normal = harness()
normal.emit(...start(1))
normal.emit(...user('keyboard-request'))
normal.emit(...token(1, 1, '别的回答'))
normal.emit(...start(2))
normal.emit(...user('voice-request'))
normal.emit(...token(2, 1, '开始检查，'))
assert.deepEqual(normal.spoken, [], 'Partial tokens should not go straight to speech')
normal.emit(...finish(2, 1, '开始检查，WAF。'))
normal.emit(...finish(2, 2, '检查完成。'))
normal.emit('turn/end', { turn: 2, reason: { kind: 'completed' } })
await normal.done
assert.deepEqual(normal.spoken, ['开始检查，WAF。', '检查完成。', 'end'])
assert.ok(normal.abandoned())

const active = harness()
active.emit(...start(4))
active.emit(...user('voice-request'))
active.emit(...token(4, 1, '已开始。检查中'))
active.abort.abort()
active.emit(...token(4, 1, '旧回复'))
await active.done
assert.deepEqual(active.spoken, ['已开始。'])
assert.equal(active.cancelled(), 1)
assert.ok(active.abandoned())

const waiting = harness({ queue: [{ id: 'queue-item', source: { kind: 'user', rpcId: 'voice-request' } }] })
waiting.emit(...start(7))
waiting.emit(...user('keyboard-request'))
waiting.abort.abort()
await waiting.done
assert.equal(waiting.cancelled(), 0)
assert.equal(waiting.removed(), 'queue-item')

const mixed = harness()
mixed.emit(...start(8))
mixed.emit(...user('voice-request'))
mixed.emit(...token(8, 1, '版本 v2.'))
assert.deepEqual(mixed.spoken, [])
mixed.emit(...token(8, 1, '4 使用 name@example.'))
assert.deepEqual(mixed.spoken, [])
mixed.emit(...token(8, 1, 'test。 Next. '))
assert.deepEqual(mixed.spoken, ['版本 v2.4 使用 name@example.test。 Next.'])
mixed.emit(...token(8, 1, '收尾 {END#2026}'))
mixed.emit('turn/end', { turn: 8, reason: { kind: 'completed' } })
await mixed.done
assert.equal(mixed.spoken.slice(0, -1).join(''), '版本 v2.4 使用 name@example.test。 Next. 收尾 {END#2026}')
console.log('Talk reply forwards only its native DSH turn, settles once, and interrupts only its own work')
