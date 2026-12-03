import assert from 'node:assert/strict'
import { verifyTalkSender } from '../src/talk-sender.ts'

const participants = new Map([
  ['voice-agent', { identity: 'voice-agent', isAgent: true }],
  ['ordinary-member', { identity: 'ordinary-member', isAgent: false, attributes: { 'lk.agent.state': 'listening' } }],
])

for (const topic of ['talk.turn', 'talk.spoken', 'talk.error']) {
  assert.equal(verifyTalkSender(participants, topic, 'voice-agent'), true)
  assert.equal(verifyTalkSender(participants, topic, 'ordinary-member'), false)
  assert.equal(verifyTalkSender(participants, topic, 'missing'), false)
}
assert.equal(verifyTalkSender(participants, 'lk.transcription', 'ordinary-member'), true)
participants.set('new-agent', { identity: 'new-agent', isAgent: true })
assert.equal(verifyTalkSender(participants, 'talk.turn', 'voice-agent'), false)
participants.delete('voice-agent')
assert.equal(verifyTalkSender(participants, 'talk.turn', 'new-agent'), true)
console.log('Talk authority requires the LiveKit Agent identity for the current room')
