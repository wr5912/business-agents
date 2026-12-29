/** 验证收帧完整性和打包客户端的短应答让位。 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { transform } from 'esbuild'
import { mountPlayback } from './voice-playback-fixture.mjs'

const source = readFileSync('src/client.tsx', 'utf8')
const start = source.indexOf('  const rejectSeqUpTo = ')
const listener = source.indexOf('  audioListeners.add((frame) => {', start)
const end = source.indexOf('\n  })', listener) + '\n  })'.length
assert.ok(start > 0 && listener > start && end > listener)
const callback = source.slice(start, end)
const { code } = await transform(`
export function harness() {
 const TAB_ID='tab', activeSessionId='s'
 const ui={readSessionId:null,visibleSessionId:null,manualReadSessionId:'other'}
 const minimumEpoch=new Map()
 let backchannelHoldUntil=0, manualAudioSeen=false, manualPlaybackEnded=false, accept
 const played=[], ended=[], logs=[]
 const engine={push:frame=>played.push(frame),finish:(...args)=>ended.push(args)}
 const stampTelemetry=()=>{}, debugLog=(...args)=>logs.push(args)
 const audioListeners={add:fn=>{accept=fn}}
 ${callback}
 return {accept,played,ended,logs,minimumEpoch}
}`, { loader: 'ts', format: 'esm' })
const { harness } = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'))
const data = (sentenceId, chunkId=0, sid='s') => ({ sessionId:sid,targetTabId:'tab',sentenceId,chunkId,final:false,audio:'AQA=',encoding:'pcm-s16le',sampleRate:24000,epoch:1,text:'尚未确认' })
const final = (sentenceId, chunkId, sid='s') => ({ ...data(sentenceId,chunkId,sid),final:true,audio:'' })
let passed=0
const t=(name,fn)=>{fn();passed++;console.log('  ✓ '+name)}

t('旧 WAV/MP3 仍收齐 final 后才解码，完整性失败留诊断',()=>{
 const h=harness();const raw=Buffer.from([255,251,144,0]).toString('base64')
 h.accept({...data(1),encoding:undefined,audio:raw});assert.equal(h.played.length,0)
 h.accept(final(1,1));assert.equal(h.played.length,1);assert.equal(h.played[0].audio[0],255)
 h.accept(final(2,1));assert.ok(h.logs.some(x=>x[0]==='tts-drop-sentence'))
})
t('较旧 epoch 的在途帧不会被重新播放',()=>{
 const h=harness();h.minimumEpoch.set('s',2)
 h.accept(data(1));h.accept(final(1,1));assert.equal(h.played.length,0)
 h.accept({...data(2),epoch:2});assert.equal(h.played.length,1)
})
t('不同会话的相同句序号分开校验，不混合分块计数',()=>{
 const h=harness();h.accept(data(1));h.accept(data(1,0,'other'))
 h.accept(final(1,1));h.accept(final(1,1,'other'))
 assert.equal(h.played.length,2);assert.equal(h.logs.length,2)
 assert.deepEqual(h.ended,[['s',1],['other',1]])
})
t('缺块或失败流会取消该句，合法后续句继续',()=>{
 const h=harness();h.accept(data(1));h.accept(data(1,2))
 assert.deepEqual(h.ended,[['s',1,true]])
 h.accept(data(2));h.accept({...final(2,1),failed:true})
 assert.deepEqual(h.ended.at(-1),['s',2,true])
 h.accept(data(3));h.accept(final(3,1));assert.deepEqual(h.ended.at(-1),['s',3])
})
t('新代次重建队列后允许从零开始的句序号，旧拒绝线不误丢新句',()=>{
 const h=harness();h.accept(data(4));h.accept(data(4,2))
 const before=h.played.length
 h.accept({...data(0),epoch:2});h.accept({...final(0,1),epoch:2})
 assert.equal(h.played.length,before+1)
 assert.deepEqual(h.ended.at(-1),['s',0])
})
console.log(`收帧完整性、取消代次与会话隔离：${passed} 项通过`)

test('短应答立即停播，收到当前句的句尾后播放下一句首帧', async t => {
  const playback = await mountPlayback(t, () => 10000)
  await playback.send(1, 0)
  assert.equal(playback.started, 1)
  assert.equal(playback.bus.ui.playing, true)
  playback.acknowledge()
  assert.equal(playback.stopped, 1)
  assert.equal(playback.bus.ui.playing, false)
  await playback.send(1, 1, { sessionId: 'other', final: true, audio: '' })
  await playback.send(1, 1, { epoch: 0, final: true, audio: '' })
  await playback.send(1, 1)
  assert.equal(playback.started, 1)
  await playback.send(1, 2, { final: true, audio: '' })
  await playback.send(1, 0)
  assert.equal(playback.started, 1, '句尾之后不重播已让位的句子')
  await playback.send(2, 0)
  assert.equal(playback.started, 2, '当前句结束后下一句首帧应立即播放')
})

test('缺少句尾时，过了让位期限也从下一完整句开始', async t => {
  let now = 10000
  const playback = await mountPlayback(t, () => now)
  await playback.send(1, 0)
  assert.equal(playback.started, 1)
  playback.acknowledge()
  now += 1501
  await playback.send(1, 1)
  await playback.send(1, 0)
  assert.equal(playback.started, 1)
  await playback.send(2, 0)
  assert.equal(playback.started, 2)
  await playback.send(1, 2, { final: true, audio: '' })
  await playback.send(2, 1)
  assert.equal(playback.started, 3, '迟到的旧句尾不打断后续句')
})

test('主动打断解除让位后仍丢弃当前句，接受后续句', async t => {
  const playback = await mountPlayback(t, () => 10000)
  await playback.send(1, 0)
  assert.equal(playback.started, 1)
  playback.acknowledge()
  playback.bus.skipAudio()
  playback.bus.setBackchannelHold(0)
  await playback.send(1, 0)
  assert.equal(playback.started, 1)
  await playback.send(2, 0)
  assert.equal(playback.started, 2)
})
