import test from 'node:test'
import assert from 'node:assert/strict'

async function fixture() {
  const {apply}=await import('../dsh-home/profiles/web/harness-bundle/plugins/model-output-budget.mjs')
  const hooks=new Map(),logs=[]
  apply({on:(name,fn)=>hooks.set(name,fn),logger:{info:text=>logs.push(JSON.parse(text))}})
  const signal=new AbortController().signal
  const agent={id:'session-budget',session:{snapshotEvents:()=>[
    {type:'request/context',data:{contextWindow:262144}},
    {type:'tool/call',data:{name:'asset_onboarding',arguments:'{"action":"preview","private":"never-log"}'}},
  ]}}
  await hooks.get('agent/request')({agent,turn:3,step:7,signal},async()=>({provider:'local',model:'Qwen3.8-27B'}))
  const options={sessionId:agent.id,signal,provider:'local',model:'Qwen3.8-27B',maxTokens:32768,messages:[{role:'user',content:'private-user-text'}]}
  return{hooks,logs,options,agent}
}

test('budget record preserves streamed chunks and reports the resolved request budget without content',async()=>{
  const f=await fixture()
  const chunks=[{type:'reasoning-delta',index:0,text:'私密'},{type:'text-delta',index:1,text:'private-answer'},
    {type:'tool-call-delta',index:2,argumentsDelta:'private-args'},
    {type:'usage',usage:{inputTokens:100,outputTokens:20,reasoningTokens:5}},{type:'finish',reason:{kind:'stop'}}]
  const seen=[];for await(const x of f.hooks.get('llm/stream')(f.options,async function*(){yield*chunks}))seen.push(x)
  assert.deepEqual(seen,chunks)
  assert.equal(f.logs.length,1)
  const { first_delta_ms, duration_ms, ...record } = f.logs[0]
  assert.ok(Number.isFinite(first_delta_ms) && first_delta_ms >= 0 && first_delta_ms <= duration_ms)
  assert.deepEqual(record,{schema:'model-output-budget/v1',session_id:'session-budget',turn:3,step:7,module:'asset-onboarding',operation:'preview',provider:'local',model:'Qwen3.8-27B',requested_max_tokens:32768,context_window:262144,usage:{inputTokens:100,outputTokens:20,reasoningTokens:5},finish_reason:'stop',delta_counts:{reasoning:1,text:1,tool_call:1},text_bytes:14,reasoning_bytes:6})
  assert.doesNotMatch(JSON.stringify(f.logs),/private|messages|arguments|apiKey/)
})

test('length, cancellation and missing usage are recorded without creating continuation or retries',async()=>{
  for(const kind of ['max-tokens','aborted','error']){
    const f=await fixture();let calls=0
    const chunks=[{type:'finish',reason:{kind}}],seen=[]
    for await(const x of f.hooks.get('llm/stream')(f.options,async function*(){calls++;yield*chunks}))seen.push(x)
    assert.equal(calls,1);assert.deepEqual(seen,chunks);assert.equal(f.logs[0].finish_reason,kind);assert.equal(f.logs[0].usage,null)
  }
})

test('a logging failure cannot fail or alter a model stream',async()=>{
  const {apply}=await import('../dsh-home/profiles/web/harness-bundle/plugins/model-output-budget.mjs');const hooks=new Map()
  apply({on:(n,f)=>hooks.set(n,f),logger:{info:()=>{throw Error('logger unavailable')}}})
  const signal=new AbortController().signal,agent={id:'s',session:{snapshotEvents:()=>[]}}
  await hooks.get('agent/request')({agent,turn:1,step:1,signal},async()=>({provider:'local',model:'Qwen3.8-27B'}))
  const chunks=[{type:'finish',reason:{kind:'stop'}}],seen=[]
  for await(const x of hooks.get('llm/stream')({sessionId:'s',signal},async function*(){yield*chunks}))seen.push(x)
  assert.deepEqual(seen,chunks)
})

test('one-shot summaries, other sessions and disposed agents do not inherit a business step',async()=>{
  const f=await fixture()
  for(const options of [{...f.options,sessionId:'another'},{...f.options,signal:new AbortController().signal}]){
    for await(const _ of f.hooks.get('llm/stream')(options,async function*(){yield{type:'finish',reason:{kind:'stop'}}})){}
  }
  f.hooks.get('agent/disposed')({agent:f.agent})
  for await(const _ of f.hooks.get('llm/stream')(f.options,async function*(){yield{type:'finish',reason:{kind:'stop'}}})){}
  assert.equal(f.logs.length,0)
})

test('provider throws and early consumer closure keep their original outcomes',async()=>{
  const f=await fixture(),failure=Error('original-provider-error')
  await assert.rejects(async()=>{for await(const _ of f.hooks.get('llm/stream')(f.options,async function*(){throw failure})){}},error=>error===failure)
  assert.equal(f.logs[0].finish_reason,'error')
  for await(const _ of f.hooks.get('llm/stream')(f.options,async function*(){yield{type:'text-delta',text:'answer'};yield{type:'finish',reason:{kind:'stop'}}})){break}
  assert.equal(f.logs[1].finish_reason,'consumer-closed')
})

test('new turns and rejected action text cannot leak previous business attribution or arguments',async()=>{
  const f=await fixture()
  f.agent.session.snapshotEvents=()=>[{type:'tool/call',data:{name:'asset_onboarding',arguments:'{"action":"preview"}'}},{type:'turn/start'}]
  for await(const _ of f.hooks.get('llm/stream')(f.options,async function*(){yield{type:'finish',reason:{kind:'stop'}}})){}
  assert.equal(f.logs[0].module,null);assert.equal(f.logs[0].operation,null)
  f.agent.session.snapshotEvents=()=>[{type:'tool/call',data:{name:'asset_onboarding',arguments:'{"action":"private-key-material"}'}}]
  for await(const _ of f.hooks.get('llm/stream')(f.options,async function*(){yield{type:'finish',reason:{kind:'stop'}}})){}
  assert.equal(f.logs[1].operation,null)
  assert.doesNotMatch(JSON.stringify(f.logs),/private-key-material/)
})

test('failure to read a session snapshot cannot prevent the model call',async()=>{
  const f=await fixture();f.agent.session.snapshotEvents=()=>{throw Error('session was disposed')}
  const seen=[]
  for await(const value of f.hooks.get('llm/stream')(f.options,async function*(){yield{type:'finish',reason:{kind:'stop'}}}))seen.push(value)
  assert.equal(seen[0].reason.kind,'stop');assert.equal(f.logs[0].module,null)
})

test('resumed threat analysis bounds the Qwen request and restores the prior budget on workflow change', async () => {
  const { hooks, agent, options } = await fixture()
  const events = [
    { type: 'tool/call', data: { name: 'skill', arguments: '{"name":"threat-analysis"}' } },
    { type: 'tool/call', data: { name: 'mcp__threat-compositions__prepare_threat_evidence', arguments: '{}' } },
    { type: 'turn/start' },
  ]
  agent.session.snapshotEvents = () => events
  const route = { provider: 'local-qwen', model: 'Qwen3.8-27B' }
  const request = config => hooks.get('agent/request')({ agent, turn: 4, step: 1, signal: options.signal }, async () => config)
  assert.deepEqual(await request({ ...route, maxTokens: 8192 }), { ...route, maxTokens: 8192 })
  assert.deepEqual(await request({ provider: 'another', model: route.model }), { provider: 'another', model: route.model })
  const capped = await request(route)
  assert.deepEqual(capped, { ...route, maxTokens: 32768 })
  assert.deepEqual(await request(capped), capped)
  events.push({ type: 'tool/call', data: { name: 'skill', arguments: '{"name":"fault-analysis"}' } })
  assert.deepEqual(await request(capped), route)
})
