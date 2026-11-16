import {test} from 'node:test'
import assert from 'node:assert/strict'
import {apply,GROUP_ID,latestShowUi,htmlMatchesPreview,priorPreview} from '../dsh/managed/asset-onboarding-runtime.ts'
const digest='a'.repeat(64)
// External SOC and UI transport are bounded fixtures; presentation and confirmation logic are real.
test('program JSON injection preserves hostile field text without executing it as HTML',async()=>{
 const {injectJsonData}=await import('../dsh/managed/business-html.mjs')
 const data={name:'</script><script>window.injection=true</script>&\u2028\u2029',count:null}
 const html=injectJsonData('<script id="data" type="application/json">__DATA__</script>','__DATA__',data)
 assert.equal((html.match(/<script/g)||[]).length,1)
 assert.deepEqual(JSON.parse(html.match(/>([\s\S]*)<\/script>/)[1]),data)
 assert.throws(()=>injectJsonData('__DATA__ __DATA__','__DATA__',data),/入口/)
})

test('asset preview is filled and delivered by the program through the existing interactive tool',async()=>{
 const sid='session-program-filled';const evidence='b'.repeat(64);let definition;const registry=new Map();const calls=[]
 const show={execute:async(_args,exec)=>{registry.set(exec.callId,{sessionId:exec.agent.id});return{status:'presented',ui_id:exec.callId}}}
 const source={schema_version:'asset-onboarding/v1',group_id:GROUP_ID,session_id:sid,kind:'discovery-result',evidence_id:evidence,taskId:'2121777727133233154',state:'completed',completion_contract_verified:true,evidence_complete:true,candidate_complete:true,authorized_ranges:'192.0.2.1',counts:{total:1,doneCount:1,pendingCount:1,unreachableCount:0,adoptedCount:0},candidate_summary:[{ip:'192.0.2.1',findingId:'123'}],facts:{task:{id:'2121777727133233154',status:'done',total:1,doneCount:1,pendingCount:1,unreachableCount:0,adoptedCount:0},findings:[{ip:'192.0.2.1',findingId:'123',alive:1,identifyStatus:'done'}]}}
 const events=[{type:'turn/start'},{type:'user/message',data:{id:'request',source:{kind:'user'},content:[{type:'text',text:'展示本次发现的待纳管清单'}]}},{type:'tool/call',data:{name:'asset_onboarding',callId:'source'}},{type:'tool/result',data:{message:{source:{kind:'tool',callId:'source'},content:[{type:'text',text:JSON.stringify(source)}]}}}]
 const tools=[{name:'list_soc_asset',_meta:{'io.deepseek.dsh/mcp-group-tool':{serverId:'ai-soc-master',sourceName:'list_soc_asset',kind:'tool'}}}]
 const ctx={tools:{guard:()=>{},register:d=>definition=d,get:name=>name==='show_ui'?show:null,execute:async req=>{calls.push(req);assert.equal(req.name,'show_ui');return {value:await show.execute(req.arguments,{...req,callId:req.callId})}}},mcpSessionManager:{listGroupTools:async()=>({tools,_meta:{'io.deepseek.dsh/mcp-group-target':{version:2,digest}}}),callGroupTool:async(_g,_v,name)=>{assert.equal(name,'list_soc_asset');return{structuredContent:{code:200,data:{rows:[],total:0}}}}}}
 apply(ctx)
 const exec={callId:'program-preview',agent:{id:sid,session:{id:sid,header:{id:sid,version:4,createdAt:0,isSeeded:false,delegationDepth:0},snapshotEvents:()=>events}},signal:new AbortController().signal,deferContext:()=>{}}
 const value=await definition.execute({action:'preview',source:{kind:'discovery',evidence_id:evidence},assets:[{ip:'192.0.2.1',hostname:'真实数据',findingId:'123'}]},exec)
 assert.equal(calls.length,1,'preview must present itself without asking the model to copy HTML')
 assert.equal(registry.get('program-preview').sessionId,sid)
 const meta=definition.output.presentationMeta({},value)
 assert.equal(meta.status,'presented');assert.equal(meta.title,'资产纳管')
 const shown=JSON.parse(meta.html.match(/id="asset-preview-data"[^>]*>([\s\S]*?)<\/script>/)[1])
 assert.equal(shown.preview_digest,value.preview_digest);assert.deepEqual(shown.table,value.table)
 events.push({type:'tool/call',data:{name:'asset_onboarding',callId:exec.callId}},{type:'tool/result',data:{meta,message:{source:{kind:'tool',callId:exec.callId},content:definition.output.render({},value)}}})
 const receipt=latestShowUi({events});assert.equal(receipt.callId,exec.callId);assert.equal(htmlMatchesPreview(shown,value),true)
 assert.equal(htmlMatchesPreview({...shown,preview_digest:'f'.repeat(64)},value),false)
 const altered=structuredClone(shown);altered.table.rows[0][1]='192.0.2.2';assert.equal(htmlMatchesPreview(altered,value),false)
 events.push({type:'turn/end'},{type:'turn/start'},{type:'user/message',data:{id:'typed-confirmation',source:{kind:'user'},content:[{type:'text',text:'确认纳管'}]}})
 assert.doesNotThrow(()=>priorPreview({sessionId:sid,messageId:'typed-confirmation',request:'确认纳管',events},value.preview_digest),'the inline preview card is the complete display evidence for typed confirmation')
 assert.equal(definition.output.presentationMeta({}, {kind:'status',local_entry_loaded:true}),null,'ordinary business results must produce valid optional JSON metadata')
 const visible=JSON.parse(definition.output.render({},value)[0].text)
 assert.equal(visible.presentation.native_card,true);assert.equal(visible.presentation.html,undefined)
})
