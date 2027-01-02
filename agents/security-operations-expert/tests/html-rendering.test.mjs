import {test} from 'node:test'
import assert from 'node:assert/strict'
// External SOC and UI transport are bounded fixtures; presentation and confirmation logic are real.
test('program JSON injection preserves hostile field text without executing it as HTML',async()=>{
 const {injectJsonData}=await import('../dsh-home/profiles/web/harness-bundle/plugins/business-html.mjs')
 const data={name:'</script><script>window.injection=true</script>&\u2028\u2029',count:null}
 const html=injectJsonData('<script id="data" type="application/json">__DATA__</script>','__DATA__',data)
 assert.equal((html.match(/<script/g)||[]).length,1)
 assert.deepEqual(JSON.parse(html.match(/>([\s\S]*)<\/script>/)[1]),data)
 assert.throws(()=>injectJsonData('__DATA__ __DATA__','__DATA__',data),/入口/)
})
