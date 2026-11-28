import fs from 'node:fs/promises'
import assert from 'node:assert/strict'
import vm from 'node:vm'
import {createHash} from 'node:crypto'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath,pathToFileURL} from 'node:url'
const {chromium}=await import(pathToFileURL(process.env.SECOPS_PLAYWRIGHT_MODULE).href)
// Read-only replay of the three saved receipts. No business request is sent.
// SECOPS_HTML_FIXTURES: directory with session.json, inspection-session.json,
// asset-session.json and their delivered HTML artifacts (kept outside Git).
// SECOPS_PLAYWRIGHT_MODULE: absolute path to playwright-core/index.mjs.
const directory=(process.env.SECOPS_HTML_EVIDENCE||await fs.mkdtemp(join(tmpdir(),'secops-presentation-')))+'/'
await fs.mkdir(directory,{recursive:true})
const source=fileURLToPath(new URL('../dsh',import.meta.url))
const frozen=process.env.SECOPS_HTML_FIXTURES
assert.ok(frozen,'Set SECOPS_HTML_FIXTURES to the saved receipt directory')
let plugin
const React={createElement:(type,props,...children)=>({type,props:props??{},children}),useRef:current=>({current}),useEffect:()=>{},useMemo:f=>f(),useCallback:f=>f,useState:v=>[typeof v==='function'?v():v,()=>{}]}
vm.runInNewContext(await fs.readFile(source+'/managed/dsh-ui-html/src/client.js','utf8'),{window:{__ModuleLoader__:{load:({factory})=>{plugin=factory(()=>React)}}},Map,Set,URL})
const find=(node,predicate)=>predicate(node)?node:node?.children?.flat(Infinity).map(child=>find(child,predicate)).find(Boolean)
const hash=value=>createHash('sha256').update(value).digest('hex')
const browser=await chromium.launch({executablePath:'/opt/google/chrome/chrome',headless:true,args:['--no-sandbox','--disable-dev-shm-usage']})
const results=[]
try{
  for(const [kind,file]of [['fault','session.json'],['inspection','inspection-session.json'],['asset','asset-session.json']]){
    const snapshot=JSON.parse(await fs.readFile(frozen+'/'+file)),events=snapshot.page.records.filter(r=>r.type==='event').map(r=>r.event)
    const card=events.findLast(e=>e.type==='tool/result'&&(e.data.meta?.html||e.data.message?.meta?.html))
    const meta=card.data.meta??card.data.message.meta
    const document=find(plugin.SettledCard({meta,callId:'fixture'}),n=>n?.type==='iframe').props.srcDoc
    assert.equal(hash(meta.html),hash(await fs.readFile(frozen+'/'+kind+'-delivered'+(kind==='fault'?'':'-'+(kind==='asset'?1:0))+'.html')))
    const context=await browser.newContext({viewport:{width:760,height:900}}),page=await context.newPage()
    const errors=[];page.on('pageerror',e=>errors.push(e.message))
    await page.setContent('<body style="margin:0"><iframe style="display:block;width:100%;height:140px;border:0" sandbox="allow-scripts"></iframe></body>')
    await page.evaluate(({document,kind})=>{
      const frame=document?window.document.querySelector('iframe'):null
      window.events=[]
      addEventListener('message',event=>{
        if(event.source!==frame.contentWindow)return
        if(event.data?.__dshUiReady===1)frame.contentWindow.postMessage({__dshUiHost:1,v:1,ready:true,settled:kind!=='asset',layout:{maxHeight:720,width:frame.clientWidth}},'*')
        if(event.data?.__dshUiSize===1)frame.style.height=Math.max(140,kind==='asset'?Math.min(720,event.data.height):event.data.height)+'px'
        if(event.data?.__dshUiEvent===1)window.events.push(event.data)
      })
      frame.srcdoc=document
    },{document,kind})
    const owner=page.locator('iframe'),frame=await(await owner.elementHandle()).contentFrame()
    await frame.locator('body').waitFor();await page.waitForTimeout(500)
    let text
    for(const width of [760,520,320,760]){
      await page.setViewportSize({width,height:900});await page.waitForTimeout(200)
      if(kind!=='asset')await frame.waitForFunction(()=>document.documentElement.scrollHeight<=innerHeight+1,undefined,{timeout:5000}).catch(()=>{})
      const result=await frame.evaluate(()=>{
        const body=getComputedStyle(document.body),main=document.querySelector('main'),title=document.querySelector('h1'),table=document.querySelector('table')
        const s=node=>node?{size:getComputedStyle(node).fontSize,weight:getComputedStyle(node).fontWeight,lineHeight:getComputedStyle(node).lineHeight,color:getComputedStyle(node).color}:null
        const stateAlignment=[...document.querySelectorAll('.check-heading:has(.check-state)')].map(n=>{const t=n.querySelector('h3').getBoundingClientRect(),b=n.querySelector('.check-state').getBoundingClientRect();return {titleRight:t.right,titleY:t.top,stateX:b.x,stateY:b.top}})
        const headings=[...document.querySelectorAll('main h2,main h3,.next-heading')].map(n=>{const title=n.querySelector('.heading-title,h3')||[...n.children].find(c=>c.className!=='section-number'&&c.className!=='item-number'); const number=n.querySelector('.section-number,.item-number');return {tag:n.tagName,cls:n.className,text:n.textContent,...s(n),number:number?.textContent.trim(),titleX:title?.getBoundingClientRect().x,numberX:number?.getBoundingClientRect().x,children:[...n.children].map(c=>({cls:c.className,...s(c),x:c.getBoundingClientRect().x}))}})
        const itemHeadings=[...document.querySelectorAll('main :is(.priority-heading,.check-heading,.next-heading)')].map(heading=>{
          const number=heading.querySelector(':scope > :is(.item-number,.priority-number)')
          const title=heading.querySelector(':scope > :is(.heading-title,h3,h4)')
          return { label:number?.textContent,number:s(number),title:s(title) }
        })
        const tiny=[...document.querySelectorAll('main *')].filter(n=>n.getClientRects().length&&[...n.childNodes].some(c=>c.nodeType===3&&c.textContent.trim())&&parseFloat(getComputedStyle(n).fontSize)<12).map(n=>({cls:n.className,text:n.textContent.slice(0,40),size:getComputedStyle(n).fontSize}))
        const semanticColors=[
          ['danger','.metric-risk,.state-offline,.state-abnormal,.state-failed,.severity-critical,.check-state[data-state=confirmed]'],
          ['warning','.metric-warning,.state-warning,.state-conflict,.state-incomplete,.state-has_records,.severity-high,.severity-medium,.check-state[data-state=pending],.evidence-state[data-tone=partial]'],
          ['good','.metric-good,.state-online,.state-normal,.state-passed,.check-state[data-state=refuted]'],
          ['neutral','.metric-neutral,.state-unknown,.state-missing,.state-empty,.state-no_data,.state-no_template,.state-not_applicable,.check-state[data-state=uncovered]']
        ].map(([tone,selector])=>({tone,colors:[...new Set([...document.querySelectorAll(selector)].map(n=>getComputedStyle(n).color))]}))
        const bodyAlignment=[...document.querySelectorAll('.issue-fact,.check-body,.next-objects,.check-conclusion')].map(n=>({cls:n.className,x:n.getBoundingClientRect().x-(main?.getBoundingClientRect().x||0)}))
        return {bodyAlignment,semanticColors,tiny,headings,itemHeadings,stateAlignment,width:innerWidth,documentWidth:document.documentElement.scrollWidth,height:innerHeight,documentHeight:document.documentElement.scrollHeight,text:(main||document.querySelector('.simple-list')||document.body).textContent,body:s(document.body),main:s(main),title:s(title),table:s(table),tableHeader:s(table?.querySelector('th')),buttons:[...document.querySelectorAll('.report-actions button,.report-actions a,#cancel,#confirm')].filter(n=>n.getClientRects().length).map(n=>({text:n.innerText,...s(n),height:n.getBoundingClientRect().height,radius:getComputedStyle(n).borderRadius})),risk:s(document.querySelector('.metric-risk')),warning:s(document.querySelector('.p-yellow,.check-state[data-state=pending]'))}
      })
      assert.equal(result.tiny.length,0,'No unreadable small text at this width: '+JSON.stringify(result.tiny.slice(0,5)))
      const palette={danger:'rgb(174, 64, 54)',warning:'rgb(136, 92, 30)',good:'rgb(40, 107, 84)',neutral:'rgb(105, 118, 109)'}
      for(const group of result.semanticColors)assert.ok(group.colors.every(color=>color===palette[group.tone]),'Same semantic color for '+group.tone)
      assert.equal(result.width,width)
      assert.equal(result.documentWidth,width,kind+' has no full-message horizontal overflow')
      if(kind!=='asset'){
        assert.ok(result.documentHeight<=result.height+1,kind+' report cannot scroll vertically inside its frame: '+JSON.stringify({width,height:result.height,documentHeight:result.documentHeight}))
        assert.equal(result.title.size,'21px');assert.equal(result.title.weight,'700')
        assert.equal(result.main.size,'14px');assert.equal(result.main.lineHeight,'23.1px')
        for(const a of result.stateAlignment){assert.ok(a.stateX>=a.titleRight+7,'State must stay in a separate trailing column');assert.ok(Math.abs(a.stateY-a.titleY)<10,'State must align with the first heading line')}
        for(const body of result.bodyAlignment)assert.equal(body.x,38,'Numbered-item prose follows its heading text: '+body.cls)
        const chapters=result.headings.filter(h=>h.tag==='H2')
        assert.deepEqual(chapters.map(h=>h.number),kind==='inspection'?['1','2','3','4']:['1','2','3','4','5'])
        for(const h of chapters){assert.equal(h.size,'19px');assert.equal(h.weight,'700');assert.equal(h.titleX,38)}
        assert.ok(result.itemHeadings.length>0,'The report fixture must include subheadings')
        for(const item of result.itemHeadings){
          assert.ok(item.number&&item.title,'The subheading must contain a separate number and title')
          assert.deepEqual(item.number,item.title,'Subheading number must inherit title typography and color: '+item.label)
        }
        for(const h of result.headings.filter(h=>h.cls==='priority-heading'||h.cls==='check-heading'||h.cls==='next-heading')){
          if(h.tag==='H3'){assert.equal(h.size,'16px');assert.equal(h.weight,'600')}
          else assert.equal(h.children.find(c=>!['item-number','check-state'].includes(c.cls)).size,'16px')
          assert.equal(h.titleX,38,'Subheading text aligns with chapter text even when wrapping')
        }
      }else{
        assert.equal(result.table.size,'13px');assert.equal(result.tableHeader.size,'12px');assert.equal(result.tableHeader.weight,'600')
      }
      if(text===undefined)text=result.text.replace(/\s+/g,' ')
      else assert.equal(result.text.replace(/\s+/g,' '),text,'Same complete text at every width')
      await page.setViewportSize({width,height:Math.max(900,result.height)});await page.waitForTimeout(100)
      await page.screenshot({path:directory+kind+'-candidate-'+width+'.png',fullPage:true})
      results.push({kind,width,inputSha256:hash(meta.html),...result,text:undefined})
    }
    if(kind!=='asset'){
      await frame.evaluate(()=>document.querySelectorAll('details').forEach(n=>n.open=true))
      await frame.waitForFunction(()=>document.documentElement.scrollHeight<=innerHeight+1)
      for(const expandedWidth of [760,320]){
      await page.setViewportSize({width:expandedWidth,height:900});await page.waitForTimeout(200)
      await frame.waitForFunction(()=>document.documentElement.scrollHeight<=innerHeight+1)
      const expanded=await frame.evaluate(()=>({
        width:innerWidth,documentWidth:document.documentElement.scrollWidth,height:innerHeight,documentHeight:document.documentElement.scrollHeight,
        tiny:[...document.querySelectorAll('main *')].filter(n=>n.getClientRects().length&&[...n.childNodes].some(c=>c.nodeType===3&&c.textContent.trim())&&parseFloat(getComputedStyle(n).fontSize)<12).map(n=>({tag:n.tagName,cls:n.className,text:n.textContent.slice(0,50),size:getComputedStyle(n).fontSize})),
        tables:[...document.querySelectorAll('.table-scroll')].map(n=>({clientHeight:n.clientHeight,scrollHeight:n.scrollHeight,rows:n.querySelectorAll('tbody tr').length})),
        cells:[...document.querySelectorAll('td')].filter(n=>n.getClientRects().length).map(n=>getComputedStyle(n).fontSize)
      }))
      assert.equal(expanded.tiny.length,0,'Expanded detail text must be at least 12px: '+JSON.stringify(expanded.tiny.slice(0,5)))
      assert.ok(expanded.cells.every(n=>n==='13px'),'All visible table cells use 13px')
      assert.equal(expanded.documentWidth,expanded.width)
      assert.ok(expanded.documentHeight<=expanded.height+1)
      results.push({kind,state:'all-details-expanded',...expanded})
      await page.setViewportSize({width:expandedWidth,height:Math.max(900,expanded.height)});await page.waitForTimeout(100)
      await page.screenshot({path:directory+kind+'-expanded-'+expandedWidth+'.png',fullPage:true})
      }
    }
    if(kind==='inspection'){
      const detail=frame.locator('details.full-results').first()
      const table=detail.locator('.table-scroll').first()
      const size=await table.evaluate(n=>({height:n.clientHeight,scrollHeight:n.scrollHeight}))
      assert.ok(size.height<=405&&size.scrollHeight>size.height,'Long inspection data must scroll locally: '+JSON.stringify(size))
    }
    if(kind==='asset'){
      const name=frame.locator('input[aria-label="第1行 资产名称"]'),original=await name.inputValue()
      await name.fill(original+'（离线编辑验收）');await page.setViewportSize({width:520,height:900});assert.equal(await name.inputValue(),original+'（离线编辑验收）');await name.fill(original)
      assert.equal(await frame.locator('#confirm').isDisabled(),true)
      assert.equal(await frame.locator('#cancel').isEnabled(),true)
      assert.deepEqual(await page.evaluate(()=>window.events),[])
    }
    await frame.locator('button:not(:disabled),input:not(:disabled)').first().focus()
    await page.keyboard.press('Tab')
    const focus=await frame.evaluate(()=>({inside:document.activeElement!==document.body,visible:document.activeElement.matches(':focus-visible'),outline:getComputedStyle(document.activeElement).outlineStyle,width:getComputedStyle(document.activeElement).outlineWidth}))
    assert.ok(focus.inside&&focus.visible&&focus.outline==='solid'&&parseFloat(focus.width)>=2,'Keyboard focus stays visible')
    assert.deepEqual(errors,[])
    await context.close()
  }
  await fs.writeFile(directory+'detail-browser.json',JSON.stringify({passed:true,cases:results,realSOCWrites:0},null,2))
  console.log(JSON.stringify({passed:true,cases:results.length,realSOCWrites:0}))
}catch(error){await fs.writeFile(directory+'detail-browser-error.json',JSON.stringify({error:error.stack,cases:results},null,2));throw error}
finally{await browser.close()}
