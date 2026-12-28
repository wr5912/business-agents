import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { test } from 'node:test'

test('工作台保留原生入口、委派展示、通知交互和图标回退', async () => {
  const entries = new Map()
  const registrations = new Map()
  const storage = new Map()
  const groupModes = []
  const styleTexts = []
  let plugin
  let states = []
  let cursor = 0
  let effects
  const requests = []
  let now = Date.now()
  let notificationGate
  let notificationFailure = false
  let stateRequest
  let readGate
  const intervalCallbacks = new Map()
  let intervalSequence = 0
  class TestDate extends Date { static now() { return now } }
  const pageDocument = { visibilityState: 'visible', addEventListener() {}, removeEventListener() {}, baseURI: 'http://localhost/', createElement() { return { dataset: {} } }, head: { appendChild(style) { styleTexts.push(style.textContent) } } }
  const responseOverview = {
    windowHours: 24, parent: { state: 'idle', active: 0, sessions: 0, toolCalls: 0, skillLoads: 0 },
    roles: ['delegate_threat_analysis', 'delegate_fault_analysis', 'delegate_response_planning'].map(id =>
      ({ id, title: id, state: 'idle', active: 0, completed: 0, failed: 0, noChild: 0, unknown: 0, toolCalls: 0, skillLoads: 0, recent: [] })),
  }
  const responseIcons = { icons: { hero: '/icons/hero.png', mainAgent: '/icons/main.png',
    childAgents: Object.fromEntries(responseOverview.roles.map(role => [role.id, `/icons/${role.id}.png`])),
    employees: { 'threat-analysis': '/icons/threat.png', 'fault-diagnosis': '/icons/fault.png' } } }
  const responseNotifications = {
    unreadCount: 1,
    items: [{ eventKey: 'event-1', type: 'INCIDENT_STATE', label: '威胁状态变化', title: '威胁状态变化', receivedAt: Date.now(),
      incidentId: 'INC-QUICK-001', incidentIds: [], summary: 'INC-QUICK-001：OPEN → INVESTIGATING', status: 'INVESTIGATING',
      severity: 'high', links: [], isRead: false, refreshRequired: false }],
  }
  let stateRow = { incidentId: 'INC-QUICK-001', state: 'pending', judgeStatus: '', canDraft: true, fresh: true, checkedAt: now,
    incidentName: '异常登录', incidentDescription: '同一账号在异地频繁登录。' }
  const React = {
    createElement(type, props, ...children) { return { type, props: { ...props, children } } },
    useState(initial) {
      const position = cursor++
      if (!(position in states)) states[position] = typeof initial === 'function' ? initial() : initial
      return [states[position], value => { states[position] = typeof value === 'function' ? value(states[position]) : value }]
    },
    useRef(initial) {
      const position = cursor++
      if (!(position in states)) states[position] = { current: initial }
      return states[position]
    },
    useEffect(effect) { effects?.push(effect) },
  }

  const workspaceSnapshot = { pinnedSessionIds: ['saved-session'] }
  const sessionSnapshot = { phase: 'ready', byId: { 'saved-session': { id: 'saved-session', displayTitle: '已收藏的研判会话', blank: false, running: false } } }
  const opened = []
  const selectedLocales = []
  let localeSnapshot = { mode: 'host', status: 'loading' }
  let notifyLocale

  const client = new URL(import.meta.resolve('dsh-security-operations-ui/client'))
  runInNewContext(readFileSync(client, 'utf8'), {
    window: { confirm() { return true }, __ModuleLoader__: { load(value) { plugin = value } } },
    crypto: { randomUUID() { return 'new-employee' } },
    localStorage: { getItem(key) { return storage.get(key) ?? null }, setItem(key, value) { storage.set(key, value) } },
    document: pageDocument, URL, setImmediate, Date: TestDate,
    async fetch(url, options) {
      requests.push({ url: String(url), options })
      if (String(url).includes('/ui-config')) return { ok: true, json: async () => responseIcons }
      if (String(url).includes('/incidents/state')) {
        if (stateRequest) return stateRequest(JSON.parse(options.body))
        if (notificationGate) await notificationGate
        if (notificationFailure) return { ok: false, status: 503 }
        return { ok: true, json: async () => ({ items: [stateRow] }) }
      }
      if (String(url).includes('/notifications')) {
        if (notificationGate) await notificationGate
        if (notificationFailure) return { ok: false, status: 503 }
        if (options?.method === 'POST') {
          if (readGate) await readGate
          const { eventKey } = JSON.parse(options.body)
          responseNotifications.items.forEach(item => { if (item.eventKey === eventKey) item.isRead = true })
        }
        return { ok: true, json: async () => responseNotifications }
      }
      return { ok: true, json: async () => responseOverview }
    },
    setInterval(callback) { const id = ++intervalSequence; intervalCallbacks.set(id, callback); return id },
    clearInterval(id) { intervalCallbacks.delete(id) },
  })
  assert.equal(plugin.id, 'dsh-security-operations-ui')

  const { apply } = plugin.factory(name => {
    assert.equal(name, 'react')
    return React
  })
  const workspaceView = { actions: { setGroupBy(mode) {
    groupModes.push(mode)
    storage.set('dsh.workspace.view.v5', JSON.stringify({ groupBy: mode }))
  } } }
  const layoutView = {
    getSnapshot() { return { layoutInfo: { rightbar: null } } },
    actions: { setRightbar() {} },
  }
  const binding = { ctx: {} }
  const nativeInput = { draft: '已有草稿', focusCount: 0 }
  const draftRequests = []
  let draftResult = 'applied'
  const context = {
    effect(effect) { effect() },
    locale: { setLocale(id) { selectedLocales.push(id) } },
    configForms: { get(name) {
      assert.equal(name, 'locale')
      return { getSnapshot: () => localeSnapshot, subscribe(listener) { notifyLocale = listener; return () => {} } }
    } },
    get(name) {
      return {
        workspaces: { list: { subscribe() {}, getSnapshot: () => workspaceSnapshot } },
        sessions: { list: { subscribe() {}, getSnapshot: () => sessionSnapshot } },
        uiWorkspace: { openSession(id) { opened.push(id) } },
      }[name]
    },
    slots: {
      entries(name) { return [{ store: { create: () => name === 'sidebar.workspaces' ? workspaceView : layoutView } }] },
      subscribe() { return () => {} },
      inject(_name, register) { register() },
      register(options, component) {
        entries.set(options.name, component)
        if (options.key) {
          entries.set(`${options.name}:${options.key}`, component)
          registrations.set(`${options.name}:${options.key}`, options)
        }
      },
    },
    sessions: { binding(id) { return id === 'test-session' ? binding : undefined } },
    conversation: { input: {
      for(ctx) {
        assert.equal(ctx, binding.ctx)
        return { state: { getSnapshot: () => nativeInput }, focus() { nativeInput.focusCount++ } }
      },
      requestDraftInitialization(target, options) {
        assert.equal(target, binding)
        assert.equal(options.whenDraftExists, 'append')
        draftRequests.push(options.prompt)
        if (draftResult === 'applied') nativeInput.draft += `${nativeInput.draft ? '\n' : ''}${options.prompt}`
        return draftResult
      },
    } },
    sidebarRight: { openTab() {}, mounted: { getSnapshot: () => 'test-session' } },
    sidebarRightTabs: { register() {} },
  }
  apply(context)
  assert.doesNotMatch(styleTexts[0], /选择工作区|Choose workspace|添加工作区|Add workspace/)
  const notificationCardRule = styleTexts[0].match(/\.soc-notification\{([^}]+)\}/)?.[1] ?? ''
  assert.match(notificationCardRule, /background:var\(--dsw-alias-bg-layer-1\)/, '所有通知用宿主表面色')
  assert.doesNotMatch(notificationCardRule, /border-left|data-tone|color-mix/, '卡面不继承彩签颜色')
  assert.match(styleTexts[0], /\.soc-notification__state\[data-tone="pending"\]\{background:var\(--soc-action\)/)
  assert.match(styleTexts[0], /\.soc-notification--unread \.soc-notification__title strong\{font-weight:700\}/)
  const notificationPanelRule = styleTexts[0].match(/\.soc-status--threat\{([^}]+)\}/)?.[1] ?? ''
  const notificationBodyRule = styleTexts[0].match(/\.soc-notifications\{([^}]+)\}/)?.[1] ?? ''
  const notificationListRule = styleTexts[0].match(/\.soc-notifications__list\{([^}]+)\}/)?.[1] ?? ''
  assert.match(notificationPanelRule, /flex-direction:column;flex:1;box-sizing:border-box;min-height:0;/)
  assert.match(styleTexts[0], /\.soc-status header\.soc-notifications__header\{flex:none;/, '顶部标题和筛选不随列表滚动')
  assert.match(notificationBodyRule, /flex:1;flex-direction:column;min-height:0;/, '通知正文使用侧栏剩余高度')
  assert.match(notificationListRule, /flex:1;min-height:0;/, '列表使用通知正文的剩余高度')
  assert.match(notificationListRule, /grid-auto-rows:max-content;align-content:start;/, '卡片不随列表可用高度拉伸或压缩')
  assert.match(notificationListRule, /overflow-y:auto/)
  assert.doesNotMatch(notificationListRule, /max-height/, '不再提前截断高窗口中的列表')
  assert.deepEqual(groupModes, ['flat'])
  assert.deepEqual(selectedLocales, [])
  localeSnapshot = { mode: 'host', status: 'ready', value: { preference: 'en' } }
  notifyLocale()
  assert.deepEqual(selectedLocales, [])
  storage.set('dsh.workspace.view.v5', JSON.stringify({ groupBy: 'workspace' }))
  localeSnapshot = { mode: 'host', status: 'ready', value: {} }
  apply(context)
  assert.deepEqual(groupModes, ['flat'])
  assert.deepEqual(selectedLocales, ['zh'])
  localeSnapshot = { mode: 'memory', status: 'unavailable' }
  apply(context)
  assert.deepEqual(selectedLocales, ['zh', 'zh'])

  function nodes(root, predicate) {
    if (Array.isArray(root)) return root.flatMap(item => nodes(item, predicate))
    if (!root || typeof root !== 'object') return []
    return [...(predicate(root) ? [root] : []), ...nodes(root.props?.children, predicate)]
  }
  function textContent(root) {
    if (Array.isArray(root)) return root.map(textContent).join('')
    return root && typeof root === 'object' ? textContent(root.props?.children) : String(root ?? '')
  }
  for (const [toolName, role] of [
    ['delegate_threat_analysis', '威胁研判子智能体'],
    ['delegate_fault_analysis', '故障分析子智能体'],
    ['delegate_response_planning', '响应规划子智能体'],
  ]) {
    const component = entries.get(`tool.call.toolview:${toolName}`)
    const argsRaw = JSON.stringify({ description: '研判威胁事件 INC-20261026-000022' })
    const content = [{ type: 'text', text: 'started subagent test-child-session' }]
    let inspected = false
    const view = component({ toolName, phase: 'result', block: { call: { argsRaw }, content, isError: false },
      inspect() { inspected = true } })
    assert.equal(view.type, 'details')
    assert.equal(view.props.open, undefined)
    const summary = textContent(view.props.children[0])
    assert.match(summary, toolName === 'delegate_threat_analysis' ? /研判任务详情/ : new RegExp(`已启动${role}`))
    assert.match(summary, /INC-20261026-000022/)
    assert.doesNotMatch(summary, /test-child-session|started subagent|已完成/)
    assert.match(textContent(view), /结果将在任务结束后返回/)
    assert.equal(nodes(view, node => node.type === 'code')[0].props.children[0], 'test-child-session')
    assert.match(textContent(nodes(view, node => node.type === 'pre')[0]), /started subagent test-child-session/)
    nodes(view, node => node.type === 'button')[0].props.onClick()
    assert.equal(inspected, true)
    for (const phase of ['preparing', 'start']) {
      const pending = component({ toolName, phase, block: { argsRaw } })
      assert.match(textContent(pending.props.children[0]), new RegExp(`正在.*启动${role}`))
      assert.doesNotMatch(textContent(pending), /已启动|结果将在任务结束后返回/)
    }
    const failed = component({ toolName, phase: 'result', block: { call: { argsRaw }, content, isError: true } })
    assert.equal(textContent(failed.props.children[0]), `启动${role}失败`)
    assert.doesNotMatch(textContent(failed), /已启动|结果将在任务结束后返回/)
    const other = component({ toolName, phase: 'result', block: { content: [{ type: 'text', text: '其他回执' }] } })
    assert.equal(textContent(other.props.children[0]), `${role}已返回回执`)
    const linked = component({ toolName, phase: 'result', sessionId: 'parent-task', block: { call: { argsRaw }, content, isError: false } })
    nodes(linked, node => node.type === 'button' && textContent(node) === '查看任务详情')[0].props.onClick()
    assert.equal(JSON.stringify(opened.pop()), JSON.stringify({ parentSessionId: 'parent-task', childSessionId: 'test-child-session', mode: 'continuable' }))
  }
  function render() {
    cursor = 0
    const dock = entries.get('conversation.input.dock')({
      session: { blank: true },
      useWorkspaces: select => select(workspaceSnapshot),
      useSessions: select => select(sessionSnapshot),
      inputActions: {
        captureInsertion() { return { start: 0, end: 0, draftRev: 0 } },
        insertText(value) { inserted.push(value); return true },
      },
    })
    const quickActions = nodes(dock, node => node.type?.name === 'QuickActions')[0]
    assert(quickActions, '输入框 dock 应保留快捷入口组件')
    return quickActions.type(quickActions.props)
  }
  const inserted = []
  const cards = tree => nodes(tree, node => node.type === 'button' && node.props.className?.includes('soc-quick__card'))
  const brand = entries.get('sidebar.brand.mark')({ size: 32 })
  const hero = entries.get('conversation.hero.brand.mark')()
  assert.match(brand.props.src, /^data:image\/webp;base64,/)
  const resolveIcon = node => node.type(node.props)
  assert.match(resolveIcon(hero.props.children[0]).props.src, /^data:image\/gif;base64,/)
  states = []

  let tree = render()
  assert.equal(cards(tree).length, 8)
  const overviewNode = nodes(tree, node => node.type?.name === 'RuntimeOverview')[0]
  cursor = 100
  let overview = overviewNode.type(overviewNode.props)
  assert.equal(nodes(overview, node => node.props?.['data-runtime-state']).length, 4)
  assert.equal(nodes(overview, node => node.type === 'strong' && node.props.title === '主智能体：网络安全运营专家')[0]?.props.children[0], '网络安全运营专家')
  assert(nodes(overview, node => node.props?.['data-runtime-state']).every(node => node.props['data-runtime-state'] === 'unknown'))
  const activityCounts = tree => nodes(tree, node => node.props?.className === 'soc-runtime__activity')
    .map(node => nodes(node, child => child.type === 'b').map(child => child.props.children[0]))
  assert.deepEqual(activityCounts(overview), [['—', '—'], ['—', '—'], ['—', '—'], ['—', '—']])
  assert.equal(nodes(overview, node => node.props?.['aria-expanded'] === false).length, 1)
  nodes(overview, node => node.props?.['aria-expanded'] === false)[0].props.onClick()
  cursor = 100
  overview = overviewNode.type(overviewNode.props)
  assert.equal(nodes(overview, node => node.props?.className === 'soc-runtime__detail').length, 4)
  cursor = 100
  overview = overviewNode.type({ ...overviewNode.props, overview: {
    windowHours: 24,
    parent: { state: 'running', active: 1, sessions: 2, recentSessionId: 'parent-1', toolCalls: 6, skillLoads: 2 },
    roles: [
      { id: 'delegate_threat_analysis', title: '威胁研判子智能体', state: 'running', active: 1, completed: 0, failed: 0, noChild: 0, unknown: 0, toolCalls: 3, skillLoads: 1,
        recent: [{ parentSessionId: 'parent-1', childSessionId: 'child-1', startedAt: 1, status: 'running' }] },
      ...['delegate_fault_analysis', 'delegate_response_planning'].map(id =>
        ({ id, title: id, state: 'idle', active: 0, completed: 0, failed: 0, noChild: 0, unknown: 0, toolCalls: 0, skillLoads: 0, recent: [] })),
    ],
  }, openSession: id => opened.push(id) })
  assert.deepEqual(nodes(overview, node => node.props?.['data-runtime-state']).map(node => node.props['data-runtime-state']),
    ['running', 'running', 'idle', 'idle'])
  assert.deepEqual(activityCounts(overview), [[6, 2], [3, 1], [0, 0], [0, 0]])
  nodes(overview, node => node.type === 'button' && node.props.children.includes('查看最近会话'))[0].props.onClick()
  nodes(overview, node => node.type === 'button' && node.props.children.includes('子会话'))[0].props.onClick()
  assert.deepEqual(opened, ['parent-1', 'child-1'])
  opened.length = 0
  cards(tree)[0].props.onClick()
  assert.match(inserted[0], /访问策略.*先生成草稿，不要执行/)

  nodes(tree, node => node.type === 'input')[0].props.onChange({ target: { value: '资产盘点' } })
  tree = render()
  assert.equal(cards(tree).length, 1)

  nodes(tree, node => node.props?.role === 'tab' && node.props['aria-selected'] === false)[0].props.onClick()
  tree = render()
  assert.equal(cards(tree).length, 2)
  assert(cards(tree).every(card => resolveIcon(card.props.children[0]).props.src === resolveIcon(hero.props.children[0]).props.src))
  cards(tree)[0].props.onClick()
  assert.equal(inserted[1], '@威胁研判子智能体 ')

  nodes(tree, node => node.props?.['aria-label'] === '编辑数字员工')[0].props.onClick()
  tree = render()
  nodes(tree, node => node.props?.className === 'soc-quick__card soc-employee-add')[0].props.onClick()
  tree = render()
  let form = nodes(tree, node => node.type === 'form')[0]
  form.props.children[0].props.children[1].props.onChange({ target: { value: '新数字员工' } })
  tree = render()
  form = nodes(tree, node => node.type === 'form')[0]
  form.props.children[1].props.children[1].props.onChange({ target: { value: '分析网络流量' } })
  tree = render()
  form = nodes(tree, node => node.type === 'form')[0]
  form.props.children[2].props.children[1].props.onChange({ target: { value: '流量分析、异常检测' } })
  tree = render()
  nodes(tree, node => node.type === 'form')[0].props.onSubmit({ preventDefault() {} })
  tree = render()
  assert.equal(JSON.parse(storage.get('dsh.securityOperations.digitalEmployees.v1')).length, 3)
  assert.equal(nodes(tree, node => node.props?.['aria-label'] === '编辑新数字员工').length, 1)
  nodes(tree, node => node.props?.['aria-label'] === '编辑新数字员工')[0].props.onClick()
  tree = render()
  form = nodes(tree, node => node.type === 'form')[0]
  form.props.children[0].props.children[1].props.onChange({ target: { value: '已修改数字员工' } })
  tree = render()
  nodes(tree, node => node.type === 'form')[0].props.onSubmit({ preventDefault() {} })
  tree = render()
  assert.equal(JSON.parse(storage.get('dsh.securityOperations.digitalEmployees.v1'))[2].title, '已修改数字员工')
  nodes(tree, node => node.props?.['aria-label'] === '删除已修改数字员工')[0].props.onClick()
  tree = render()
  assert.equal(JSON.parse(storage.get('dsh.securityOperations.digitalEmployees.v1')).length, 2)
  nodes(tree, node => node.props?.['aria-label'] === '完成编辑数字员工')[0].props.onClick()
  tree = render()
  assert.equal(cards(tree).length, 2)

  nodes(tree, node => node.props?.role === 'tab' && node.props.children.includes('收藏'))[0].props.onClick()
  tree = render()
  assert.equal(cards(tree).length, 1)
  cards(tree)[0].props.onClick()
  assert.deepEqual(opened, ['saved-session'])

  for (const prefix of ['/', '/assistant/', '/portal/apps/assistant/']) {
    pageDocument.baseURI = `https://portal.example${prefix}?token=entry-only#view`
    states = []; effects = []
    render()
    const cleanups = effects.map(effect => effect())
    await new Promise(resolve => setImmediate(resolve))
    effects = undefined
    const tree = render()
    const node = nodes(tree, node => node.type?.name === 'RuntimeOverview')[0]
    cursor = 100
    const overview = node.type(node.props)
    const overviewRequest = requests.filter(request => request.url.endsWith('/overview')).at(-1)
    assert.equal(overviewRequest.url, `https://portal.example${prefix}api/security-operations/overview`)
    assert.equal(overviewRequest.options.credentials, 'same-origin')
    assert.deepEqual(nodes(overview, item => item.props?.['data-runtime-state']).map(item => item.props['data-runtime-state']), ['idle', 'idle', 'idle', 'idle'])
    cleanups.forEach(cleanup => cleanup?.())
  }
  const threatSlot = 'sidebar.right.pane.tab:dsh-security-operations-threat-notifications'
  const ThreatPanel = entries.get(threatSlot)
  const threatProps = {
    ...registrations.get(threatSlot).inject('test-session'),
    useInput: select => select({ queue: [] }),
    useSession: select => select({ pendingSubmissions: [], running: false, promptAttempted: false,
      awaitingFirstTurn: false, lastAgentError: null, promptError: null, openError: null }),
  }
  const pendingEvent = { ...responseNotifications.items[0], type: 'INCIDENT', status: 'NEW',
    incidentName: '异常登录', incidentDescription: '同一账号在异地频繁登录。' }
  responseNotifications.items = [pendingEvent]
  pageDocument.baseURI = 'https://portal.example/assistant/'
  states = []; effects = []
  function renderThreat() {
    cursor = 0
    const panel = ThreatPanel(threatProps)
    return panel.type(panel.props)
  }
  renderThreat()
  const cleanupThreat = effects[0]()
  await new Promise(resolve => setImmediate(resolve))
  effects = undefined
  let threatTree = renderThreat()
  const notificationToggle = (key = pendingEvent.eventKey) => nodes(
    nodes(threatTree, node => node.props?.['data-event-key'] === key)[0],
    node => node.props?.className === 'soc-notification__toggle',
  )[0]
  async function clickNotification() {
    notificationToggle().props.onClick()
    await new Promise(resolve => setImmediate(resolve))
    threatTree = renderThreat()
  }
  const withinNotification = (className, key) => nodes(notificationToggle(key), node => node.props?.className === className)
  const pendingBadge = () => withinNotification('soc-notification__state')[0]
  assert.equal(nodes(threatTree, node => node.props?.className === 'soc-notification__investigate').length, 0)
  assert.equal(notificationToggle().props['aria-expanded'], false)
  assert.equal(pendingBadge().props['data-tone'], 'pending')
  assert.equal(textContent(pendingBadge()), '待研判')
  assert.equal(withinNotification('soc-notification__unread-dot')[0].props['aria-hidden'], 'true')
  assert.equal(textContent(withinNotification('soc-notification__unread-label')[0]), '未读')
  assert.equal(nodes(threatTree, node => node.type === 'article')[0].props['data-tone'], undefined, '状态只给标签着色')
  await clickNotification()
  assert.equal(notificationToggle().props['aria-expanded'], true)
  assert.equal(withinNotification('soc-notification__unread-dot').length, 0)
  assert.equal(withinNotification('soc-notification__unread-label').length, 0)
  assert.equal(textContent(pendingBadge()), '待研判', '读过不消除待办标记')
  assert.match(textContent(threatTree), /事件名称：异常登录/)
  assert.equal(draftRequests.length, 1)
  assert.equal(nativeInput.draft, '已有草稿\n请研判以下威胁事件：INC-QUICK-001（异常登录）\n事件描述：同一账号在异地频繁登录。')
  assert.equal(nativeInput.focusCount, 1)
  assert(requests.some(request => request.url.endsWith('/notifications/read') && request.options.method === 'POST'))
  await clickNotification() // 收起不填入
  await clickNotification() // 快速再次展开不重复
  assert.equal(draftRequests.length, 1)
  nativeInput.draft = ''
  await clickNotification()
  await clickNotification() // 即使刚清空输入框，三秒内仍不重复填入
  assert.equal(draftRequests.length, 1)
  now += 3001
  await clickNotification()
  await clickNotification()
  assert.equal(draftRequests.length, 2, '冷却后重新展开应再次填入')
  now += 3001
  await clickNotification()
  await clickNotification()
  assert.equal(draftRequests.length, 2, '已有同一事件时仍应去重')

  await clickNotification()
  nativeInput.draft = '保留用户草稿'
  const runningEvent = { ...pendingEvent, eventKey: 'running', status: 'INVESTIGATING', receivedAt: now + 1 }
  responseNotifications.items = [runningEvent, pendingEvent]
  stateRow = { ...stateRow, state: 'running', judgeStatus: 'IN_PROGRESS', canDraft: false }
  await clickNotification() // 点击旧 NEW 消息也须使用服务端最新状态
  assert.match(textContent(threatTree), /IN_PROGRESS/)
  assert.equal(nativeInput.draft, '保留用户草稿')
  assert.equal(draftRequests.length, 2)
  await clickNotification()
  const readyEvent = { ...pendingEvent, eventKey: 'ready', type: 'AI_INVESTIGATION_READY', status: '',
    conclusion: '已确认是正常登录。', investigation: '已核查账号及登录来源。', receivedAt: now + 2, isRead: true }
  responseNotifications.items = [readyEvent, runningEvent, pendingEvent]
  stateRow = { ...stateRow, state: 'completed', judgeStatus: 'DONE', summary: '已确认是正常登录。', verdict: 'BENIGN', confidence: 0.55 }
  await clickNotification()
  assert.match(textContent(threatTree), /已研判/)
  assert.match(textContent(threatTree), /已确认是正常登录。/)
  assert.match(textContent(threatTree), /55%/)
  assert.match(textContent(threatTree), /研判结论：正常行为/)
  assert.doesNotMatch(textContent(threatTree), /BENIGN/)
  assert.equal(withinNotification('soc-notification__conclusion')[0].props['data-tone'], 'safe')
  assert.equal(textContent(withinNotification('soc-notification__state-note')[0]), '已研判')
  assert.match(textContent(notificationToggle()), /^正常行为已研判/, '已完成卡片优先展示中文结论')
  assert.equal(draftRequests.length, 2)

  await clickNotification()
  stateRow = { ...stateRow, state: 'stale', verdict: 'SUSPICIOUS' }
  await clickNotification()
  assert.match(textContent(notificationToggle()), /待复核结论：可疑/)
  assert.doesNotMatch(textContent(notificationToggle()), /上次结论|研判结论|SUSPICIOUS/)
  assert.equal(withinNotification('soc-notification__state')[0].props['data-tone'], 'stale')
  assert.equal(withinNotification('soc-notification__conclusion')[0].props['data-tone'], 'warning')
  assert.equal(nativeInput.draft, '保留用户草稿')
  assert.equal(draftRequests.length, 2)

  await clickNotification()
  responseNotifications.items = [{ ...pendingEvent, status: '' }]
  stateRow = { ...stateRow, state: 'unknown', judgeStatus: '', summary: '' }
  await clickNotification()
  assert.match(textContent(threatTree), /状态待确认/)
  assert.equal(draftRequests.length, 2)
  await clickNotification()
  responseNotifications.items = [pendingEvent]
  notificationFailure = true
  await clickNotification()
  assert.match(textContent(threatTree), /暂时无法确认研判状态/)
  assert.equal(draftRequests.length, 2)
  notificationFailure = false
  stateRow = { ...stateRow, state: 'pending', canDraft: true }
  await clickNotification()
  draftResult = 'blocked'
  await clickNotification()
  assert.match(textContent(threatTree), /输入框暂不可编辑/)
  assert.equal(draftRequests.length, 3)
  await clickNotification()
  draftResult = 'applied'
  await clickNotification()
  assert.equal(draftRequests.length, 4, '未成功填入时不应进入冷却')
  assert.match(nativeInput.draft, /^保留用户草稿\n请研判以下威胁事件：/)

  // 网络响应晚于收起或卸载时，不得再写入草稿。
  await clickNotification()
  nativeInput.draft = ''
  now += 3001
  let releaseNotification
  notificationGate = new Promise(resolve => { releaseNotification = resolve })
  notificationToggle().props.onClick()
  threatTree = renderThreat()
  notificationToggle().props.onClick()
  threatTree = renderThreat()
  releaseNotification()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(draftRequests.length, 4)
  notificationGate = new Promise(resolve => { releaseNotification = resolve })
  notificationToggle().props.onClick()
  cleanupThreat()
  releaseNotification()
  await new Promise(resolve => setImmediate(resolve))
  notificationGate = undefined
  assert.equal(draftRequests.length, 4)

  // 面板重挂载不应绕过同一会话的冷却。
  states = []; effects = []
  now += 3001
  renderThreat()
  const cleanupRemount = effects[0]()
  await new Promise(resolve => setImmediate(resolve))
  effects = undefined
  threatTree = renderThreat()
  await clickNotification()
  assert.equal(draftRequests.length, 5)
  cleanupRemount()
  nativeInput.draft = ''
  states = []; effects = []
  renderThreat()
  const cleanupAgain = effects[0]()
  await new Promise(resolve => setImmediate(resolve))
  effects = undefined
  threatTree = renderThreat()
  await clickNotification()
  assert.equal(draftRequests.length, 5)
  cleanupAgain()

  // 自动刷新不能让正在展开的卡片丢弃有效状态，临时失败可在同一次展开中恢复。
  states = []; effects = []
  now += 3001
  nativeInput.draft = '用户草稿'
  stateRow = { ...stateRow, state: 'pending', judgeStatus: '', canDraft: true, fresh: true }
  renderThreat()
  const cleanupPollingRace = effects[0]()
  await new Promise(resolve => setImmediate(resolve))
  effects = undefined
  threatTree = renderThreat()
  let releaseClick
  const clickGate = new Promise(resolve => { releaseClick = resolve })
  const raceQueries = []
  stateRequest = async body => {
    raceQueries.push(body)
    if (body.refresh) await clickGate
    return { ok: true, json: async () => ({ items: [stateRow] }) }
  }
  const beforeRace = draftRequests.length
  notificationToggle().props.onClick()
  threatTree = renderThreat()
  for (const callback of intervalCallbacks.values()) callback()
  await new Promise(resolve => setImmediate(resolve))
  releaseClick()
  await new Promise(resolve => setImmediate(resolve))
  threatTree = renderThreat()
  assert.equal(draftRequests.length, beforeRace + 1, '后台轮询不能取消展开卡片的填写')
  assert.match(nativeInput.draft, /^用户草稿\n请研判以下威胁事件：INC-QUICK-001/)
  assert.equal(raceQueries.filter(body => !body.refresh).length, 0, '点击核对期间应跳过同一事件的轮询')

  await clickNotification()
  now += 3001
  nativeInput.draft = ''
  let transientQueries = 0
  stateRequest = async () => {
    transientQueries++
    return { ok: true, json: async () => ({ items: [transientQueries === 1
      ? { ...stateRow, canDraft: false, fresh: false, error: 'query_unavailable' } : stateRow] }) }
  }
  await clickNotification()
  assert.equal(transientQueries, 2, '临时查询失败后在当前展开中重试一次')
  assert.equal(draftRequests.length, beforeRace + 2)
  assert.match(nativeInput.draft, /^请研判以下威胁事件：INC-QUICK-001/)

  // 重试期间收起卡片，或状态已变为研判中，均不能填入。
  await clickNotification()
  now += 3001
  nativeInput.draft = ''
  transientQueries = 0
  let releaseRetry
  const retryGate = new Promise(resolve => { releaseRetry = resolve })
  stateRequest = async () => {
    transientQueries++
    if (transientQueries > 1) await retryGate
    return { ok: true, json: async () => ({ items: [transientQueries === 1
      ? { ...stateRow, canDraft: false, fresh: false, error: 'query_unavailable' } : stateRow] }) }
  }
  await clickNotification()
  assert.equal(transientQueries, 2)
  await clickNotification()
  releaseRetry()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(draftRequests.length, beforeRace + 2)
  stateRow = { ...stateRow, state: 'running', judgeStatus: 'IN_PROGRESS', canDraft: false }
  transientQueries = 0
  stateRequest = async () => ({ ok: true, json: async () => ({ items: [++transientQueries === 1
    ? { ...stateRow, fresh: false, error: 'query_unavailable' } : stateRow] }) })
  await clickNotification()
  assert.equal(transientQueries, 2)
  assert.equal(draftRequests.length, beforeRace + 2)
  assert.equal(nativeInput.draft, '')
  stateRequest = undefined
  cleanupPollingRace()

  // 同一卡片在后台状态变化后前移，保持展开；延迟已读响应不能覆盖较新的状态。
  states = []; effects = []
  now += 1000
  const targetKey = 'incident:INC-QUICK-001'
  const otherKey = 'incident:INC-OTHER'
  responseNotifications.items = [
    { ...pendingEvent, eventKey: otherKey, incidentId: 'INC-OTHER', receivedAt: now + 20, updatedAt: now + 20, isRead: true },
    { ...pendingEvent, eventKey: targetKey, receivedAt: now + 10, updatedAt: now + 10, isRead: false },
  ]
  let updatedState = { ...stateRow, state: 'running', canDraft: false, judgeStatus: 'IN_PROGRESS', updatedAt: 0 }
  stateRequest = async body => ({ ok: true, json: async () => ({ items: body.incidentIds.map(id => id === stateRow.incidentId
    ? updatedState : { ...updatedState, incidentId: id, updatedAt: 0 }) }) })
  renderThreat()
  const cleanupUpdates = effects[0]()
  await new Promise(resolve => setImmediate(resolve))
  effects = undefined
  threatTree = renderThreat()
  const keys = () => nodes(threatTree, node => node.type === 'article').map(node => node.props['data-event-key'])
  assert.deepEqual(keys(), [otherKey, targetKey])
  let releaseRead
  readGate = new Promise(resolve => { releaseRead = resolve })
  notificationToggle(targetKey).props.onClick()
  await new Promise(resolve => setImmediate(resolve))
  threatTree = renderThreat()
  assert.equal(notificationToggle(targetKey).props['aria-expanded'], true)
  updatedState = { ...updatedState, state: 'completed', judgeStatus: 'DONE', verdict: 'ATTACK', summary: '已确认攻击。', updatedAt: now + 100 }
  const draftBeforeUpdate = nativeInput.draft
  for (const callback of intervalCallbacks.values()) callback()
  await new Promise(resolve => setImmediate(resolve))
  threatTree = renderThreat()
  assert.deepEqual(keys(), [targetKey, otherKey])
  assert.equal(notificationToggle(targetKey).props['aria-expanded'], true, '更新前移后保持原卡片展开')
  assert.match(textContent(notificationToggle(targetKey)), /^攻击已研判/)
  assert.equal(withinNotification('soc-notification__conclusion', targetKey)[0].props['data-tone'], 'danger')
  assert.equal(withinNotification('soc-notification__unread-dot', targetKey).length, 1, '真实告警的红签与蓝色未读提醒并存')
  assert.match(textContent(threatTree), /已确认攻击。/)
  releaseRead()
  await new Promise(resolve => setImmediate(resolve))
  readGate = undefined
  threatTree = renderThreat()
  assert(nodes(threatTree, node => node.type === 'article' && node.props['data-event-key'] === targetKey)[0].props.className.includes('soc-notification--unread'))
  for (const callback of intervalCallbacks.values()) callback()
  await new Promise(resolve => setImmediate(resolve))
  threatTree = renderThreat()
  assert.deepEqual(keys(), [targetKey, otherKey], '无变化的轮询保持排序，旧通知快照不能覆盖状态更新时间')
  assert.equal(nativeInput.draft, draftBeforeUpdate, '后台更新不填写输入框')
  assert.equal(nodes(threatTree, node => node.type === 'article').length, 2)
  cleanupUpdates()
  stateRequest = undefined
  // 每个位置独立读取图标配置；非法地址及加载失败仍使用内置图标。
  pageDocument.baseURI = 'http://localhost/'
  async function renderConfigured(component) {
    states = []; cursor = 0; effects = []
    component()
    const cleanups = effects.map(effect => effect())
    effects = undefined
    await new Promise(resolve => setImmediate(resolve))
    cursor = 0
    const result = component()
    cleanups.forEach(cleanup => cleanup?.())
    return result
  }
  const configuredHero = await renderConfigured(() => entries.get('conversation.hero.brand.mark')())
  assert.equal(resolveIcon(configuredHero.props.children[0]).props.src, 'http://localhost/icons/hero.png')
  const configuredOverview = await renderConfigured(() => overviewNode.type({ ...overviewNode.props, overview: responseOverview }))
  assert.deepEqual(nodes(configuredOverview, node => node.type?.name === 'AgentIcon').map(node => resolveIcon(node).props.src),
    ['main', ...responseOverview.roles.map(role => role.id)].map(id => `http://localhost/icons/${id}.png`))
  storage.delete('dsh.securityOperations.digitalEmployees.v1')
  let configuredEmployees = await renderConfigured(render)
  nodes(configuredEmployees, node => node.props?.role === 'tab' && textContent(node).includes('数字员工'))[0].props.onClick()
  configuredEmployees = render()
  assert.deepEqual(nodes(configuredEmployees, node => node.type?.name === 'AgentIcon').map(node => resolveIcon(node).props.src),
    ['http://localhost/icons/threat.png', 'http://localhost/icons/fault.png'])
  const Icon = configuredHero.props.children[0].type
  assert.match(Icon({ src: 'javascript:alert(1)', size: 40 }).props.src, /^data:image\/gif;/)
  const failedImage = { src: 'broken', onerror() {} }
  Icon({ src: '/missing.png', size: 40 }).props.onError({ currentTarget: failedImage })
  assert.match(failedImage.src, /^data:image\/gif;/)
  assert.equal(failedImage.onerror, null)
})
