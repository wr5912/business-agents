import { createHash, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { runtimeRequire } from './runtime-require.mjs';
import { safeResourceId, selectInspectionRuns, selectTroubleshootingRun, selectTroubleshootingArtifact, troubleshootingReportSource, troubleshootingChatSource, selectFaultChild, faultReportSource, mainFaultReportSource, selectSavedSecurityReport } from './security-report-source.mjs';
import { renderInspectionChat } from './inspection-report-card/presentation.mjs';
import { renderInspectionDelivery } from './inspection-report-card/template.mjs';
import { registerDeviceStatus } from './device-status-runtime.mjs';
import { inspectionIntent, inspectionResultQuestion, isOrdinaryRoutine, namedInspectionRegion } from './inspection-preparation-runtime.mjs';
import { businessAccessRequest, deviceOfflineRequest } from './cross-module-evidence.mjs';
import { faultRunSummary, inspectionRunSummary, securityRunState } from './security-run-summary.mjs';
import { instanceFallbackMode, instanceProbeInput, instanceProbeMode, instanceProbeNeeded, instanceProbeSummary, observeInstanceEndpoint, observeInstanceListener, readProbeNodeIp } from './fault-endpoint-probe.mjs';
import { accessEvidenceScope, faultContinuationIntent, faultSupplementSummary, mergeAccessChecks, planAccessChecks, planDeviceOfflineChecks, planFaultSupplement, runAccessChecks, supportsAccessChecks } from './fault-field-verification.mjs';
import { socEndpointObservations } from './fault-endpoint-observations.mjs';
import { observeOriginalTcp } from './source-tcp-runtime.mjs';
import { createFaultLogReader, liveReviewLine, reviewLiveAccess } from './fault-live-review.mjs';
import { accessRequestDirection, inspectionLookup, inventoryResolutionText, inventoryTargetForTurn, literalAccessParameters, namedAccessEndpoints, namedAccessProgress, registerInputTargetResolution, selectedAssetTargets, TARGET_RESOLUTION } from './input-target-resolution.mjs';
export const name = 'security-report-runtime';
export const inject = ['tools'];
const record = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
function service(ctx, name, method) {
    const value = ctx.get(name);
    if (typeof value?.[method] !== 'function')
        throw new Error(`报告功能不可用：DSH 服务 ${name}.${method} 未就绪；普通对话不受影响`);
    return value;
}
async function readFaultDetails(origin, run, read) {
    const entries = run.artifacts?.filter((item) => item?.id === 'details') ?? [];
    const entry = entries[0];
    const kind = run.workflow === 'troubleshooting-device-offline' ? 'device-offline' : 'business-access';
    if (entries.length !== 1 || entry.filename !== `${kind}-details.json` || entry.contentType !== 'application/json'
        || !Number.isSafeInteger(entry.bytes) || entry.bytes <= 0 || entry.bytes > 16 * 1024 * 1024)
        throw new Error('原排故明细未就绪');
    const value = await read(entry.id);
    if (typeof value.body !== 'string' || value.filename !== entry.filename || value.contentType !== entry.contentType
        || value.run_id !== undefined && value.run_id !== run.run_id || value.id !== undefined && value.id !== entry.id
        || value.artifactId !== undefined && value.artifactId !== entry.id || Buffer.byteLength(value.body) !== entry.bytes
        || value.bytes !== undefined && value.bytes !== entry.bytes)
        throw new Error('明细与原排故运行不一致');
    const digest = createHash('sha256').update(value.body).digest('hex');
    if ([entry.sha256, value.sha256].some(expected => expected !== undefined && expected !== digest))
        throw new Error('原排故明细摘要不一致');
    const detail = JSON.parse(value.body);
    if (detail.run_id !== run.run_id || detail.kind !== kind)
        throw new Error('明细与原排故运行不一致');
    if (kind === 'device-offline' && [entry, value, detail].some(record => ['session_id', 'sessionId', 'parent_session_id', 'parentSessionId'].some(key => Object.hasOwn(record, key) && record[key] !== origin.parent_session_id)))
        throw new Error('明细与原排故会话不一致');
    return { detail, digest };
}
function faultToolErrorReason(result) {
    const raw = typeof result.error?.message === 'string' ? result.error.message
        : (result.content ?? []).filter((part) => part?.type === 'text').map((part) => part.text).join('\n');
    const reason = raw
        .replace(/-----BEGIN [^-]*(?:PRIVATE KEY|SECRET)[^-]*-----[\s\S]*?-----END [^-]+-----/g, '[已隐藏]')
        .replace(/\bBearer\s+[^\s"'<>]+/gi, 'Bearer [已隐藏]')
        .replace(/((?:password|passwd|access[_-]?token|refresh[_-]?token|token|api[_-]?key|secret|credential|cookie)\s*["']?\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;&<>]+)/gi, '$1[已隐藏]')
        .slice(0, 800);
    return reason || '原生工具未返回具体原因';
}
function faultReadFailure(operation, result) {
    return new Error(`原故障组合读取失败（${operation}）：${faultToolErrorReason(result)}。未保存，也不会回退旧报告。`);
}
// 独立包的原生 MCP 挂载不经过旧 resolver 的注册计数；用当前受信组目录核对来源与真实可见工具。
async function inspectionBindings(ctx, agent) {
    service(ctx, 'mcpSessionManager', 'resolveTool');
    const group = 'inspection-compositions';
    const names = ['inspection_status', 'inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability', 'inspection_routine', 'inspection_deep', 'get_composition_run', 'get_composition_artifact'];
    const bound = new Map();
    for (const raw of names) {
        const actual = ctx.get('mcpSessionManager').resolveTool(group, raw);
        if (actual && ctx.tools.get(actual, agent))
            bound.set(raw, actual);
    }
    let assertCurrent = () => { };
    if (bound.size !== names.length && ctx.get('mcpSessionManager').listGroupTools && ctx.get('mcpSessionManager').currentGroup) {
        const current = ctx.get('mcpSessionManager').currentGroup(group, 2);
        if (current?.targetDigest) {
            const catalog = await ctx.get('mcpSessionManager').listGroupTools(group, 2);
            const target = catalog?._meta?.['io.deepseek.dsh/mcp-group-target'];
            assertCurrent = () => {
                if (ctx.get('mcpSessionManager').currentGroup(group, 2)?.targetDigest !== current.targetDigest)
                    throw new Error('巡检分组来源已变化，未导出报告');
            };
            assertCurrent();
            if (target?.version !== 2 || target.digest !== current.targetDigest)
                throw new Error('巡检目录与当前分组来源不一致');
            for (const tool of catalog.tools ?? []) {
                const owner = tool?._meta?.['io.deepseek.dsh/mcp-group-tool'];
                if (owner?.kind !== 'tool' || owner.serverId !== 'platform-compositions' || !names.includes(owner.sourceName))
                    continue;
                const joined = `mcp__${group}__${tool.name}`;
                const normalized = joined.replace(/[^A-Za-z0-9_-]/g, '_');
                const actual = normalized === joined && normalized.length <= 64 ? normalized
                    : `${normalized.slice(0, 51)}_${createHash('sha256').update(`${group}\0${tool.name}`).digest('hex').slice(0, 12)}`;
                if (ctx.tools.get(actual, agent))
                    bound.set(owner.sourceName, actual);
            }
        }
    }
    return { bound, assertCurrent };
}
// 故障报告在独立 DSH 中沿原生挂载组读取；不修改平台 resolver，
// 不凭公开名称单独授权，目录来源和当前可见工具必须同时匹配。
async function faultBindings(ctx, agent) {
    const group = 'troubleshooting-compositions';
    const names = ['get_composition_run', 'get_composition_artifact'];
    const bound = new Map();
    const readers = new Map();
    const manager = ctx.get('mcpSessionManager');
    for (const raw of names) {
        const actual = ctx.get('mcpSessionManager')?.resolveTool?.(group, raw);
        if (actual && ctx.tools.get(actual, agent))
            bound.set(raw, actual);
    }
    let assertCurrent = () => { };
    if ((bound.size !== names.length || manager?.callGroupTool) && manager?.listGroupTools && manager?.currentGroup) {
        const current = ctx.get('mcpSessionManager').currentGroup(group, 2);
        if (current?.targetDigest) {
            const catalog = await ctx.get('mcpSessionManager').listGroupTools(group, 2);
            const target = catalog?._meta?.['io.deepseek.dsh/mcp-group-target'];
            assertCurrent = () => {
                if (ctx.get('mcpSessionManager').currentGroup(group, 2)?.targetDigest !== current.targetDigest)
                    throw new Error('故障分组来源已变化，未导出报告');
            };
            assertCurrent();
            if (target?.version !== 2 || target.digest !== current.targetDigest)
                throw new Error('故障目录与当前分组来源不一致');
            if (manager.callGroupTool)
                bound.clear();
            for (const tool of catalog.tools ?? []) {
                const owner = tool?._meta?.['io.deepseek.dsh/mcp-group-tool'];
                if (owner?.kind !== 'tool' || owner.serverId !== 'platform-compositions' || !names.includes(owner.sourceName))
                    continue;
                const joined = `mcp__${group}__${tool.name}`;
                const normalized = joined.replace(/[^A-Za-z0-9_-]/g, '_');
                const actual = normalized === joined && normalized.length <= 64 ? normalized
                    : `${normalized.slice(0, 51)}_${createHash('sha256').update(`${group}\0${tool.name}`).digest('hex').slice(0, 12)}`;
                const visible = ctx.tools.get(actual, agent);
                if (visible) {
                    bound.set(owner.sourceName, actual);
                    if (manager.callGroupTool) {
                        const { createMcpToolDefinition } = runtimeRequire()('@deepseek-ai/dsh-mcp-client');
                        readers.set(owner.sourceName, { visible, definition: createMcpToolDefinition(ctx, {
                                name: actual, rawName: tool.name, inputSchema: tool.inputSchema, outputSchema: tool.outputSchema,
                                async call(args, execution) {
                                    assertCurrent();
                                    const result = await manager.callGroupTool(group, 2, tool.name, args, { 'io.deepseek.dsh/mcp-group-target': { version: 2, digest: current.targetDigest } }, execution);
                                    assertCurrent();
                                    // 组内服务保留 JS 可选字段；沿 MCP 的 JSON 线格式去掉
                                    // 未定义属性，与原 HTTP 回执一致，再由原生 Schema 校验。
                                    return JSON.parse(JSON.stringify(result));
                                },
                            }) });
                    }
                }
            }
        }
    }
    return { bound, readers, assertCurrent };
}
function toolPayload(value) {
    if (value?.isError === true)
        throw new Error('报告读取失败，未生成下载文件');
    if (record(value?.structuredContent))
        value = value.structuredContent;
    else if (Array.isArray(value?.content)) {
        const text = value.content.filter((part) => part?.type === 'text').map((part) => part.text).join('');
        try {
            value = JSON.parse(text);
        }
        catch {
            throw new Error('报告服务未返回完整的结构化产物');
        }
    }
    return value;
}
/** MCP 的公开 JSON 回执；工具错误、业务错误和无法解码均不成为报告。 */
export function reportValue(value) {
    value = toolPayload(value);
    if (record(value) && Object.hasOwn(value, 'code')) {
        if (String(value.code) !== '200')
            throw new Error('报告服务返回业务失败，未生成下载文件');
        value = value.data;
    }
    // 平台组合查询使用ok/result；失败或缺失产物不能作为已读取的报告。
    if (record(value) && Object.hasOwn(value, 'ok')) {
        if (value.ok !== true || !record(value.result))
            throw new Error('平台报告读取失败或缺少完整产物');
        value = value.result;
    }
    if (!record(value))
        throw new Error('报告产物回执无效');
    if (value.isError === true)
        throw new Error('报告读取失败，未生成下载文件');
    return value;
}
function reportCardRunId(text) {
    if (!text.trimStart().startsWith('{'))
        return undefined;
    let value;
    try {
        value = JSON.parse(text);
    }
    catch {
        if (!/inspection_report_event|inspection-report-event\//u.test(text))
            return undefined;
    }
    if (record(value) && value.type !== 'inspection_report_event' && !String(value.schema ?? '').startsWith('inspection-report-event/'))
        return undefined;
    if (!record(value) || Object.keys(value).length !== 4 || value.type !== 'inspection_report_event'
        || value.schema !== 'inspection-report-event/v1' || value.action !== 'download_report' || !safeResourceId(value.runId)) {
        throw new Error('报告卡下载事件无效，未写入文件');
    }
    return value.runId;
}
function reportSession(agent) {
    const session = agent?.session;
    if (!agent?.id || session?.id !== agent.id || (session.header?.delegationDepth ?? 0) !== 0
        || typeof session.snapshotEvents !== 'function')
        throw new Error('报告仅能由当前真实主会话生成');
    return { agent, events: session.snapshotEvents() };
}
function requestText(user) {
    const content = user?.data?.content;
    return typeof content === 'string' ? content : Array.isArray(content)
        ? content.filter((part) => part?.type === 'text').map((part) => part.text).join('') : '';
}
function reportIntent(text, allowCurrentResult) {
    const requested = /(?:生成|导出|下载|保存|提供|交付|输出|给我|给出|出具|发我|发给我|附上)[^，。！？；;,\n]*(?:报告|HTML)|(?:报告|HTML)[\s\S]{0,20}(?:生成|导出|下载|保存|给我|给出|出具|发我|发给我)/iu.test(text);
    const inquiryOnly = /^\s*(?:(?:(?:请问|请(?:介绍|说明|解释))\s*)?(?:如何|怎么|怎样)[\s\S]*(?:报告|HTML)|(?:请问\s*)?(?:本次|这次)?(?:完整|巡检)?(?:报告|HTML)\s*(?:如何|怎么|怎样)[\s\S]*|请(?:介绍|说明|解释)[\s\S]{0,20}(?:报告|HTML)[\s\S]{0,20}(?:步骤|方法|用途|格式|内容))[\s\S]*$/iu.test(text);
    const declined = /(?:不要|禁止|无需|不需要|暂不|先不|别|取消|停止)[\s\S]{0,8}(?:生成|导出|下载|保存|提供|交付|输出|给我|给出|出具|发我|发给我|附上|报告|HTML)/iu.test(text);
    const downloadExisting = /(?:下载|导出)[^，。！？；;,\n]*(?:报告|HTML)|(?:报告|HTML)[\s\S]{0,20}(?:下载|导出)/iu.test(text)
        && /(?:刚才|上次|先前|此前|已有|已(?:生成|导出|保存)|原(?:有|始)?(?:的)?(?:HTML|报告|文件)|同一(?:份|个)?)/iu.test(text);
    const declinedCreation = /(?:不要|禁止|无需|不需要|暂不|先不|别|取消|停止)[^，。！？；;,\n]{0,8}(?:生成|重建|重绘)/iu.test(text);
    const declinedTransfer = /(?:不要|禁止|无需|不需要|暂不|先不|别|取消|停止)[^，。！？；;,\n]{0,8}(?:下载|导出|保存|提供|交付|输出|给我|给出|出具|发我|发给我|附上)/iu.test(text);
    const reuseOnly = downloadExisting && declinedCreation && !declinedTransfer;
    if (inquiryOnly || declinedTransfer || declined && !reuseOnly || !requested && !allowCurrentResult()) {
        throw new Error('当前请求没有报告生成或下载意图，未写入文件');
    }
    return reuseOnly;
}
export function requireReportRequest(exec, allowCurrentResult) {
    const { agent, events } = reportSession(exec?.agent);
    const user = events.findLast(event => event?.type === 'user/message' && event.data?.source?.kind === 'user');
    if (!user?.data?.id)
        throw new Error('当前请求没有报告生成或下载意图，未写入文件');
    const text = requestText(user);
    const eventRunId = reportCardRunId(text);
    if (eventRunId !== undefined) {
        if (!Number.isSafeInteger(user.seq) || user.seq < 0)
            throw new Error('报告卡下载事件缺少有效会话序号，未写入文件');
        return { agent, events, user, reuseOnly: false, eventRunId, eventRequestSeq: user.seq };
    }
    const reuseOnly = reportIntent(text, () => allowCurrentResult?.(agent, events, user, text) === true);
    return { agent, events, user, reuseOnly, eventRunId: undefined, eventRequestSeq: undefined };
}
const inspectionStarts = new Set(['status', 'baseline', 'vulnerabilities', 'reachability', 'routine', 'deep']
    .map(kind => `mcp__inspection-compositions__inspection_${kind}`));
const exportTool = 'export_security_report';
const accessEvidenceTool = 'collect_secops_access_evidence';
// 平台组合预算 36 分钟，报告工具额外留出终态读取和附件保存时间。
const inspectionWaitMs = 37 * 60_000;
const runningStatuses = new Set(['accepted', 'pending', 'queued', 'running', 'in_progress']);
const resumeInspectionRequest = /^\s*(?:请\s*)?继续(?:巡检)?[。！!\s]*$/u;
const resumeFaultRequest = /^\s*(?:请\s*)?继续(?:排故|排查|诊断|故障排查)?[。！!\s]*$/u;
const faultStarts = new Set(['diagnose_business_access', 'diagnose_device_offline']
    .map(tool => `mcp__troubleshooting-compositions__${tool}`));
const faultWaitMs = 75_000;
const faultRunStillRunning = '排故仍在执行，可回复“继续排故”查询原运行。';
function inspectionExecutionRequested(text) {
    return /巡检|基线|可达性|业务互联|漏洞|(?:设备|在线|离线)状态|^\s*(?:请)?确认/u.test(text)
        && !/^\s*\[SCHEDULE REMINDER/u.test(text)
        && !/^\s*(?:请\s*)?(?:取消|停止|暂不|先不|不(?:做|执行|启动|开始|运行))/u.test(text)
        && !/^\s*(?:(?:请问|请)\s*)?(?:(?:只|仅)(?:咨询|问|了解|查看|查询|预览)|如何|怎么|怎样)/u.test(text)
        && !/巡检\s*(?:如何|怎么|怎样|有哪些|包括哪些)|(?:不要|不用|无需|不需要|暂不|先不|别|取消|停止|不(?:做|执行|启动|开始|运行))[^，。！？；;,\n]{0,12}巡检/u.test(text);
}
function inspectionResultRequested(text) {
    return text.includes('巡检') && inspectionExecutionRequested(text);
}
function currentInspectionEvents(events, user) {
    const start = events.findLast(e => e.type === 'turn/start');
    if (!start || user.seq <= start.seq)
        return [];
    return events.filter(e => e.seq > user.seq && e.data.turn === start.data.turn);
}
const inspectionRequest = (events) => events.findLast(event => event.type === 'user/message' && ['user', 'schedule'].includes(event.data?.source?.kind));
function scheduledInspectionPrompt(text) {
    const lines = text.split('\n');
    if (!/^\[SCHEDULE REMINDER(?: BATCH)?\]$/u.test(lines[0]))
        return '';
    const field = (prefix) => lines.find(line => line.startsWith(prefix))?.slice(prefix.length);
    const batch = field('reminders_json: ');
    const reminders = batch === undefined ? [{
            reminder_prompt: JSON.parse(field('reminder_prompt_json: ') ?? 'null'),
            schedule_id: JSON.parse(field('schedule_id_json: ') ?? 'null'), occurrence_at: field('occurrence_at: '),
        }] : JSON.parse(batch);
    if (!Array.isArray(reminders) || reminders.length !== 1)
        return '';
    const reminder = reminders[0];
    return typeof reminder?.schedule_id === 'string' && reminder.schedule_id
        && Number.isFinite(Date.parse(reminder.occurrence_at)) && typeof reminder.reminder_prompt === 'string'
        ? reminder.reminder_prompt : '';
}
function resumableInspection(events, start, lookup) {
    const prior = events.filter(event => event.seq < start.seq);
    const previousStart = prior.findLast(event => event.type === 'turn/start');
    const previousEnd = prior.findLast(event => event.type === 'turn/end');
    if (!previousStart || !previousEnd || previousEnd.data.turn !== previousStart.data.turn)
        return;
    const previousUser = inspectionRequest(prior);
    if (!previousUser?.data?.id || previousUser.seq <= previousStart.seq || previousUser.seq >= previousEnd.seq)
        return;
    const prompt = previousUser.data.source.kind === 'schedule' ? scheduledInspectionPrompt(requestText(previousUser)) : requestText(previousUser);
    const previousTurn = prior.filter(event => event.seq > previousUser.seq && event.seq < previousEnd.seq && event.data.turn === previousStart.data.turn);
    const delivery = previousTurn.findLast(event => event.type === 'tool/call' && event.data.name === exportTool
        && /^inspection-report-[\da-f-]{36}$/iu.test(event.data.callId));
    const attempted = delivery ? JSON.parse(delivery.data.arguments) : undefined;
    const failedDelivery = delivery && previousTurn.some(event => event.type === 'tool/result' && event.seq > delivery.seq
        && event.data.step === delivery.data.step && event.data.message?.toolCallId === delivery.data.callId
        && event.data.message?.source?.kind === 'tool' && event.data.message.source.callId === delivery.data.callId
        && event.data.message.isError === true);
    const reason = previousEnd.data.reason;
    if (!failedDelivery && !['max-tokens', 'aborted', 'interrupted'].includes(reason?.kind)
        && reason?.error?.code !== 'CONTEXT_WINDOW_EXCEEDED')
        return;
    if (resumeInspectionRequest.test(prompt) && previousUser.data.source.kind === 'user') {
        if (attempted?.kind !== 'inspection' || typeof attempted.run_id !== 'string')
            return;
        return selectInspectionRuns(prior, attempted.run_id, lookup)[0];
    }
    if (!inspectionExecutionRequested(prompt) || reportIntent(prompt, () => true))
        return;
    const [run] = selectInspectionRuns(previousTurn, undefined, lookup);
    return !attempted || attempted.kind === 'inspection' && attempted.run_id === run.run_id ? run : undefined;
}
function inspectionSource(ctx, agent, turn, step, canonical) {
    try {
        const { events } = reportSession(agent);
        const user = inspectionRequest(events);
        const start = events.findLast((e) => e.type === 'turn/start');
        if (start?.data.turn !== turn || !user?.data?.id || user.seq <= start.seq)
            return undefined;
        const lookup = (name) => ctx.tools.get(name, agent) ? canonical(name) : undefined;
        const text = requestText(user);
        if (step === 1) {
            if (user.data.source.kind !== 'user' || !resumeInspectionRequest.test(text))
                return undefined;
            const run = resumableInspection(events, start, lookup);
            return run && { runId: run.run_id, workflow: run.workflow, sourceId: user.data.id, resumed: true };
        }
        const scheduled = user.data.source.kind === 'schedule';
        const prompt = scheduled ? scheduledInspectionPrompt(text) : text;
        if (!inspectionExecutionRequested(prompt) || scheduled && !inspectionResultRequested(prompt) || reportIntent(prompt, () => true))
            return undefined;
        const scoped = currentInspectionEvents(events, user);
        const calls = scoped.filter((e) => e.type === 'tool/call');
        if (calls.some((e) => e.data.name === exportTool)
            || !calls.some((e) => e.data.step === step - 1 && inspectionStarts.has(lookup(e.data.name) ?? '')))
            return undefined;
        try {
            const [run] = selectInspectionRuns(scoped, undefined, lookup);
            return !scheduled || run.workflow === 'inspection-routine' ? { runId: run.run_id, workflow: run.workflow, sourceId: user.data.id } : undefined;
        }
        catch {
            return { runId: '', workflow: '', sourceId: user.data.id, closingText: '本轮巡检启动未取得可核对回执，已保留原调用。' };
        }
    }
    catch {
        // 普通会话、无报告意图或来源不完整时保留原生模型路径。
        return undefined;
    }
}
function faultSource(agent, turn, step, canonical) {
    const { events } = reportSession(agent);
    const start = events.findLast(event => event.type === 'turn/start');
    const user = inspectionRequest(events);
    if (start?.data.turn !== turn || !user?.data?.id || user.seq <= start.seq || user.data.source.kind !== 'user')
        return undefined;
    const prompt = requestText(user);
    if (step === 1) {
        if (!resumeFaultRequest.test(prompt))
            return undefined;
        const prior = events.filter(event => event.seq < start.seq);
        const previous = inspectionRequest(prior);
        const end = prior.findLast(event => event.type === 'turn/end');
        const previousStart = prior.findLast(event => event.type === 'turn/start');
        if (!previous || !end || !previousStart || end.data.turn !== previousStart.data.turn
            || previous.seq <= previousStart.seq || previous.seq >= end.seq)
            return undefined;
        const run = selectTroubleshootingRun(agent.id, prior, undefined, canonical);
        if (!run)
            return undefined;
        const saved = selectSavedSecurityReport(agent.id, prior, 'fault', undefined, canonical);
        if (saved?.value.source?.run_id === run.run_id)
            return undefined;
        const delivery = prior.findLast(event => event.type === 'tool/call' && event.seq > previous.seq
            && event.data.turn === previousStart.data.turn && event.data.name === exportTool
            && typeof event.data.callId === 'string' && event.data.callId.startsWith('fault-report-'));
        if (delivery) {
            const args = JSON.parse(delivery.data.arguments);
            if (args.kind !== 'fault' || args.run_id !== run.run_id)
                return undefined;
            const receipt = prior.find(event => event.type === 'tool/result' && event.seq > delivery.seq
                && event.data.message?.source?.callId === delivery.data.callId);
            if (receipt && receipt.data.message.isError !== true)
                return undefined;
        }
        else if (run.request_seq !== previous.seq)
            return undefined;
        return { runId: run.run_id, workflow: run.workflow, sourceId: user.data.id, resumed: true };
    }
    const scoped = currentInspectionEvents(events, user);
    const calls = scoped.filter(event => event.type === 'tool/call');
    if (calls.some(event => event.data.name === exportTool)
        || !calls.some(event => event.data.step === step - 1 && faultStarts.has(canonical(event.data.name))))
        return undefined;
    try {
        if (!literalAccessParameters(prompt) && reportIntent(prompt, () => true))
            return undefined;
    }
    catch {
        return undefined;
    }
    try {
        const run = selectTroubleshootingRun(agent.id, events, undefined, canonical);
        if (run?.request_seq === user.seq)
            return { runId: run.run_id, workflow: run.workflow, sourceId: user.data.id };
    }
    catch {
        const call = calls.findLast(event => event.data.step === step - 1
            && canonical(event.data.name) === 'mcp__troubleshooting-compositions__diagnose_device_offline');
        const rejection = call && scoped.find(event => event.type === 'tool/result' && event.seq > call.seq
            && event.data.step === call.data.step && event.data.message?.source?.kind === 'tool'
            && event.data.message.source.callId === call.data.callId && event.data.message.toolCallId === call.data.callId
            && event.data.message.isError === true);
        const choice = rejection?.data.meta?.inspection_offline_choice;
        return { runId: '', workflow: '', sourceId: user.data.id, closingText: typeof choice === 'string' ? choice
                : '本轮排故启动未取得可核对回执，已保留原调用。' };
    }
    return undefined;
}
function operatorInspectionStart(prompt) {
    if (isOrdinaryRoutine(prompt))
        return 'inspection_routine';
    if (!/^(?:请\s*|帮我\s*|麻烦\s*)?(?:重新|再)?(?:做|进行|发起|启动|执行)?\s*(?:一(?:遍|次))?\s*(?:常规|深度)巡检[。！!]*$/u.test(prompt.trim()))
        return;
    return inspectionIntent(prompt);
}
function operatorFaultStart(prompt) {
    if (deviceOfflineRequest(prompt))
        return 'diagnose_device_offline';
    if ((businessAccessRequest(prompt) || namedAccessEndpoints(prompt)) && !/取消|停止|暂不|无需|先别|不要|(?:如何|怎么)(?:排查|诊断)/u.test(prompt))
        return 'diagnose_business_access';
}
function singleOfflineTarget(prompt) {
    const match = /^(?:(?:请|帮我|麻烦)\s*)*(?:(?:排查|诊断|查一下|看一下)\s*)?(?:(?:设备|主机|防火墙|交换机|路由器|终端)\s*)?(?:([\d.]+)\s*(?:这台(?:设备)?\s*)?(?:为什么|为何)|(?:为什么|为何)\s*([\d.]+))\s*(?:不在线|离线)$/u.exec(prompt);
    const target = match?.[1] ?? match?.[2];
    return target && isIP(target) === 4 ? target : undefined;
}
function operatorFaultQuestion(prompt) {
    return /^(?:请问|请|帮我)?\s*(?:我)?(?:先|首先)从(?:哪里|哪儿|哪项)查$/u.test(prompt) ? 'next'
        : /^(?:请问|请|帮我)?\s*(?:刚才|这次|目前|现在|已经)(?:的排故|的排查)?(?:查到|查出|排查出)(?:了)?(?:什么|哪些)(?:了|问题|结果)?$/u.test(prompt) ? 'progress' : undefined;
}
function operatorReportQuestion(prompt) {
    if (!/(?:刚才|本次|这次|同次|原)/u.test(prompt) || !/(?:巡检|排故|排查|故障)报告/u.test(prompt))
        return;
    try {
        reportIntent(prompt, () => false);
    }
    catch {
        return;
    }
    return /巡检报告/u.test(prompt) ? 'inspection' : 'fault';
}
function namedAccessDelivery(ctx, agent, sourceId, progress) {
    if (!progress)
        return;
    const base = { sourceId, kind: 'fault', runId: '', workflow: '' };
    if (progress.state === 'ready') {
        const operation = 'diagnose_business_access', group = 'troubleshooting-compositions';
        const name = ctx.get('mcpSessionManager')?.resolveTool?.(group, operation) ?? `mcp__${group}__${operation}`;
        if (!ctx.tools.get(name, agent))
            return { ...base, closingText: '当前实例没有可用的访问排故入口，本次未启动。' };
        const args = { ...progress.args, protocol: progress.args.protocol.toLowerCase() };
        return { ...base, start: { name, args }, requiresAdmission: true };
    }
    const closingText = progress.state === 'cancelled' ? '本次排故已取消。'
        : progress.state === 'submitted' ? '本次排故已提交，请查看原运行。'
            : progress.state === 'conflict' ? '收到的访问参数有冲突。请重新说清两端、协议和端口，本次未启动排故。'
                : progress.state === 'needs_source' ? candidatePrompt(progress.candidates, '源端设备') ?? sourceLookupText(progress.sourceState)
                    : progress.state === 'needs_target' ? candidatePrompt(progress.candidates, '目的设备') ?? '请提供准确的目的设备名或 IP。'
                        : `还需要${progress.missingText}。请在聊天中补充，本次还未启动排故。`;
    return { ...base, closingText };
}
function sourceLookupText(state) {
    if (['unavailable', 'failed', 'denied', 'incomplete'].includes(state ?? '')) {
        return '本次没能从 SOC 台账核实源端设备，排故还未启动。';
    }
    return '还不能确认从哪台设备访问。请提供准确的源设备名或 IP。';
}
function candidatePrompt(candidates, noun) {
    if (!candidates?.length)
        return;
    return `查到相似的${noun}。请确认你指的是哪一个。\n\n` + candidates
        .map((row, index) => `${index + 1}. ${row.hostname ?? row.name}${row.ip ? `（${row.ip}）` : ''}`).join('\n');
}
function inspectionLookupReply(receipt, selected, lookup) {
    const noun = lookup.role === 'device' ? '设备' : '区域';
    const meta = receipt?.data.meta ?? receipt?.data.message?.meta;
    if (receipt?.data.message?.isError !== true && meta?.deviceStatus)
        return '已展示所选范围内的设备状态，可展开查看依据。';
    if (selected?.state === 'confirmed')
        return '已经确认查询范围，本次未能读取设备状态。';
    const matches = candidatePrompt(selected?.candidates, noun);
    if (matches)
        return matches;
    if (selected?.state === 'not_found')
        return `SOC 台账未找到「${lookup.query}」。请补充准确的${noun}名称${lookup.role === 'device' ? '或 IP' : ''}。`;
    if (['unavailable', 'denied', 'failed', 'incomplete'].includes(selected?.state))
        return '本次未能从 SOC 台账核对查询范围。';
    return `请补充准确的${noun}名称${lookup.role === 'device' ? '或 IP' : ''}。`;
}
function operatorResultSource(ctx, agent, turn, step, canonical, inbound) {
    if (step !== 1)
        return;
    const { events } = reportSession(agent);
    const start = events.findLast(event => event.type === 'turn/start');
    if (start?.data.turn !== turn)
        return;
    const recorded = inspectionRequest(events);
    const user = inbound ? { data: inbound } : recorded && recorded.seq > start.seq ? recorded : undefined;
    if (!user?.data?.id || user.data.source.kind !== 'user' || Object.hasOwn(user.data.source, 'dshUiReceipt'))
        return;
    const prompt = requestText(user).trim().replace(/[。！？?!]+$/gu, '');
    const probe = instanceProbeMode(prompt);
    if (probe) {
        const base = { sourceId: user.data.id, kind: 'fault', runId: '', workflow: '' };
        try {
            const origin = selectTroubleshootingRun(agent.id, events.filter(event => event.seq < start.seq), undefined, canonical);
            if (origin?.workflow === 'troubleshooting-business-access') {
                return { ...base, runId: origin.run_id, workflow: origin.workflow, view: 'verification', intent: probe };
            }
        }
        catch { /* 按本会话原始运行核对，来源未知时保持未执行。 */ }
        return { ...base, closingText: '本会话没有可核对的原业务访问排故，实例侧探测未执行。' };
    }
    const inspection = inspectionResultQuestion(prompt);
    const continuation = faultContinuationIntent(prompt);
    const fault = operatorFaultQuestion(prompt) ?? continuation;
    const report = operatorReportQuestion(prompt);
    if (!inspection && !fault && !report) {
        const literal = literalAccessParameters(prompt);
        if (literal) {
            const operation = 'diagnose_business_access', group = 'troubleshooting-compositions';
            const name = ctx.get('mcpSessionManager')?.resolveTool?.(group, operation) ?? `mcp__${group}__${operation}`;
            if (ctx.tools.get(name, agent))
                return { sourceId: user.data.id, kind: 'fault', runId: '', workflow: '',
                    start: { name, args: literal }, requiresAdmission: true };
        }
        const accessContinuation = namedAccessDelivery(ctx, agent, user.data.id, namedAccessProgress(agent, user.data));
        if (accessContinuation)
            return accessContinuation;
        if (ctx.tools.get(TARGET_RESOLUTION, agent)) {
            const lookup = inspectionLookup(prompt);
            if (lookup)
                return { sourceId: user.data.id, kind: 'inspection', runId: '', workflow: '',
                    start: { name: TARGET_RESOLUTION, args: { [lookup.role]: lookup.query } }, resolveInput: 'inspection-lookup', lookup };
            const access = namedAccessEndpoints(prompt), inventory = inventoryTargetForTurn(agent, user.data);
            const region = namedInspectionRegion(prompt);
            const direct = !access ? accessRequestDirection(prompt) : undefined;
            const args = access ? {
                ...(!isIP(access.source) && { source: access.source }),
                ...(!isIP(access.target) && (access.parameters ? { target: access.target } : { service: access.target })),
            } : direct?.parameters && !(isIP(direct.source) && isIP(direct.target)) ? {
                ...(!isIP(direct.source) && { source: direct.source }),
                ...(!isIP(direct.target) && { target: direct.target }),
            } : inventory ? { device: inventory } : region ? { region } : undefined;
            if (args)
                return { sourceId: user.data.id, kind: access || direct ? 'fault' : 'inspection', runId: '', workflow: '',
                    start: { name: TARGET_RESOLUTION, args }, resolveInput: access ? 'access' : inventory ? 'inventory' : undefined };
        }
        const inspectionStart = operatorInspectionStart(prompt);
        const faultStart = operatorFaultStart(prompt);
        const operation = inspectionStart ?? faultStart;
        if (!operation)
            return;
        const kind = inspectionStart ? 'inspection' : 'fault';
        const group = inspectionStart ? 'inspection-compositions' : 'troubleshooting-compositions';
        const manager = ctx.get('mcpSessionManager');
        if (typeof manager?.resolveTool !== 'function')
            return;
        const actual = manager.resolveTool(group, operation);
        const visible = ctx.tools.get(actual ?? `mcp__${group}__${operation}`, agent);
        if (visible) {
            const target = faultStart === 'diagnose_device_offline' ? singleOfflineTarget(prompt) : undefined;
            if (!actual || !target)
                return;
            return { sourceId: user.data.id, kind, runId: '', workflow: '',
                start: { name: actual, args: { asset: { ip: target } } } };
        }
        const noun = inspectionStart === 'inspection_deep' ? '深度巡检' : inspectionStart ? '常规巡检'
            : faultStart === 'diagnose_device_offline' ? '设备离线诊断' : '业务访问诊断';
        const closingText = `当前实例未装载${noun}入口，本轮未发起，也没有同次结果或报告。`;
        return { sourceId: user.data.id, kind, runId: '', workflow: '', closingText };
    }
    const prior = events.filter(event => event.seq < start.seq);
    const kind = report ?? (inspection ? 'inspection' : 'fault');
    const previousUser = prior.findLast(event => {
        if (event.type !== 'user/message' || event.data?.source?.kind !== 'user')
            return false;
        const text = requestText(event).trim().replace(/[。！？?!]+$/gu, '');
        return !(kind === 'inspection' ? inspectionResultQuestion(text) : operatorFaultQuestion(text) || faultContinuationIntent(text)) && operatorReportQuestion(text) !== kind;
    });
    const priorText = previousUser ? requestText(previousUser) : '';
    const explicitInspection = operatorInspectionStart(priorText);
    const explicitFault = operatorFaultStart(priorText);
    const previous = prior.findLast(event => event.type === 'tool/call'
        && (inspectionStarts.has(canonical(event.data.name)) || faultStarts.has(canonical(event.data.name))
            || event.data.name === 'asset_onboarding'));
    const previousTool = previous && canonical(previous.data.name);
    if (inspection === 'priorities' && !/巡检/u.test(prompt)
        && (explicitFault || !explicitInspection && (!previousTool || !inspectionStarts.has(previousTool))))
        return;
    if (!report && !inspection && (explicitInspection || !explicitFault && (!previousTool || !faultStarts.has(previousTool))))
        return;
    const base = { sourceId: user.data.id, kind, view: kind === 'fault' && continuation ? 'supplement' : 'summary', intent: inspection ?? fault };
    if ((kind === 'inspection' ? explicitInspection : explicitFault) && previousUser
        && !prior.some(event => event.seq > previousUser.seq && event.type === 'tool/call'
            && (kind === 'inspection' ? inspectionStarts : faultStarts).has(canonical(event.data.name)))) {
        return { ...base, runId: '', workflow: '', closingText: kind === 'inspection'
                ? '刚才的巡检没有取得可核对的运行，当前无法列出同次检查结果或报告。'
                : '刚才的排故没有可核对的同次排故运行，无法给出原排查结论或报告。' };
    }
    if (report)
        return;
    try {
        const selected = kind === 'inspection' ? selectInspectionRuns(prior, undefined, canonical, 'latest_completed')[0]
            : selectTroubleshootingRun(agent.id, prior, undefined, canonical);
        if (selected) {
            if (continuation === 'continue' && resumeFaultRequest.test(requestText(user))
                && selectSavedSecurityReport(agent.id, prior, 'fault', undefined, canonical)?.value.source?.run_id !== selected.run_id)
                return;
            return { ...base, runId: selected.run_id, workflow: selected.workflow };
        }
    }
    catch { /* 没有可信的原运行时如实结束本轮。 */ }
    return { ...base, runId: '', workflow: '', closingText: kind === 'inspection'
            ? '当前会话没有可核对的巡检结果。需要更新时，可以发起一次常规或深度巡检。'
            : '当前会话没有可核对的同次排故运行，无法给出原排查结论。' };
}
async function* programReportStream(delivery, signal) {
    signal.throwIfAborted();
    if (delivery.closingText !== undefined) {
        const text = delivery.closingText;
        yield { type: 'block-start', index: 0, blockType: 'text' };
        yield { type: 'text-delta', index: 0, text };
        yield { type: 'block-end', index: 0, block: { type: 'text', text } };
        yield { type: 'finish', reason: { kind: 'stop' } };
        return;
    }
    const name = delivery.start?.name ?? (delivery.collectAccess ? accessEvidenceTool : exportTool);
    delivery.emitted = !delivery.start;
    const args = JSON.stringify(delivery.start?.args
        ?? (delivery.collectAccess ? { run_id: delivery.runId } : { kind: delivery.kind, run_id: delivery.runId, ...(delivery.view && { view: delivery.view }) }));
    yield { type: 'block-start', index: 0, blockType: 'tool-call' };
    yield { type: 'tool-call-delta', index: 0, id: delivery.callId, name, argumentsDelta: args };
    yield { type: 'block-end', index: 0, block: { type: 'tool-call', id: delivery.callId, name, arguments: args } };
    yield { type: 'finish', reason: { kind: 'tool-calls' } };
}
async function waitInspectionState(delivery, read, signal) {
    const deadline = Date.now() + inspectionWaitMs;
    let consecutiveFailures = 0;
    let interval = 1_000;
    while (Date.now() < deadline) {
        signal.throwIfAborted();
        const state = await read();
        signal.throwIfAborted();
        if (state.isError) {
            const error = state.error?.message ?? state.content?.find((part) => part.type === 'text')?.text ?? '';
            if (typeof error === 'string' && /^(?:(?:Type)?Error:\s*)?fetch failed(?::|$)/iu.test(error) && consecutiveFailures < 4) {
                await delay(500 * 2 ** consecutiveFailures++, undefined, { signal });
                continue;
            }
            delivery.failure = '原巡检的状态读取失败，已保留原运行。当前无法确认报告是否就绪。';
            throw new Error(delivery.failure);
        }
        consecutiveFailures = 0;
        const run = reportValue(state.value);
        if (run.run_id !== delivery.runId || run.composition_id !== delivery.workflow
            || run.workflow !== undefined && run.workflow !== delivery.workflow)
            throw new Error('巡检状态与原运行不一致');
        if (!runningStatuses.has(run.status))
            return run;
        const remaining = deadline - Date.now();
        if (remaining <= 0)
            break;
        await delay(Math.min(interval, remaining), undefined, { signal });
        interval = Math.min(interval * 2, 15_000);
    }
    delivery.failure = '原巡检超出本次状态等待时间，已保留原运行。当前无法确认报告是否就绪。';
    throw new Error(delivery.failure);
}
/** 卡片的 Run 是来源约束，模型参数和已保存附件均须与它相符。 */
function resolveReportRunSelection(eventRunId, args, savedRunId) {
    if (eventRunId === undefined)
        return args.run_id;
    if (args.kind !== 'inspection' || args.selection !== undefined
        || args.run_id !== undefined && args.run_id !== eventRunId
        || args.attachment_id !== undefined && savedRunId !== eventRunId) {
        throw new Error('报告卡下载只允许当前会话指定的原巡检 Run');
    }
    return eventRunId;
}
async function waitFaultRun(runId, workflow, read, signal, wait) {
    const deadline = Date.now() + faultWaitMs;
    let polls = 0, transientFailures = 0;
    while (true) {
        signal.throwIfAborted();
        try {
            const run = await read(++polls);
            transientFailures = 0;
            if (!wait || run.run_id !== runId || run.composition_id !== workflow || run.workflow !== workflow
                || !runningStatuses.has(run.status))
                return run;
        }
        catch (error) {
            if (!wait || ++transientFailures > 2 || !/(?:^|：)(?:TypeError:\s*)?fetch failed(?:[:。\n]|$)/iu.test(error?.message ?? '')
                || Date.now() >= deadline)
                throw error;
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0)
            throw new Error(faultRunStillRunning);
        await delay(Math.min(500 * 2 ** Math.min(polls, 4), remaining), undefined, { signal });
    }
}
function savedAccessEvidence(agentId, events, runId, requestSeq) {
    const calls = new Map(events.filter(event => event.seq > requestSeq && event.type === 'tool/call'
        && event.data.name === accessEvidenceTool && event.data.callId?.startsWith('access-evidence-')).map(event => [event.data.callId, event]));
    for (const event of events.slice().reverse()) {
        const message = event.data?.message;
        const call = calls.get(message?.toolCallId);
        if (event.type !== 'tool/result' || !call || event.seq <= call.seq || message?.isError
            || call.data.turn !== event.data.turn || call.data.step !== event.data.step
            || message.source?.kind !== 'tool' || message.source.callId !== message.toolCallId)
            continue;
        let receipt = event.data.meta ?? message.meta;
        if (receipt?.schema !== 'secops-access-evidence/v1') {
            try {
                receipt = JSON.parse(message.content?.find((part) => part.type === 'text')?.text ?? '');
            }
            catch {
                continue;
            }
        }
        if (receipt?.schema === 'secops-access-evidence/v1' && receipt.session_id === agentId && receipt.run_id === runId
            && receipt.request_seq === requestSeq && /^[a-f0-9]{64}$/u.test(receipt.details_sha256)
            && ['diagnostic', 'passive', 'records'].includes(receipt.scope) && Array.isArray(receipt.field_checks))
            return receipt;
    }
}
function faultStartInput(events, origin) {
    const call = events.find(event => event.seq === origin.start_seq && event.type === 'tool/call' && event.data.callId === origin.start_call_id);
    return call ? JSON.parse(call.data.arguments) : null;
}
function earlierFaultChecks(agentId, events, runId, requestSeq) {
    const calls = new Set(events.filter(event => event.seq > requestSeq && event.type === 'tool/call'
        && event.data.name === exportTool && event.data.callId?.startsWith('fault-report-')).map(event => event.data.callId));
    const latest = new Map();
    for (const event of events.slice().reverse()) {
        const message = event.data?.message;
        if (event.type !== 'tool/result' || event.seq <= requestSeq || message?.isError
            || !calls.has(message?.toolCallId) || message.source?.callId !== message.toolCallId)
            continue;
        const receipt = event.data.meta ?? message.meta;
        if (receipt?.schema === 'secops-fault-supplement/v1' && receipt.session_id === agentId
            && receipt.run_id === runId && receipt.request_seq === requestSeq && Array.isArray(receipt.field_checks)) {
            for (const row of receipt.field_checks)
                if (!latest.has(row.check))
                    latest.set(row.check, row);
        }
    }
    for (const row of savedAccessEvidence(agentId, events, runId, requestSeq)?.field_checks ?? [])
        if (!latest.has(row.check))
            latest.set(row.check, row);
    return [...latest.values()];
}
/** 沿原运行读取报告；明确给出单一 IP 的离线排故使用已装载的只读诊断。 */
export function apply(ctx) {
    const deliveries = new Map();
    const ready = new Map();
    ctx.on('agent/pre-step', async ({ agent, turn, step, signal }, next) => {
        const decision = await next();
        ready.delete(agent.id);
        if (signal.aborted || decision?.kind !== 'enter') {
            deliveries.delete(agent.id);
            return decision;
        }
        const inbound = decision.messages.filter((message) => ['user', 'schedule', 'subagent-settled'].includes(message.source?.kind));
        if (inbound.length && (step !== 1 || inbound.length !== 1 || inbound[0].source?.kind !== 'user')) {
            deliveries.delete(agent.id);
            return decision;
        }
        const current = deliveries.get(agent.id);
        if (current?.turn === turn && current.step + 1 === step && current.resolveInput) {
            const lookup = current.lookup;
            const receipt = lookup ? agent.session.snapshotEvents().findLast((event) => event.type === 'tool/result' && event.data.turn === turn && event.data.message?.toolCallId === current.callId
                && event.data.message?.source?.callId === current.callId) : undefined;
            const nextInput = lookup
                ? { sourceId: current.sourceId, kind: 'inspection', runId: '', workflow: '',
                    closingText: inspectionLookupReply(receipt, selectedAssetTargets(agent)?.[lookup.role], lookup) }
                : current.resolveInput === 'inventory'
                    ? { sourceId: current.sourceId, kind: 'inspection', runId: '', workflow: '',
                        closingText: inventoryResolutionText(selectedAssetTargets(agent)?.device) }
                    : namedAccessDelivery(ctx, agent, current.sourceId, namedAccessProgress(agent));
            if (nextInput) {
                const delivery = { ...nextInput, turn, step, callId: `${nextInput.kind}-report-${randomUUID()}` };
                deliveries.set(agent.id, delivery);
                ready.set(agent.id, delivery);
                return decision;
            }
        }
        if (current?.turn === turn && current.step + 1 === step && current.emitted) {
            const receipt = agent.session.snapshotEvents().findLast((event) => event.type === 'tool/result'
                && event.data.turn === turn && event.data.step === current.step && event.data.message?.source?.callId === current.callId
                && event.data.message?.toolCallId === current.callId);
            if (current.collectAccess) {
                const text = receipt?.data.message?.content?.find((part) => part.type === 'text')?.text;
                if (!current.fieldWaitRetried && receipt?.data.message?.isError === true
                    && typeof text === 'string' && text.replace(/^Error:\s*/u, '') === faultRunStillRunning) {
                    const retry = { ...current, step, callId: `access-evidence-${randomUUID()}`, fieldWaitRetried: true, emitted: false, claimed: false };
                    deliveries.set(agent.id, retry);
                    ready.set(agent.id, retry);
                    return decision;
                }
                const failed = !receipt || receipt.data.message.isError === true && !/原排故明细未就绪/u.test(text ?? '');
                const delivery = { ...current, turn, step, callId: `fault-report-${randomUUID()}`, collectAccess: false, emitted: false, claimed: false,
                    ...(failed && { fieldFailure: `现场取证未完成。${typeof text === 'string' ? ' ' + text.slice(0, 850) : ''}` }) };
                deliveries.set(agent.id, delivery);
                ready.set(agent.id, delivery);
                return decision;
            }
            const report = receipt?.data.meta ?? receipt?.data.message.meta;
            if (current.view === 'summary' || current.view === 'verification' || current.view === 'supplement') {
                const content = receipt?.data.message?.content?.find((part) => part.type === 'text')?.text;
                let result = report;
                if (!result && typeof content === 'string') {
                    try {
                        result = JSON.parse(content);
                    }
                    catch { /* 只接受可核验的结构化摘要。 */ }
                }
                current.closingText = receipt?.data.message.isError !== true && result?.session_id === agent.id
                    && result.run_id === current.runId && result.kind === current.kind && typeof result.summary_text === 'string'
                    ? result.summary_text
                    : current.failure ?? (current.view === 'verification' ? '未取得可确认的实例侧探测回执，已保留原运行。'
                        : '原运行摘要未能读取，已保留原运行。');
                if (current.originalLink)
                    current.closingText = current.originalLink + '\n\n' + current.closingText;
                ready.set(agent.id, current);
                return decision;
            }
            const saved = receipt?.data.message.isError !== true && report?.session_id === agent.id
                && (current.kind === 'inspection' ? report.source?.kind === 'inspection' : report.kind === 'fault') && report.source?.run_id === current.runId
                && typeof report.filename === 'string' && typeof report.file_path === 'string';
            const shown = saved && report.presentation?.schema === 'inspection-chat/v1' && report.presentation.run_id === current.runId;
            const noun = current.kind === 'inspection' ? '巡检' : '排故';
            const link = saved ? `[${report.filename}](${report.file_path})` : '';
            const user = inspectionRequest(agent.session.snapshotEvents());
            const fallback = saved && !report.access_checks_integrated && current.workflow === 'troubleshooting-business-access' && user?.data.id === current.sourceId
                ? instanceFallbackMode(requestText(user)) : undefined;
            if (fallback && !current.fieldFailure) {
                const delivery = { kind: 'fault', turn, step, runId: current.runId, workflow: current.workflow, sourceId: current.sourceId,
                    callId: `fault-verification-${randomUUID()}`, view: 'verification', intent: fallback, fallback: true, originalLink: link };
                deliveries.set(agent.id, delivery);
                ready.set(agent.id, delivery);
                return decision;
            }
            current.closingText = saved
                ? current.kind === 'fault' ? link : `${shown ? '巡检结果已展示，可查看完整明细和原始报告。' : '可查看本次巡检的原始报告。'}\n\n${link}`
                : `${current.failure ?? `原${noun}报告交付未成功，已保留原运行。`}\n\n运行标识：${current.runId}`;
            if (current.fieldFailure)
                current.closingText += '\n\n' + current.fieldFailure;
            ready.set(agent.id, current);
        }
        else {
            deliveries.delete(agent.id);
            let followUp;
            try {
                followUp = operatorResultSource(ctx, agent, turn, step, canonical, inbound[0]);
            }
            catch { /* 普通会话继续原流程。 */ }
            const inspection = followUp ?? inspectionSource(ctx, agent, turn, step, canonical);
            let source = inspection, kind = followUp?.kind ?? 'inspection';
            if (!source) {
                kind = 'fault';
                try {
                    source = faultSource(agent, turn, step, canonical);
                }
                catch { /* 无连续可靠来源时不接续。 */ }
            }
            if (source && (!inbound.length || inbound[0].id === source.sourceId)) {
                const events = agent.session.snapshotEvents();
                const user = inspectionRequest(events);
                const collectAccess = !followUp && kind === 'fault'
                    && (source.workflow === 'troubleshooting-business-access'
                        || source.workflow === 'troubleshooting-device-offline' && deviceOfflineRequest(requestText(user)))
                    && !!source.runId && !('resumed' in source && source.resumed)
                    && !currentInspectionEvents(events, user).some(event => event.type === 'tool/call' && event.data.name === accessEvidenceTool);
                const delivery = { ...source, kind, turn, step, collectAccess,
                    callId: `${collectAccess ? 'access-evidence' : kind + '-report'}-${randomUUID()}` };
                deliveries.set(agent.id, delivery);
                ready.set(agent.id, delivery);
            }
        }
        return decision;
    });
    ctx.on('llm/stream', (request, next) => {
        const delivery = ready.get(request.sessionId);
        if (!delivery)
            return next();
        ready.delete(request.sessionId);
        if (delivery.requiresAdmission && !request.tools?.some((tool) => tool.name === delivery.start?.name
            && tool.deferLoading !== true))
            return next();
        return programReportStream(delivery, request.signal);
    });
    const clearDelivery = (id) => { ready.delete(id); deliveries.delete(id); };
    ctx.on('session/event', (session, event) => { if (event.type === 'turn/end')
        clearDelivery(session.id); });
    ctx.on('agent/disposed', ({ agent }) => clearDelivery(agent.id));
    let pipeline;
    const findTool = (name, scope, toolStep) => {
        const tool = ctx.tools.get(name, scope);
        return tool && (!toolStep || toolStep.declares(tool)) ? tool : undefined;
    };
    const readTool = async (name, args, callId, exec, reader, relayContexts = true) => {
        if (!pipeline) {
            try {
                const { ToolExecutionPipeline } = runtimeRequire()('@deepseek-ai/dsh-tools/pipeline');
                pipeline = new ToolExecutionPipeline(ctx, { get: findTool });
            }
            catch (cause) {
                throw new Error('业务工具读取不可用：当前 DSH Runtime 无法加载原生 ToolExecutionPipeline；请检查标准 Runtime 版本和依赖', { cause });
            }
        }
        // 原生组内服务读取避免再次经过会话 HTTP 代理。仍由同一原生管线
        // 核对当前步准入、同名注册、业务 Guard、父调用和结果 Schema。
        let selected = pipeline;
        if (reader) {
            const { ToolExecutionPipeline } = runtimeRequire()('@deepseek-ai/dsh-tools/pipeline');
            selected = new ToolExecutionPipeline(ctx, { get(requested, scope, toolStep) {
                    const admitted = findTool(requested, scope, toolStep);
                    return requested === name && admitted === reader.visible ? reader.definition : undefined;
                } });
        }
        const prepared = await selected.prepare({ name, arguments: args, callId,
            rootCallId: exec.rootCallId, parent: { token: exec.token, host: exec.host }, agent: exec.agent, toolStep: exec.toolStep, signal: exec.signal });
        const outcome = prepared.kind === 'dispatch' ? await selected.dispatch(prepared.exec) : prepared;
        const result = await selected.complete(prepared.exec, outcome);
        if (relayContexts)
            for (const context of result.additionalContexts ?? [])
                exec.deferContext(context);
        return result;
    };
    const canonical = (tool) => {
        for (const [group, names] of [
            ['inspection-compositions', ['inspection_status', 'inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability', 'inspection_routine', 'inspection_deep', 'get_composition_run', 'get_composition_details', 'get_composition_artifact']],
            ['troubleshooting-compositions', ['diagnose_business_access', 'diagnose_device_offline', 'get_composition_run', 'get_composition_details', 'get_composition_artifact']],
        ]) {
            for (const raw of names) {
                const actual = ctx.get('mcpSessionManager')?.resolveTool?.(group, raw);
                if (actual && actual === tool)
                    return `mcp__${group}__${raw}`;
            }
        }
        return tool;
    };
    registerDeviceStatus(ctx, (name, args, callId, exec) => readTool(name, args, callId, exec, undefined, false));
    registerInputTargetResolution(ctx, (name, args, callId, exec) => readTool(name, args, callId, exec, undefined, false));
    const reviewCurrentAccess = (detail, checks, exec, assertCurrent) => reviewLiveAccess(detail, checks, createFaultLogReader(ctx.get('mcpSessionManager'), exec, assertCurrent), exec.signal);
    const collectCurrentAccess = async (detail, plan, scope, user, exec, assertCurrent) => {
        const started = Date.now();
        const nodeIp = plan.some(check => check.tool !== 'local-listener')
            ? await readProbeNodeIp(ctx.get('businessRuntime')?.binding) : undefined;
        assertCurrent();
        if (detail.kind === 'device-offline') {
            const checks = await runAccessChecks(plan, exec.signal, nodeIp);
            assertCurrent();
            return checks;
        }
        const original = async () => {
            const sourceIp = plan.find(check => check.check === 'source-reachability')?.target;
            const tcp = plan.find(check => check.check === 'instance-tcp');
            if (scope !== 'diagnostic' || !sourceIp || !tcp)
                return;
            const manager = ctx.get('mcpSessionManager');
            let step = 0;
            const read = async (operation, args) => {
                assertCurrent();
                const tool = manager?.resolveTool?.('policy-response', operation) ?? manager?.resolveTool?.('ai-soc-response', operation);
                if (!tool || !ctx.tools.get(tool, exec.agent))
                    throw new Error('当前实例未装载原客户端 SOC 探测入口。');
                const result = await readTool(tool, args, `${exec.callId}:source:${++step}`, exec, undefined, false);
                if (result.isError)
                    throw new Error(`SOC 原客户端取证失败（${operation}）：${faultToolErrorReason(result)}`);
                assertCurrent();
                // 与同一原生工具在聊天中的回执一致，优先使用工具渲染后的 JSON 正文。
                const payload = toolPayload(result.content?.some(part => part.type === 'text') ? { content: result.content } : result.value);
                if (record(payload) && Object.hasOwn(payload, 'code') && String(payload.code) !== '200')
                    throw new Error(`SOC ${operation} 返回业务失败：${faultToolErrorReason({ error: { message: payload.msg ?? payload.message } })}`);
                return payload;
            };
            try {
                return await observeOriginalTcp({ sourceIp, targetIp: tcp.target, port: tcp.port }, detail.endpoint_verification, user, read, exec.signal);
            }
            catch (error) {
                assertCurrent();
                exec.signal?.throwIfAborted();
                return { check: 'endpoint-provider', tool: 'endpoint-observation', observation: { reason: error.message } };
            }
        };
        const [local, direct] = await Promise.all([runAccessChecks(plan, exec.signal, nodeIp), original()]);
        assertCurrent();
        const current = scope === 'diagnostic' ? socEndpointObservations(detail, started - 60_000, Date.now()) : [];
        const listener = current.some(row => row.check === 'target-listener');
        return [...local.filter(row => !listener || row.check !== 'target-listener' || row.observation.state !== 'target_unavailable'),
            ...current, ...(direct ? [direct] : [])];
    };
    ctx.tools.register({
        name: accessEvidenceTool,
        timeoutMs: faultWaitMs + 45_000,
        description: '受管故障排查在同次 SOC 运行完成后核对现场证据。仅接受程序签发的本轮调用。',
        parameters: { type: 'object', additionalProperties: false, required: ['run_id'], properties: { run_id: { type: 'string' } } },
        output: { schema: { type: 'object' }, render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }] },
        async execute(args, exec) {
            const pending = deliveries.get(exec?.agent?.id);
            if (!pending?.collectAccess || !pending.emitted || pending.claimed || pending.callId !== exec.callId
                || args.run_id !== pending.runId)
                throw new Error('现场取证仅接受当前受管排故调用');
            pending.claimed = true;
            const currentRequest = () => {
                exec.signal?.throwIfAborted();
                const { events } = reportSession(exec.agent);
                const user = inspectionRequest(events);
                const origin = selectTroubleshootingRun(exec.agent.id, events, pending.runId, canonical);
                if (events.findLast(event => event.type === 'turn/start')?.data.turn !== pending.turn || user?.data.id !== pending.sourceId
                    || !origin || origin.request_seq !== user.seq || origin.workflow !== pending.workflow
                    || [...(exec.agent.inbox?.nextTurn ?? []), ...(exec.agent.inbox?.nextStep ?? [])].some(message => message?.source?.kind === 'user'))
                    throw new Error('现场取证期间排故范围已变化');
                return { user, origin, events };
            };
            const { user, origin, events } = currentRequest();
            const binding = await faultBindings(ctx, exec.agent);
            const read = async (raw, args, suffix) => {
                currentRequest();
                binding.assertCurrent();
                const tool = binding.bound.get(raw);
                if (!tool || !ctx.tools.get(tool, exec.agent))
                    throw new Error('当前实例没有同次运行的只读入口');
                const result = await readTool(tool, args, `${exec.callId}:${suffix}`, exec, binding.readers.get(raw), false);
                exec.signal?.throwIfAborted();
                if (result.isError)
                    throw faultReadFailure(raw, result);
                return reportValue(result.value);
            };
            const run = await waitFaultRun(pending.runId, pending.workflow, poll => read('get_composition_run', { run_id: pending.runId }, `status:${poll}`), exec.signal, true);
            if (run.run_id !== pending.runId || run.composition_id !== pending.workflow || run.workflow !== pending.workflow
                || run.status !== 'completed')
                throw new Error('原排故未取得同次终态，现场取证未执行');
            if (pending.workflow === 'troubleshooting-device-offline')
                selectTroubleshootingArtifact(origin, run);
            const { detail, digest } = await readFaultDetails(origin, run, artifactId => read('get_composition_artifact', { run_id: run.run_id, artifactId }, 'details'));
            const query = requestText(user);
            const scope = accessEvidenceScope(query, detail);
            currentRequest();
            binding.assertCurrent();
            const offline = detail.kind === 'device-offline';
            const plan = offline ? planDeviceOfflineChecks(detail, query, faultStartInput(events, origin)) : planAccessChecks(detail, query);
            const assertCurrent = () => { currentRequest(); binding.assertCurrent(); };
            const checks = await collectCurrentAccess(detail, plan, scope, user, exec, assertCurrent);
            const review = offline ? undefined : await reviewCurrentAccess(detail, checks, exec, assertCurrent);
            currentRequest();
            binding.assertCurrent();
            return { schema: 'secops-access-evidence/v1', session_id: exec.agent.id, run_id: run.run_id,
                request_seq: user.seq, details_sha256: digest, scope, field_checks: checks, ...(review && { live_review: review }) };
        },
    });
    ctx.tools.register({
        name: exportTool,
        timeoutMs: inspectionWaitMs + 60_000,
        description: '交付当前会话真实巡检或故障报告。常规/深度巡检首次交付从同Run可核验的明细生成并保存业务原件，下载复用已保存附件。历史巡检、单项巡检及故障组合沿用已有原件合同。fault默认核验本会话最新真实启动的troubleshooting-business-access/diagnose_business_access或troubleshooting-device-offline/diagnose_device_offline；显式run_id可选择本会话真实绑定的原故障Run，不冒称最新。fault只读原Run及唯一完整HTML，保留原filename/UTF-8字节。不让模型重绘。新流程失败、运行中、未知或读取校验失败均拒绝，不回退旧报告。仅无新流程活动时兼容analysis主助手只读取证正文或已完成故障子结果。再次下载复用真实attachment_id/原file；出现更晚新故障组合来源时不能用旧附件绕过；无新编排时仍可显式复用真实历史附件。不能传HTML、路径、URL或其他会话；生成不等于修复或已下载。',
        parameters: { type: 'object', additionalProperties: false, required: ['kind'], properties: {
                kind: { type: 'string', enum: ['inspection', 'fault'] },
                run_id: { type: 'string', description: '可选：本会话真实启动回执的原运行编号。收到巡检卡片 inspection-report-event/v1 的 download_report 时调用本工具，kind 填 inspection，run_id 沿用卡片 runId 或省略，无需另选或启动 Run。只核指定运行，失败、运行中或未知不得切换。inspection多run指代不清先询问；只有用户明确要求最近已完成时才传selection。fault仅允许本会话真实启动的troubleshooting故障运行，省略默认最新尝试。显式原Run不代表最新。' },
                view: { type: 'string', enum: ['summary', 'verification', 'supplement'], description: '仅由受管运行时使用，按当前请求读取同次摘要、对照或补查。' },
                selection: { type: 'string', enum: ['latest_completed'], description: '仅inspection：只有用户明确要求“最近已完成的巡检报告”时，由助手按语义填写；与run_id/attachment_id互斥。可跳过已核验的未完成/失败运行，须在交付说明所选run及被跳过状态，不称为最新巡检结果。其他含糊指代不得填写。' },
                child_id: { type: 'string', description: '可选，仅无新故障组合来源时：明确导出本会话指定已完成子分析；不得与analysis/run_id混用。主助手已补证时应改用analysis。' },
                analysis: { type: 'string', minLength: 1, maxLength: 65536, description: '仅无新故障组合来源时：主助手依据本会话实际SOC只读回执整理的完整可见报告正文，含事实、推断、证据缺口、未执行建议；不是HTML或隐藏reasoning。语义分析由模型负责，来源由入口核对。' },
                evidence_call_ids: { type: 'array', minItems: 1, maxItems: 32, uniqueItems: true, items: { type: 'string', minLength: 1 }, description: '可选，配合analysis绑定本会话真实只读查询调用；省略自动选择最近实际取证批次。不让用户填写编号，不以用户材料冒充原生回执。' },
                attachment_id: { type: 'string', pattern: '^sha256:[a-f0-9]{64}$', description: '再次下载时仅传本会话上次真实导出回执的attachment_id；与run_id/child_id/analysis/evidence_call_ids互斥，不新生成或取证。' },
            } },
        output: {
            schema: { type: 'object' },
            render: (_args, value) => [{ type: 'text', text: JSON.stringify(['fault-chat/v1', 'inspection-chat/v1'].includes(value.presentation?.schema)
                        ? { ...value, html: undefined, inspection_handoff: undefined, presentation: { schema: value.presentation.schema, run_id: value.presentation.run_id,
                                readonly: true, bytes: value.presentation.bytes, sha256: value.presentation.sha256, native_card: true, renderer: 'dsh-ui-html' },
                            message: value.kind === 'inspection' ? '同Run完整巡检报告已由dsh-ui-html展示。正文只保留一句交付说明及真实文件入口，不重复概览、问题或建议，不再调用show_ui或转抄HTML。' : '同Run逐项排查说明已由dsh-ui-html只读展示。正文只保留真实报告文件引用，面板成功展示后由前端收起。不添加引导语、摘要或额外报告操作，不再调用show_ui或转抄HTML。' }
                        : value) }],
            presentationMeta: (_args, value) => {
                if (!['fault-chat/v1', 'inspection-chat/v1'].includes(value.presentation?.schema))
                    return value;
                const { html: originalHtml, printResource, ...presentation } = value.presentation;
                const html = originalHtml ?? value.html;
                // dsh-ui-html's existing turn-card contract consumes top-level HTML.
                // It renders a static card without a second tool call or model copying.
                return { ...value, presentation: { ...presentation, renderer: 'dsh-ui-html' },
                    v: 1, status: 'static', html, title: value.kind === 'inspection' ? '安全巡检报告' : '逐项排查说明', description: '', waitForInteraction: false,
                    ...(value.kind === 'inspection' ? { deferUntilTurnEnd: true } : {}), resources: { report: {
                            session_id: value.session_id, file_path: value.file_path, filename: value.filename, bytes: value.bytes, sha256: value.sha256,
                        }, ...(value.kind === 'inspection' && printResource ? { print: printResource } : {}) } };
            },
        },
        async execute(args, exec) {
            const pending = deliveries.get(exec?.agent?.id);
            const automatic = pending?.emitted && !pending.claimed && pending.callId === exec.callId
                && args?.kind === pending.kind && pending.runId === args.run_id && pending.view === args.view ? pending : undefined;
            if (automatic)
                automatic.claimed = true;
            const autoInspection = automatic?.kind === 'inspection' ? automatic : undefined;
            const autoFault = automatic?.kind === 'fault' ? automatic : undefined;
            const requireDelivery = () => {
                const session = reportSession(exec.agent);
                const start = session.events.findLast(event => event.type === 'turn/start');
                if (start?.data.turn !== automatic?.turn || inspectionRequest(session.events)?.data.id !== automatic?.sourceId) {
                    throw new Error('报告交付期间会话请求已变化，已保留原运行。');
                }
                return { ...session, reuseOnly: false, eventRunId: undefined, eventRequestSeq: undefined };
            };
            if (args?.view !== undefined) {
                if (!automatic?.view || Object.keys(args).some(key => !['kind', 'run_id', 'view'].includes(key))) {
                    throw new Error('运行摘要和实例侧对照仅由当前受管请求调用');
                }
                const { agent, events } = requireDelivery();
                const kind = automatic.kind;
                const runId = automatic.runId;
                const binding = kind === 'inspection' ? await inspectionBindings(ctx, agent) : await faultBindings(ctx, agent);
                const select = () => kind === 'inspection'
                    ? selectInspectionRuns(events, runId, tool => ctx.tools.get(tool, agent) ? canonical(tool) : undefined)[0]
                    : selectTroubleshootingRun(agent.id, events, runId, canonical);
                if (select()?.workflow !== automatic.workflow)
                    throw new Error('同次运行摘要缺少可信来源');
                const read = async (raw, parameters) => {
                    binding.assertCurrent();
                    requireDelivery();
                    const tool = binding.bound.get(raw);
                    if (!tool || !ctx.tools.get(tool, agent))
                        throw new Error('当前实例没有同次运行的只读入口');
                    const reader = 'readers' in binding ? binding.readers.get(raw) : undefined;
                    const result = await readTool(tool, parameters, `${exec.callId}:${raw}`, exec, reader, false);
                    exec.signal?.throwIfAborted();
                    if (result.isError)
                        throw new Error('同次运行读取失败');
                    return reportValue(result.value);
                };
                const reply = (summary_text) => ({ kind, session_id: agent.id, run_id: runId, summary_text });
                try {
                    const run = await read('get_composition_run', { run_id: runId });
                    if (run.run_id !== runId || run.composition_id !== automatic.workflow
                        || run.workflow !== undefined && run.workflow !== automatic.workflow)
                        throw new Error('同次运行标识不一致');
                    const state = securityRunState(kind, run);
                    if (state)
                        return reply(state);
                    const details = Array.isArray(run.artifacts) ? run.artifacts.filter((item) => item?.id === 'details') : [];
                    const entry = details[0];
                    if (details.length !== 1 || typeof entry.filename !== 'string' || !/\.json$/iu.test(entry.filename)
                        || !/^application\/json(?:\s*;|$)/iu.test(entry.contentType ?? '') || !Number.isSafeInteger(entry.bytes)
                        || entry.bytes <= 0 || entry.bytes > 16 * 1024 * 1024)
                        throw new Error('原运行没有可核对的完整结构化明细');
                    const artifact = await read('get_composition_artifact', { run_id: runId, artifactId: entry.id });
                    const body = artifact.body;
                    if (typeof body !== 'string' || artifact.filename !== entry.filename || artifact.contentType !== entry.contentType
                        || Buffer.byteLength(body) !== entry.bytes || artifact.run_id !== undefined && artifact.run_id !== runId
                        || artifact.id !== undefined && artifact.id !== 'details' || artifact.artifactId !== undefined && artifact.artifactId !== 'details'
                        || artifact.bytes !== undefined && artifact.bytes !== entry.bytes) {
                        throw new Error('明细与原运行的制品不一致');
                    }
                    const digests = [entry.sha256, artifact.sha256].filter(digest => digest !== undefined);
                    if (digests.length) {
                        const sha256 = createHash('sha256').update(body).digest('hex');
                        if (digests.some(digest => digest !== sha256))
                            throw new Error('原明细摘要不一致');
                    }
                    const detail = JSON.parse(body);
                    if (detail?.run_id !== runId || `${kind === 'inspection' ? 'inspection' : 'troubleshooting'}-${detail.kind}` !== automatic.workflow) {
                        throw new Error('明细不属于同次运行');
                    }
                    binding.assertCurrent();
                    requireDelivery();
                    if (automatic.view === 'supplement' && kind === 'fault') {
                        const origin = selectTroubleshootingRun(agent.id, events, runId, canonical);
                        const previous = events.find(event => event.type === 'user/message' && event.seq === origin?.request_seq);
                        if (!previous || previous.data.source?.kind !== 'user')
                            throw new Error('原始排故请求不可核实');
                        const intent = automatic.intent;
                        const query = requestText(inspectionRequest(events));
                        const declaredPort = /^\s*(\d{1,5})\s*就是/u.exec(query)?.[1];
                        if (declaredPort && Number(declaredPort) !== detail.input?.port)
                            return reply('这次提到的端口和原排故不一致。请先确认要查哪条连接。');
                        const earlier = earlierFaultChecks(agent.id, events, runId, previous.seq);
                        const originalSummary = () => faultRunSummary(run, detail, 'progress');
                        const assertReview = () => { binding.assertCurrent(); requireDelivery(); };
                        if (detail.kind === 'device-offline' && intent === 'continue' && !earlier.length)
                            return reply(originalSummary());
                        if (intent === 'policy' || intent === 'continue' && earlier.length) {
                            const review = await reviewCurrentAccess(detail, earlier, exec, assertReview);
                            assertReview();
                            if (intent === 'policy')
                                return reply(review ? liveReviewLine(review) : originalSummary());
                            const currentTcp = earlier.find(row => row.check === 'instance-tcp')?.observation?.outcome;
                            const next = ['connected', 'refused', 'timeout'].includes(currentTcp) ? '' : `\n\n${faultRunSummary(run, detail, 'next')}`;
                            return reply(review ? liveReviewLine(review) + next : faultSupplementSummary(earlier, [], '同次已取得的现场证据') + next);
                        }
                        const plan = planFaultSupplement(detail, intent === 'continue' ? 'retest' : intent, query, requestText(previous), detail.kind === 'device-offline' ? faultStartInput(events, origin) : undefined);
                        if (!plan.length)
                            return reply(`当前对象或查询范围未提供可用的补测条件。\n\n${originalSummary()}`);
                        binding.assertCurrent();
                        requireDelivery();
                        const checks = await collectCurrentAccess(detail, plan, accessEvidenceScope(query, detail), inspectionRequest(events), exec, assertReview);
                        const review = await reviewCurrentAccess(detail, checks, exec, assertReview);
                        binding.assertCurrent();
                        requireDelivery();
                        const summary = faultSupplementSummary(checks, earlier);
                        return { ...reply(review ? `${liveReviewLine(review)}\n\n${summary}` : summary), schema: 'secops-fault-supplement/v1',
                            request_seq: previous.seq, field_checks: checks, ...(review && { live_review: review }) };
                    }
                    if (automatic.view === 'verification') {
                        const mode = automatic.intent;
                        if (mode !== 'tcp' && mode !== 'icmp')
                            throw new Error('缺少当前请求授权的探测方式');
                        if (automatic.fallback && instanceFallbackMode(requestText(inspectionRequest(events)), detail) !== mode) {
                            return reply('当前请求与原连接或观测时间不匹配，实例侧补测未执行。');
                        }
                        if (automatic.fallback && !instanceProbeNeeded(detail, mode))
                            return reply('原运行的证据或授权条件未触发本次实例侧补测。');
                        let input;
                        try {
                            input = instanceProbeInput(detail, mode);
                        }
                        catch (error) {
                            return reply(error instanceof Error ? error.message : '原连接不适用实例侧探测。');
                        }
                        const nodeIp = await readProbeNodeIp(ctx.get('businessRuntime')?.binding);
                        const [observation, targetListener] = await Promise.all([
                            observeInstanceEndpoint({ ...input, nodeIp }, exec.signal),
                            mode === 'tcp' ? observeInstanceListener(input, exec.signal) : undefined,
                        ]);
                        return { ...reply(instanceProbeSummary(observation, detail, targetListener)), observation, ...(targetListener && { targetListener }) };
                    }
                    return reply(kind === 'inspection' ? inspectionRunSummary(run, detail, automatic.intent)
                        : faultRunSummary(run, detail, automatic.intent));
                }
                catch {
                    exec.signal?.throwIfAborted();
                    requireDelivery();
                    return reply('原运行没有取得可核对的完整明细，当前无法补充结论。可查看此前同次报告中已交付的内容。');
                }
            }
            const { agent, events, reuseOnly, eventRunId, eventRequestSeq } = automatic ? requireDelivery() : requireReportRequest(exec, (agent, events, user, text) => {
                if (args?.kind === 'fault')
                    return selectTroubleshootingRun(agent.id, events, args.run_id, canonical)?.request_seq === user.seq;
                if (args?.kind !== 'inspection' || typeof args.run_id !== 'string' || !inspectionResultRequested(text))
                    return false;
                const [run] = selectInspectionRuns(currentInspectionEvents(events, user), undefined, name => ctx.tools.get(name, agent) ? canonical(name) : undefined);
                return run?.run_id === args.run_id;
            });
            if (!record(args) || !['inspection', 'fault'].includes(args.kind)
                || Object.keys(args).some(key => !['kind', 'run_id', 'selection', 'child_id', 'analysis', 'evidence_call_ids', 'attachment_id'].includes(key))
                || args.selection !== undefined && (args.kind !== 'inspection' || args.selection !== 'latest_completed'
                    || args.run_id !== undefined || args.attachment_id !== undefined)
                || args.run_id !== undefined && typeof args.run_id !== 'string'
                || args.child_id !== undefined && typeof args.child_id !== 'string'
                || args.kind === 'inspection' && ['child_id', 'analysis', 'evidence_call_ids'].some(key => args[key] !== undefined)
                || args.run_id !== undefined && ['child_id', 'analysis', 'evidence_call_ids', 'attachment_id'].some(key => args[key] !== undefined)
                || args.analysis !== undefined && (typeof args.analysis !== 'string' || !args.analysis.trim() || args.analysis.length > 65536)
                || args.evidence_call_ids !== undefined && (args.analysis === undefined || !Array.isArray(args.evidence_call_ids)
                    || args.evidence_call_ids.length < 1 || args.evidence_call_ids.length > 32 || args.evidence_call_ids.some((id) => typeof id !== 'string' || !id.trim())
                    || new Set(args.evidence_call_ids).size !== args.evidence_call_ids.length)
                || args.analysis !== undefined && args.child_id !== undefined
                || args.attachment_id !== undefined && (typeof args.attachment_id !== 'string' || !/^sha256:[a-f0-9]{64}$/u.test(args.attachment_id)
                    || ['run_id', 'child_id', 'analysis', 'evidence_call_ids'].some(key => args[key] !== undefined)))
                throw new Error('报告类型或来源参数不符合合同');
            exec.signal?.throwIfAborted();
            const saved = selectSavedSecurityReport(agent.id, events, args.kind, args.attachment_id, canonical);
            const reuse = (value) => ({ ...value,
                message: '已复用本会话原HTML文件，未重新取证、分析或生成。可预览或下载；文件读取时仍核对原始字节和SHA-256。' });
            const savedInspection = (runId) => selectSavedSecurityReport(agent.id, agent.session.snapshotEvents(), 'inspection', undefined, canonical, runId);
            if (args.attachment_id !== undefined && !saved)
                throw new Error('本会话没有该真实已导出报告，不猜测附件或文件路径');
            const runId = resolveReportRunSelection(eventRunId, args, saved?.value.source.run_id);
            const inspectionSessionId = eventRunId === undefined ? undefined : agent.id;
            const original = args.kind === 'inspection' && runId !== undefined ? savedInspection(runId) : undefined;
            if (eventRunId !== undefined && (args.attachment_id !== undefined || original)) {
                selectInspectionRuns(events, runId, canonical, undefined, inspectionSessionId, eventRequestSeq);
            }
            if (original)
                return reuse(original.value);
            if (args.attachment_id !== undefined && args.kind === 'fault' && saved.has_new_troubleshooting_source) {
                throw new Error('本会话已有更新故障来源或新尝试，不能指定旧attachment_id绕过；请核对最新运行。');
            }
            if (args.attachment_id !== undefined || eventRunId === undefined && args.run_id === undefined && args.selection === undefined
                && args.analysis === undefined && args.child_id === undefined && saved && !saved.has_new_source) {
                return reuse(saved.value);
            }
            const request = inspectionRequest(events);
            const currentInspection = request ? currentInspectionEvents(events, request) : [];
            const downloadOnly = args.kind === 'inspection' && !autoInspection && /下载/u.test(requestText(request))
                && !currentInspection.some(event => event.type === 'tool/call' && inspectionStarts.has(canonical(event.data.name)));
            if (reuseOnly || downloadOnly)
                throw new Error('当前请求仅允许下载本会话真实已导出的原附件；没有可复用原文件或存在更新来源，未重新生成、取证或读取Run。');
            const troubleshooting = args.kind === 'fault' ? selectTroubleshootingRun(agent.id, events, args.run_id, canonical) : undefined;
            if (troubleshooting && ['analysis', 'child_id', 'evidence_call_ids'].some(key => args[key] !== undefined)) {
                throw new Error('当前已有新故障组合来源，请省略analysis/child_id/evidence_call_ids读取原HTML；不回退旧分析。');
            }
            let html, source, filename;
            let expectedInspectionBytes;
            let inspectionHandoff;
            let inspectionPresentation;
            let inspectionPrint;
            let faultPresentation;
            let accessChecks;
            let accessChecksIntegrated = false;
            const skippedInspectionRuns = [];
            if (args.kind === 'inspection') {
                const binding = await inspectionBindings(ctx, agent);
                // 必须核对实际注册与受信目录；不能直接按名字放行，也不改变同会话启动回执校验。
                const inspectionCanonical = (tool) => {
                    for (const raw of ['inspection_status', 'inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability', 'inspection_routine', 'inspection_deep']) {
                        const actual = binding.bound.get(raw);
                        if (actual && actual === tool)
                            return `mcp__inspection-compositions__${raw}`;
                    }
                    return undefined;
                };
                const candidates = selectInspectionRuns(events, runId, inspectionCanonical, args.selection, inspectionSessionId, eventRequestSeq);
                const query = binding.bound.get('get_composition_run');
                if (!query || !ctx.tools.get(query, agent))
                    throw new Error('当前没有同次巡检终态读取入口');
                const read = (name, input, callId) => {
                    if (autoInspection)
                        requireDelivery();
                    return readTool(name, input, callId, exec, undefined, false);
                };
                let selected;
                let report;
                let detailArtifact;
                let selectedRun;
                let businessOriginal = false;
                // 显式run_id的候选始终只有它自己。只有本轮原生自动交付等待终态。
                for (const [index, candidate] of candidates.entries()) {
                    let polls = 0;
                    const readState = () => {
                        binding.assertCurrent();
                        const suffix = autoInspection ? `:${++polls}` : index ? `:${index}` : '';
                        return read(query, { run_id: candidate.run_id }, `${exec.callId}:status${suffix}`);
                    };
                    const state = autoInspection ? undefined : await readState();
                    exec.signal?.throwIfAborted();
                    if (state?.isError)
                        throw new Error('原巡检终态读取失败，未导出报告');
                    const run = autoInspection ? await waitInspectionState(autoInspection, readState, exec.signal) : reportValue(state.value);
                    if (run.run_id !== candidate.run_id || run.composition_id !== candidate.workflow
                        || run.workflow !== undefined && run.workflow !== candidate.workflow)
                        throw new Error('巡检结果与本会话原始运行或流程不一致');
                    // result.status是业务完整性；未知/读取失败不能跳过并冒称较旧报告最新。
                    if (run.status !== 'completed') {
                        if (autoInspection) {
                            autoInspection.failure = securityRunState('inspection', run) ?? '原巡检没有取得可核对的报告状态。';
                            throw new Error(autoInspection.failure);
                        }
                        if (args.selection === 'latest_completed' && ['accepted', 'pending', 'queued', 'running', 'in_progress', 'failed', 'canceled', 'cancelled'].includes(run.status)) {
                            skippedInspectionRuns.push({ run_id: candidate.run_id, status: run.status });
                            continue;
                        }
                        throw new Error('原巡检尚未成功结束，不能将运行中或失败状态导出为已完成报告。');
                    }
                    const existing = savedInspection(candidate.run_id);
                    if (existing)
                        return reuse(existing.value);
                    // 仅本轮首次交付／受信继续启用业务原件。历史或单项巡检保留原组合字节。
                    const request = inspectionRequest(events);
                    const currentRuns = request ? currentInspectionEvents(events, request) : [];
                    businessOriginal = ['inspection-routine', 'inspection-deep'].includes(candidate.workflow)
                        && (autoInspection !== undefined || selectInspectionRuns(currentRuns, candidate.run_id, inspectionCanonical, undefined, undefined, undefined, true).length === 1);
                    const entries = Array.isArray(run.artifacts) ? run.artifacts : [];
                    const reports = entries.filter((item) => item?.id === 'report');
                    const item = reports[0];
                    if (!businessOriginal && (reports.length !== 1 || typeof item.filename !== 'string' || !/\.html$/iu.test(item.filename)
                        || typeof item.contentType !== 'string' || !/^text\/html(?:\s*;|\s*$)/iu.test(item.contentType)
                        || !Number.isSafeInteger(item.bytes) || item.bytes <= 0))
                        throw new Error('原巡检未返回唯一、非空的HTML报告产物');
                    selected = candidate;
                    report = item;
                    selectedRun = run;
                    const detailArtifacts = entries.filter((entry) => entry?.id === 'details');
                    if (eventRunId === undefined && detailArtifacts.length === 1)
                        detailArtifact = detailArtifacts[0];
                    if (businessOriginal && (!detailArtifact || typeof detailArtifact.filename !== 'string' || !/\.json$/iu.test(detailArtifact.filename)
                        || !/^application\/json(?:\s*;|$)/iu.test(detailArtifact.contentType ?? '') || !Number.isSafeInteger(detailArtifact.bytes)
                        || detailArtifact.bytes <= 0 || detailArtifact.bytes > 24 * 1024 * 1024))
                        throw new Error('原巡检缺少唯一、完整的同次明细，未生成业务报告');
                    break;
                }
                if (!selected)
                    throw new Error('本会话尚无已完成的原巡检；未生成或切换外部来源');
                const actual = binding.bound.get('get_composition_artifact');
                if (!actual || !ctx.tools.get(actual, agent))
                    throw new Error('当前没有同次巡检产物读取入口');
                let originalFilename;
                let businessSource;
                html = '';
                if (!businessOriginal) {
                    expectedInspectionBytes = report.bytes;
                    const result = await read(actual, { run_id: selected.run_id, artifactId: report.id }, `${exec.callId}:report`);
                    exec.signal?.throwIfAborted();
                    if (result.isError)
                        throw new Error('原巡检报告读取失败，未重新启动巡检');
                    const artifact = reportValue(result.value);
                    if (typeof artifact.body !== 'string' || !/^text\/html(?:\s*;|$)/iu.test(artifact.contentType ?? '')
                        || !/\.html$/iu.test(artifact.filename ?? ''))
                        throw new Error('原运行尚无可导出的完整HTML报告');
                    if (artifact.filename !== report.filename || artifact.contentType !== report.contentType)
                        throw new Error('原报告与同次产物元数据不一致');
                    html = artifact.body;
                    originalFilename = artifact.filename;
                }
                if (detailArtifact) {
                    const detailResult = await read(actual, { run_id: selected.run_id, artifactId: 'details' }, `${exec.callId}:details`);
                    if (detailResult.isError)
                        throw new Error('同次巡检展示明细读取失败，未交付混合来源');
                    const detail = reportValue(detailResult.value);
                    if (detail.filename !== detailArtifact.filename || typeof detail.body !== 'string')
                        throw new Error('巡检展示明细与原产物不一致');
                    const data = JSON.parse(detail.body);
                    if (data.run_id !== selected.run_id || `inspection-${data.kind}` !== selected.workflow || !record(data.checks) && !Array.isArray(data.items))
                        throw new Error('巡检展示明细不属于本次运行');
                    const printable = data.kind === 'routine' || data.kind === 'deep';
                    if (printable && (detail.contentType !== detailArtifact.contentType || Buffer.byteLength(detail.body) !== detailArtifact.bytes
                        || detail.run_id !== undefined && detail.run_id !== selected.run_id))
                        throw new Error('巡检展示明细与原产物不一致');
                    const status = data.checks?.status;
                    if (printable && selectedRun?.scope && status?.complete === true && Array.isArray(status.items)
                        && status.items.length > 0 && status.items.length <= 2_000) {
                        const { run_id, composition_id, scope, input, detail_nodes } = selectedRun;
                        inspectionHandoff = {
                            run_id, composition_id, status: 'completed', scope,
                            ...(input && { input }), ...(detail_nodes && { detail_nodes }),
                            items: status.items.map((item) => ({
                                assetId: item?.assetId ?? null, ip: item?.ip ?? null, hostname: item?.hostname ?? null,
                                observed_at: item?.observed_at ?? null, status: item?.status ?? null, facts: { online: item?.facts?.online ?? null },
                            })),
                        };
                    }
                    let presentationHtml;
                    if (businessOriginal) {
                        const detailsSha = createHash('sha256').update(detail.body).digest('hex');
                        if ([detailArtifact.sha256, detail.sha256].some(digest => digest !== undefined && digest !== detailsSha)
                            || detail.id !== undefined && detail.id !== 'details' || detail.artifactId !== undefined && detail.artifactId !== 'details'
                            || detail.bytes !== undefined && detail.bytes !== detailArtifact.bytes)
                            throw new Error('原巡检明细身份或摘要不一致');
                        const rendered = renderInspectionDelivery(data);
                        html = rendered.report;
                        presentationHtml = rendered.preview;
                        businessSource = { renderer: 'business-inspection/v1', details_sha256: detailsSha, template: rendered.template,
                            ...(typeof selectedRun?.version?.versionId === 'string' && { composition_version_id: selectedRun.version.versionId }) };
                    }
                    else
                        presentationHtml = renderInspectionChat(data);
                    inspectionPresentation = { schema: 'inspection-chat/v1', run_id: selected.run_id, readonly: true, html: presentationHtml };
                    if (printable) {
                        // 宿主核对打印资源后设置标记，由现有巡检模板渲染打印视图。
                        inspectionPrint = { filename: `inspection-print-${selected.run_id}.html`, data: Buffer.from(presentationHtml, 'utf8') };
                    }
                }
                binding.assertCurrent();
                if (autoInspection)
                    requireDelivery();
                const fresh = selectInspectionRuns(agent.session.snapshotEvents(), runId, inspectionCanonical, args.selection, inspectionSessionId, eventRequestSeq);
                if (JSON.stringify(fresh) !== JSON.stringify(candidates))
                    throw new Error('巡检来源已变化，未保存过时报告。');
                const existing = savedInspection(selected.run_id);
                if (existing)
                    return reuse(existing.value);
                filename = `inspection-report-${selected.run_id}.html`;
                source = { kind: 'inspection', run_id: selected.run_id, artifact_id: businessOriginal ? 'details' : report.id,
                    selection: args.selection ?? (runId !== undefined ? 'explicit_run' : 'unique_run'), skipped_runs: skippedInspectionRuns,
                    original_filename: originalFilename ?? filename, original_sha256: createHash('sha256').update(html).digest('hex'), ...businessSource };
            }
            else if (troubleshooting) {
                const binding = await faultBindings(ctx, agent);
                const readOriginal = async (raw, suffix, arguments_) => {
                    binding.assertCurrent();
                    const actual = binding.bound.get(raw);
                    if (!actual || !ctx.tools.get(actual, agent))
                        throw new Error('当前没有真实可见的故障组合只读入口，不能回退旧报告。');
                    if (autoFault)
                        requireDelivery();
                    const result = await readTool(actual, arguments_, `${exec.callId}:${suffix}`, exec, binding.readers.get(raw), !autoFault);
                    exec.signal?.throwIfAborted();
                    if (result.isError)
                        throw faultReadFailure(raw, result);
                    return reportValue(result.value);
                };
                const run = await waitFaultRun(troubleshooting.run_id, troubleshooting.workflow, poll => readOriginal('get_composition_run', `fault-status${autoFault ? `:${poll}` : ''}`, { run_id: troubleshooting.run_id }), exec.signal, !!autoFault);
                const original = selectTroubleshootingArtifact(troubleshooting, run);
                const artifact = await readOriginal('get_composition_artifact', 'fault-report', {
                    run_id: troubleshooting.run_id, artifactId: original.id
                });
                if (run.artifacts?.some((item) => item.id === 'chat')) {
                    const chat = await readOriginal('get_composition_artifact', 'fault-chat', { run_id: troubleshooting.run_id, artifactId: 'chat' });
                    faultPresentation = troubleshootingChatSource(troubleshooting, run, chat);
                }
                binding.assertCurrent();
                if (autoFault)
                    requireDelivery();
                const fresh = selectTroubleshootingRun(agent.id, agent.session.snapshotEvents(), args.run_id, canonical);
                if (JSON.stringify(fresh) !== JSON.stringify(troubleshooting))
                    throw new Error('故障运行来源已变化，未保存过时报告。');
                const report = troubleshootingReportSource(troubleshooting, run, artifact);
                html = report.html;
                source = { ...report.source };
                filename = report.filename;
                if (faultPresentation && supportsAccessChecks(html)) {
                    const kind = troubleshooting.workflow === 'troubleshooting-device-offline' ? 'device-offline' : 'business-access';
                    accessChecksIntegrated = kind === 'business-access';
                    const evidence = savedAccessEvidence(agent.id, events, run.run_id, troubleshooting.request_seq);
                    if (evidence && (kind === 'business-access' || evidence.field_checks.length)) {
                        const details = run.artifacts?.find((entry) => entry.id === 'details');
                        if (!details || details.sha256 !== undefined && details.sha256 !== evidence.details_sha256)
                            throw new Error('已收集的现场证据与原明细不一致');
                        accessChecks = evidence.field_checks;
                        const merged = mergeAccessChecks(html, faultPresentation, run.run_id, accessChecks, { kind, scope: evidence.scope, review: evidence.live_review });
                        html = merged.html;
                        faultPresentation = merged.chat;
                        accessChecksIntegrated = true;
                        const { source_sha256, ...originalSource } = source;
                        const delivery = { ...originalSource, delivered_sha256: merged.sha256, delivered_bytes: merged.bytes, details_sha256: evidence.details_sha256 };
                        source = { ...delivery, source_sha256: createHash('sha256').update(JSON.stringify(delivery)).digest('hex') };
                    }
                }
            }
            else if (args.analysis !== undefined) {
                const report = mainFaultReportSource(agent.id, events, args.analysis, args.evidence_call_ids);
                html = report.html;
                source = { ...report.source };
                filename = `fault-report-${report.source.content_sha256.slice(0, 16)}.html`;
            }
            else {
                const selected = selectFaultChild(agent.id, events, args.child_id);
                const snapshot = await service(ctx, 'sessionQuery', 'readSession').readSession(selected.childId);
                exec.signal?.throwIfAborted();
                // 读取期间重新核对本会话的真实委派，不能以过时的来源选择继续生成。
                const fresh = selectFaultChild(agent.id, agent.session.snapshotEvents(), args.child_id);
                if (fresh.childId !== selected.childId || fresh.delegateCallId !== selected.delegateCallId || fresh.noticeSeq !== selected.noticeSeq)
                    throw new Error('故障分析来源已变化，请核对原结果');
                const report = faultReportSource(fresh, snapshot);
                html = report.html;
                source = { ...report.source };
                filename = `fault-report-${selected.childId}.html`;
            }
            if (!/^\s*<!doctype\s+html\b/iu.test(html) || !/<html\b/iu.test(html) || !/<\/html>\s*$/iu.test(html)) {
                throw new Error('报告不是完整HTML文档，未把片段冒充完整报告');
            }
            const data = Buffer.from(html, 'utf8');
            if (expectedInspectionBytes !== undefined && data.byteLength !== expectedInspectionBytes)
                throw new Error('原报告字节数与同次产物元数据不一致，未截断交付');
            if (data.byteLength > 32 * 1024 * 1024)
                throw new Error('报告超过原生完整文件预览的32MiB默认上限，未截断交付');
            exec.signal?.throwIfAborted();
            if (args.kind === 'fault' && !troubleshooting
                && selectTroubleshootingRun(agent.id, agent.session.snapshotEvents(), undefined, canonical)) {
                throw new Error('读取旧故障结果期间已出现新组合来源，未保存legacy报告。');
            }
            const attachments = service(ctx, 'attachments', 'saveFile');
            service(ctx, 'attachments', 'fileHostPath');
            const attachment = await attachments.saveFile({ name: filename, data });
            const path = attachments.fileHostPath(attachment);
            if (!path || attachment.bytes !== data.byteLength)
                throw new Error('HTML已保存但当前文件后端不能提供可核对的下载文件');
            if ((args.kind === 'inspection' || troubleshooting)
                && (attachment.name !== filename || attachment.attachmentId !== `sha256:${source.delivered_sha256 ?? source.original_sha256}`)) {
                throw new Error('HTML已保存但原生附件名称或摘要与原件不一致，未声明成功交付。');
            }
            exec.signal?.throwIfAborted();
            if (inspectionPresentation && inspectionPrint) {
                const { filename: printName, data: printData } = inspectionPrint;
                const sha256 = createHash('sha256').update(printData).digest('hex');
                const printAttachment = await attachments.saveFile({ name: printName, data: printData });
                exec.signal?.throwIfAborted();
                const printPath = attachments.fileHostPath(printAttachment);
                if (!printPath || printPath === path || printAttachment.name !== printName || printAttachment.bytes !== printData.byteLength
                    || printAttachment.attachmentId !== `sha256:${sha256}`)
                    throw new Error('同次巡检打印附件的名称、路径、字节数或摘要不一致，未交付打印资源。');
                inspectionPresentation.printResource = { session_id: agent.id, file_path: printPath, filename: printName, bytes: printData.byteLength, sha256 };
            }
            const continueVerification = !accessChecksIntegrated && autoFault?.workflow === 'troubleshooting-business-access' && request
                && instanceFallbackMode(requestText(request));
            if (faultPresentation && !continueVerification && !autoFault?.fieldFailure)
                exec.concludeTurn();
            return { schema_version: 'security-report/v1', kind: args.kind, session_id: agent.id,
                file_path: path, filename: attachment.name, content_type: 'text/html; charset=utf-8', bytes: attachment.bytes,
                sha256: createHash('sha256').update(data).digest('hex'), attachment_id: attachment.attachmentId,
                source, generated_at: new Date().toISOString(),
                ...(inspectionHandoff ? { inspection_handoff: inspectionHandoff } : {}),
                ...(inspectionPresentation ? { presentation: inspectionPresentation } : {}),
                ...(faultPresentation ? { presentation: faultPresentation } : {}),
                ...(accessChecksIntegrated ? { access_checks_integrated: true } : {}),
                ...(accessChecks ? { access_checks: accessChecks } : {}),
                message: args.kind === 'inspection'
                    ? `已保存本会话巡检 ${source.run_id} 的${source.renderer ? '业务原件' : '原始'}完整HTML，未重跑。${args.selection === 'latest_completed'
                        ? `按用户明确要求选择最近已完成报告；跳过：${skippedInspectionRuns.map(item => `${item.run_id}（${item.status}）`).join('、') || '无'}；不是最新巡检结果声明。`
                        : runId !== undefined ? '按显式run_id选择，未切换其他运行，不冒称最新结果。' : '本会话唯一巡检来源。'}可原生预览、下载；不表示全部正常。`
                    : troubleshooting && args.run_id !== undefined
                        ? '已按显式run_id保存本会话原故障Run的完整HTML，不冒称本会话最新结果。可原生预览、下载；不表示故障已修复。'
                        : 'HTML报告文件已生成。可在本次报告卡片预览或下载HTML；生成文件不表示故障已修复或巡检全部正常。' };
        },
    });
}
