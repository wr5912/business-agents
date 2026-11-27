import { createHash, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { assetPreviewDigest } from './cross-module-evidence.mjs';
import { selectedAssetTargets } from './input-target-resolution.mjs';
export const name = 'inspection-preparation-runtime';
export const inject = ['tools', 'mcpSessionManager'];
const runs = ['inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability', 'inspection_routine', 'inspection_deep'];
const queries = ['get_composition_run', 'get_composition_details', 'get_composition_artifact'];
const statusDetail = 'get_soc_asset_by_asset_id';
const statusOwners = {
    [statusDetail]: 'ai-soc-master',
    list_soc_asset: 'ai-soc-master',
    search_graph_assets: 'ai-soc-graph',
    get_graph_resolve_ip_host: 'ai-soc-graph',
};
const statusReads = Object.keys(statusOwners);
const allStatus = 'inspect_device_status';
const cancelInspection = /(?:取消|停止)(?:本次|此次|当前|这次)?巡检|(?:^|[，。；,;\n])\s*(?:请\s*)?(?:取消|停止|撤销|暂停)[^，。；,;\n]*巡检/u;
const inspectionConfirmation = /^(?:请)?确认(?:执行|启动|开始|巡检)[。！!]*$/u;
const batchReference = /(?:这|本|该|刚才[这那]?|上述|同一|那)(?:一)?批(?:次)?|(?:纳管|登记|导入)批次/u;
const newAssets = /刚(?:刚|才)?(?:已(?:经)?)?(?:成功|完成)?(?:纳管|登记|导入|入库)|(?:新近?|本次新增?)(?:纳管|登记|导入)|本次(?:纳管|登记|导入)成功|本次新增(?:的)?(?:设备|资产)/u;
const unparsedOnboardingScope = /(?:刚(?:刚|才)?|本次|这次|最近|最新)[^\s，。；,;]{0,8}(?:纳管|登记|导入|入库)/u;
const assetReference = /(?:这些|那些|上述|前述|上面|刚才|同一|同样)(?:的)?(?:几台|两台|那台|那几台)?(?:设备|资产|主机)|(?:这|那|该)(?:几|两|一|\d+)?台/u;
const batchSubset = /\b\d{1,3}(?:\.\d{1,3}){3}\b|(?:资产\s*ID|编号)\s*[：:#]?\s*\d+|(?:资产|设备|批次?)(?:中的|里的|里面的)|(?:其中|部分)(?:的)?(?:第|交换机|服务器|防火墙|资产|设备)|(?:排除|除外)|(?:仅|只)(?:查|看|核查|巡检|检查)?(?:第|一台|两台|交换机|服务器|防火墙)/iu;
const batchNumber = /批次(?:编号|标识)?\s*[：:#]?\s*`?([a-f0-9]{12,64})(?![a-f0-9])/giu;
const selectBatch = /^(?:请)?(?:确认使用|确认选用|选择|就用|用|选|是)?\s*批次(?:编号|标识)?\s*[：:#]?\s*`?[a-f0-9]{12,64}`?[。！!\s]*$/iu;
const chooseInspection = /^(?:(?:请|执行|做一次)\s*)?(?:常规|深度|设备状态|在线状态|基线|漏洞|业务互联可达性)巡检[。！!]*$/u;
const ordinaryRoutine = /^(?:请\s*)?(?:帮我\s*)?(?:(?:做|进行|执行|开始|来)\s*(?:一?[次遍个]\s*)?)?(?:常规巡检|巡检(?:一下|一遍)?|例行检查|例行巡检)[。！!\s]*$/u;
export const isOrdinaryRoutine = (request) => ordinaryRoutine.test(request.trim());
const scopedCommand = /^(?:请\s*)?(?:帮我\s*)?(?:(?:对|给)\s*([^，。；？?,;\n]+?)\s*(?:做|开展|执行|进行)(?:一次)?(?:常规|深度)?巡检|(?:做一次)?(?:常规|深度)?巡检(?:一下|一遍)?\s*([^，。；！？?,;\n]+))[。！!\s]*$/u;
const inspectionScopeClause = /^(?:本次|这次)?(?:巡检)?范围(?:是|为|限于|[:：])\s*(.+)$/u;
const scopeExclusion = /(?:排除|除外|别查|不查|不要查|不包含|不包括|只查|只检查|仅查|仅限)/u;
const sameScopeClause = /^(?:(?:别查|不要查|不查|不包含)(?:其他|其它)(?:区域|图层|网段|部门)|(?:只查|仅查)(?:这个|该)(?:区域|图层|网段|部门))[。！!\s]*$/u;
const fleetScope = /^(?:全部|所有|全网)(?:已纳管|纳管)?(?:的)?(?:设备|资产)?$/u;
const scopeClauses = (request) => request.split(/[，,；;。\n]/u).map(clause => clause.trim());
export function explicitInspectionScope(request) {
    if (isOrdinaryRoutine(request))
        return;
    const scopes = scopeClauses(request).flatMap(clause => {
        if (isOrdinaryRoutine(clause))
            return [];
        const command = scopedCommand.exec(clause);
        const scope = (command?.[1] ?? command?.[2] ?? inspectionScopeClause.exec(clause)?.[1])?.trim();
        return scope ? [scope] : [];
    });
    const distinct = [...new Set(scopes)];
    if (distinct.length === 1 && !fleetScope.test(distinct[0]))
        return distinct[0];
}
function unresolvedInspectionLimits(request, scope) {
    const clauses = scopeClauses(request);
    const extraLimits = clauses.some(clause => scopeExclusion.test(clause) && !(scope && sameScopeClause.test(clause)));
    const namedClauses = clauses.filter(clause => inspectionScopeClause.test(clause)
        || !isOrdinaryRoutine(clause) && scopedCommand.test(clause));
    return extraLimits || namedClauses.length > 1 && !scope;
}
export function namedInspectionRegion(request) {
    const scope = explicitInspectionScope(request);
    if (scope && /(?:区域|图层|网段|部门|区|层|部)$/u.test(scope))
        return scope;
}
const fullDigest = /^[a-f0-9]{64}$/u;
const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const sha256 = (value) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const directScopeText = (request) => request.replace(/(?:新|刚(?:刚|才)?)(?:成功|完成)?(?:纳管|登记)(?:成功|完成)?(?:的)?(?:资产|设备)?(?:也|都)(?:要|应)?(?:纳入|包含)/gu, '');
function messageText(message) {
    return message?.content?.filter((part) => part.type === 'text').map((part) => part.text).join('\n') ?? '';
}
export function inspectionResultQuestion(request) {
    const text = request.trim().replace(/[。！？?!]+$/gu, '');
    if (/^(?:请问|请|帮我)?\s*(?:现在|当前|目前)?(?:还)?有(?:哪些|什么)巡检(?:问题|异常)$/u.test(text))
        return 'problems';
    if (/^(?:请问|请|帮我)?\s*(?:这次|本次|上次|刚才)(?:的)?巡检(?:还有|有)?(?:哪些|什么)(?:没查清|未查清|没查到|没查|未检查|缺口)$/u.test(text))
        return 'gaps';
    if (/^(?:请问|请|帮我)?\s*(?:(?:这次|本次|刚才)(?:的)?巡检)?哪些(?:问题|异常)(?:需要|要|应该|应当)?(?:优先|先)处理$/u.test(text))
        return 'priorities';
}
export function inspectionIntent(request) {
    if (inspectionResultQuestion(request)
        || /^(?:请|帮我)?\s*(?:看(?:看|一下)?|查看|查询|回看|打开)?\s*(?:刚才|上次|本次|这次|最新)?(?:的)?(?:常规|深度)?巡检(?:的)?(?:报告|结果|进度|历史|记录)(?:给我看(?:一下)?|怎么样|如何)?[。！？?!\s]*$/u.test(request.trim())
        || /^(?:上次|这次|本次)(?:的)?问题还有哪些(?:没解决|未恢复)[。！？?!\s]*$/u.test(request.trim()))
        return 'results';
    if (/(?:取消|停止|撤销|暂停)\s*(?:常规|深度)巡检|(?:先别|别|不要|暂不|不必|无需)\s*(?:(?:做|开展|执行|进行)(?:一次)?)?(?:常规|深度)?巡检/u.test(request))
        return 'preview';
    if (cancelInspection.test(request) || /(?:只|仅)(?:做|查?看|提供)?(?:预览|咨询)|巡检.{0,12}(?:检查哪些|包含哪些|覆盖哪些)/u.test(request))
        return 'preview';
    if (/(?:不要|暂不|不得|禁止|无需|先别|不)\s*(?:实际\s*)?(?:启动|执行|运行|开始)\s*(?=$|[，。；！、,.!;？?]|(?:本次|这次|当前|此次|周期|一次|常规|深度)?巡检|任务)/u.test(request))
        return 'preview';
    if (/(?:不要|暂不|不得|禁止|无需)\s*(?:实际\s*)?(?:创建|安排)\s*(?=$|[，。；！、,.!;？?]|(?:本次|这次|当前|此次|周期|一次|常规|深度)?巡检|任务|计划|自动化)/u.test(request))
        return 'preview';
    if (/(?:每日|每天|每周|每月|每隔|定时|周期)[^。；;\n]{0,40}巡检|巡检[^。；;\n]{0,18}(?:每日|每天|每周|每月|每隔|定时|周期)/u.test(request))
        return 'schedule';
    if (isOrdinaryRoutine(request))
        return 'inspection_routine';
    if (!/(?:核查|检查|巡检|验证|查一遍)/u.test(request))
        return;
    if (/深度巡检/u.test(request))
        return 'inspection_deep';
    if (/常规巡检/u.test(request))
        return 'inspection_routine';
    if (/业务互联|互联可达性|(?:该通|应通).*(?:该隔离|应隔离)|按.{0,12}业务访问规则/u.test(request))
        return 'inspection_reachability';
    if (/^(?:请|帮我)?(?:做一次|执行一次|执行|启动)?\s*基线(?:巡检|核查)/u.test(request))
        return 'inspection_baseline';
    if (/^(?:请|帮我)?(?:做一次|执行一次|执行|启动)?\s*漏洞巡检/u.test(request))
        return 'inspection_vulnerabilities';
    if (namedInspectionRegion(request))
        return 'inspection_routine';
}
function batchTarget(request) {
    const references = [...request.matchAll(batchNumber)].map(match => match[1].toLowerCase());
    if (!batchReference.test(request) && !newAssets.test(request) && !references.length)
        return;
    // 例如“全部已纳管资产……新纳管设备也要纳入”仍按用户明确的全台账范围。
    const directScope = directScopeText(request);
    if (!batchReference.test(directScope) && !newAssets.test(directScope) && !references.length)
        return;
    const fresh = newAssets.test(directScope);
    const remaining = directScope.replace(batchNumber, '该批次')
        .replace(/(?:这|本|该|刚才[这那]?|上述|同一|那)(?:一)?批(?:次)?\s*(?:的)?\s*(?:全部|所有)/gu, '')
        .replace(/(?:成功|完成)的(?:全部|所有)(?:设备|资产)/gu, '');
    const mixed = new Set(references).size > 1 || /(?:全部|所有)(?:已)?(?:纳管)?(?:的)?(?:资产|设备)/u.test(remaining)
        || batchSubset.test(directScope);
    return { kind: fresh ? 'new' : 'whole', reference: references[0], mixed };
}
function batchInspectionCommand(request) {
    const command = request.replace(/(?:巡检|检查|核查)(?:的)?(?:报告|结果|进度|历史|记录)/gu, '')
        .replace(/(?:刚才|上次|已完成)(?:的)?(?:巡检|检查)/gu, '');
    if (/(?:只|仅|先)(?:做|提供|查看)?(?:预览|咨询)/u.test(command) || cancelInspection.test(command))
        return 'preview';
    const route = inspectionIntent(command);
    const status = /(?:查看|查询|检查|核查|看看|看一下)[^，。；\n]{0,40}(?:在线|离线|运行状态|设备状态)|(?:在线|离线|设备)状态.{0,8}(?:检查|核查|查询|怎样|如何|怎么样)|(?:在线|离线)吗/u.test(command);
    if (!route && status)
        return 'status';
    if (/(?:稍后|之后|以后)再(?:进行|做)?(?:巡检|检查)|巡检.{0,6}(?:稍后|以后)再说|(?:别|不|暂缓|推迟)(?:做|开展|进行)?(?:巡检|检查)|(?:如何|怎么|是否|能否|要不要).{0,14}巡检|[?？]/u.test(command))
        return;
    if (route)
        return route;
    if (!command.includes('巡检'))
        return;
    return /(?:设备状态|运行状态|在线(?:状态)?|离线(?:状态)?|状态巡检)/u.test(command) ? 'status' : 'inspection_routine';
}
/** 从原生工具调用及成功回执建立来源，不读取助手正文或工具呈现。 */
function batchRecords(events, sessionId) {
    const calls = new Map();
    const resultCounts = new Map();
    for (const [index, event] of events.entries()) {
        const callId = event.type === 'tool/call' ? event.data?.callId : undefined;
        if (typeof callId === 'string' && callId)
            calls.set(callId, calls.has(callId) ? null : { event, index });
        if (event.type === 'tool/result') {
            const id = event.data?.message?.source?.callId;
            if (typeof id === 'string')
                resultCounts.set(id, (resultCounts.get(id) ?? 0) + 1);
        }
    }
    return events.flatMap((event, index) => {
        if (event.type !== 'tool/result' || event.data?.error !== undefined)
            return [];
        const message = event.data?.message, id = message?.source?.callId, call = calls.get(id);
        if (message?.role !== 'tool' || message.source?.kind !== 'tool' || message.toolCallId !== id || message.isError
            || !call || resultCounts.get(id) !== 1 || call.index >= index || call.event.data.name !== 'asset_onboarding'
            || call.event.data.turn !== event.data.turn || call.event.data.step !== event.data.step
            || event.sourceEventSeqs !== undefined && (!Array.isArray(event.sourceEventSeqs) || !event.sourceEventSeqs.includes(call.event.seq)))
            return [];
        const block = message.content?.find((part) => part.type === 'tool-result' && part.toolCallId === id);
        const content = block?.content ?? message.content;
        if (block?.isError || !Array.isArray(content) || !content.every(part => part.type === 'text' && typeof part.text === 'string'))
            return [];
        try {
            const args = JSON.parse(call.event.data.arguments), value = JSON.parse(content.map(part => part.text).join(''));
            if (value?.schema_version !== 'asset-onboarding/v1' || value.group_id !== 'asset-management' || value.session_id !== sessionId)
                return [];
            const action = args?.action;
            const digest = value.preview_digest ?? (action === 'ui_event' && value.preview_invalidated === true ? args.preview_digest : undefined);
            if (typeof digest !== 'string' || !fullDigest.test(digest) || args.preview_digest !== undefined && digest !== args.preview_digest)
                return [];
            const expectedKind = action === 'commit' || action === 'receipt' ? 'receipt' : action === 'cancel' ? 'cancelled' : action;
            if (!['preview', 'receipt', 'cancelled', 'ui_event'].includes(expectedKind) || value.kind !== expectedKind)
                return [];
            if (action === 'ui_event' && !value.cancelled && !value.preview_invalidated)
                return [];
            return [{ value: { ...value, preview_digest: digest }, action, index, turn: event.data.turn }];
        }
        catch {
            return [];
        }
    });
}
function assetIdentity(row) {
    const id = typeof row?.assetId === 'string' && /^[1-9]\d*$/u.test(row.assetId) ? Number(row.assetId) : row?.assetId;
    if (!Number.isSafeInteger(id) || id <= 0 || isIP(row?.ip ?? '') !== 4)
        throw new Error('纳管批次包含不能无损核对的资产标识或IP');
    return { id: id, ip: row.ip };
}
function statusReadback(result, assetId, ip) {
    const fail = () => new Error('SOC状态回执无法核对原资产身份或IP');
    let row;
    try {
        const envelope = result?.structuredContent ?? JSON.parse(result.content.filter((part) => part.type === 'text').map((part) => part.text).join(''));
        const value = Array.isArray(envelope?.contents) && envelope.contents.length === 1 ? JSON.parse(envelope.contents[0].text) : envelope;
        if (!['0', '200'].includes(String(value?.code)))
            throw fail();
        row = assetIdentity(value.data);
    }
    catch {
        throw fail();
    }
    if (row.id !== assetId || row.ip !== ip)
        throw fail();
    return result;
}
function exactMembers(actual, expected) {
    return Array.isArray(actual) && actual.length === expected.length && new Set(actual).size === actual.length
        && actual.every(item => expected.includes(item));
}
function batchAssets(records, cutoff, target, sessionId) {
    const earlier = records.filter(record => record.index < cutoff);
    const operations = earlier.filter(record => target.kind === 'whole' || record.action !== 'receipt');
    const context = operations.length ? operations : earlier;
    const last = context.at(-1);
    const candidates = target.reference ? earlier.filter(({ value }) => value.preview_digest.startsWith(target.reference))
        : last?.turn === undefined ? context.slice(-1) : context.filter(record => record.turn === last.turn);
    const digests = new Set(candidates.map(({ value }) => value.preview_digest));
    if (digests.size !== 1)
        throw new Error('请明确要巡检的纳管批次，当前会话缺少唯一真实批次回执');
    const [digest] = digests;
    const sameBatch = records.filter(record => record.value.preview_digest === digest);
    if (sameBatch.some(({ value }) => value.kind === 'cancelled' || value.cancelled || value.preview_invalidated)) {
        throw new Error('所指纳管批次已取消或失效，请核对有效清单');
    }
    const batch = sameBatch.filter(record => record.index < cutoff || record.action === 'receipt');
    const receipt = batch.findLast(({ value }) => value.kind === 'receipt')?.value;
    const handoff = receipt?.saved === true && ['completed', 'registered_readback_unverified', 'partial_or_unknown'].includes(receipt.state)
        && Array.isArray(receipt.handoff_assets) ? receipt.handoff_assets : [];
    const observed = handoff.map((row) => {
        if (typeof row?.observed_at !== 'string' || !Number.isFinite(Date.parse(row.observed_at))
            || !['newly_observed', 'reused', 'unknown'].includes(row.registration_effect))
            throw new Error('纳管回执缺少完整的设备读回证据');
        return { ...assetIdentity(row), effect: row.registration_effect };
    });
    if (new Set(observed.map(row => row.ip)).size !== observed.length || new Set(observed.map(row => row.id)).size !== observed.length) {
        throw new Error('同一纳管批次包含重复或冲突的资产身份，请核对原回执');
    }
    const selected = observed.filter(row => target.kind === 'whole' || row.effect === 'newly_observed');
    if (target.kind === 'whole') {
        const preview = batch.findLast(({ value }) => value.kind === 'preview')?.value;
        const scopeInventory = preview?.summary?.scope_inventory;
        if (!preview || preview.blocked !== false || !Array.isArray(preview.conflicts) || preview.conflicts.length
            || !Array.isArray(preview.assets) || !Array.isArray(preview.skipped)
            || assetPreviewDigest(sessionId, preview) !== digest
            || preview.summary?.candidates !== preview.assets.length + preview.skipped.length
            || preview.summary?.pending !== preview.assets.length || preview.summary?.already_managed !== preview.skipped.length
            || scopeInventory && scopeInventory.skipped !== scopeInventory.matched
            || !exactMembers(preview.assets.map((row) => row.ip), observed.map(row => row.ip))
            || preview.skipped.some((row) => row.lookup_verified !== true)) {
            throw new Error('整批资产缺少完整核验：需要同批预览、已纳管项的身份核对及各待纳管项的成功读回');
        }
        selected.push(...preview.skipped.map((row) => ({ ...assetIdentity(row), effect: 'reused' })));
    }
    if (!selected.length)
        throw new Error('所指批次没有符合本次要求且已读回核实的设备');
    if (new Set(selected.map(row => row.ip)).size !== selected.length || new Set(selected.map(row => row.id)).size !== selected.length) {
        throw new Error('所指批次无法为每个IP绑定唯一已核实资产');
    }
    selected.sort((a, b) => a.id - b.id);
    return { assetIds: selected.map(row => row.id), ips: selected.map(row => row.ip) };
}
function activeInspection(exec) {
    const agent = exec.agent, snapshot = agent?.session?.snapshotEvents?.();
    const events = Array.isArray(snapshot) ? snapshot.slice(snapshot.findLastIndex(event => event.type === 'session/end-seed' && event.data?.inherited === true) + 1) : [];
    const messages = events.flatMap((event, index) => event.type === 'user/message' && ['user', 'schedule'].includes(event.data?.source?.kind)
        ? [{ message: event.data, index }] : []);
    const current = messages.at(-1), previous = messages.at(-2);
    if (!agent?.id || !current?.message.id || (agent.session.header?.delegationDepth ?? 0) !== 0)
        throw new Error('巡检缺少真实主会话或用户/定时消息');
    return { agent, events, messages, current, previous };
}
function batchAdmission(context, readOnly) {
    const { agent, events, messages, current, previous } = context;
    const request = messageText(current.message).trim(), previousRequest = messageText(previous?.message);
    const currentTarget = batchTarget(request);
    const confirming = inspectionConfirmation.test(request), selecting = selectBatch.test(request);
    const followUp = confirming || selecting || chooseInspection.test(request);
    let anchor, priorTarget, priorRoute;
    let reference;
    if (followUp && (selecting || !currentTarget)) {
        for (const earlier of messages.slice(0, -1).reverse()) {
            if (earlier.message.source.kind !== 'user')
                break;
            const text = messageText(earlier.message).trim(), target = batchTarget(text);
            if (selectBatch.test(text)) {
                reference ??= target?.reference;
                continue;
            }
            if (inspectionConfirmation.test(text))
                continue;
            if (chooseInspection.test(text)) {
                priorRoute ??= batchInspectionCommand(text);
                continue;
            }
            if (target) {
                anchor = earlier;
                priorTarget = target;
            }
            break;
        }
    }
    const target = anchor && priorTarget ? { ...priorTarget, reference: currentTarget?.reference ?? reference ?? priorTarget.reference } : currentTarget;
    const earlierCommand = anchor ? messageText(anchor.message) : previousRequest;
    const route = batchInspectionCommand(request) ?? (confirming || selecting
        ? priorRoute ?? batchInspectionCommand(earlierCommand.replace(/先(?:做)?预览|暂不执行|先不要执行/gu, '')) : undefined);
    if (readOnly && route !== 'status')
        return { absent: true, deniesStart: false, unresolvedReference: false };
    const sessionId = agent.session.id;
    const records = sessionId === agent.id ? batchRecords(events, sessionId) : [];
    if (!target) {
        const unresolvedReference = assetReference.test(request);
        const latest = records.at(-1);
        if (unparsedOnboardingScope.test(directScopeText(request))
            || unresolvedReference && route && latest && latest.index > (previous?.index ?? -1)) {
            throw new Error('请明确所指纳管设备及范围，当前请求无法绑定到具体设备');
        }
        return { absent: true, deniesStart: Boolean(records.length && !route), unresolvedReference };
    }
    if (current.message.source.kind !== 'user' || Object.hasOwn(current.message.source, 'dshUiReceipt') || target.mixed || !route || route === 'preview') {
        throw new Error('本轮缺少明确的批次巡检授权、类型或范围，请核对所指批次和检查内容');
    }
    const boundary = events.findLastIndex(event => event.type === 'turn/start' || event.type === 'turn/end');
    if (boundary >= 0 && (events[boundary].type !== 'turn/start' || boundary >= current.index))
        throw new Error('批次巡检需要本轮真实用户请求');
    const cutoff = anchor?.index ?? current.index;
    return { absent: false, route, scope: () => batchAssets(records, cutoff, target, sessionId), anchor, priorTarget, records };
}
function scopeMatches(proposed, scope) {
    return isObject(proposed) && Object.keys(proposed).length > 0 && Object.entries(proposed).every(([key, values]) => key === 'assetIds' ? exactMembers(values, scope.assetIds) : key === 'ips' && exactMembers(values, scope.ips));
}
function batchCompositionArgs(args, schema, scope) {
    const properties = schema?.properties?.scope?.properties;
    if (properties?.assetIds?.items?.type !== 'integer' || properties?.ips?.items?.type !== 'string') {
        throw new Error('当前巡检组合不接受本批次资产标识和IP的精确范围');
    }
    if (args?.scope !== undefined && !scopeMatches(args.scope, scope)) {
        throw new Error(`巡检范围须与真实纳管批次一致。已核实的范围为 ${JSON.stringify(scope)}`);
    }
    if (args.reachability !== undefined)
        throw new Error('批次巡检使用范围内的适用规则，请单独明确指定连接的核查请求');
    return { ...args, scope };
}
function previousInspectionStart(events, names, scope) {
    const calls = new Map();
    return events.some(event => {
        if (event.type === 'tool/call' && names.has(event.data?.name)) {
            calls.set(event.data.callId, event.data);
            if (!scope)
                return false;
            try {
                const args = JSON.parse(event.data.arguments);
                return args.reachability === undefined && scopeMatches(args.scope, scope);
            }
            catch {
                return false;
            }
        }
        if (event.type !== 'tool/result' || event.data?.error !== undefined)
            return false;
        const message = event.data?.message, call = calls.get(message?.toolCallId);
        if (!call || message.role !== 'tool' || message.source?.kind !== 'tool' || message.source.callId !== call.callId
            || message.isError || event.data.turn !== call.turn || event.data.step !== call.step)
            return false;
        try {
            const result = JSON.parse(message.content.filter((part) => part.type === 'text').map((part) => part.text).join(''));
            const runId = result.run_id ?? result.result?.run_id ?? result.structuredContent?.run_id;
            return result.ok !== false && typeof runId === 'string' && runId.length > 0;
        }
        catch {
            return false;
        }
    });
}
async function bindings(ctx, agent, group, ownerId, names) {
    const manager = ctx.mcpSessionManager;
    const bound = new Map();
    for (const raw of names) {
        const name = manager.resolveTool?.(group, raw);
        if (name && ctx.tools.get(name, agent))
            bound.set(raw, name);
    }
    let targetDigest;
    if (bound.size !== names.length && manager.currentGroup && manager.listGroupTools) {
        try {
            const current = manager.currentGroup(group, 2);
            if (current?.targetDigest) {
                const catalog = await manager.listGroupTools(group, 2);
                const target = catalog?._meta?.['io.deepseek.dsh/mcp-group-target'];
                if (target?.version === 2 && target.digest === current.targetDigest
                    && manager.currentGroup(group, 2)?.targetDigest === current.targetDigest) {
                    for (const tool of catalog.tools ?? []) {
                        const owner = tool?._meta?.['io.deepseek.dsh/mcp-group-tool'];
                        const raw = owner?.sourceName;
                        if (!names.includes(raw) || bound.has(raw) || owner.serverId !== (typeof ownerId === 'string' ? ownerId : ownerId[raw]))
                            continue;
                        const assetTemplate = group === 'soc-readonly' && raw === statusDetail && owner.kind === 'template'
                            && typeof owner.sourceUri === 'string' && /\/soc\/asset\/\{assetId\}$/u.test(owner.sourceUri);
                        if (owner.kind !== 'tool' && !assetTemplate)
                            continue;
                        const joined = `mcp__${group}__${tool.name}`, normalized = joined.replace(/[^A-Za-z0-9_-]/g, '_');
                        const name = normalized === joined && normalized.length <= 64 ? normalized
                            : `${normalized.slice(0, 51)}_${createHash('sha256').update(`${group}\0${tool.name}`).digest('hex').slice(0, 12)}`;
                        if (ctx.tools.get(name, agent)) {
                            bound.set(owner.sourceName, name);
                            targetDigest = current.targetDigest;
                        }
                    }
                }
            }
        }
        catch { /* An unavailable inspection directory must not block unrelated conversation tools. */ }
    }
    return { bound, targetDigest, assertCurrent() {
            if (targetDigest && manager.currentGroup(group, 2)?.targetDigest !== targetDigest)
                throw new Error('巡检分组来源已变化，请重新核对当前工具目录');
        } };
}
/** 调用身份由真实消息生成；平台负责持久化受理和原请求重放。 */
export function inspectionExecution(raw, exec, context = activeInspection(exec)) {
    const { agent, current, previous } = context;
    if (current.message.source.kind === 'user') {
        const request = messageText(current.message);
        if (/^\s*(?:请\s*)?继续(?:巡检)?[。！!\s]*$/u.test(request))
            throw new Error('继续巡检只读取原运行');
        const route = inspectionIntent(request);
        if (route === 'preview' || route === 'results')
            throw new Error('本轮仅查看已有巡检结果、咨询、预览或取消，不能启动巡检');
        if (route === 'schedule')
            throw new Error('本轮是周期巡检请求，不能启动即时巡检');
        if (inspectionConfirmation.test(request.trim()) && cancelInspection.test(messageText(previous?.message))) {
            throw new Error('上一条巡检请求已取消，请明确新的巡检类型及范围');
        }
        if (route && route !== raw)
            throw new Error(`当前请求请使用 ${route}，按用户原范围执行`);
    }
    const identity = sha256([agent.id, current.message.id, raw]);
    return { ...exec, callId: `inspection-${identity}` };
}
export function apply(ctx) {
    const mounted = new WeakMap();
    const contexts = new WeakMap();
    const starts = new WeakMap();
    const batchReplies = new Map();
    async function mount(agent) {
        if ((agent.session.header?.delegationDepth ?? 0) !== 0)
            return;
        let context = contexts.get(agent);
        if (!context) {
            let scoped;
            const fiber = agent.ctx.inject(['tools'], (inner) => { scoped = inner; });
            context = Promise.resolve(fiber).then(() => scoped);
            contexts.set(agent, context);
            ctx.effect(() => () => fiber.dispose());
        }
        const tools = (await context).tools;
        let entries = mounted.get(agent);
        if (!entries) {
            entries = new Map();
            mounted.set(agent, entries);
        }
        const groups = await Promise.all([
            bindings(ctx, agent, 'inspection-compositions', 'platform-compositions', [...runs, ...queries]),
            bindings(ctx, agent, 'soc-readonly', statusOwners, statusReads),
        ]);
        const candidates = [
            ...[...runs, ...queries].map(raw => ({ raw, binding: groups[0], toolName: groups[0].bound.get(raw) })),
            ...statusReads.map(raw => ({ raw, binding: groups[1], toolName: groups[1].bound.get(raw) })),
            { raw: allStatus, binding: undefined, toolName: allStatus },
        ];
        for (const { raw, binding, toolName } of candidates) {
            const entry = entries.get(raw), targetDigest = binding?.targetDigest;
            if (entry && toolName && ctx.tools.get(toolName, agent) === entry.visible && entry.targetDigest === targetDigest)
                continue;
            if (entry) {
                entry.dispose();
                entries.delete(raw);
            }
            const original = toolName && ctx.tools.get(toolName, agent);
            if (!original)
                continue;
            const wrapper = { ...original, execute(args, exec) {
                    binding?.assertCurrent();
                    if (queries.includes(raw))
                        return original.execute(args, exec);
                    const readOnly = statusReads.includes(raw), context = activeInspection(exec);
                    if (!readOnly && [...(agent.inbox?.nextTurn ?? []), ...(agent.inbox?.nextStep ?? [])].some(message => message?.source?.kind === 'user')) {
                        throw new Error('有新的用户消息正在等待，先处理改参或取消，再决定是否巡检');
                    }
                    const batch = batchAdmission(context, readOnly);
                    if (readOnly) {
                        if (!batch.absent && batch.route === 'status') {
                            const scope = batch.scope(), index = scope.assetIds.indexOf(args?.assetId);
                            if (raw !== statusDetail || index < 0)
                                throw new Error('本批设备状态仅按纳管回执核实的资产标识读取');
                            return Promise.resolve(original.execute(args, exec)).then(result => statusReadback(result, args.assetId, scope.ips[index]));
                        }
                        return original.execute(args, exec);
                    }
                    if (batch.absent && batch.deniesStart)
                        throw new Error('纳管回执不会自动发起巡检，请先明确本轮检查内容及范围');
                    const request = messageText(context.current.message);
                    if (batch.absent && context.current.message.source.kind === 'user') {
                        const scope = explicitInspectionScope(request);
                        if (unresolvedInspectionLimits(request, scope)) {
                            throw new Error('尚不能准确应用指定的巡检筛选或排除条件，请确认要查的范围。本轮未启动巡检。');
                        }
                        if (scope && (raw === allStatus || !isObject(args?.scope) || !Object.keys(args.scope).length || Object.hasOwn(args.scope, 'all'))) {
                            throw new Error('用户指定了巡检范围，请核对实际设备或区域，不能默认巡检全部设备');
                        }
                        const targets = selectedAssetTargets(agent);
                        if (namedInspectionRegion(request) && targets?.region?.query !== scope) {
                            throw new Error('请先用当前 SOC 的区域目录核实指定范围。');
                        }
                        for (const role of ['region', 'device']) {
                            const target = targets?.[role];
                            const binding = role === 'region' ? target?.selected?.scope
                                : target?.selected && { assetIds: [target.selected.assetId] };
                            if (target && (target.state !== 'confirmed' || raw === allStatus
                                || !binding || Object.entries(binding).some(([selector, values]) => {
                                const actual = args?.scope?.[selector];
                                return !Array.isArray(actual) || !exactMembers(actual.map(String), values.map(String));
                            }))) {
                                throw new Error('巡检范围须对应本次 SOC 已核实的区域或设备。');
                            }
                        }
                    }
                    if (batch.absent && batch.unresolvedReference && (raw === allStatus || !isObject(args?.scope)
                        || !Object.keys(args.scope).length || Object.hasOwn(args.scope, 'all'))) {
                        throw new Error('当前请求指向部分设备，请核对具体范围后再巡检');
                    }
                    if (raw === allStatus) {
                        if (!batch.absent)
                            throw new Error('本批设备状态请按已核实资产标识读取');
                        if (inspectionIntent(request) !== undefined)
                            throw new Error('本轮请求与全量设备状态巡检不一致');
                        return original.execute(args, exec);
                    }
                    const execution = inspectionExecution(raw, exec, context);
                    const previous = context.previous;
                    const inherited = !batch.absent && batch.anchor && batch.priorTarget;
                    if (previous && (inherited || inspectionConfirmation.test(messageText(context.current.message).trim()))) {
                        const previousCall = `inspection-${sha256([agent.id, previous.message.id, raw])}`;
                        const names = new Set(runs.flatMap(name => [groups[0].bound.get(name), `mcp__inspection-compositions__${name}`]).filter(Boolean));
                        let previousScope;
                        if (!batch.absent && batch.anchor && batch.priorTarget) {
                            try {
                                previousScope = batchAssets(batch.records, batch.anchor.index, batch.priorTarget, agent.session.id);
                            }
                            catch { /* Unresolved original scope can now be clarified. */ }
                        }
                        if (starts.get(agent)?.get(raw) === previousCall
                            || previousInspectionStart(context.events.slice(previous.index + 1, context.current.index), names, previousScope)) {
                            throw new Error('原巡检请求已发起或受理状态待核实，请继续查询原运行');
                        }
                    }
                    if (!batch.absent) {
                        if (batch.route !== raw)
                            throw new Error(batch.route === 'status' ? '本批只要求状态，请按已核实资产标识读取' : `当前批次请求请使用 ${batch.route}`);
                        args = batchCompositionArgs(args, original.parameters, batch.scope());
                        execution.arguments = args;
                    }
                    else if (context.current.message.source.kind === 'user' && isOrdinaryRoutine(request)) {
                        if (isObject(args?.scope) && Object.keys(args.scope).some(key => key !== 'all' || args.scope.all !== true)) {
                            throw new Error('未指定巡检范围，本轮按当前 SOC 可见的已纳管设备执行常规巡检');
                        }
                        args = { ...args, scope: { all: true } };
                        execution.arguments = args;
                    }
                    let prior = starts.get(agent);
                    if (!prior) {
                        prior = new Map();
                        starts.set(agent, prior);
                    }
                    if (prior.get(raw) === execution.callId)
                        throw new Error('本轮已发起巡检，已保留原运行');
                    prior.set(raw, execution.callId);
                    return original.execute(args, execution);
                } };
            Object.defineProperty(wrapper, Symbol.for('security-operations.inspection.runtime'), { value: true });
            const dispose = tools.register(wrapper);
            entries.set(raw, { visible: wrapper, dispose, targetDigest });
            ctx.effect(() => dispose);
        }
    }
    ctx.on('agent/created', ({ agent }) => mount(agent));
    ctx.on('agent/pre-step', async ({ agent, step, signal }, next) => {
        await mount(agent);
        const decision = await next();
        batchReplies.delete(agent.id);
        if (step !== 1 || !signal || signal.aborted || decision?.kind !== 'enter')
            return decision;
        const inbound = decision.messages.filter((message) => ['user', 'schedule', 'subagent-settled'].includes(message.source?.kind));
        if (inbound.length !== 1 || inbound[0].source.kind !== 'user' || Object.hasOwn(inbound[0].source, 'dshUiReceipt'))
            return decision;
        const message = inbound[0], request = messageText(message);
        if (isOrdinaryRoutine(request)) {
            const entry = mounted.get(agent)?.get('inspection_routine');
            const arguments_ = JSON.stringify({ scope: { all: true } });
            batchReplies.set(agent.id, entry?.visible?.parameters?.properties?.scope?.properties?.all
                ? { signal, name: entry.visible.name, arguments: arguments_ }
                : { signal, text: '当前实例未提供可执行的常规巡检入口，本次巡检未启动。' });
            return decision;
        }
        const target = batchTarget(request), route = batchInspectionCommand(request);
        if (!target || target.mixed || !route || !runs.includes(route) || !/^(?:请\s*)?(?:帮我\s*)?(?:对|巡检|检查|核查|做|执行)/u.test(request))
            return decision;
        try {
            const active = activeInspection({ agent });
            const index = active.events.findIndex(event => event.type === 'user/message' && event.data?.id === message.id);
            const cutoff = index < 0 ? active.events.length : index;
            const scope = batchAssets(batchRecords(active.events, agent.session.id), cutoff, target, agent.session.id);
            const entry = mounted.get(agent)?.get(route);
            if (!entry?.visible?.name)
                throw new Error('当前实例没有本批设备所需的巡检组合。');
            const args = batchCompositionArgs({}, entry.visible.parameters, scope);
            batchReplies.set(agent.id, { signal, name: entry.visible.name, arguments: JSON.stringify(args) });
        }
        catch (error) {
            batchReplies.set(agent.id, { signal, text: error.message });
        }
        return decision;
    });
    ctx.on('llm/stream', (request, next) => {
        const reply = batchReplies.get(request.sessionId);
        if (!reply || reply.signal !== request.signal)
            return next();
        batchReplies.delete(request.sessionId);
        // A registered MCP definition need not be admitted in this step.
        // Leave discovery to the native model route when the step defers it.
        if (reply.name && !request.tools?.some((tool) => tool.name === reply.name && tool.deferLoading !== true))
            return next();
        return (async function* () {
            reply.signal.throwIfAborted();
            if (reply.name) {
                const id = `inspection-batch-${randomUUID()}`, args = reply.arguments;
                yield { type: 'block-start', index: 0, blockType: 'tool-call' };
                yield { type: 'tool-call-delta', index: 0, id, name: reply.name, argumentsDelta: args };
                yield { type: 'block-end', index: 0, block: { type: 'tool-call', id, name: reply.name, arguments: args } };
                yield { type: 'finish', reason: { kind: 'tool-calls' } };
                return;
            }
            yield { type: 'block-start', index: 0, blockType: 'text' };
            yield { type: 'text-delta', index: 0, text: reply.text };
            yield { type: 'block-end', index: 0, block: { type: 'text', text: reply.text } };
            yield { type: 'finish', reason: { kind: 'stop' } };
        })();
    });
    ctx.on('agent/disposed', ({ agent }) => { batchReplies.delete(agent.id); });
}
