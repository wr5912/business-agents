import { createHash } from 'node:crypto';
export const name = 'inspection-preparation-runtime';
export const inject = ['tools', 'mcpSessionManager'];
const runs = ['inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability', 'inspection_routine', 'inspection_deep'];
const queries = ['get_composition_run', 'get_composition_details', 'get_composition_artifact'];
const cancelInspection = /(?:取消|停止)(?:本次|此次|当前|这次)?巡检/u;
function messageText(message) {
    return message?.content?.filter((part) => part.type === 'text').map((part) => part.text).join('\n') ?? '';
}
export function inspectionIntent(request) {
    if (cancelInspection.test(request) || /(?:只|仅)(?:做|查?看|提供)?(?:预览|咨询)|巡检.{0,12}(?:检查哪些|包含哪些|覆盖哪些)/u.test(request))
        return 'preview';
    if (/(?:不要|暂不|不得|禁止|无需|先别|不)\s*(?:实际\s*)?(?:启动|执行|运行|开始)\s*(?=$|[，。；！、,.!;？?]|(?:本次|这次|当前|此次|周期|一次|常规|深度)?巡检|任务)/u.test(request))
        return 'preview';
    if (/(?:不要|暂不|不得|禁止|无需)\s*(?:实际\s*)?(?:创建|安排)\s*(?=$|[，。；！、,.!;？?]|(?:本次|这次|当前|此次|周期|一次|常规|深度)?巡检|任务|计划|自动化)/u.test(request))
        return 'preview';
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
}
async function bindings(ctx, agent) {
    const manager = ctx.mcpSessionManager, group = 'inspection-compositions', names = [...runs, ...queries];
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
                        if (owner?.kind !== 'tool' || owner.serverId !== 'platform-compositions' || !names.includes(owner.sourceName) || bound.has(owner.sourceName))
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
export function inspectionExecution(raw, exec) {
    const agent = exec.agent, events = agent?.session?.snapshotEvents?.();
    const messages = events?.filter(event => event.type === 'user/message' && ['user', 'schedule'].includes(event.data?.source?.kind)).map(event => event.data);
    const current = messages?.at(-1);
    if (!agent?.id || !current?.id || (agent.session.header?.delegationDepth ?? 0) !== 0)
        throw new Error('巡检缺少真实主会话或用户/定时消息');
    if (current.source.kind === 'user') {
        const request = messageText(current);
        if (/^\s*(?:请\s*)?继续(?:巡检)?[。！!\s]*$/u.test(request))
            throw new Error('继续巡检只读取原运行');
        const route = inspectionIntent(request);
        if (route === 'preview')
            throw new Error('本轮仅允许巡检咨询、预览或取消，不能启动巡检');
        const previous = messages.at(-2);
        if (/^确认(?:执行|启动|开始|巡检)[。！!]*$/u.test(request.trim()) && cancelInspection.test(messageText(previous))) {
            throw new Error('上一条巡检请求已取消，请明确新的巡检类型及范围');
        }
        if (route && route !== raw)
            throw new Error(`当前请求请使用 ${route}，按用户原范围执行`);
    }
    const identity = createHash('sha256').update(JSON.stringify([agent.id, current.id, raw])).digest('hex');
    return { ...exec, callId: `inspection-${identity}` };
}
export function apply(ctx) {
    const mounted = new WeakMap();
    const contexts = new WeakMap();
    const starts = new WeakMap();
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
        const binding = await bindings(ctx, agent);
        for (const raw of [...runs, ...queries]) {
            const toolName = binding.bound.get(raw), entry = entries.get(raw);
            if (entry && toolName && ctx.tools.get(toolName, agent) === entry.visible && entry.targetDigest === binding.targetDigest)
                continue;
            if (entry) {
                entry.dispose();
                entries.delete(raw);
            }
            const original = toolName && ctx.tools.get(toolName, agent);
            if (!original)
                continue;
            const wrapper = { ...original, execute(args, exec) {
                    binding.assertCurrent();
                    if (!runs.includes(raw))
                        return original.execute(args, exec);
                    const execution = inspectionExecution(raw, exec);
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
            entries.set(raw, { visible: wrapper, dispose, targetDigest: binding.targetDigest });
            ctx.effect(() => dispose);
        }
    }
    ctx.on('agent/created', ({ agent }) => mount(agent));
    ctx.on('agent/pre-step', async ({ agent }, next) => { await mount(agent); return next(); });
}
