import { createHash } from 'node:crypto';
export const name = 'inspection-preparation-runtime';
export const inject = ['tools', 'mcpSessionManager'];
const runs = ['inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability', 'inspection_routine', 'inspection_deep'];
const queries = ['get_composition_run', 'get_composition_details', 'get_composition_artifact'];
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
    const identity = createHash('sha256').update(JSON.stringify([agent.id, current.id, raw])).digest('hex');
    return { ...exec, callId: `inspection-${identity}` };
}
export function apply(ctx) {
    const mounted = new WeakMap();
    const contexts = new WeakMap();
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
                    return original.execute(args, runs.includes(raw) ? inspectionExecution(raw, exec) : exec);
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
