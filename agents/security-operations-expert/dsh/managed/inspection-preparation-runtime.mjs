import { createHash } from 'node:crypto';
export const name = 'inspection-preparation-runtime';
export const inject = ['tools', 'mcpSessionManager'];
const runs = ['inspection_baseline', 'inspection_vulnerabilities', 'inspection_reachability', 'inspection_routine', 'inspection_deep'];
const queries = ['get_composition_run', 'get_composition_details', 'get_composition_artifact'];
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
        for (const raw of [...runs, ...queries]) {
            const toolName = ctx.mcpSessionManager.resolveTool('inspection-compositions', raw);
            const original = toolName && ctx.tools.get(toolName, agent), entry = entries.get(raw);
            if (entry && original === entry.visible)
                continue;
            if (entry) {
                entry.dispose();
                entries.delete(raw);
            }
            if (!original)
                continue;
            const wrapper = { ...original, execute(args, exec) {
                    return original.execute(args, runs.includes(raw) ? inspectionExecution(raw, exec) : exec);
                } };
            Object.defineProperty(wrapper, Symbol.for('security-operations.inspection.runtime'), { value: true });
            const dispose = tools.register(wrapper);
            entries.set(raw, { visible: wrapper, dispose });
            ctx.effect(() => dispose);
        }
    }
    ctx.on('agent/created', ({ agent }) => mount(agent));
    ctx.on('agent/pre-step', async ({ agent }, next) => { await mount(agent); return next(); });
}
