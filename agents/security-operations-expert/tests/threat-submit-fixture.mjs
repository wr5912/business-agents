const string = { type: 'string' }
const array = { type: 'array', items: {} }
const run = { type: 'string', pattern: '^run-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' }
const object = (required, properties) => ({ type: 'object', additionalProperties: false, required, properties })
const branch = (kind, properties = {}) => object(['kind', ...Object.keys(properties)], { kind: { const: kind }, ...properties })
const decision = object(['verdict', 'primary_result', 'confidence_score', 'summary'], {
  verdict: string, primary_result: string, confidence_score: { type: 'number', minimum: 0, maximum: 1 }, summary: string,
  facts: array, path: array, chain_support_refs: array, claims: array, actions: { ...array, maxItems: 2 }, findings: { ...array, maxItems: 8 },
})
const suggestions = object(['items'], { items: array, no_suggestion_reason: { type: 'object' } })

// Native registration fixture. The frozen composition tests cover the full business schema.
export const threatSubmitSchema = object(['run_id', 'outcome'], {
  run_id: run,
  outcome: { type: 'object', oneOf: [
    branch('fast'),
    branch('failure', { reason: string }),
    { ...branch('result_v3', { decision }), properties: { kind: { const: 'result_v3' }, decision, suggestions } },
    branch('repair_v3', {
      failed_run_id: run,
      patch: { ...object([], { facts: array, actions: decision.properties.actions, decision, suggestions }), minProperties: 1, maxProperties: 1 },
    }),
  ] },
})

export const threatSubmitDefinition = { parameters: threatSubmitSchema }

export const completeOutcome = { kind: 'result_v3', decision: {
  verdict: '误报', primary_result: '反驳', confidence_score: 0.76, summary: '该记录与已登记的日常维护时间相符。',
} }
