type TemplateBindings = {
  socConnectionId: string
  reportConnectionId: string
  model?: { provider: string; model: string; reasoningEffort?: string }
}

export function seedThreatCompositions(connectionId: string, catalog: { compositions: { id: string }[] }, bindings: TemplateBindings): void

export const compositionSequencePolicy: {
  conditions: Readonly<Record<string, (latest: unknown) => boolean>>
  validate(selected: readonly { kind?: string; stage?: string }[]): void
}
