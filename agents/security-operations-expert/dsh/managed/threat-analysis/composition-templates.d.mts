type TemplateBindings = {
  socConnectionId: string
  reportConnectionId: string
  model?: { provider: string; model: string; reasoningEffort?: string }
}

export function seedThreatCompositions(connectionId: string, catalog: { compositions: { id: string }[] }, bindings: TemplateBindings): void
