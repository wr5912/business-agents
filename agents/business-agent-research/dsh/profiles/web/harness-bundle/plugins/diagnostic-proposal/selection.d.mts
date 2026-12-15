type Mapping = readonly [alias: string, operation: string, args: unknown]
type Choice = { check: string; operation: string; args: unknown; inputSchema: unknown }
type Proposal = { check: string | null; reason?: string; args?: unknown }
type Attempt = { round: unknown; status: string; choices: string[]; error?: string; model?: unknown; proposal?: Proposal }
type Operations = {
  readonlyCapability(connection: string, operation: string, args: unknown): Promise<{ inputSchema: unknown } | undefined>
  propose(input: { choices: Choice[]; candidates: unknown; facts: unknown[] }, budgetMs: number): Promise<{model: unknown; proposal: Proposal}>
  matches(choice: Choice, args: unknown): boolean
}
type Context = {
  shared: { diagnostic_loop: { round: unknown; proposal_budget_ms?: number; proposals?: Attempt[] }; causes: unknown; facts: Record<string, unknown> }
  progress(receipt: { status: string; result: { kind: string; attempts: Attempt[] } }): void
}
export function chooseDiagnosticCheck(mappings: Record<string, Mapping>, input: { available_checks?: string[] },
  config: { connections: Record<string, string> }, context: Context, operations: Operations): Promise<{ check: string | null; reason: string }>
