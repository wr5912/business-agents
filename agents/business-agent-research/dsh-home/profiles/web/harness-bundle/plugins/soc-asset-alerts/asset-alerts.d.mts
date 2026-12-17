type QueryInput = { asset?: unknown; limit?: unknown }
type QueryConfig = { connectionId: string; alertsConnectionId?: string }
type SourceReply = { ok: boolean; json?: { code?: number; data?: { assetId?: number; groups?: unknown[] } } }
type Failure = { code: string; message: string }

export const assetAlertsFlow: {
  contract: {
    assetSchema: { type: string; description: string; pattern: string }
    outputProperties: { alertSummary: { type: string; description: string } }
    validateAsset(asset: string): void
  }
  steps(config: QueryConfig): { step: string; title: string; connectionId?: string; operationId: string; input: Record<string, unknown>; output: string }[]
  assetArguments(input: QueryInput): { assetId: number }
  assetResult(reply: SourceReply, input: QueryInput):
    { asset: unknown; assetId: number; error: undefined } | { asset: unknown; assetId?: number; error: Failure }
  alertsArguments(input: QueryInput, assetId: number | string): { req: Record<string, unknown> }
  alertsResult(reply: SourceReply): { items: unknown; summary: unknown; error?: Failure }
  succeeded(reply: SourceReply): boolean
}
