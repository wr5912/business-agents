import type { InspectionPlan } from './advice.mjs'

type Data = Record<string, any>

type PreparationContext = { call<T>(operation: () => Promise<T>): Promise<T>; shared?: Data }
type InspectionConfig = { connections?: Record<string, string> }
type InspectionRequest = (
  connection: string, operation: string, args: Data, signal: AbortSignal, context?: PreparationContext,
) => Promise<Data>

export const inputSchema: Record<string, unknown>
export function rows(value: Data): Data[]
export function reachabilityGap(ruleTypes: string[]): Error & { code: string; reasonCode: string; details: Data }
export function createInspectionPreparation(request: InspectionRequest, fingerprint: (connection: string) => string | undefined): {
  prepare(input: Data, config: InspectionConfig, signal: AbortSignal, withRules?: boolean, context?: PreparationContext): Promise<Data>
  snapshot(input: Data, config: InspectionConfig, context: PreparationContext & { signal: AbortSignal }, withRules?: boolean): Promise<Data>
  scopeItems(input: Data, config: InspectionConfig, context: PreparationContext & { signal: AbortSignal }, withRules?: boolean): Promise<Data>
}

export function cidrMatch(ip: string, cidr: string): boolean
export function selectedRuleTypes(input: { ruleTypes?: unknown }): string[]
export function matches(asset: Data, selector?: Data | null, layers?: Data[]): boolean
export function applicableRule(rule: Data): void

export function classifyStatus(asset: Data): {
  status: 'normal' | 'abnormal' | 'unknown'
  message: string
  facts: Data
  recommendation?: string
}
export function withCompletion(kind: string, item?: Data | null): Data & { complete: boolean }
export function checkComplete(check: unknown): boolean

type InspectionSummaryContext = {
  runId: string
  shared?: { scope?: unknown; connection_fingerprints?: Record<string, string>; graphConnection?: string }
}
export function summary(kind: string, items: readonly Data[], context: InspectionSummaryContext, executionStatus?: string): {
  kind: string
  run_id: string
  generated_at: string
  execution_status: string
  source: { connections: { connectionId: string }[]; connection_fingerprints: Record<string, string>; graphConnection?: string }
  scope?: unknown
  complete: boolean
  status: 'completed' | 'incomplete'
  counts: Record<string, number>
  items: (Data & { complete: boolean })[]
}
export function assetItem(asset: Data, result: Data): Data

export type InspectionCheck = { id: string; kind: string; status: string; reason: string; message: string; evidence: Data; disposition?: 'soc_state' | 'no_applicable_pairs'; advice?: string; verification?: string; executionBoundary?: string; evidenceSummary?: string }
export type InspectionVulnerability = { id: string; identity: string; sourceAssetId?: string; record: Data; evidence: Data }
export type InspectionDevice = {
  id: string; number: string; assetId?: string; name: string; ips: string[]; address: string
  online: 'online' | 'offline' | 'unknown'; hasStatus: boolean; abnormal: boolean
  checks: InspectionCheck[]; vulnerabilities: InspectionVulnerability[]; problems: string[]; planIds: string[]; ruleIds: string[]
}
export type { InspectionPlan }
export type InspectionRule = { id: string; ruleId?: string; name: string; requirement: string; status: string; deviceIds: string[]; checks: InspectionCheck[] }
export type InspectionGap = { reason: string; label: string; deviceIds: string[]; ruleIds: string[]; checkIds: string[]; action: string; verification: string; advice?: string; executionBoundary?: string }
export type InspectionSocState = { reason: string; label: string; deviceIds: string[]; checkIds: string[]; action: string; advice?: string; verification?: string; executionBoundary?: string; evidenceSummary?: string }
export type InspectionOperations = {
  reportId?: string; runId?: string; kind: string; observedAt?: string; scope: Data; summary: string; coverageNotes: string[]
  devices: InspectionDevice[]; abnormalDevices: InspectionDevice[]; rules: InspectionRule[]; ruleReadChecks: InspectionCheck[]; gapGroups: InspectionGap[]; socStateGroups: InspectionSocState[]; plans: InspectionPlan[]
  counts: { devices: number; abnormalDevices: number; offlineDevices: number; vulnerabilityDevices: number; vulnerabilityRecords: number; rules: number | null; abnormalRules: number; gapDevices: number; gapRules: number; gapItems: number }
}

export function createInspectionOperations(formatting: {
  escapeHtml(value: unknown): string
  safeProjection(value: unknown): any
}): {
  buildInspectionOperations(result: Data): InspectionOperations
  renderInspectionChatMarkdown(result: Data): string
  renderInspectionMarkdown(result: Data): string
  renderInspectionMarkdownDetailed(result: Data): string
  renderInspectionOperationsParts(result: Data): Record<string, string>
  renderInspectionOperationsHtml(result: Data): string
}
