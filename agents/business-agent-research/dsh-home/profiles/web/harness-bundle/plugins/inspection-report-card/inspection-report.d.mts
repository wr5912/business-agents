import type { createInspectionOperations } from './inspection-operations.mjs'
import type { InspectionPlan } from './advice.mjs'

type OperationalGroup = {
  reason: string
  action: string
  advice?: string
  verification?: string
  deviceIds: readonly string[]
}
type InspectionOperationView = {
  counts: { offlineDevices: number; vulnerabilityRecords: number; gapItems: number }
  plans: readonly InspectionPlan[]
  socStateGroups: readonly OperationalGroup[]
  gapGroups: readonly OperationalGroup[]
  rules: readonly { checks: readonly { disposition?: string }[] }[]
}
type InspectionReportFormatting = {
  escapeHtml(value: unknown): string
  statusLabel(value: unknown): string
  statusTone(value: unknown): 'danger' | 'warning' | 'normal' | 'neutral'
  safeProjection(value: unknown): any
  withCompletion(kind: string, value: any): { complete: boolean }
}

/** 巡检 HTML v1 的交互与打印视图，输入来自平台的安全投影。 */
export function buildInspectionDocument(
  safeReport: unknown, operations: InspectionOperationView, parts: Record<string, string>, formatting: InspectionReportFormatting
): {
  kind: 'inspection'
  title: string
  subtitle: string
  runId?: string
  generatedAt?: string
  snapshot: unknown
  content: string
  printContent: string
  interaction: 'inspection'
}

type OperationRenderers = ReturnType<typeof createInspectionOperations>
export const buildInspectionOperations: OperationRenderers['buildInspectionOperations']
export const renderInspectionChatMarkdown: OperationRenderers['renderInspectionChatMarkdown']
export const renderInspectionMarkdown: OperationRenderers['renderInspectionMarkdown']
export const renderInspectionMarkdownDetailed: OperationRenderers['renderInspectionMarkdownDetailed']
export const renderInspectionOperationsParts: OperationRenderers['renderInspectionOperationsParts']
export const renderInspectionOperationsHtml: OperationRenderers['renderInspectionOperationsHtml']
export function renderInspectionReport(result: Record<string, any>): string
export function artifacts(result: Record<string, any>): { id: string; filename: string; contentType: string; body: string }[]
