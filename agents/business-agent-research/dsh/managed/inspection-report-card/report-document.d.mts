export interface ReportDocumentOptions {
  kind: 'inspection' | 'fault'
  title: string
  subtitle?: string
  runId?: string
  generatedAt?: string
  snapshot?: unknown
  content: string
  printContent: string
  interaction?: 'inspection' | 'fault'
}

export function safeProjection(value: unknown): any
export function escapeHtml(value: unknown): string
export function statusLabel(value: unknown): string
export function statusTone(value: unknown): 'danger' | 'warning' | 'normal' | 'neutral'
export const reportFormatting: Readonly<{
  escapeHtml: typeof escapeHtml
  statusLabel: typeof statusLabel
  statusTone: typeof statusTone
}>
export function renderDocument(options: ReportDocumentOptions): string

export type DependencyStage = 'configuration' | 'discovery' | 'decode' | 'invocation' | 'execution'

type DependencyDetails = {
  connection?: string
  operation?: string
  status?: number
  code?: string
  detail?: unknown
  receipt?: unknown
  cause?: unknown
}

export function publicErrorText(value: unknown, fallback?: string): string
export function dependencyError(stage: DependencyStage, details: DependencyDetails): Error & {
  stage: DependencyStage
  status?: number
  code?: string
  receipt?: any
  serverId?: string
  operationId?: string
}
