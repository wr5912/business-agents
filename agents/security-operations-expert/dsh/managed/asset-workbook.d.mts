/** 与同目录受控附件模块的公开导出保持一致；不包含运行实现。 */
export function readAssetWorkbook(ctx: any, exec: any, attachmentId?: string): Promise<Record<string, any>>
export interface AssetImportLocation {
  attachment_id: string
  filename: string
  sheet: string
  row: number
}
export interface AssetImportIpColumn extends Omit<AssetImportLocation, 'attachment_id'> {
  attachment_id?: string
  column: number
  label: string
}
export interface AssetImportRowError extends AssetImportLocation {
  code: string
  error: string
}
export interface AssetImportDuplicate {
  ip: string
  locations: AssetImportLocation[]
}
export interface AssetImportAttachment {
  attachment_id: string
  name: string
  bytes: number
  digest_verified: true
}
export interface AssetImportCandidate {
  ip: string
  hostname?: string
  assetType?: string
  os?: string
  deployForm?: string
  modelId?: number
  hostAssetId?: number
}
export interface AssetImportAudit {
  skip_invalid_rows: boolean
  skipped_rows: AssetImportRowError[]
  duplicate_rows: AssetImportDuplicate[]
}
export interface AssetImportOptions {
  skipInvalidRows?: boolean
  ipColumn?: AssetImportIpColumn
  ipColumns?: AssetImportIpColumn[]
}
export interface AssetBatchImportOptions extends AssetImportOptions {
  /** Only call from business runtime code that keeps the complete result out of tool messages. */
  managedLargeImport?: true
}
export type AssetImportBatchResult = {
  kind: 'workbook'
  complete: true
  import_format: 'batch'
  import_authorized: false
  requires_confirmation: true
  source_id: string
  attachments: AssetImportAttachment[]
  row_count: number
  import_candidates: AssetImportCandidate[]
  import_rows: AssetImportLocation[]
  import_audit: AssetImportAudit
} | {
  kind: 'error'
  complete: false
  import_authorized: false
  code: string
  error: string
  source_id?: string
  attachments?: AssetImportAttachment[]
  attachment_id?: string
  filename?: string
  row_errors?: AssetImportRowError[]
  conflicts?: AssetImportDuplicate[]
  ip_header_choices?: AssetImportIpColumn[]
}
export function readAssetWorkbooks(ctx: any, exec: any, attachmentIds: readonly string[], options?: AssetBatchImportOptions): Promise<AssetImportBatchResult>
export function requireAssetRootAgent(exec: any): any
export function collectAssetFileAttachments(events: any[]): Map<string, { attachmentId: string; name: string; bytes: number }>
export function assetMarkdownCells(line: string): string[]
export function assetMarkdownTableIndex(input: string): number
export function parseAssetMarkdown(input: string, options?: AssetImportOptions): Record<string, any>
