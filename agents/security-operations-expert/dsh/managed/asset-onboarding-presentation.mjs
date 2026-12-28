import { injectJsonData, readBusinessTemplate } from './business-html.mjs'

export function renderAssetPreview(preview, overview) {
  if (!/^[a-f0-9]{64}$/.test(preview?.preview_digest) || !preview.session_id
    || !Array.isArray(preview.table?.columns) || !Array.isArray(preview.table?.rows)) {
    throw new Error('缺少当前会话完整的冻结资产清单')
  }
  const template = readBusinessTemplate('.agents/skills/asset-onboarding/assets/asset-table.html')
  return injectJsonData(template, '__ASSET_PREVIEW_DATA__', assetPreviewData(preview, overview))
}

export function assetPreviewData(preview, overview) {
  const { preview_digest, session_id, source_file, table, summary } = preview
  const managed = (preview.skipped ?? []).filter(row => row.assetId != null)
    .map(({ ip, name, assetId }) => ({ ip, name, assetId }))
  const review = [...(preview.conflicts ?? []).map(({ ip, candidate, reason }) => ({ ip, name: candidate?.name, reason })), ...(preview.unverified ?? [])]
  return { preview_digest, session_id, source_file, table, summary, overview, managed, review, blocked: preview.blocked === true, requires_deploy_form: preview.route !== 'manual' }
}
