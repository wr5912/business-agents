import { injectJsonData, readBusinessTemplate } from './business-html.mjs'

export function renderAssetPreview(preview, overview) {
  if (!/^[a-f0-9]{64}$/.test(preview?.preview_digest) || !preview.session_id
    || !Array.isArray(preview.table?.columns) || !Array.isArray(preview.table?.rows)) {
    throw new Error('缺少当前会话完整的冻结资产清单')
  }
  const template = readBusinessTemplate('.agents/skills/asset-onboarding/assets/asset-table.html')
  const { preview_digest, session_id, source_file, table, summary, route } = preview
  const managed = (preview.skipped ?? []).filter(row => row.assetId != null)
    .map(({ ip, name, assetId }) => ({ ip, name, assetId }))
  return injectJsonData(template, '__ASSET_PREVIEW_DATA__', { preview_digest, session_id, source_file, table, summary, overview, managed,
    requires_deploy_form: route !== 'manual' })
}
