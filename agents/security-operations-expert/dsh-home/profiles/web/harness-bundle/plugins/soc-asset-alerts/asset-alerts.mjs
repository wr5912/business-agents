const alertWindow = 2592000
const failed = (code, message) => ({ code, message })
const assetPattern = /^[1-9]\d*$/

export const assetAlertsFlow = {
  contract: {
    assetSchema: { type: 'string', description: 'SOC 正整数资产 ID，例如 9106', pattern: assetPattern.source },
    outputProperties: {
      alertSummary: { type: 'object', description: 'SOC 告警分组的查询范围、总分组数及总告警数；alerts 为首页分组' },
    },
    validateAsset(asset) {
      if (!assetPattern.test(asset) || !Number.isSafeInteger(Number(asset))) {
        throw new Error('SOC 查询须填写有效的正整数资产 ID')
      }
    },
  },
  steps: config => [
    { step: 'asset', title: '查询资产', connectionId: config.connectionId, operationId: 'get_soc_asset_by_asset_id', input: { assetId: '$input.asset' }, output: 'asset' },
    { step: 'alerts', title: '查询相关告警', connectionId: config.alertsConnectionId, operationId: 'list_detect_alert', input: { req: { assetId: '$state.assetId', pageNum: 1, pageSize: '$input.limit', windowSeconds: alertWindow } }, output: 'alerts' },
  ],
  assetArguments(input) {
    const assetId = Number(input.asset)
    if (!Number.isSafeInteger(assetId) || assetId <= 0) throw new Error('资产 ID 必须是正安全整数')
    return { assetId }
  },
  assetResult(reply, input) {
    const asset = reply.json?.data, assetId = asset?.assetId
    return { asset, assetId, error: reply.json?.code !== 200 ? failed('business_failed', '资产查询业务失败')
      : assetId !== Number(input.asset) ? failed('mapping_failed', '资产查询结果与请求不一致') : undefined }
  },
  alertsArguments: (input, assetId) => ({ req: { assetId: String(assetId), pageNum: 1, pageSize: input.limit, windowSeconds: alertWindow } }),
  alertsResult(reply) {
    const data = reply.json?.data
    return { items: data?.groups, summary: data, error: reply.json?.code !== 200 ? failed('business_failed', '告警查询业务失败')
      : !Array.isArray(data?.groups) ? failed('mapping_failed', '告警查询结果缺少分组列表') : undefined }
  },
  succeeded: reply => reply.ok && reply.json?.code === 200,
}
