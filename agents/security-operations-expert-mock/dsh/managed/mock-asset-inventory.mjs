export const name = 'mock-asset-inventory'
export const inject = ['tools']

const base = new URL('http://host.docker.internal:18087/')
const source = '本地 Mock 资产台账'

function asset(row) {
  if (!Number.isSafeInteger(row?.assetId) || row.assetId < 1 || !/^mock-[a-z0-9-]{1,40}$/.test(row.hostname)
    || !['online', 'offline', 'unknown'].includes(row.status) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(row.lastSeenAt)) {
    throw new Error('模拟台账记录格式不符')
  }
  return { assetId: row.assetId, name: row.hostname, status: row.status, recordedAt: row.lastSeenAt }
}

export function apply(ctx) {
  ctx.tools.register({
    name: 'mock_asset_inventory',
    description: '读取本地 Mock 台账的固定模拟资产。list 查询列表，detail 根据数值台账编号查询单条记录。',
    parameters: {
      type: 'object',
      properties: { action: { enum: ['list', 'detail'], type: 'string' }, assetId: { type: 'integer', minimum: 1 } },
      required: ['action'],
      additionalProperties: false,
    },
    output: {
      schema: { type: 'object', additionalProperties: true },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    async execute({ action, assetId }, execution) {
      const listing = action === 'list' && assetId === undefined
      if (!listing && (action !== 'detail' || !Number.isSafeInteger(assetId) || assetId < 1)) {
        throw new Error('查询列表无需编号，查询详情需要正整数台账编号')
      }
      const timeout = AbortSignal.timeout(5000)
      const signal = execution.signal ? AbortSignal.any([execution.signal, timeout]) : timeout
      const path = listing ? 'soc/asset/list' : `soc/asset/${assetId}`
      const response = await fetch(new URL(path, base), { signal, redirect: 'error' })
        .catch(() => { throw new Error('无法读取本地 Mock 资产台账') })
      const body = await response.json().catch(() => null)
      if (body?.simulated !== true || body?.sideEffect !== false || body.code !== response.status) {
        throw new Error('模拟台账回执格式不符')
      }
      if (!listing && response.status === 404) return { source, found: false }
      if (!response.ok) throw new Error('本地 Mock 资产台账查询失败')
      if (!listing) {
        if (body.data?.assetId !== assetId) throw new Error('模拟台账回执编号不符')
        return { source, found: true, asset: asset(body.data) }
      }
      if (!Array.isArray(body.data?.rows) || body.data.rows.length !== body.data.total) {
        throw new Error('模拟台账列表数量不符')
      }
      return { source, total: body.data.total, assets: body.data.rows.map(asset) }
    },
  })
}
