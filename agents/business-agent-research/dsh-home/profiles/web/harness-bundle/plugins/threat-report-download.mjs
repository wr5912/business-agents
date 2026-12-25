import { applyThreatReportDelivery } from './threat-report-delivery.mjs'

export const name = 'threat-report-download'
export const standaloneProjection = 'native-v1'
export const inject = ['webServer', 'tools']

export function apply(ctx) {
  applyThreatReportDelivery(ctx, {
    preset: 'business-agent-research',
    includeFindingDescription: true,
  })
}
