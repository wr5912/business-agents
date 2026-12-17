export function assetPreviewDigest(sessionId: string, preview: Record<string, unknown>): string

export function businessAccessRequest(request: string): boolean
export function deviceOfflineRequest(request: string): boolean
export function offlinePathEndpoints(request: string): { source?: string; target?: string }

export type InventoryGapHandoff =
  | {
    state: 'candidate'
    ip: string
    scope: Record<string, unknown>
    observed_at: string
    source: {
      tool: string
      call_id: string
      run_id?: string
      node_id?: string
      receipt_id?: string
      incident_ref?: {
        incident_id: string
        source_id: string
        operation: string
        target_digest: string
        observed_at: string
        evidence_call_id: string
      }
    }
  }
  | { state: 'unrelated' | 'unknown' | 'ambiguous' }

export function inventoryGapHandoff(
  events: unknown,
  resolveTool: (group: string, operation: string) => string | undefined,
): InventoryGapHandoff

export type ThreatInventoryPlan =
  | { step: 'resolve_incident'; tool: 'read_cross_module_evidence'; args: { domain: 'threat-inventory-target' } }
  | { step: 'read_inventory'; tool: string; args: { ip: string; pageNum: 1; pageSize: 200 } }
  | { step: 'handoff'; tool: 'asset_onboarding'; args: { action: 'inventory_lookup' } }
  | { step: 'stopped'; reason: 'verified_inventory_match'; ip: string; asset_ids: string[] }
  | { step: 'stopped'; reason: 'incident_unverified' | 'inventory_source_unavailable' | 'no_verified_inventory_gap' | 'handoff_attempted' }

export function threatInventoryPlan(
  events: unknown,
  resolveTool: (group: string, operation: string) => string | undefined,
): ThreatInventoryPlan | undefined
