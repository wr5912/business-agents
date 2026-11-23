type EvidenceBinding = {
  objectId: string
  sourceId: string
  receiptId: string
  ip?: string
  port?: number
  protocol?: string
}

type ObservedEvidence = {
  id: string
  object_id: string
  predicate: string
  value: unknown
  observed_at: string
  applicability: 'applicable'
  result: 'observed'
  provenance_verified: true
  source_id: string
  receipt_id: string
  transport_source_id: string
}

export function normalizeDiagnosticAtoms(payload: unknown, binding: EvidenceBinding): ObservedEvidence[]
export const businessConfirmCriteria: Record<string, { predicate: string; value: unknown }[]>
