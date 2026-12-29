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
export const businessConfirmCriteria: Record<string, Criterion[]>

export function diagnosticTime(input: Readonly<Record<string, unknown>>): {
  fault_started_at: string | null
  query_window: { from: string; to: string } | null
  observation_requested_at: string
  message: string
}

export const candidateStates: readonly ['confirmed', 'supported', 'refuted', 'unknown', 'conflict', 'insufficient_capability']
export type CandidateState = typeof candidateStates[number]

type Criterion = { predicate: string; value: unknown }
type CandidateRule = {
  id: string
  title: string
  cause_id?: string
  support: readonly Criterion[]
  confirm: readonly Criterion[]
  refute: readonly Criterion[]
  maxEvidenceSpanMs?: number
}
type DiagnosticAtom = {
  id: string
  object_id: string
  predicate: string
  cause_id?: string
  value: unknown
  observed_at: string | null
  applicability: 'applicable' | 'not_applicable' | 'unknown'
  result: 'observed' | 'no_data' | 'failed' | 'not_executed'
  provenance_verified: boolean
  conflicts?: readonly string[]
}
type CandidateOptions = { window?: { from: string; to: string }; maxEvidenceSpanMs?: number }
export function evaluateCandidate(rule: CandidateRule, atoms: readonly DiagnosticAtom[], objectId: string, blocked?: string[], options?: CandidateOptions): {
  id: string
  title: string
  status: CandidateState
  support_evidence_ids: string[]
  confirmation_evidence_ids: string[]
  refutation_evidence_ids: string[]
  conflicts: string[]
  blocked: string[]
  missing_criteria: Criterion[]
  temporal_confirmation_missing: boolean
}

export const businessAccessCandidateRules: readonly CandidateRule[]
export const deviceOfflineCandidateRules: readonly CandidateRule[]
