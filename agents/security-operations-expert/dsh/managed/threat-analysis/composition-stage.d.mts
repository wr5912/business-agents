export interface ThreatStageProgramInput<Run> {
  readonly stage: 'collect' | 'infer' | 'writeback' | 'report'
  readonly source: string
  readonly output: string
  readonly run: Run
  readonly analysis_deadline: number
  readonly config: {
    readonly connections: { readonly runtime: { readonly bridgeUrl: string; readonly bridgeKey: string } }
    readonly analysisModel: { readonly baseURL: string; readonly model: string }
  }
}

export interface ThreatStageProgramOutput<Run> {
  readonly result: Run
  readonly phase_status: 'completed' | 'failed' | 'skipped'
}

export const threatPython: string

type ThreatRunBindings = {
  socConnectionId: string
  reportConnectionId: string
  model?: { provider: string; model: string; reasoningEffort?: string }
}
type FrozenThreatBindings = {
  bindings: ThreatRunBindings
  result: { incident_id: string }
  inference_attempted?: boolean
}
export function threatRunBindings(value: unknown): ThreatRunBindings
export function assertNewThreatIncident(incidentId: unknown): asserts incidentId is string
export function assertThreatRunBinding(stage: ThreatStage, bindings: ThreatRunBindings, input: { incident_id?: unknown }, frozen: FrozenThreatBindings): void
export function assertThreatModelBinding(stage: ThreatStage, bindings: ThreatRunBindings, frozen: Pick<FrozenThreatBindings, 'bindings' | 'inference_attempted'>): void

type ThreatStage = ThreatStageProgramInput<unknown>['stage']
type ThreatStageAdmissionState = {
  readonly phases: Readonly<Partial<Record<ThreatStage, string>>>
  readonly result: { readonly status: string; readonly route?: string }
  readonly inference_attempted?: boolean
}

export function threatStageAdmission(stage: ThreatStage, state: ThreatStageAdmissionState): 'run' | 'unknown' | 'skipped'

export function initialThreatRun(runId: string, incidentId: string, startedAt: number): {
  analysis_deadline: number
  result: { schema_version: '1.0'; run_id: string; incident_id: string; model: null; llm_invoked: false; status: 'claim_failed' }
}
export function threatStageTimeout(stage: ThreatStage, deadline: number, now: number): number
export function threatStageFailureStatus(stage: ThreatStage, judgementId: unknown): 'evidence_failed' | 'model_failed' | undefined
