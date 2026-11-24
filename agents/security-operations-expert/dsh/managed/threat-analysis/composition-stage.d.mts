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
