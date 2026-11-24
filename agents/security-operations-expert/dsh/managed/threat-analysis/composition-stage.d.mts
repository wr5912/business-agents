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
