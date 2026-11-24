export interface ThreatReplayState {
  readonly result: {
    readonly route?: string
    readonly status: string
  }
  readonly phases: {
    readonly infer?: string
    readonly writeback?: string
    readonly report?: string
  }
}

export function requiredThreatReplayArtifacts(state: ThreatReplayState): string[]
