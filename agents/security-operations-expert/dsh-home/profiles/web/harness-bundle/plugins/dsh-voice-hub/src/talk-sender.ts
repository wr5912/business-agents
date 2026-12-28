interface Participant {
  identity: string
  isAgent: boolean
}

export function talkAgent(participants: ReadonlyMap<string, Participant>): string | undefined {
  let identity: string | undefined
  for (const participant of participants.values()) {
    if (!participant.isAgent) continue
    if (identity !== undefined) return undefined
    identity = participant.identity
  }
  return identity
}

/** Talk control messages carry authority. Transcription captions only update display. */
export function verifyTalkSender(participants: ReadonlyMap<string, Participant>, topic: string, sender: string): boolean {
  if (topic !== 'talk.turn' && topic !== 'talk.spoken' && topic !== 'talk.error') return true
  return sender === talkAgent(participants)
}
