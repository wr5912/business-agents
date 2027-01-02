import type { ReplyStream } from '@talk-sdk/web'
import { splitSentences } from './segmenter.ts'

type Source = { kind: string; rpcId?: string }
type Content = { type: string; text?: string }
type Event =
  | { type: 'turn/start'; data: { turn: number } }
  | { type: 'turn/end'; data: { turn: number; reason: { kind: string } } }
  | { type: 'user/message'; data: { source: Source } }
  | { type: 'assistant/live-chunk'; data: { turn: number; step: number; chunk: Content } }
  | { type: 'assistant/message'; data: { turn: number; step: number; message: { id?: string; content: readonly Content[] }; interrupted?: boolean } }

type Entry = { event: Event & { seq: number } }
type Change = { kind: 'append' | 'prepend' | 'replace'; entries: readonly Entry[] }
  | { kind: 'settle-assistant'; entry?: Entry }

export interface TalkBinding {
  eventSource: {
    getSnapshot(): { entries: readonly Entry[]; change: Change }
    subscribe(listener: () => void): () => void
  }
  session: {
    beginSubmission(input: { text: string; mode: 'queue'; attachments: [] }): { requestId: string; abandon(): void }
    prompt(content: [{ type: 'text'; text: string }], mode: 'queue', signal: AbortSignal, requestId: string): Promise<{ ok: boolean }>
    cancel(): Promise<unknown>
    updateQueue(id: string, action: { kind: 'remove' }): Promise<unknown>
    projections: {
      faceOf(key: 'inbox'): { getSnapshot(): { 'next-turn'?: readonly { id: string; source: Source }[] } | undefined }
    }
  }
}

/** Use the same authenticated prompt and event feed as the DSH composer. */
export async function speakDshTurn(
  { session, eventSource }: TalkBinding,
  text: string,
  reply: ReplyStream,
  markSpoken?: (messageId: string) => void,
): Promise<void> {
  if (reply.signal.aborted) return
  const submission = session.beginSubmission({ text, mode: 'queue', attachments: [] })
  const isOwn = (source: Source): boolean => source.kind === 'user' && source.rpcId === submission.requestId
  let lastDurableSeq = -1
  for (const { event } of eventSource.getSnapshot().entries) {
    if (Number.isInteger(event.seq)) lastDurableSeq = event.seq
  }
  let currentTurn: number | undefined
  let ownedTurn: number | undefined
  let reconnected = false
  const received = new Map<number, string>()
  let pendingSpeech = ''
  const flushSpeech = (): void => {
    if (!pendingSpeech) return
    reply.write(pendingSpeech)
    pendingSpeech = ''
  }
  const appendSpeech = (text: string): void => {
    const buffered = pendingSpeech + text
    // At a token boundary, a period may still be part of a number, version or domain name.
    const periodAtEdge = buffered.endsWith('.')
    const { sentences, tail } = splitSentences(periodAtEdge ? buffered.slice(0, -1) : buffered)
    pendingSpeech = periodAtEdge ? tail + '.' : tail
    if (sentences.length) reply.write(sentences.join(''))
    if (pendingSpeech.length > 200) flushSpeech()
  }
  let settle!: (reason: 'completed' | 'aborted' | 'failed') => void
  const result = new Promise<'completed' | 'aborted' | 'failed'>(resolve => { settle = resolve })

  const onAbort = (): void => {
    if (ownedTurn !== undefined && currentTurn === ownedTurn) {
      void session.cancel().catch(() => {})
    } else if (ownedTurn === undefined) {
      const item = session.projections.faceOf('inbox').getSnapshot()?.['next-turn']?.find(({ source }) => isOwn(source))
      if (item) void session.updateQueue(item.id, { kind: 'remove' }).catch(() => {})
    }
    settle('aborted')
  }
  const unsubscribe = eventSource.subscribe(() => {
    if (reply.signal.aborted) return
    const { change } = eventSource.getSnapshot()
    if (change.kind === 'prepend') return
    if (change.kind === 'replace') reconnected = true
    const entries = change.kind === 'settle-assistant' ? (change.entry ? [change.entry] : []) : change.entries
    for (const { event } of entries) {
      if (event.type !== 'assistant/live-chunk') {
        if (event.seq <= lastDurableSeq) continue
        lastDurableSeq = event.seq
      }
      switch (event.type) {
        case 'turn/start': currentTurn = event.data.turn; break
        case 'user/message': if (isOwn(event.data.source)) ownedTurn = currentTurn; break
        case 'assistant/live-chunk': {
          const { turn, step, chunk } = event.data
          if (ownedTurn !== turn || reconnected || chunk.type !== 'text-delta' || !chunk.text) break
          appendSpeech(chunk.text)
          received.set(step, (received.get(step) ?? '') + chunk.text)
          break
        }
        case 'assistant/message': {
          const { turn, step, message, interrupted } = event.data
          if (ownedTurn !== turn) break
          if (message.id) markSpoken?.(message.id)
          if (interrupted) { pendingSpeech = ''; break }
          const spoken = received.get(step) ?? ''
          const committed = message.content.filter(part => part.type === 'text').map(part => part.text ?? '').join('')
          if (committed.startsWith(spoken) && committed.length > spoken.length) appendSpeech(committed.slice(spoken.length))
          flushSpeech()
          break
        }
        case 'turn/end':
          if (currentTurn === event.data.turn) currentTurn = undefined
          if (ownedTurn === event.data.turn) settle(event.data.reason.kind === 'completed' ? 'completed' : 'failed')
          break
      }
    }
  })
  reply.signal.addEventListener('abort', onAbort, { once: true })
  try {
    if (reply.signal.aborted) onAbort()
    else void session.prompt([{ type: 'text', text }], 'queue', reply.signal, submission.requestId)
      .then(ack => { if (!ack.ok) settle('failed') }, () => settle('failed'))
    const reason = await result
    if (reason === 'completed' && !reply.signal.aborted) {
      flushSpeech()
      reply.end()
    }
    if (reason === 'failed' && !reply.signal.aborted) throw new Error('DSH 未能完成这次语音消息')
  } finally {
    unsubscribe()
    reply.signal.removeEventListener('abort', onAbort)
    submission.abandon()
  }
}
