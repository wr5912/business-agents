import { createTalkSession, LiveKitRoomLink, type TalkSessionOptions } from '@talk-sdk/web'
import { Room, RoomEvent, type RemoteParticipant, type RoomEventCallbacks, type TextStreamHandler } from 'livekit-client'
import { talkAgent, verifyTalkSender } from './talk-sender.ts'

/** The token service creates a dedicated room for one authenticated LiveKit Agent. */
class DshTalkRoom extends Room {
  constructor() {
    super()
    const streamText = this.localParticipant.streamText.bind(this.localParticipant)
    this.localParticipant.streamText = options => {
      if (options?.topic !== 'talk.reply') return streamText(options)
      const identity = talkAgent(this.remoteParticipants)
      if (!identity) return Promise.reject(new Error('当前语音房间没有唯一的可信语音代理'))
      return streamText({ ...options, destinationIdentities: [identity] })
    }
    const performRpc = this.localParticipant.performRpc.bind(this.localParticipant)
    this.localParticipant.performRpc = request => {
      if (request.method !== 'talk.interrupt') return performRpc(request)
      const identity = talkAgent(this.remoteParticipants)
      if (!identity) return Promise.reject(new Error('当前语音房间没有唯一的可信语音代理'))
      return performRpc({ ...request, destinationIdentity: identity })
    }
  }

  override registerTextStreamHandler(topic: string, handler: TextStreamHandler): void {
    super.registerTextStreamHandler(topic, (reader, participant) => {
      if (verifyTalkSender(this.remoteParticipants, topic, participant.identity)) return handler(reader, participant)
    })
  }

  override emit<E extends keyof RoomEventCallbacks>(event: E, ...args: Parameters<RoomEventCallbacks[E]>): boolean {
    if (event === RoomEvent.TrackSubscribed) {
      const participant = args[2] as RemoteParticipant
      if (participant.identity !== talkAgent(this.remoteParticipants)) return false
    }
    return super.emit(event, ...args)
  }
}

export function createDshTalkSession(options: TalkSessionOptions) {
  return createTalkSession(options, { roomLink: new LiveKitRoomLink(() => new DshTalkRoom()) })
}
