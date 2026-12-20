import { useEffect, useRef, useState, type ReactElement, type Dispatch, type SetStateAction } from 'react'
import type { TalkSession, TalkSessionOptions, TalkState } from '@talk-sdk/web'
import { speakDshTurn, type TalkBinding } from './talk-reply.ts'

interface Props {
  binding: () => TalkBinding | undefined
  disabled: boolean
  acquire: () => (() => void) | undefined
  markSpoken: (messageId: string) => void
  renderMic: (controls?: TalkMicControls) => ReactElement
  presentStatus: (status: TalkStatusView | null) => void
}

export interface TalkMicControls {
  active: boolean
  label: string
  toggle: () => void
}

export interface TalkStatusView {
  active: boolean
  text: string
  transcript: string
  error: boolean
  exit: () => void
  interrupt?: () => void
}

interface Activation {
  release: () => void
  sdk?: TalkSession
  close?: Promise<void>
}

type VoiceProfile = Pick<TalkSessionOptions, 'voiceId' | 'speed' | 'idleTimeoutMs'>

const status = {
  idle: '', waking: '', connecting: '正在连接语音', listening: '正在聆听', thinking: '助手正在处理',
  speaking: '助手正在播报', error: '实时语音连接失败',
} satisfies Record<TalkState, string>

const endpoint = (path: string): string => new URL(`voice-mode/${path}`, document.baseURI).href

interface TalkCallbacks {
  current: () => boolean
  stop: () => void
  setState: (next: TalkState) => void
  setError: (message: string) => void
  setTranscript: Dispatch<SetStateAction<string>>
  markSpoken: Props['markSpoken']
}

function listenToTalkSession(sdk: TalkSession, binding: TalkBinding, callbacks: TalkCallbacks) {
  let triedConnecting = false
  sdk.on('state', next => {
    if (!callbacks.current()) return
    if (next === 'connecting') triedConnecting = true
    if (next === 'waking' && !triedConnecting) return
    callbacks.setState(next)
    if (next === 'idle' || next === 'waking' || next === 'error') callbacks.stop()
  })
  sdk.on('error', ({ message, recoverable }) => {
    if (!callbacks.current()) return
    callbacks.setError(message)
    if (!recoverable) callbacks.stop()
  })
  sdk.on('transcript', event => {
    if (callbacks.current() && event.role === 'user') callbacks.setTranscript(event.text)
  })
  sdk.on('userTurn', turn => {
    if (!callbacks.current()) return
    callbacks.setTranscript(current => current || turn.text)
    const reply = turn.reply()
    void speakDshTurn(binding, turn.text, reply, callbacks.markSpoken).catch(error => {
      if (!callbacks.current() || reply.signal.aborted) return
      reply.abort()
      callbacks.setError(error instanceof Error ? error.message : '未能完成这次语音消息')
    })
  })
}

export function TalkButton({ binding, disabled, acquire, markSpoken, renderMic, presentStatus }: Props): ReactElement {
  const [profile, setProfile] = useState<VoiceProfile | null>(null)
  const [state, setState] = useState<TalkState>('idle')
  const [transcript, setTranscript] = useState('')
  const [error, setError] = useState('')
  const activation = useRef<Activation | null>(null)

  const stop = (update = true): void => {
    const active = activation.current
    if (!active) return
    active.close ??= Promise.resolve().then(async () => {
      try {
        await active.sdk?.stop()
      } catch (error) {
        if (update && activation.current === active) setError(error instanceof Error ? error.message : '实时语音未能正常停止')
      } finally {
        if (activation.current === active) activation.current = null
        active.release()
        if (update) { setState('idle'); setTranscript('') }
      }
    })
  }

  useEffect(() => {
    const ctrl = new AbortController()
    void fetch(endpoint('config'), { signal: ctrl.signal, cache: 'no-store' })
      .then(response => response.ok ? response.json() : null)
      .then(config => {
        if (config?.talkEnabled === true && binding() && !ctrl.signal.aborted) {
          setProfile(config.talkOptions ?? { idleTimeoutMs: 45000 })
        }
      }).catch(() => {})
    const handleVisibility = (): void => { if (document.hidden) stop() }
    const handlePageHide = (): void => stop()
    document.addEventListener('visibilitychange', handleVisibility)
    window.addEventListener('pagehide', handlePageHide)
    return () => {
      ctrl.abort()
      document.removeEventListener('visibilitychange', handleVisibility)
      window.removeEventListener('pagehide', handlePageHide)
      stop(false)
    }
  }, [])

  const toggle = async (): Promise<void> => {
    if (activation.current) { stop(); return }
    if (!profile) return
    const currentBinding = binding()
    if (!currentBinding) return
    const release = acquire()
    if (!release) return
    const active: Activation = { release }
    activation.current = active
    setError('')
    setState('connecting')
    try {
      const { createDshTalkSession } = await import(endpoint('talk/sdk.mjs')) as typeof import('./talk-sdk.ts')
      if (activation.current !== active || active.close) return
      const sdk = createDshTalkSession({
        ...profile, tokenUrl: endpoint('talk/token'), brain: 'external', wake: false, interruption: 'voice',
      })
      active.sdk = sdk
      const isCurrent = (): boolean => activation.current === active && !active.close
      listenToTalkSession(sdk, currentBinding, { current: isCurrent, stop, setState, setError, setTranscript, markSpoken })
      await sdk.start()
      if (isCurrent()) await sdk.wake()
    } catch (error) {
      if (activation.current !== active || active.close) return
      setError(error instanceof Error ? error.message : '实时语音组件加载失败')
      stop()
    }
  }

  const enabled = profile !== null && !disabled
  const active = state !== 'idle'
  const canInterrupt = state === 'thinking' || state === 'speaking'
  useEffect(() => {
    presentStatus(enabled && (active || error) ? {
      active,
      text: error || status[state],
      transcript: active && !error ? transcript : '',
      error: Boolean(error),
      exit: () => { if (active) stop(); else setError('') },
      interrupt: canInterrupt ? () => { void activation.current?.sdk?.interrupt() } : undefined,
    } : null)
  }, [presentStatus, enabled, active, canInterrupt, state, error, transcript])
  useEffect(() => () => presentStatus(null), [presentStatus])

  return (
    <div data-dshvm={enabled ? 'talk' : undefined} data-talk-state={enabled ? state : undefined} style={{ display: 'contents' }}>
      {renderMic(enabled ? { active, label: active ? '结束实时对话' : '开启实时对话', toggle: () => void toggle() } : undefined)}
    </div>
  )
}
