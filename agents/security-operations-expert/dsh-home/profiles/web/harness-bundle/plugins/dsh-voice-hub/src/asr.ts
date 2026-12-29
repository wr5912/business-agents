/**
 * dsh-voice-mode ASR engine（浏览器半）：持续聆听 + VAD 自动分段。
 *
 * 与参照 dsh-voice 的关键差异：
 *  - 不是 tap/hold，而是「进入语音模式后持续收音」：静音 1500ms 自动断句（P1-3，端点优先由 host Silero VAD 判定），
 *    段定稿后提交；按住 Ctrl（≥250ms 语音）强制立即发送兜底；
 *  - partial 轮询（100ms，P1-4 增量上行）走 host 流式识别增量，实时字幕只在状态条预览，
 *    定稿文本才作为结果（Q6/Q13：可编辑草稿 + 自动提交）；服务端 Silero VAD 帧级
 *    isSpeech 随 partial / 播放期 vadOnly 检测响应下行，驱动打断（阶段二，取代 RMS
 *    能量快路径；朗读期常规 partial 因自聊防护断流，检测通道补齐这条链路）；
 *  - v0.2：hold 模式（按住说话、松手发送，绕过 VAD）；
 *  - v0.3（P1-5）：延迟埋点链的客户端三枚时间戳——utterance-end（说完最后一个字）、
 *    endpoint-fired（端点判句到点）、submitted（定稿上传发起），经 onTelemetry 上抛，
 *    由 client.tsx 与 host 下行的 first-llm-token/first-sentence-text/first-tts-chunk/
 *    first-audio-played 拼接成「说完→首音」全链路（开发模式状态条展示）。
 */

import { background } from './background.ts'
import { MicrophoneCapture, VOICE_SAMPLE_RATE as SAMPLE_RATE } from './microphone.ts'
import { matchWakeWord, stripWakePrefix } from './wakeword.ts'
import { fixtureRecorder } from './fixture-recorder.ts'

// AudioWorklet 源码字符串（build.mjs 经 esbuild define 注入）：运行时转 Blob URL 供 addModule。
declare const __AUDIO_WORKLET__: string

export type AsrState = 'idle' | 'listening' | 'wake' | 'speech' | 'transcribing' | 'loading-model'

/**
 * Backchannel 词表（批 5 / ADR-0008 Phase 1）。
 * 「朗读期用户说『嗯/对』等短应答 → 让位」语义：用户其实没真正要说，只是回应/确认；
 * 让位 = 跳过当前 TTS 句，1.5s 内用户真要说则走 hardBreak 取消回合。
 *
 * 与 wakeWord 的本质区别：
 *   - wakeWord：前缀匹配（候选以唤醒词开头）
 *   - backchannel：**整段**匹配（候选归一化后必须等于词表某一元素）
 *
 * 边界（plan §10 R4b）：≤4 归一化字符；不复用 normalizeWake（其会剥前置语气词，
 *   把「嗯」剥成空串，与本场景语义相反）；独立归一化只去空白/标点/小写。
 */
const BACKCHANNEL_WORDS: ReadonlySet<string> = new Set([
  '嗯', '哎', '呃', '哦', '噢', '对', '好', '行', '是',
  '嗯嗯', '好好',
  'so', 'um', 'uh', 'yeah', 'right', 'ok',
])

/** Backchannel 独立归一化：去空白/标点/小写（不剥前置语气词——词表本身就是语气词）。 */
function normalizeBackchannel(text: string): string {
  return String(text ?? '')
    .replace(/[\s\u3000]+/g, '')
    .toLowerCase()
    .replace(/[，。！？!?；;、,.]/g, '')
}

/**
 * 整段匹配 backchannel 词表。
 * @param partial host 返回的段内累计识别文本
 * @returns 是否命中词表且长度 ≤4 归一化字符
 */
export function matchBackchannel(partial: string): boolean {
  const p = normalizeBackchannel(partial)
  if (!p || p.length > 4) return false
  return BACKCHANNEL_WORDS.has(p)
}

/**
 * P3-2 回声消除参考源（由 client.tsx 组装注入）：采集每帧以 windowAt(墙钟, 长度)
 * 取回对应时刻的 TTS 播放参考，process 用 NLMS 减去回声。缺失（null）时原样透传。
 */
export interface EchoRefSource {
  process(mic: Float32Array, ref: Float32Array): Float32Array
  windowAt(tWallMs: number, n: number): Float32Array
  /** A2.5 双讲冻结：用户说话时暂停 NLMS 自适应（防滤波器带偏）。 */
  setFrozen(frozen: boolean): void
}

/** 延迟埋点链的客户端阶段（P1-5；host 侧阶段与全链顺序见 client.tsx TELEMETRY_VIEW）。 */
export type TelemetryStage = 'utterance-end' | 'endpoint-fired' | 'submitted'

export interface TelemetryEvent {
  stage: TelemetryStage
  /** 客户端时钟毫秒（同一浏览器内各阶段可比；SSE 下行阶段由接收时刻计）。 */
  at: number
}

export interface AsrConfig {
  /** 静音多少 ms 判句结束（Q5，默认 1500；端点优先由 host Silero VAD 判定）。 */
  silenceMs: number
  /** host 路由前缀。 */
  basePath: string
  /** 本地唤醒命中后移交的麦克风流；ASR 接管并负责释放。 */
  microphone?: MediaStream
  /** 交互模式：hold 按住说话（未按住不持续聆听）；toggle 持续聆听（默认）。 */
  mode?: 'hold' | 'toggle'
  /** 回声门控阈值（dB，默认 6）：残差高于回声地板此值才判用户人声。 */
  echoGateDb?: number
  /** P3-2：回声参考（TTS 播放经 NLMS 消除后，信号再用于打断/VAD/上行）。 */
  echo?: EchoRefSource
  /** AI 朗读中（TTS 在播）：根治「TTS→回声→ASR→自聊」。为 true 时只走打断快路径、不入段。 */
  isPlaying?: () => boolean
  /** 服务端 Silero VAD 帧级语音检测（partial 与播放期 vadOnly 检测响应下行；打断根治：客户端据此驱动打断，替代 RMS 能量快路径）。 */
  onIsSpeech?: (speech: boolean | undefined) => void
  /** 403 会话过期回调：host 端活跃会话已变更（如被抢占/让出），返回 true 表示已恢复。 */
  onSessionExpired?: () => Promise<boolean>
  /** A1：原生 AEC 生效状态回调（getUserMedia 后 track.getSettings().echoCancellation）。 */
  onAecState?: (on: boolean) => void
  /** 批 5 / ADR-0008 Phase 1：backchannel 命中回调（朗读期用户说「嗯/对」等短应答）。 */
  onBackchannel?: () => void
  /** 批 F：backchannelYield=false 时短路 matchBackchannel（CPU 浪费修复；默认 true，I10 豁免）。 */
  backchannelYield?: boolean
  /** 唤醒词（空 = 关）：进入后先在 wake 待机态，说出唤醒词才正式开口。 */
  wakeWord?: string
  /** 已有待发送草稿时，待唤醒态也定稿短句，由调用方只放行完整的发送命令。 */
  hasPendingDraft?: () => boolean
  /** 批 7N（ADR-0006）：打断方式。manual = 播放期间仅按住才能打断，闲时仍持续收音。
   *  缺省视为 'auto'——保持原行为不变（向后兼容，未传此字段的旧调用方不被影响）。
   *  批 7O（ADR-0006）：detect = 第一级自动探测（getUserMedia 后读 echoCancellation），
   *  false → 运行时落 manual、true → auto。 */
  bargeInMode?: 'auto' | 'manual' | 'detect'
}

export interface SegmentMeta {
  /** true = 由强制发送触发（按住 Ctrl / hold 松手；autoSend=false 时仍提交）。 */
  force?: boolean
  /** 这句话未包含唤醒词，只允许客户端用作完整发送命令。 */
  wakeStandby?: boolean
}

export interface AsrEngine {
  readonly state: AsrState
  start(): Promise<void>
  stop(): Promise<void>
  /** 按住 Ctrl 强制立即发送当前段（Q5 兜底）。 */
  forceSend(): void
  /** hold 模式：按下开始录制（绕过 VAD 门控，忽略静音切句）。 */
  beginHeld(): void
  /** hold 模式：松手定稿发送（cancel=true 放弃本段）。 */
  endHeld(cancel?: boolean): void
  /** hold 按压中（含 toggle 模式按住 Ctrl）：打断时不丢弃本段（明确说话意图）。 */
  readonly holding: boolean
  /** A2.5 回声门控：当前残差是否明显高于回声地板（默认 6dB）——判用户人声而非回声。 */
  aboveEchoFloor(marginDb?: number): boolean
  /** 回声诊断读数（真机标定数据）：{ 地板 RMS, 当前残差 RMS, 残差峰值 RMS }。 */
  echoLevels(): { floorRms: number; residualRms: number; peakRms: number }
  /** 丢弃当前已录段（打断后防幽灵消息），host 流重置。返回 Promise 供调用方等待。 */
  discardSegment(): Promise<void>
  /** 定稿文本（段结束/强制发送后）。 */
  readonly onSegment: (fn: (text: string, meta?: SegmentMeta) => void) => () => void
  /** 实时字幕（partial，仅预览）。 */
  readonly onPartial: (fn: (text: string) => void) => () => void
  readonly onState: (fn: (s: AsrState) => void) => () => void
  readonly onError: (fn: (msg: string) => void) => () => void
  /** 归一化电平 0..1（波形条）。 */
  readonly onLevel: (fn: (level: number) => void) => () => void
  /** 延迟埋点链客户端事件（P1-5：utterance-end / endpoint-fired / submitted）。 */
  readonly onTelemetry: (fn: (e: TelemetryEvent) => void) => () => void
}

/** 识别门（VAD 开段阈值，低门槛——安静语音也要分段）。 */
const SPEECH_RMS = 0.015
/** RMS 映射满格波形的电平。 */
const LEVEL_CEILING = 0.25
const MAX_SEGMENT_MS = 30000
/** 最小语音时长（P1-3）：不足视为短促噪声，静音到点后放弃本段不发送。 */
const MIN_SPEECH_MS = 250
const PRE_PAD_MS = 250
/** P1-4：partial / 检测通道轮询节拍 100ms（墙钟衡量，帧长无关；阶段二降低 isSpeech 帧级检测延迟）。 */
const PARTIAL_INTERVAL_MS = 100
/** partial 预览下限/上限（流式模型代价低，上限放宽）。 */
const PARTIAL_MIN_S = 0.4
const PARTIAL_MAX_S = 30

export function createAsrEngine(config: AsrConfig, sessionId: string): AsrEngine {
  /** 归一化后的唤醒词（空 = 关）。 */
  const wakeWord = (config.wakeWord ?? '').trim().toLowerCase().replace(/[\s\u3000]+/g, '')
  /** 唤醒词门仅在 toggle 模式生效（hold 模式按住即说，无需唤醒词门，避免状态条误显「说唤醒词」）。 */
  const wakeEnabled = wakeWord !== '' && config.mode !== 'hold'
  /** detect 根据当前音轨的 echoCancellation 状态选择自动或手动打断。 */
  let runtimeBargeInMode: 'auto' | 'manual' | 'detect' = config.bargeInMode ?? 'auto'
  let state: AsrState = 'idle'
  const stateListeners = new Set<(s: AsrState) => void>()
  const errorListeners = new Set<(msg: string) => void>()
  const emitError = (msg: string): void => {
    for (const fn of errorListeners) {
      try { fn(msg) } catch { /* ignore */ }
    }
  }
  const transcriptListeners = new Set<(text: string, meta?: SegmentMeta) => void>()
  const partialListeners = new Set<(text: string) => void>()
  const levelListeners = new Set<(level: number) => void>()
  const telemetryListeners = new Set<(e: TelemetryEvent) => void>()
  /** 本段「说完」时刻是否已上报（每段至多一次；无静音过渡路径在 finalize 补报）。 */
  let utteranceEndAt: number | null = null
  const emitTelemetry = (stage: TelemetryStage): void => {
    const ev: TelemetryEvent = { stage, at: Date.now() }
    for (const fn of telemetryListeners) {
      try {
        fn(ev)
      } catch {
        // ignore
      }
    }
  }

  // --- 分段状态 ---
  let speechActive = false
  let segment: Float32Array[] = []
  let segmentMs = 0
  /** 纯语音时长（P1-3 最小语音时长门；静音尾巴不计入）。 */
  let speechMs = 0
  let silenceMs = 0
  let prePad: Float32Array[] = []
  /** hold 模式：按住录制中（绕过 VAD 门控与静音切句，整段按压区间保留）。 */
  let holdActive = false
  /** P3-2 回声参考（可选；缺失时原信号透传）。 */
  const echo = config.echo

  // --- partial / 检测通道轮询（墙钟节拍：帧长随设备采样率 21-64ms 波动，
  // 帧驱动的 durationMs 累加会把名义 100ms 节拍量化到 107/128ms；墙钟版本与帧长无关，
  // 确认帧时长口径（约 0.3/0.2/0.1s）得以精确成立） ---
  let lastPollAt = 0
  let partialInFlight = false
  /** reset 门（issue #10 问题 3）：host 清场与 partial 上行的顺序约束（见 resetHostStream）。 */
  let resetGate: Promise<void> = Promise.resolve()
  /** 段纪元：finalize/stop 后迟到的 partial 丢弃。 */
  let segmentEpoch = 0
  /** wake 待机段静音累计（issue #10：待机段静音弃段用；有语音即清零）。 */
  let wakeSilenceMs = 0
  /** 本段已消费唤醒词（命中后置位；定稿时从文本头部剥掉词头，防唤醒词进消息）。 */
  let wakeConsumed = false
  /** Ctrl 强制发送标记（随本段定稿的 meta 传递）。 */
  let forcePending = false
  /** P1-4：本段已上传的样本数（增量水位；partial/定稿只传新增部分）。 */
  let uploadedSamples = 0
  // --- 打断根治：播放期检测通道（AI 朗读中 AEC 后帧持续上行 vadOnly，供 host
  // 检测 VAD 判打断；朗读期常规 partial 因自聊防护断流，无此通道 isSpeech 恒 false） ---
  let detectChunks: Float32Array[] = []
  let detectSent = 0
  let detectInFlight = false
  /** 检测通道代际：每次重置（弃段/退出/进入/新段开始）递增，作废在途 vadOnly 响应，
   *  防「重置后旧响应推进 detectSent 水位」的毒化竞态（对抗审查 Important#1）。 */
  let detectGeneration = 0

  const asrUrl = (final: boolean, offset?: number, epoch?: number, flag?: 'vadOnly' | 'reset'): string => {
    const url = new URL(`${config.basePath.slice(1).replace(/\/+$/, '')}/asr`, document.baseURI)
    url.searchParams.set('sessionId', sessionId)
    url.searchParams.set('final', final ? '1' : '0')
    if (offset !== undefined) url.searchParams.set('offset', String(offset))
    if (epoch !== undefined) url.searchParams.set('epoch', String(epoch))
    // 批 7N（ADR-0006）：manual 模式下上传带 &manual=1，host 服务端据此放行（防御性守卫）。
    // 播放期间 manual + !holdActive 会在 handleAudio 入口丢弃；闲时仍连续收音。
    // 带 manual=1 让 host 放行该模式的普通语音帧。
    // 批 7O：detect 经探测落 manual 时同样带 manual=1（runtimeBargeInMode 已解析）。
    if (runtimeBargeInMode === 'manual') url.searchParams.set('manual', '1')
    if (flag) url.searchParams.set(flag, '1')
    return url.href
  }

  const setState = (s: AsrState): void => {
    state = s
    for (const fn of stateListeners) {
      try {
        fn(s)
      } catch {
        // listener errors must not kill the recorder
      }
    }
  }

  const emit = (listeners: Set<(t: string, meta?: SegmentMeta) => void>, text: string, meta?: SegmentMeta): void => {
    const t = text.trim()
    if (!t) return
    for (const fn of listeners) {
      try {
        fn(t, meta)
      } catch {
        // ignore
      }
    }
  }

  /** 从分块缓冲的 from 样本起切片（增量上传；不做全量 concat）。 */
  const sliceChunks = (chunks: Float32Array[], from: number): Float32Array => {
    let total = 0
    for (const c of chunks) total += c.length
    const out = new Float32Array(Math.max(0, total - from))
    if (out.length === 0) return out
    let off = 0
    let acc = 0
    for (const c of chunks) {
      if (off >= out.length) break
      const sub = c.subarray(Math.max(0, from - acc))
      const n = Math.min(sub.length, out.length - off)
      out.set(sub.subarray(0, n), off)
      off += n
      acc += c.length
    }
    return out
  }

  /** P1-4：从段内 from 样本起切片（增量上传；不做全量 concat）。 */
  const sliceSince = (from: number): Float32Array => sliceChunks(segment, from)

  const postSegment = (final: boolean, from: number, epoch: number, samples: Float32Array) =>
    fetch(asrUrl(final, from, epoch), {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: samples.buffer as ArrayBuffer,
      signal: final ? AbortSignal.timeout(10000) : undefined,
    })

  const waitForModel = async (response: Response, current: () => boolean, resend: () => Promise<Response>) => {
    if (response.status !== 202 || !current()) return response
    setState('loading-model')
    await new Promise(resolve => setTimeout(resolve, 5000))
    if (!current()) return response
    return resend().catch(() => new Response(null, { status: 503 }))
  }

  const recoverSession = async (response: Response, current: () => boolean, resend: () => Promise<Response>) => {
    if (response.status !== 403 || !current() || !config.onSessionExpired) return response
    const recovered = await config.onSessionExpired()
    return recovered && current() ? resend().catch(() => response) : response
  }

  const applyWakeTranscript = (text: string, endpoint: boolean) => {
    emit(partialListeners, text)
    if (!capture.active) return
    if (matchWakeWord(text, wakeWord)) {
      // 保留和唤醒词连说的命令首段，定稿时再剥掉唤醒词。待机期的尾随静音延续到正式分段。
      wakeConsumed = true
      speechActive = true
      silenceMs = wakeSilenceMs
      setState('listening')
    } else if (endpoint && config.hasPendingDraft?.() && speechMs >= MIN_SPEECH_MS) {
      // 已有草稿时先定稿短句，完整确认词由客户端判断。
      finalizeSegment()
    }
  }

  type PartialTranscript = { text?: string; endpoint?: boolean; isSpeech?: boolean }

  const applyPartialTranscript = (out: PartialTranscript, uploadedUntil: number, current: () => boolean) => {
    if (state === 'wake' && wakeEnabled) {
      uploadedSamples = Math.max(uploadedSamples, uploadedUntil)
      applyWakeTranscript(out.text ?? '', Boolean(out.endpoint))
      return
    }
    if (out.isSpeech !== undefined) config.onIsSpeech?.(out.isSpeech)
    if (!current()) return
    if (state === 'loading-model') setState('speech')

    uploadedSamples = Math.max(uploadedSamples, uploadedUntil)
    const text = out.text ?? ''
    emit(partialListeners, wakeConsumed ? stripWakePrefix(text, wakeWord) : text)
    if (!current()) return
    if (config.backchannelYield !== false && speechActive && config.isPlaying?.() && matchBackchannel(text)) {
      config.onBackchannel?.()
    }
    // 服务端提示端点后定稿。按压模式等用户松手，客户端静音计时提供回退。
    if (out.endpoint && current() && speechActive && !holdActive) finalizeSegment()
  }

  /** 临时转写只发送宿主尚未消费的 PCM。 */
  const requestPartial = async (): Promise<void> => {
    if (partialInFlight || segment.length === 0) return
    // reset 门（issue #10 问题 3）：等在途 host 清场先落地再上行——hardBreak 会并发
    // 两个清场（/cancel 的 asr.reset + 本引擎 reset=1），任一晚于新 partial 到达都会
    // 把已喂样本抹掉而客户端水位已推进，后续增量对空流只发尾部（段丢头根因）。
    await resetGate
    // 等待期间段可能已被清（静音弃段/打断弃段）：重查守卫。
    if (!capture.active || partialInFlight || segment.length === 0) return
    const total = segment.reduce((n, c) => n + c.length, 0)
    const seconds = total / SAMPLE_RATE
    if (seconds < PARTIAL_MIN_S || seconds > PARTIAL_MAX_S) return
    // P1-4：只传增量；已上传水位 uploadedSamples 在成功后推进。
    const from = uploadedSamples
    if (total - from <= 0) return
    const samples = sliceSince(from)
    const epoch = segmentEpoch
    const current = () => epoch === segmentEpoch && capture.active
    const send = () => postSegment(false, from, epoch, samples)
    partialInFlight = true
    try {
      const warmed = await waitForModel(await send(), current, send)
      const res = await recoverSession(warmed, current, () => {
        // 宿主恢复会重置流，从首帧重新发送本段。
        uploadedSamples = 0
        return postSegment(false, 0, epoch, sliceSince(0))
      })
      if (!current()) return
      if (!res.ok) return
      const out = (await res.json()) as PartialTranscript
      if (!current()) return
      applyPartialTranscript(out, from + samples.length, current)
    } catch {
      // 预览失败静默（Q16：识别重试由定时轮询自然覆盖）
    } finally {
      partialInFlight = false
    }
  }

  /**
   * 打断根治：播放期检测上行（vadOnly=1）。AI 朗读中段内无语音帧（自聊防护），
   * 常规 partial 断流 → host VAD 看不到用户语音 → isSpeech 恒 false → 打断失效。
   * 此通道把 AEC 后 mic 帧持续送 host 独立检测 VAD（不进 ASR 流、不碰端点 VAD），
   * 使「开口打断」在朗读中真实可用。失败静默（下一拍自动补传未发送部分）。
   */
  const requestDetect = async (): Promise<void> => {
    if (detectInFlight) return
    // 积压上界：网络失败或宿主卡顿时丢弃最旧帧——检测只关心「当前是否在说话」，
    // 陈旧音频无价值；防无界增长与超 64s（4MB）后每包必被 host 413 的死锁。
    // A 档修复：30s → 1s。停顿后补传整段积压会让下一次往返更慢（正反馈），
    // 而对「此刻是否在说话」而言 1s 之前的音频已无意义。
    let total = detectChunks.reduce((n, c) => n + c.length, 0)
    const MAX_DETECT_PENDING = 1 * SAMPLE_RATE
    if (total - detectSent > MAX_DETECT_PENDING) {
      detectSent = Math.max(0, total - MAX_DETECT_PENDING)
    }
    while (detectChunks.length > 0 && detectSent >= detectChunks[0].length) {
      detectSent -= detectChunks[0].length
      detectChunks.shift()
    }
    total = detectChunks.reduce((n, c) => n + c.length, 0)
    if (total - detectSent <= 0) return
    const samples = sliceChunks(detectChunks, detectSent)
    const epoch = segmentEpoch
    const gen = detectGeneration
    detectInFlight = true
    // fixture 录制：分离「往返耗时」与「客户端没排上」——停顿归因的唯一依据。
    const sentAt = Date.now()
    let rttMs = -1
    try {
      const res = await fetch(asrUrl(false, detectSent, epoch, 'vadOnly'), {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream' },
        body: samples.buffer as ArrayBuffer,
        signal: AbortSignal.timeout(5000), // 防服务端挂起长期锁死 detectInFlight（Important#2）
      })
      rttMs = Date.now() - sentAt
      if (epoch !== segmentEpoch || gen !== detectGeneration) return // 弃段/重置后迟到响应作废
      if (!res.ok) return
      const out = (await res.json()) as { isSpeech?: boolean }
      if (epoch !== segmentEpoch || gen !== detectGeneration) return
      if (out.isSpeech !== undefined) config.onIsSpeech?.(out.isSpeech)
      detectSent += samples.length
      // 释放已消费帧（长朗读下防缓冲无界增长）。
      while (detectChunks.length > 0 && detectSent >= detectChunks[0].length) {
        detectSent -= detectChunks[0].length
        detectChunks.shift()
      }
    } catch {
      // 超时/网络波动静默：未推进水位，下一拍重传
    } finally {
      detectInFlight = false
      if (fixtureRecorder.isActive) {
        fixtureRecorder.noteDetect(sentAt, rttMs < 0 ? Date.now() - sentAt : rttMs, rttMs >= 0, samples.length)
      }
    }
  }

  /** 清 host 识别流（弃段 / 滚窗清场）。
   *  issue #10 问题 3：经 resetGate 串行排队，且 requestPartial 上行前等门开
   *  （reset 先落地、partial 后上行）——防清场晚到把已喂样本抹掉（host 流丢头）。
   *  返回的 Promise 在本轮 reset 落地（或超时兜底）后 resolve。 */
  const resetHostStream = (): Promise<void> => {
    const prev = resetGate
    let release!: () => void
    resetGate = new Promise<void>((r) => {
      release = r
    })
    return (async () => {
      await prev // 多次 reset FIFO 串行
      try {
        // 超时防挂起：reset 是 fire-and-forget 语义，挂起不得阻塞 discardSegment/hardBreak。
        await fetch(asrUrl(false, undefined, undefined, 'reset'), { method: 'POST', signal: AbortSignal.timeout(5000) })
      } catch {
        // 重置失败：下次 partial 走增量仍可续（host 流健壮）
      }
      release()
    })()
  }

  /** prePad 环裁剪：只保留最近 PRE_PAD_MS 的帧（起始音补齐用，wake 与正常聆听共用）。 */
  const trimPrePad = (): void => {
    let total = 0
    let cut = 0
    for (let i = prePad.length - 1; i >= 0; i--) {
      total += (prePad[i].length / SAMPLE_RATE) * 1000
      if (total > PRE_PAD_MS) {
        cut = i + 1
        break
      }
    }
    if (cut > 0) prePad = prePad.slice(cut)
  }

  /** 清空 wake 待机段（本地缓冲 + 段纪元 + host 流），三处触发共用：
   *  朗读开始（自聊防护）/ 静音到点（停口重开）/ 30s 滚窗（上限兜底）。
   *  `segmentEpoch++` 作废在途 partial 响应——否则其会把已归零的 uploadedSamples
   *  水位写回旧值，后续增量对重置后的空 host 流只发尾部（段丢头）。 */
  const clearWakeSegment = (): void => {
    segmentEpoch++
    segment = []
    segmentMs = 0
    speechMs = 0
    silenceMs = 0
    wakeSilenceMs = 0
    wakeConsumed = false
    prePad = []
    uploadedSamples = 0
    void background('复位语音识别流', () => resetHostStream())
  }

  /** 定稿当前段：POST final=1（含 0.5s 尾垫由 host 补齐协议侧不需要）。
   *  force=true：绕过播放门（仅用于「播放前开着的真人声段在播放开始后收口」——
   *  段内全是播放前语音，无回声风险；见 handleAudio 播放门分支）。 */
  const finalizeSegment = (force = false): void => {
    if (segment.length === 0) return
    // 根治自聊：AI 朗读中的 finalize（由 VAD/上限/强制非 hold 触发）一律丢弃，
    // 防「TTS→回声→入段→autoSend」路径下的绕后发送。hold 松手（forcePending）明确
    // 发送意图放行；wake 分支本就不调用 finalize（滚窗重置），无需额外判。
    if (config.isPlaying?.() && !forcePending && !force) return
    // P1-5：强制发送 / 段长上限 / hold 松手等无静音过渡的端点路径，
    // 端点判句到点即「说完」时刻（无静音等待段）。
    if (utteranceEndAt === null) {
      utteranceEndAt = Date.now()
      emitTelemetry('utterance-end')
    }
    emitTelemetry('endpoint-fired')
    // P1-4：定稿 = 最后一个增量包打 final 标记（只传尚未上传的部分；可为空包）。
    const from = uploadedSamples
    const samples = sliceSince(from)
    // I2 修复：清段前保留段引用（chunk 数组不可变，零额外内存）——
    // 403 恢复时 host 流已被 reset，需从 0 全量重发，否则定稿缺前半句。
    const recoverySegment = segment
    // 对抗性审查 Fix：epoch 用「本段」世代快照（递增前），响应校验仍按当前世代比。
    const epochSnapshot = segmentEpoch
    segmentEpoch++
    const meta: SegmentMeta = { force: forcePending, wakeStandby: state === 'wake' && wakeEnabled }
    // 本段若消费过唤醒词（连说「你好小李+命令」），定稿时剥掉文本头部唤醒词再进草稿。
    const consumedWake = wakeConsumed
    wakeConsumed = false
    forcePending = false
    speechMs = 0 // P1-3：新段重新起算纯语音时长
    uploadedSamples = 0
    segment = []
    speechActive = false
    silenceMs = 0
    segmentMs = 0
    prePad = []
    setState('transcribing')
    const current = () => segmentEpoch === epochSnapshot + 1 && capture.active
    const restoreState = (): void => {
      if (current()) setState(speechActive || holdActive ? 'speech' : (wakeEnabled ? 'wake' : 'listening'))
    }
    void background('定稿语音片段', async () => {
      if (!current()) return
      emitTelemetry('submitted') // P1-5：定稿上传发起
      // 有界重试：host 已幂等（重复 final 返回缓存文本），瞬时失败（网络异常/5xx/非 JSON）
      // 重试最多 3 次；期间段被弃（世代变化）即停止。根治「单次瞬时失败丢整句」。
      const MAX_FINAL_ATTEMPTS = 3
      for (let attempt = 0; attempt < MAX_FINAL_ATTEMPTS; attempt++) {
        if (!current()) return
        if (attempt > 0) await new Promise(resolve => setTimeout(resolve, 500 * attempt))
        if (!current()) return

        // 第一次发送末尾增量，重试从首帧发送。宿主按已消费的样本水位去重。
        const fromStart = () => postSegment(true, 0, epochSnapshot, sliceChunks(recoverySegment, 0))
        const send = attempt === 0 ? () => postSegment(true, from, epochSnapshot, samples) : fromStart
        let response: Response
        try {
          response = await send()
        } catch {
          restoreState()
          if (current() && attempt === MAX_FINAL_ATTEMPTS - 1) console.warn('[dsh-voice-hub] finalize fetch 异常（重试耗尽）')
          continue
        }
        const warmed = await waitForModel(response, current, send)
        if (!current()) return
        if (warmed.status === 202) {
          if (attempt === MAX_FINAL_ATTEMPTS - 1) console.warn('[dsh-voice-hub] finalize 模型加载超时（重试耗尽）')
          continue
        }
        const res = await recoverSession(warmed, current, fromStart)
        if (!current()) return
        // 段已被清（stop/新段）时世代变化，结果作废。
        restoreState()
        if (!res.ok) {
          if (attempt === MAX_FINAL_ATTEMPTS - 1) console.warn('[dsh-voice-hub] finalize 5xx（重试耗尽）')
          continue
        }
        // 容错：网关/宿主偶发 5xx 或响应非 JSON 时，不打断状态机也不误报——重试。
        let out: { text?: string }
        try {
          out = (await res.json()) as { text?: string }
        } catch {
          if (attempt === MAX_FINAL_ATTEMPTS - 1) console.warn('[dsh-voice-hub] finalize 响应非 JSON（重试耗尽）')
          continue
        }
        if (!current()) return
        // 唤醒词头剥离（content-preserving）：连说场景下词头仍在段首，剥掉后再进草稿；
        // 找不到唤醒词时 stripWakePrefix 原样返回——宁可不剥也不丢命令内容。
        const rawText = out.text ?? ''
        const finalText = consumedWake ? stripWakePrefix(rawText, wakeWord) : rawText
        if (finalText) {
          emit(transcriptListeners, finalText, meta)
        } else if (consumedWake && capture.active && !speechActive && !holdActive) {
          // D5：本段只说了唤醒词（剥完为空）→ **不关命令窗口**，保持聆听等用户补命令。
          // 「唤醒词…停顿（> silenceMs）…命令」是高频交互；若回待机态，后面的命令会被当
          // 待机音频丢弃（真机台架实证 0 条定稿）。restoreState 刚置的 'wake' 在此覆盖。
          setState('listening')
        }
        return
      }
      // 3 次重试耗尽仍失败：触发 onError → 状态条「识别失败，请重试」（防静默丢句）。
      if (current()) emitError('recognitionFail')
    }, () => {
      if (!current()) return
      restoreState()
      emitError('recognitionFail')
    })
  }

  /** A2.5 回声门控：播放期残差 RMS 与回声地板（纯回声残差水平），自动打断区分人声与回声。 */
  let latestResidualRms = 0
  let echoFloorRms = 0
  /** 残差峰值（慢衰减）——门控用它而非瞬时值：用户话音断断续续，瞬时值会在
   *  音节间隙掉回回声水平被误拒；峰值保持住「刚才确实有语音」的证据。 */
  let echoPeak = 0

  const analyseFrame = (raw: Float32Array, playingNow: boolean) => {
    let data = raw
    // fixture 录制（ADR-0004，默认关闭）：留住 AEC 前的 mic 与参考窗，供离线重放。
    const recMicPre = data
    let recRef: Float32Array | null = null
    // P3-2：回声参考（TTS 播放 → NLMS 消除回声）后再做打断/VAD/上行判定。
    if (echo) {
      const ref = echo.windowAt(performance.now(), data.length)
      recRef = ref
      data = echo.process(data, ref)
    }
    let sum = 0
    for (let i = 0; i < data.length; i++) sum += data[i] * data[i]
    const rms = Math.sqrt(sum / data.length)
    const durationMs = (data.length / SAMPLE_RATE) * 1000

    for (const fn of levelListeners) {
      try {
        fn(Math.min(1, rms / LEVEL_CEILING))
      } catch {
        // ignore
      }
    }

    // 打断前沿：已由服务端 Silero VAD 帧级 isSpeech 驱动（阶段二，取代原 RMS 能量
    // 快路径 + P0 瞬态抑制 + P1 噪声自适应）；此处不再做能量域打断判定。

    // 打断根治：播放窗口（含尾音宽限）内，AEC 后帧同时进入检测通道（vadOnly 上行）。
    // hold 有明确意图路径（segment 正常累积、partial 上行）。
    // 回声地板：慢均值跟踪，仅在「纯回声期」更新（playingNow 且残差未明显高于地板）。
    // 关键：句间停顿（playingNow=false）不更新也不清空——地板保持在上一次回声水平，
    // 避免塌到 0（实测 floor=0.0000 自打断的根因，是 min-tracking + 非播放清空的回归）。
    // 双讲（用户说话，残差突增）时冻结地板，防用户语音抬升地板。
    const gateRatio = Math.pow(10, (config.echoGateDb ?? 6) / 20)
    // 墙钟归一化（帧长随采集回退路径和设备采样率波动）：以 64ms 为基准帧，把峰值
    // 衰减与地板 alpha 折算到本帧时长，跨浏览器口径一致（Safari 48k 不再衰减过快）。
    const peakDecay = Math.pow(0.9, durationMs / 64)
    const floorAlpha = 1 - Math.pow(0.98, durationMs / 64)
    if (playingNow) {
      latestResidualRms = rms
      // 峰值保持（慢衰减 ~0.4s，跨音节间隙保持语音证据）。
      echoPeak = Math.max(echoPeak * peakDecay, rms)
    }
    // 双讲冻结用瞬时 rms（保守：稳定回声期地板仍能跟踪）；门控用 echoPeak（激进：跨音节间隙
    // 保持语音证据）。两者口径本应不同——用峰值判冻结会让地板永久锁死在低值，回声变响时全过门
    // 致自打断（对抗审查 Open#9）。
    const doubleTalk = playingNow && echoFloorRms > 0 && rms > echoFloorRms * gateRatio
    if (playingNow) {
      if (echoFloorRms === 0) echoFloorRms = rms
      else if (!doubleTalk) echoFloorRms = echoFloorRms * (1 - floorAlpha) + rms * floorAlpha
    } else {
      echoPeak = 0
    }
    if (echo) {
      echo.setFrozen(doubleTalk)
    }
    // fixture 录制（默认关闭；开关见 fixture-recorder.ts）：门控统计已算完，此处落一帧。
    if (fixtureRecorder.isActive) {
      fixtureRecorder.frame(recMicPre, recRef, data, {
        rms,
        floorRms: echoFloorRms,
        peakRms: echoPeak,
        doubleTalk,
        playingTail: playingNow,
      })
    }
    return { data, rms, durationMs }
  }

  const rememberPrePad = (data: Float32Array) => {
    prePad.push(data)
    trimPrePad()
  }

  const consumePrePad = () => {
    for (const frame of prePad) segment.push(frame)
    prePad = []
  }

  const captureHeldFrame = (data: Float32Array, durationMs: number) => {
    if (!speechActive) {
      speechActive = true
      if (state !== 'speech') setState('speech')
    }
    segmentMs += durationMs
    silenceMs = 0
    segment.push(data)
    if (segmentMs > MAX_SEGMENT_MS) finalizeSegment()
  }

  const captureWakeFrame = (data: Float32Array, rms: number, durationMs: number) => {
    // 待机时保留语音首段和尾随静音。唤醒词由临时转写匹配，朗读音频只进入检测通道。
    if (config.isPlaying?.()) {
      if (segment.length > 0) clearWakeSegment()
      prePad = []
      return
    }
    if (rms > SPEECH_RMS) {
      if (segment.length === 0) consumePrePad()
      else prePad = []
      segmentMs += durationMs
      speechMs += durationMs
      segment.push(data)
      wakeSilenceMs = 0
      if (segmentMs > MAX_SEGMENT_MS) clearWakeSegment()
      return
    }
    if (segment.length === 0) {
      rememberPrePad(data)
      return
    }
    segmentMs += durationMs
    segment.push(data)
    wakeSilenceMs += durationMs
    if (wakeSilenceMs < config.silenceMs) return
    if (config.hasPendingDraft?.() && speechMs >= MIN_SPEECH_MS) finalizeSegment()
    else clearWakeSegment()
  }

  const captureSpeechFrame = (data: Float32Array, durationMs: number) => {
    if (config.isPlaying?.()) {
      // 播放期帧不进 ASR 段。播放前积累的人声可收口，检测通道随后继续发请求。
      if (speechActive) finalizeSegment(true)
      return
    }
    if (!speechActive) {
      speechActive = true
      detectChunks = []
      detectSent = 0
      detectGeneration++
      utteranceEndAt = null
      setState('speech')
      consumePrePad()
    }
    speechMs += durationMs
    segmentMs += durationMs
    silenceMs = 0
    segment.push(data)
    if (segmentMs > MAX_SEGMENT_MS) finalizeSegment()
  }

  const captureTrailingSilence = (data: Float32Array, durationMs: number) => {
    if (utteranceEndAt === null) {
      utteranceEndAt = Date.now()
      emitTelemetry('utterance-end')
    }
    segmentMs += durationMs
    silenceMs += durationMs
    segment.push(data)
    if (silenceMs <= config.silenceMs) return
    if (speechMs >= MIN_SPEECH_MS) {
      finalizeSegment()
      return
    }
    // 短促噪声丢弃，作废在途临时转写并重置宿主的流式识别状态。
    segmentEpoch++
    segment = []
    speechActive = false
    speechMs = 0
    silenceMs = 0
    segmentMs = 0
    prePad = []
    utteranceEndAt = null
    uploadedSamples = 0
    void background('复位语音识别流', () => resetHostStream())
    setState('listening')
  }

  const pollRecognition = (playingNow: boolean) => {
    const nowMs = Date.now()
    if (nowMs - lastPollAt < PARTIAL_INTERVAL_MS) return
    // 轮询请求实际发出时才推进节拍。在途请求返回后，下一帧即可继续。
    if (playingNow && !speechActive && !holdActive) {
      if (detectInFlight) return
      lastPollAt = nowMs
      void background('探测语音活动', requestDetect)
      return
    }
    if (partialInFlight || !(speechActive || holdActive || state === 'wake')) return
    lastPollAt = nowMs
    void background('刷新临时字幕', requestPartial)
  }

  const handleAudio = (raw: Float32Array): void => {
    const playingNow = config.isPlaying?.() ?? false
    // 手动打断时，播放期间只接收明确按压输入，空闲时正常聆听。
    if (runtimeBargeInMode === 'manual' && playingNow && !holdActive) return
    const { data, rms, durationMs } = analyseFrame(raw, playingNow)
    if (!capture.active) return
    if (playingNow && !holdActive && config.mode !== 'hold') detectChunks.push(data)

    if (holdActive) captureHeldFrame(data, durationMs)
    else if (config.mode !== 'hold') {
      if (state === 'wake') captureWakeFrame(data, rms, durationMs)
      else if (rms > SPEECH_RMS) captureSpeechFrame(data, durationMs)
      else if (speechActive) captureTrailingSilence(data, durationMs)
      else rememberPrePad(data)
    }
    pollRecognition(playingNow)
  }

  const capture = new MicrophoneCapture({
    workletSource: __AUDIO_WORKLET__,
    onFrame: handleAudio,
    onEchoCancellation(aecOn) {
      if (!aecOn) {
        console.warn('[dsh-voice-hub] 浏览器原生 echoCancellation 未生效（外放可能自打断），建议用耳机或「手动打断」')
      }
      if (config.bargeInMode === 'detect') runtimeBargeInMode = aecOn ? 'auto' : 'manual'
      config.onAecState?.(aecOn)
    },
  })

  const resetRecording = () => {
    segmentEpoch++ // 迟到的请求结果全部作废
    forcePending = false
    holdActive = false
    segment = []
    speechActive = false
    silenceMs = 0
    segmentMs = 0
    speechMs = 0
    wakeSilenceMs = 0 // issue #10：待机静音计时随会话清场
    wakeConsumed = false // 会话清场即作废词头消费标记
    uploadedSamples = 0 // P1-4：会话结束清除已传水位
    prePad = []
    detectChunks = [] // 打断根治：退出清检测通道
    detectSent = 0
    detectGeneration++
    utteranceEndAt = null // P1-5：会话结束清除说完标记
  }

  return {
    get state() {
      return state
    },
    get holding() {
      return holdActive
    },
    /** A2.5 回声门控：当前残差是否明显高于回声地板（marginDb 默认 6dB）——判用户人声而非回声。 */
    aboveEchoFloor(marginDb = 6) {
      // 无地板（刚开播）→ 保守拒绝打断：放行会让外放回声在首播秒内误触发自打断
      // （实测外放 auto 根因之一）；代价是首播前 ~2s 无法自动打断（真机可接受）。
      if (echoFloorRms === 0) return false
      // 用峰值（跨音节间隙）而非瞬时值：瞬时值在音节停顿处掉回回声水平被误拒。
      return echoPeak > echoFloorRms * Math.pow(10, marginDb / 20)
    },
    echoLevels() {
      return { floorRms: echoFloorRms, residualRms: latestResidualRms, peakRms: echoPeak }
    },
    async start() {
      if (capture.requested) return capture.start()
      segmentEpoch++
      lastPollAt = 0
      holdActive = false
      detectChunks = [] // 打断根治：进入清检测通道
      detectSent = 0
      detectGeneration++
      // 配置了唤醒词（且非 hold 模式）→ 先进 wake 待机态；否则直接聆听。
      const started = capture.start(config.microphone)
      setState(wakeEnabled ? 'wake' : 'listening')
      try {
        await started
      } catch (error) {
        if (!capture.requested) setState('idle')
        throw error
      }
    },
    async stop() {
      const closed = capture.stop()
      resetRecording()
      setState('idle')
      await closed
    },
    forceSend() {
      // 至少 250ms 语音才强制发送（≥250ms 防误触，Q5）；标记 force 供 autoSend=false 兜底
      const speechS = segment.reduce((n, c) => n + c.length, 0) / SAMPLE_RATE
      if (speechActive && speechS >= 0.25) {
        forcePending = true
        lastPollAt = 0
        finalizeSegment()
      }
    },
    beginHeld() {
      if (!capture.active || holdActive) return
      holdActive = true
      // 不在此置 forcePending：hold 期间 30s 滚段定稿应只累积（松手才发），
      // force 统一由 endHeld 松手时置位，避免按住 >30s 被提前发送。
      segmentEpoch++ // 作废迟到的 wake/旧段 partial
      wakeConsumed = false // 新段重新起算词头消费
      utteranceEndAt = null // P1-5：新按压段重新起算说完时刻
      segment = []
      segmentMs = 0
      speechMs = 0
      silenceMs = 0
      prePad = []
      uploadedSamples = 0 // Fix：hold 新段重置上传水位，防旧段水位污染
      detectChunks = [] // 打断根治：hold 按压期间走 segment 路径，清残留检测帧
      detectSent = 0
      detectGeneration++
      speechActive = true
      lastPollAt = 0
      setState('speech')
    },
    discardSegment() {
      // 语义与 P1-3「短语音弃段」一致：清本地段 + 作废迟到 partial + host 流重置。
      segmentEpoch++
      segment = []
      segmentMs = 0
      speechMs = 0
      silenceMs = 0
      wakeSilenceMs = 0 // issue #10：待机静音计时不跨打断残留
      wakeConsumed = false // 弃段即作废词头消费标记
      speechActive = false
      prePad = []
      uploadedSamples = 0
      detectChunks = [] // 打断根治：打断弃段同时清检测通道（残留帧已无意义）
      detectSent = 0
      detectGeneration++
      utteranceEndAt = null
      forcePending = false
      lastPollAt = 0
      // Fix：等待 host 流重置完成后再恢复状态（防新段使用旧流）
      return resetHostStream().then(() => {
        if (capture.active) setState(wakeEnabled ? 'wake' : 'listening')
      })
    },
    endHeld(cancel = false) {
      if (!capture.active || !holdActive) return
      holdActive = false
      if (cancel) {
        // 放弃本段（滑出取消 / Escape / blur 兜底）
        segmentEpoch++
        segment = []
        segmentMs = 0
        silenceMs = 0
        prePad = []
        speechActive = false
        forcePending = false // 对抗性审查 Fix：取消段不得泄漏 force 标记（否则下段静默绕过 autoSend=false）
        setState(wakeEnabled ? 'wake' : 'listening')
        return
      }
      // Fix：segment 为空时不设置 forcePending（防 finalizeSegment 早退后 force 标记泄漏到下段）
      if (segment.length > 0) {
        forcePending = true
        lastPollAt = 0
        finalizeSegment()
      } else {
        forcePending = false
        setState(wakeEnabled ? 'wake' : 'listening')
      }
    },
    onSegment(fn) {
      transcriptListeners.add(fn)
      return () => {
        transcriptListeners.delete(fn)
      }
    },
    onError(fn) {
      errorListeners.add(fn)
      return () => {
        errorListeners.delete(fn)
      }
    },
    onPartial(fn) {
      partialListeners.add(fn)
      return () => {
        partialListeners.delete(fn)
      }
    },
    onState(fn) {
      stateListeners.add(fn)
      fn(state)
      return () => {
        stateListeners.delete(fn)
      }
    },
    onLevel(fn) {
      levelListeners.add(fn)
      return () => {
        levelListeners.delete(fn)
      }
    },
    onTelemetry(fn) {
      telemetryListeners.add(fn)
      return () => {
        telemetryListeners.delete(fn)
      }
    },
  }
}
