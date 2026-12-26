/**
 * 情感标签解析与剥离（批 4 / ADR-0007 步 1，纯函数模块）。
 *
 * 计划依据：docs/plan/implementation-plan-2026-09-14.md §6。
 * 能力边界（§6.0）：Kokoro/VITS 不支持 SSML；本批只做 PCM 后处理可实现的：
 *   - `<break N ms>` → 段间插入 N 毫秒静音 PCM（落地由 tts-local.synthesize 内部多段合成实现）
 *   - `<whisper>...</whisper>` → 作用域内段落 PCM 增益 ×0.5（成对标签；ADR-0007 原文是单标签，本偏差已在 §6 落地注记）
 *   - `<laugh>` / `<sigh>` / `<emphasis>` → 剥离不读出（防逐字朗读；真声音留给第二步 Edge）
 *
 * 不持有任何状态、不调用任何 IO、不依赖 cordis/dsh/sherpa——所有依赖均由调用方注入。
 */

/** 单标签（剥离不读出 / 段间插静音）。 */
export type EmotionTag = 'laugh' | 'sigh' | 'emphasis'

/** 段落描述：纯文本 + 可选增益（whisper 作用域内段落 gain=0.5）+ 可选前置静音（紧跟在它之前的 break 标签的 ms 数，落到段序列里的「段」即插在该段前）。 */
export interface EmotionSegment {
  /** 段落纯文本（不含任何 emotion 标签；标签已被消费）。 */
  text: string
  /** 该段是否在 <whisper> 作用域内（true → 合成后 PCM 乘 0.5）。 */
  whisper: boolean
}

/** 标签正则：<break N ms> / <whisper> / </whisper> / <laugh> / <sigh> / <emphasis>。大小写不敏感（gi 标志）。 */
const TAG_RE = /<\s*(break\s+(?<ms>\d+)\s*ms|whisper|\/whisper|laugh|sigh|emphasis)\s*>/gi

/**
 * 将含标签文本解析为段序列（每段带 whisper 状态）。
 * 单标签（laugh/sigh/emphasis/break）：消费但不产生段落，break 的毫秒数作为前一段的 preBreakMs。
 * 成对 <whisper>...</whisper>：消费，作用域内的段落 whisper=true；嵌套/不平衡时降级为「全段退回非 whisper」（保守语义：避免误降音量）。
 * 空段文本会被丢弃（不输出空段）；连续 break 累加到最后一个非空段之前的 preBreakMs。
 */
export function parseEmotionTags(raw: string): EmotionSegment[] {
  const out: EmotionSegment[] = []
  let buf = ''
  let whisper = false
  let pendingBreakMs = 0

  const flush = (): void => {
    const t = buf.trim()
    buf = ''
    if (t.length === 0) return
    const seg: EmotionSegment = { text: t, whisper }
    // preBreakMs 由调用方在 flush 之后、push 之前注入（保留到「下一段」语义）。
    // 这里不读 pendingBreakMs——break 分支已 flush 后再注入到 seg。
    out.push(seg)
  }

  const applyBreak = (milliseconds: number) => {
    if (!Number.isFinite(milliseconds) || milliseconds <= 0) return
    if (buf.trim()) flush()
    const last = out.at(-1)
    if (last) addBreak(last, milliseconds)
    else pendingBreakMs += milliseconds
  }

  // 用 matchAll 顺序扫描；每个 match 替换为「flush 之前累积的 buf + 标签处理」
  let lastEnd = 0
  for (const m of raw.matchAll(TAG_RE)) {
    const idx = m.index ?? 0
    buf += raw.slice(lastEnd, idx)
    lastEnd = idx + m[0].length
    const tag = (m[1] ?? '').toLowerCase().trim()
    if (tag.startsWith('break')) {
      applyBreak(Number(m.groups?.ms ?? 0))
      continue
    }
    if (tag !== 'whisper' && tag !== '/whisper') continue
    flush()
    whisper = tag === 'whisper'
  }
  buf += raw.slice(lastEnd)
  flush()
  const last = out.at(-1)
  if (last && pendingBreakMs > 0) addBreak(last, pendingBreakMs)
  if (whisper) out.forEach(segment => { segment.whisper = false })
  return out
}

function addBreak(segment: EmotionSegment & { preBreakMs?: number }, milliseconds: number): void {
  segment.preBreakMs = (segment.preBreakMs ?? 0) + milliseconds
}
