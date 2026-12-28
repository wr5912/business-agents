/** 语音包卸载或独立运行时也能处理自己的后台失败。 */
export async function background(name: string, task: () => unknown | Promise<unknown>, onFailure?: (type: string) => void): Promise<void> {
  try { await task() }
  catch (error) {
    const type = error instanceof Error && ['Error', 'TypeError', 'RangeError', 'SyntaxError', 'AbortError', 'TimeoutError'].includes(error.name)
      ? error.name : 'unknown'
    try {
      if (onFailure) onFailure(type)
      else console.warn('[dsh-voice-hub] %s: %s', name, type)
    } catch { console.warn('[dsh-voice-hub] %s: 错误报告失败 (%s)', name, type) }
  }
}
