import type { createRequire } from 'node:module'

/** 复用目标 Runtime 的依赖解析，不在声明中执行模块。 */
export function runtimeRequire(): ReturnType<typeof createRequire>
export function ownsLoopRequest(request: unknown, signal?: AbortSignal): boolean

export function resultReader(ctx: any, groupId: string): {
  pageBytes?: number
  read(operation: string, args: Record<string, unknown>, execution: any): Promise<any>
} | undefined
