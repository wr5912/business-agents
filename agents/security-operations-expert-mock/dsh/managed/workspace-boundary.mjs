import { lstatSync, realpathSync } from 'node:fs'
import { isAbsolute, relative, resolve, sep } from 'node:path'

export const DEFAULT_WORKSPACE = '/work/harness/workspace'
export const PROJECT_WORKSPACE = '/work/project'

function configuredWorkspace(environment = process.env) {
  const value = environment?.DSH_WORKSPACE_PATH
  return value === PROJECT_WORKSPACE ? PROJECT_WORKSPACE : DEFAULT_WORKSPACE
}

export function workspaceRoot(environment = process.env) {
  return configuredWorkspace(environment)
}

export function workspacePermission(environment = process.env) {
  return configuredWorkspace(environment) === PROJECT_WORKSPACE
    && environment?.DSH_PERMISSION_MODE === 'workspace-write'
    ? 'workspace-write'
    : 'read-only'
}

export function resolveWorkspacePath(value, environment = process.env) {
  const root = configuredWorkspace(environment)
  const target = isAbsolute(value) ? resolve(value) : resolve(root, value)
  // 路径在交给原生工具前不能用词法归并消去可能指向外部的符号链接层。
  let inside = !value.split(sep).includes('..') && (target === root || target.startsWith(root + sep))
  if (inside) {
    let cursor = root
    for (const part of relative(root, target).split(sep).filter(Boolean)) {
      cursor = resolve(cursor, part)
      let entry
      try {
        entry = lstatSync(cursor)
      } catch (error) {
        inside = error?.code === 'ENOENT'
        break
      }
      if (!entry.isSymbolicLink()) continue
      try {
        const resolved = realpathSync(cursor)
        inside = resolved === root || resolved.startsWith(root + sep)
      } catch {
        // 已存在的链接无法解析时，不能将它当成工作区内可创建的普通路径。
        inside = false
      }
      if (!inside) break
    }
  }
  return { root, target, inside }
}

export function isWorkspacePath(value, environment = process.env) {
  return typeof value === 'string' && resolveWorkspacePath(value, environment).inside
}

export function canWriteWorkspace(environment = process.env) {
  return workspacePermission(environment) === 'workspace-write'
}
