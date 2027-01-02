#!/usr/bin/env node
import { existsSync } from 'node:fs'

const source = new URL('../src/model-prefetch.ts', import.meta.url)
const entry = existsSync(source) ? source : new URL('../lib/model-prefetch.mjs', import.meta.url)
await import(entry.href)
