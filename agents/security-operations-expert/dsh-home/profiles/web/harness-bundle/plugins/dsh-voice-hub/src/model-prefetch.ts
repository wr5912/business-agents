import { prefetchVoiceModels } from './model-prefetch-runtime.ts'
import { ensureModelFile, ensureModelTree, HOST_PRIMARY } from './models.ts'

const prepared = await prefetchVoiceModels({
  primaryHost: HOST_PRIMARY, ensureModelFile, ensureModelTree,
}, process.argv.slice(2))
process.exitCode = prepared ? 0 : 1
