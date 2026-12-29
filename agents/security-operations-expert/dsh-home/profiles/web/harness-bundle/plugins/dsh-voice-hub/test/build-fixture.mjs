import { build as esbuild } from 'esbuild'

export function build(options) {
  const prepared = process.env.HEP_TEST_STANDARD_NODE_MODULES
  return prepared ? esbuild({ ...options, nodePaths: [prepared, ...(options.nodePaths ?? [])] }) : esbuild(options)
}
