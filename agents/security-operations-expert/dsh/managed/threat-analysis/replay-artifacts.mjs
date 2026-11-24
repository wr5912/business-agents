/** 声明已完成威胁研判跨算法版本复播所需的固定制品。 */
export function requiredThreatReplayArtifacts({ result, phases }) {
  const required = ['result.json']
  if (result.route === 'fast_classification') required.push('fusion/fast-classification-output.json')
  if (phases.infer === 'completed' && result.route === 'five_source') required.push('model/model-analysis-output.json', 'model/validation.json')
  if (phases.writeback === 'completed' && result.status === 'completed') required.push('report.html', 'storage.json')
  if (phases.report === 'completed') required.push('summary.json', 'summary.md')
  return required
}
