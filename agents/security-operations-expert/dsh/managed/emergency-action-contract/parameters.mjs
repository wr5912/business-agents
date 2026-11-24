export function validateEmergencyActionParameters(schema, params) {
  const issues = []
  for (const name of schema?.required ?? []) if (params[name] === undefined || params[name] === '') issues.push(`缺少 ${name}`)
  for (const [name, rule] of Object.entries(schema?.properties ?? {})) {
    const value = params[name]
    if (value === undefined) continue
    if (rule.type === 'integer' ? !Number.isInteger(value) : rule.type === 'array' ? !Array.isArray(value) : rule.type && typeof value !== rule.type) issues.push(`${name} 类型不符`)
    if (rule.enum && !rule.enum.includes(value)) issues.push(`${name} 不在当前枚举中`)
    if (typeof value === 'number' && (value < (rule.minimum ?? -Infinity) || value > (rule.maximum ?? Infinity))) issues.push(`${name} 超出允许范围`)
  }
  if (issues.length) throw new Error(issues.join('；'))
}
