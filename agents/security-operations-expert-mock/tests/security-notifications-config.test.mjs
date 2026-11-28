import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parseEnv } from 'node:util'
import test from 'node:test'
import yaml from 'js-yaml'

function notificationConfig(environment) {
  const schema = yaml.DEFAULT_SCHEMA.extend(new yaml.Type('tag:yaml.org,2002:js', {
    kind: 'scalar', construct: expression => Function('process', `return (${expression})`)({ env: environment }),
  }))
  const patch = readFileSync(new URL('../dsh/managed/security-operations-expert-mock.patch.yml', import.meta.url), 'utf8')
  return yaml.load(patch, { schema }).flatMap(row => row.insert ?? [])
    .find(row => row.id === 'security-operations-ui').config
}

test('通知部署模板默认接收用户 admin，原生 Patch 同时装载订阅与接收用户', () => {
  const example = parseEnv(readFileSync(new URL('../dsh/workspace/deployment.env.example', import.meta.url), 'utf8'))
  const config = notificationConfig(example)
  assert.equal(example.SECURITY_NOTIFICATIONS_USER_NAME, 'admin')
  assert.equal(config.anonymousUserName, 'admin')
  assert.equal(config.nats.url, example.SECURITY_NOTIFICATIONS_NATS_URL)
  assert.deepEqual(config.nats.subjects, ['notify.ws.incident'])
  for (const value of [undefined, '', '   ']) {
    assert.equal(notificationConfig({ SECURITY_NOTIFICATIONS_USER_NAME: value }).anonymousUserName, 'admin')
  }
})

test('部署环境覆盖接收用户及订阅配置，去除用户名首尾空格', () => {
  const config = notificationConfig(parseEnv('SECURITY_NOTIFICATIONS_USER_NAME=" analyst-a "\n'
    + 'SECURITY_NOTIFICATIONS_NATS_URL=nats://notifications.test:4222\n'
    + 'SECURITY_NOTIFICATIONS_SUBJECTS="notify.incident, notify.activity"\n'))
  assert.equal(config.anonymousUserName, 'analyst-a')
  assert.equal(config.nats.url, 'nats://notifications.test:4222')
  assert.deepEqual(config.nats.subjects, ['notify.incident', 'notify.activity'])
})
