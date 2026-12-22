import { execFileSync } from 'node:child_process'

const [archive, ...extra] = process.argv.slice(2)
if (!archive || extra.length) throw new Error('用法：node tools/build-report-download-client.mjs <共用包.tgz>')

function readPackageFile(path) {
  return execFileSync('tar', ['-xOzf', archive, '--', `package/${path}`], { encoding: 'utf8', maxBuffer: 1024 * 1024 })
}

const { name, files } = JSON.parse(readPackageFile('package.json'))
const runtimeFile = 'security-report-download/runtime.js'
if (name !== '@hep-business/security-operations-common' || !Array.isArray(files) || !files.includes(runtimeFile)) {
  throw new Error('共用包归档缺少报告客户端库')
}

// 浏览器只注册一次原生模块。共享逻辑接收本 Harness 已装载的渲染组件。
const runtime = readPackageFile(runtimeFile)
process.stdout.write(`(function () {\n${runtime}\nwindow.__ModuleLoader__.load({
  id: 'dsh-security-report-download',
  factory(require) {
    const React = require('react');
    const { SettledCard } = require('@eaglezlee/dsh-ui-html');
    return securityReportDownload.createReportDownloadClient(React, SettledCard);
  },
});
})();\n`)
