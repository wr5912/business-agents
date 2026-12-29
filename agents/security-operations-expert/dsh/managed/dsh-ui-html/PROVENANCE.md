# 来源与装配状态

## 固定上游

- 仓库：https://github.com/eaglezlee/dsh-ui-html
- 提交：`5ef7d44927e1c505b8d42e7abe066aa055419e6a`（2026-10-09，`dsh-ui-html 0.1.0`），MIT。
- 包名 `@eaglezlee/dsh-ui-html`，版本 `0.1.0`。
- 上游 `files` 声明的交付内容为本目录的 `lib/`、`locale/`、`cordis.patch.yml`、`icon.svg`、`README.md`、`LICENSE`；上游 `test/` 与 `.gitignore` 未纳入本部署。`lib/` 已含本地运行适配；固定上游信息仅用于来源追溯，当前字节以实际文件和实例装载回执为准。

固定上游初始清单（相对本目录，SHA-256；不是当前已适配文件的摘要）：

```text
lib/index.js 71eb092a0304f9bbf8abc005d40ac02b3b07b5bb06abedbb325beabae869bc29
lib/bridge.js b7ad16d596a743980c0d26cb4a69264a85eb4a7638163b4ead5182b195624192
lib/config.js b059092ed26b24cec0c41738e2be828bc6c205d0d9f4b61313883210f33d4135
lib/tool.js d505650b469c311ad4389c0effea1d7c9bf51e139456b08ce7400dd9b5b7e3d9
lib/protocol.js 98da7c17a8c62c84a34b155fec45696a00f121408d6b9001eb7ee959a70cc6ae
lib/client.js 83d8db0f7f2c6787af8f174ec77df4919385b0ff59c927715d7102143bc1b3e4
locale/zh.json 319d3d46781f4f8e769a8fad4cce9e07de6b397d1c96d9d437d3c2c49127f74f
locale/en.json 2aaa664f0b4fdc60e0e3bac619dae11665adfdbbc85b3bbaa44aed15fa5b64b7
package.json 3760d8cca3ed02e71618af818f140ce585fb6541b07e538f5d9b197aab5bb345
cordis.patch.yml d6795b1fc19162703e6a78e917ff7f7fadf3bf5235220902f4f8c740130cc93c
icon.svg a9141195c8c6fa9ee97a31fce1598e1564c1111f64621970c591e4ba6ef9b8b3
README.md 30a9f34599812275d072e48553accc1c7f42d7d6cdb126936114b7cc7410b1a7
LICENSE 8e66f4e41e5833600fac03dc3c915c44da612c97416281c0ed011d0e8813125c
```

## Runtime 依赖与装配

宿主使用标准 Runtime 提供的 DSH 依赖，客户端使用 DSH Web 提供的 React。兼容范围见 [package.json](package.json)。

[Profile patch](../security-operations-expert.patch.yml) 装载 managed 插件，注册 `show_ui` 工具和 `/plugins/dsh-ui-html/{status,event}` 路由。客户端通过 `tool.call.toolview` 渲染安全运营工作台，并通过 `window.dsh.emit(name, payload)` 回传交互。
