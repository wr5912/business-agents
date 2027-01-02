# dsh-voice-hub

DSH Web 语音交互插件，基于 [qishuilalala/dsh-voice-mode](https://github.com/qishuilalala/dsh-voice-mode) `0.7.15` 改造，保留 MIT 许可。包入口、环境和构建以 [package.json](package.json) 为准。

![语音设置示例](assets/settings-panel.png)
![唤醒词与连接测试示例](assets/settings-actions.png)

## 设置与使用

在「设置 → 语音设置」填写流式 ASR 的 WebSocket 地址、批量转写模型与接口、流式 TTS 接口。取消地址可留空，填写时含 `{generationId}`。测试连接后另行保存，配置写入当前 DSH HOME 的 `voice-mode/service-config.json`。麦克风需要浏览器授权。

- 点击麦克风直接录入。流式识别失败时切换批量转写。定稿可编辑，独立说出完整发送触发词才会发送，留空可关闭语音发送。
- 常开唤醒在可见聊天页本地监听，命中唤醒词后连接 ASR。切走标签页停止待机。
- 会话自动播报调用配置的模型生成摘要，会产生额外推理。单条回复的朗读按钮播放全文。审批、用户问题和计划审阅的语音提示仍需用户在界面操作。
- 实时对话使用 `voice-mode` 的 `talkTokenUrl` 或宿主的 `DSH_TALK_TOKEN_URL`，指向目标环境的 `/talk-sdk/token` 完整地址。识别定稿进入当前原生会话。

## 构建与验证

语音处理、设置和模型资产由业务插件仓维护。按[业务仓构建入口](../../../../../../../../README.md)准备对应制品，在本目录执行以下命令。

```sh
business_root=$(git rev-parse --show-toplevel)
"$business_root/tools/with-env.sh" npm ci --legacy-peer-deps --ignore-scripts
"$business_root/tools/with-env.sh" npm run build
```

按当前 Profile 检查装载。目标环境用实际设备复核草稿、发送、唤醒、打断、断连提示与真实审批。合成事件只能验证提示通道。

本地唤醒使用 talk-sdk 的 sherpa-onnx WASM 资源。核对[第三方声明](assets/kws/THIRD-PARTY-NOTICES.md)和[文件摘要](assets/kws/SHA256SUMS)。商用交付前需确认模型权重许可或替换模型。
