# DSH-Think-zh 来源

运行文件取自 [Len7183/DSH-Think-zh 1.1.1](https://github.com/Len7183/DSH-Think-zh/tree/2ba0a1e338410b44c07f221087907e210ad65b59)，固定提交 `2ba0a1e338410b44c07f221087907e210ad65b59`，遵循同目录的 MIT 许可证。

保留上游包元数据、Cordis bundle、宿主编译产物和 Web 客户端，运行文件字节与上游一致。业务受控 Profile Patch 通过绝对路径装载宿主入口，并使用镜像内已有的 `@deepseek-ai/schemastery`。新实例启动无需访问 GitHub 或包仓库。

业务默认使用简体中文思考，并向系统提示词注册语言段落。回复语言跟随提问，逐轮用户消息注入保持关闭。Web 客户端通过 DSH 原生插件模块加载。
