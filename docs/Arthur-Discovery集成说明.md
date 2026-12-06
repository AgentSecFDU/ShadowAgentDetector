# Arthur AI ai-detection-spec 集成说明

Arthur 目录于 0.3.0 集成。本文同步到 2026-12-03 的项目源码。[Arthur AI 固定提交](https://github.com/arthur-ai/ai-detection-spec/tree/da41b1ee645a018120478ee50dba82f43fc1e1b1)

## 借鉴的功能与实现

| 上游模块/机制 | 本项目接入位置 | 实际语义 |
| --- | --- | --- |
| catalog/agents.yaml、routes.yaml | tools/import_arthur_catalog.py、fingerprints.json | 消费严格导出的 JSON，按路由转换，而非从名称推测产品 |
| 标识的 proof、status、平台 | catalog.py、资产 evidence.catalog_provenance | 保留验证场景、run、提交、状态；平台不适用时不匹配 |
| bundle_ids、新旧产品别名 | collectors/applications.py | 用 Bundle ID 发现 ChatGPT 新版本等；Windows 用包族/卸载键补充显示名 |
| vscode_extensions | collectors/extensions.py | 读 publisher/name，不用显示名称、目录名或 publisher GUID 冒充 Marketplace ID |
| npm、pypi、homebrew、deb/rpm | collectors/packages.py、applications.py | 精确安装元数据；同一产品不同安装形态分开记录 |
| binaries、process_paths | collectors/known_paths.py、path_rules.py、scanner.py | home 相对路径与路径段边界；安装路径不等于数字签名 |
| state_dirs | known_paths.py 的 review_queue | 本项目比上游更保守，仅目录残留不确认安装 |
| extension_ids（Chromium） | browser_extensions.py | 读取已知扩展 ID/manifest，按用户、浏览器、Profile 保留独立资产 |
| 源不可读区别于空结果 | 复用 Reader、InventoryState | 损坏 manifest 或权限失败报告 partial，保留旧资产，不误报卸载 |

## 实际导入范围

上游 71 个 Agent、236 个标识中，转换 210 个标识。其余 26 个标识：容器 images 12、image_labels 6、JetBrains 6、native messaging host 1、launchd 1，尚未接入。端侧没有运行这些采集器，也没有声称完成所有规范路由。

Arthur 初次导入后目录共 72 个产品身份。加入经本机验证的 Kiro Crew 后，当前指纹目录为 73 个身份。可确认的状态取决于各产品和平台的证据，三平台实装覆盖单独验证。

旧产品 ID 保留：codex-cli → openai-codex、copilot-cli → github-copilot、grok → grok-cli。上游 kilo-code 的 CLI 包路由进入原有 kilo-cli，插件路由仍为 kilo-code。相同数据源标识只能归属一个身份；brew:claude 按上游验证归为 Claude Desktop，不再错误用来确认 Claude Code。

未导入 Ollama、LM Studio、Docker、MCP SDK、LiteLLM 等被上游明确排除的类别。原有项目的检测目标仍可通过后续独立目录扩展，不把“模型运行时存在”伪装成“Agent 存在”。

## 可核对的行为变化

- `anthropic.claude-code` 和 `openai.chatgpt` 在 VS Code 扩展清单中直接命中产品，仍不推断插件已经运行。
- `com.openai.codex` 与历史的 `com.openai.chat` 都可识别为 ChatGPT 桌面应用。
- ChatGPT 内置 Codex CLI 保留独立身份；外层应用目录的包含关系不能覆盖内层 CLI 的专用可执行文件身份。
- 浏览器自定义 Profile 中的已知 Agent 扩展可发现；普通扩展 ID 不匹配，Chrome 运行也不能推断插件启用。
- native 路径只能匹配自身或下一级路径，不能让 claude-monitor、claude.bak 继承 claude 身份。
- Windows 注册表键、包族、显示名指向不同产品时结果进入待审，不按调用顺序静默选择。

## 更新与验证

上游导出使用 `--strict`，当前标识缺少带 run 的 proof 时会拒绝。端侧只携带适配后的 JSON，不增加 PyYAML、osquery、上游遥测或模型 API 依赖。保留 Apache-2.0 许可证和 Arthur NOTICE。

本地验证分三层：我们自己的合成采集与回归测试；上游导出/规范一致性检查；macOS 实际扫描及构建后的包启动检查。上游 proof 证明标识曾被其 osquery 采集器观察，不能当成本项目采集器的精确率/召回率。

仍有边界：未跟踪浏览器 Profile 的 enabled/preferences 状态；浏览器扩展目录可能残留；Homebrew cask 的覆盖主要依赖应用包及已可读记录，未增加完整 cask 注册采集；任意自定义环境和无身份元数据的便携软件不能保证发现。Windows/Linux 需要实际系统环境的安装测试。

## 配置与网络功能的来源

| 功能 | 借鉴来源 | 当前实现 |
| --- | --- | --- |
| Agent 状态目录 | Arthur `state_dirs` | 存在性作为路径证据。开启 `--agent-config` 时可补到唯一对应资产，孤立路径保留为待审。 |
| MCP 配置声明 | Uber ADR Discovery 的配置入口与声明提取 | 使用已知宿主和固定字段，提取传输方式、启停声明、地址及允许名单中的变量名。 |
| 模型服务基础地址 | 本项目补充 | 提取已支持的 Codex、OpenCode 和 Claude Code 用户配置字段。 |
| 模型网络观察 | Uber ADR Discovery 的监听与已建立连接匹配 | 按 PID 关联 Agent，支持本机客户端和服务端配对，以及显式开启的供应商 DNS 地址匹配。 |

配置范围和证据字段见[检测分类与具体能力清单](检测分类与具体能力清单.md)。运行方式见[命令行运行指南](命令行运行指南.md)。[ADR 固定提交](https://github.com/uber/ADR/tree/6b33dffecd719708c435f772c9e93f1210944e31)
