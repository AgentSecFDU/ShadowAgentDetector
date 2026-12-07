# Shadow Agent Detector 0.3.1

面向员工终端的 AI 软件安装盘点、运行检测与授权分类工具。默认输出中文表格，支持 JSON 和 HTTP 事件上报。当前源码还可按需采集 Agent 配置声明和宿主机 TCP 连接。

- 从安装到单次扫描、持续检测和 JSON 导出，见[命令行运行指南](docs/命令行运行指南.md)。
- 73 个产品身份、安装形态和检测证据，见[检测分类与具体能力清单](docs/检测分类与具体能力清单.md)。

在项目目录内执行以下命令，查看安装资产、运行进程、Agent 配置和本地模型相关连接。已安装本项目并激活虚拟环境时，可直接从 `shadow-agent-detector` 开始执行。

```sh
uv run shadow-agent-detector --once --agent-config --network --details
```

## 0.3.1 修复：Kiro Crew 识别（2026-12-02）

- 将 Kiro Crew 作为独立桌面 Agent 纳入指纹库，按本机核实的 macOS Bundle ID `com.amazon.kiro.crew` 和 `KiroCrew.app` 运行路径识别；本机核验版本为 0.14.0。
- 安装盘点能从 Bundle ID 识别并记录应用版本；运行扫描能关联 Crew 主程序及其 `.app` 内后端进程。授权默认分类为未授权。
- Kiro IDE（`kiro`）、Kiro CLI（`kiro-cli`）和 Kiro Crew（`kiro-crew`）维持独立身份。当前新增依据是 macOS 本机验证，未据此声称 Windows/Linux 支持。
- 本机单次安装与运行扫描均检出 Crew。当时构建的 0.3.1 wheel 已确认包含 Crew 指纹。配置和网络开关以当前源码的 `--help` 为准。

## 0.3 功能更新：指纹与采集能力扩展（2026-12-02）

- **补充产品身份与别名**：目录包含 73 个产品身份，其中 Kiro Crew 已经本机验证。不同标识可能指向同一产品，实际覆盖取决于采集来源。Codex、Copilot、Grok 和 Kilo CLI 使用稳定产品 ID，便于维护授权配置。
- **VS Code 插件扩充**：新增 Claude Code `anthropic.claude-code`、Codex `openai.chatgpt`、Gemini Code Assist、Amazon Q、Augment、Cody、CodeGPT、Blackbox 等标识；按 manifest 精确识别，编辑器启动不算插件运行。
- **客户端识别修正**：补充 ChatGPT 的 `com.openai.codex`、Antigravity 等 Bundle ID；Windows 支持 MSIX 包族和卸载注册表键标识。键标识、包族、显示名相互冲突时进入待审队列，不静默选一个结果。
- **浏览器智能体插件盘点**：增加 Chromium 系浏览器的 Claude in Chrome、ChatGPT 扩展、HARPA、Monica、Sider、Merlin，按用户、浏览器及 Profile 分开记录，不读取历史记录、Cookie 或会话内容。
- **路径规则与状态边界**：增加已验证的厂商 home 相对路径及运行路径，使用路径段边界匹配，避免 `claude-monitor` 命中 `claude`。仅有 `.claude`、`.codex` 等目录时只作待审线索。路径规则不是数字签名验证。
- **证据可追溯**：资产记录保留匹配标识、安装位置、采集方式和验证信息。`--details` 显示简明证据，`--json` 保留完整记录。
- **客户端内嵌 CLI 分开识别**：ChatGPT 主程序和它内嵌的 Codex CLI 不会仅因目录包含关系被错误合并。

当前采集覆盖应用、CLI、VS Code 系列插件和浏览器插件。JetBrains 插件、容器镜像、浏览器原生消息宿主和 launchd 注册记录尚未接入。Windows/Linux 原生真实软件验证仍待完成。

现有启动方式保持：

```sh
shadow-agent-detector --once --inventory
shadow-agent-detector --inventory --stdout
```

自定义浏览器用户数据目录（路径是 Profile 的父目录）：

```sh
shadow-agent-detector --once --inventory --browser-root chrome=/data/alice/Chrome
```

可用 `--browser-root` 重复指定不同浏览器。指定后替换默认浏览器目录列表；`--home` 和权限边界仍然适用。

## 终端输出更新（2026-12-02）

默认输出改为中文摘要和资产表：产品、类型、版本、授权、运行状态及安装位置。辅助进程不再逐条展开；正常采集来源折叠为计数，只显示不完整来源及原因；待审候选与已确认资产分开列出。窄终端使用逐项卡片。

```sh
shadow-agent-detector --once --inventory
shadow-agent-detector --once --inventory --details
shadow-agent-detector --once --inventory --format json
```

第一条用于日常阅读，第二条展开证据和覆盖详情，第三条保留完整 JSON（也可写 `--json`）。API 上报的数据结构保持原样。原来依赖 stdout JSON 的脚本需要显式增加 `--format json`。

若终端提示符已经显示 `(.venv-local)`，可直接使用该环境的命令。缺少新参数或依赖时，在该环境执行 `python -m pip install -e .`。若选择用 uv 管理项目环境，可先执行 `deactivate`。部分 zsh 配置不接受交互式注释，复制时可略过以 `#` 开头的说明行。

## 历史更新：0.1 → 0.2

| 功能 | 原基础版本 | 当前版本 |
| --- | --- | --- |
| AI 客户端、AI IDE | 主要检测运行进程 | 增加应用安装记录盘点，并与运行进程关联 |
| CLI 工具 | 进程名、路径和命令行匹配 | 增加 npm/Python/Homebrew 安装元数据、启动器及软链接识别 |
| VS Code 系列插件 | 根据扩展目录与 IDE 运行状态推断 | 根据 `package.json` 盘点；区分用户、编辑器、版本与安装位置 |
| 插件运行判定 | 打开编辑器可能被视为插件运行 | 需要专用进程/脚本或已识别安装路径的关联证据；否则未知 |
| 产品身份目录 | 17 类 | 0.2 合并为 29 类；0.3 扩充为 73 个身份，覆盖取决于具体采集源 |
| 授权配置 | 代码内固定白名单 | 外部 JSON 策略，支持允许、禁止及版本/用户/编辑器规则 |
| 资产状态 | 主要是产品与 PID | 增加安装状态、版本、归属、稳定资产 ID 和证据 |
| 变化上报 | 运行开始、变化、停止 | 增加资产发现、变化、移除及带覆盖状态的完整快照 |
| 采集异常 | 进程扫描整体可靠性 | 增加逐采集源 coverage；失败时保留旧资产并标记 stale |
| 扫描与投递 | 扫描循环内同步上报 | 持续模式中安装扫描与 HTTP 投递在后台执行，失败事件落盘重试 |

运行事件与资产事件分别记录。安装盘点及资产事件由 `--inventory` 开启。

## 桌面客户端（演示版）

基于 PySide6 的本地桌面客户端，提供总览、资产筛选与证据详情、运行中进程、待审候选、采集覆盖和事件时间线视图，支持定时自动扫描、托盘通知、加载授权策略以及导入/导出扫描 JSON（与 `--once --json` 格式兼容）。网络观察界面预留在后续版本。详见[桌面客户端设计](docs/桌面客户端设计.md)。

PySide6 作为可选依赖提供，不影响原有无界面检测器：

```sh
# 安装桌面依赖
uv sync --extra desktop
# 或：python -m pip install -e '.[desktop]'

# 启动桌面客户端（启动后自动执行一次扫描）
uv run shadow-agent-desktop

# 演示模式：直接载入之前导出的扫描 JSON，不触发本机扫描
uv run shadow-agent-desktop --load scan.json --policy examples/policy.json

# 模块方式启动
python -m shadow_agent_detector.desktop
```

## 命令行启动

要求 Python 3.10+。运行依赖为 psutil，Python 3.10 另用 tomli 解析 TOML。以下安装方式任选一种。

### 方式一：uv（推荐）

在本机终端直接执行：

```sh
cd ShadowAgentDetector  # 进入项目根目录（克隆后的实际位置）
uv sync

# 单次扫描：列出运行中的 Agent 和已安装的 AI 客户端、CLI、插件，然后退出
uv run shadow-agent-detector --once --inventory

# 持续检测：默认每 2 秒扫描进程，每 300 秒盘点安装资产
uv run shadow-agent-detector --inventory --stdout
```

按 `Ctrl+C` 停止持续检测。Windows/Linux 上先进入项目的实际位置，再执行相同的 `uv` 命令。

### 方式二：Python 虚拟环境

macOS/Linux，在项目目录执行：

```sh
python3 -m venv .venv-local
source .venv-local/bin/activate
python -m pip install -e .

shadow-agent-detector --once --inventory
```

Windows PowerShell，在项目目录执行；直接调用环境内程序，无需激活脚本：

```powershell
py -3 -m venv .venv-local
.\.venv-local\Scripts\python.exe -m pip install -e .
.\.venv-local\Scripts\shadow-agent-detector.exe --once --inventory
```

安装后也支持模块启动：`python -m shadow_agent_detector.main --once --inventory`。该命令应使用已经安装本项目的 Python 环境。

项目中旧 `.venv` 若来自其他机器，解释器链接可能失效；上面的 `.venv-local` 方式会新建独立环境并保留旧目录。

## 常用运行命令

以下示例使用 uv；已激活虚拟环境时，可去掉命令开头的 `uv run`。

```sh
# 查看全部参数
uv run shadow-agent-detector --help

# 使用策略文件持续检测，并在终端输出状态变化事件
uv run shadow-agent-detector --inventory --policy examples/policy.json --stdout

# 调整频率：每 2 秒扫描进程、每 60 秒盘点安装资产
uv run shadow-agent-detector --inventory --interval 2 --inventory-interval 60 --stdout

# 调试：每轮打印运行进程识别结果，即使没有状态变化
uv run shadow-agent-detector --inventory --verbose

# 将单次扫描的完整 JSON 结果保存到当前目录
uv run shadow-agent-detector --once --inventory --format json > inventory.json

# 只扫描当前用户目录，跳过系统采集源
uv run shadow-agent-detector --once --inventory --no-system

# 保留旧版的纯运行检测模式
uv run shadow-agent-detector --once
```

指定 `--format json` 后，单次扫描输出中的 `agents` 是运行检测结果，`inventory.assets` 是安装与运行关联后的资产清单。`inventory.coverage` 解释哪些来源未完整读取；`inventory.review_queue` 是尚未确认身份的候选对象。

| 参数 | 用途 | 默认行为 |
| --- | --- | --- |
| `--once` | 单次扫描后退出 | 不指定则持续检测 |
| `--inventory` | 启用安装盘点和 schema 2 资产事件 | 关闭，`--agent-config` 会自动开启 |
| `--agent-config` | 在安装盘点中补充 Agent 状态目录、MCP 声明、模型地址及密钥变量声明或引用 | 关闭 |
| `--network` | 采集宿主机模型端口监听和 TCP 连接线索 | 关闭 |
| `--resolve-providers` | 开启网络观察，并通过系统 DNS 匹配已知模型服务 IP | 关闭 |
| `--interval` | 运行检测间隔，秒 | 2 |
| `--inventory-interval` | 安装盘点间隔，秒 | 300 |
| `--network-interval` | 持续模式下网络采样间隔，秒 | 10 |
| `--policy PATH` | 加载授权策略 | 使用原有默认白名单 |
| `--stdout` | 在终端打印状态变化事件 | 未配置 API 时也会自动打印事件 |
| `--verbose` | 每轮打印运行检测快照 | 关闭 |
| `--format table\|json` | 终端可读表格或完整 JSON | `table` |
| `--json` | `--format json` 的简写 | 关闭 |
| `--details` | 表格模式展开证据和所有采集来源 | 关闭 |
| `--no-system` | 跳过系统注册表、系统目录与 PATH | 默认包含系统来源 |
| `--home PATH` | 指定要盘点的用户目录，可重复 | 当前用户目录 |
| `--browser-root BROWSER=PATH` | Chromium 用户数据目录，可重复 | 当前用户的 Chrome/Edge/Brave 等常见目录 |
| `--api-url URL` | 指定事件上报地址 | 读取 `SHADOW_AGENT_API_URL` |
| `--api-token TOKEN` | 指定 Bearer Token | 建议通过 `SHADOW_AGENT_API_TOKEN` 环境变量设置 |

安装盘点首次在后台进行，持续模式启动后可能先收到 `scan_pending`，然后收到正式安装快照；只在状态变化时输出事件属于正常行为。需要逐轮观察进程检测时使用 `--verbose`。

## 检测范围

当前指纹目录包含 73 个产品身份，涵盖应用、CLI 和插件的安装标识与运行规则，其中 Kiro Crew 已经本机验证。**目录数量不代表每个产品的所有安装方式均已覆盖**。

| 对象 | 采集方式 |
| --- | --- |
| macOS AI 客户端、AI IDE | `/Applications`、用户 `Applications` 中应用包的 `Info.plist`，按 Bundle ID 识别 |
| Windows AI 客户端、AI IDE | HKLM/HKCU 卸载记录（32/64 位视图）、当前扫描账户的 AppX 包 |
| Linux AI 客户端、AI IDE | 系统/用户 `.desktop`、dpkg 已安装记录；RPM 系统使用固定的查询命令 |
| CLI | npm 包清单、Python distribution 元数据、pipx/uv/pyenv 常见环境、Homebrew receipt、PATH 和用户 bin 中可验证的启动器 |
| VS Code 系列插件 | 读取扩展 `package.json` 中 publisher/name/version，保留所属用户、编辑器和安装目录 |
| AI 浏览器 | 通过应用 Bundle ID、应用/软件包记录识别，运行检测仍需对应进程证据 |
| 浏览器智能体插件 | 读取 Chromium Profile 下已知扩展 ID 与版本 manifest，不推断启用状态或实际使用 |
| 运行状态 | 现有跨平台进程采集，结合真实可执行路径、解释器脚本位置及指纹；按安装位置关联资产 |

默认插件目录包含 VS Code、Insiders、VS Code Server、Cursor、Windsurf、Trae、VSCodium 和 Kiro 的常见用户安装目录。已知插件包括 Cline、Roo Code、Kilo Code、Continue、GitHub Copilot/Chat、Claude Code、Codex、Gemini Code Assist、Amazon Q 等。

插件文件夹改名后仍可从 manifest 获取身份。`.obsolete` 中明确标记的旧插件版本会跳过。共存且冲突的版本不会按文件夹顺序武断选择，版本标为未知并保留相关路径。

未知插件如明确声明 `AI` 分类，进入 `review_queue`。只有名称相似但缺少身份依据的 CLI 也进入待审队列，不直接定性为已安装产品。检测器不会执行发现的 AI 二进制、脚本或插件来获取版本。

## 安装、运行、启用与授权

这些维度独立记录：

| 字段 | 含义 |
| --- | --- |
| `installed` | `true`：有安装证据；`null`：只有运行观察，未确认安装记录 |
| `running` | `true`：观察到可关联进程；`false`：本轮可靠进程快照未观察到该客户端/CLI；`null`：无法确认 |
| `enabled` | 当前为 `null`，尚未解析各编辑器配置文件、工作区及 Profile 的启停优先级 |
| `authorization` | `approved` / `forbidden` / `unsanctioned` / `unknown` |
| `stale` | 上次观察仍保留，但本轮对应采集源不完整 |

**打开 IDE 不代表插件正在运行；插件正在运行也不代表已发出 AI 请求。** 本版不再把“扩展目录存在 + 编辑器/ExtensionHost 运行”作为插件执行证据。只有可关联到该扩展的专用进程/脚本路径时才确认运行；其他情况下保持未知。

浏览器插件的 `running` 和 `enabled` 也保持未知，不会因为 Chrome 或 Edge 启动而报告全部插件运行。浏览器安装目录可能残留已移除或已禁用插件，当前结果表示磁盘上的插件安装制品，不代表 Profile 已启用它。

资产包含 `product_id`、`asset_type`、`asset_id`、版本、安装位置、安装来源、所属用户、宿主编辑器、PID 及证据。插件升级保持资产 ID 稳定，同一插件位于不同编辑器或用户下是不同资产。Copilot CLI 和 IDE 插件共享产品身份，但资产类型和安装位置分开。

当前的进程名、包记录、manifest 和 Bundle ID 都不是密码学身份认证。`confidence` 是证据强度分类，不是实测准确率；不能据此声称抵御任意二进制伪装。

## 授权策略

默认允许 OpenCode、OpenClaw、Claude Code，其他已知产品为 `unsanctioned`，延续旧版默认规则。使用 `--policy` 后以文件为准，空对象 `{}` 表示没有授权判断依据，结果为 `unknown`。

```json
{
  "approved": ["opencode", "claude-code"],
  "forbidden": ["openclaw"],
  "rules": [
    {
      "action": "allow",
      "product_id": "github-copilot",
      "asset_type": "ide_extension",
      "extension_id": "github.copilot",
      "host_editor": "vscode",
      "versions": ["1.300.0"],
      "owners": ["alice"]
    }
  ]
}
```

`forbidden` 和匹配的 deny 规则优先于所有 allow 规则。版本数组表示精确版本，不解析范围表达式。有版本限定的禁止规则而资产版本未知时，授权保持未知。策略加载时验证结构，错误配置直接报错。规则在进程启动时读取，修改后重启检测器。

安装资产的授权结果优先用于按版本/用户/编辑器管理；旧运行事件按产品聚合，可能缺少细粒度判定所需字段，不能替代 schema 2 资产结果。

## 自定义目录与多用户

```sh
# 以当前权限读取指定用户；不会提权，也不会自动声称覆盖其他用户
shadow-agent-detector --once --inventory --home /home/alice --home /home/bob

# 用户目录、可移植安装或版本管理器的自定义目录
shadow-agent-detector --once --inventory --no-system \
  --home /home/alice \
  --extension-root vscode=/data/alice/extensions \
  --npm-root /data/alice/node_modules \
  --python-root /data/alice/venv/lib/python3.12/site-packages \
  --bin-root /data/alice/bin
```

`--extension-root`、`--npm-root`、`--python-root`、`--bin-root` 替换对应的默认用户目录列表，均可重复指定；`--app-root` 指定 macOS 应用包/Linux desktop 目录。与 `--home` 组合时，这些显式目录应属于该用户，建议每次仅配一个用户。

默认读取当前扫描账户的用户目录以及系统采集源。多用户通过 `--home` 显式指定；Windows 的 HKCU/AppX 仍属于扫描账户，不会因指定其他 home 就自动遍历其注册表。`--no-system` 跳过系统注册表、系统目录和扫描账户 PATH，只读指定/当前用户目录。

## API 与事件兼容

```sh
export SHADOW_AGENT_API_URL="https://backend.example/v1/agent-detections"
export SHADOW_AGENT_API_TOKEN="your-token"
shadow-agent-detector --inventory --interval 2 --inventory-interval 300
```

原有事件及 `agent` 字段保留：`agent_snapshot`、`agent_started`、`agent_updated`、`agent_stopped`。

启用 `--inventory` 后增加：

| 事件 | 内容 |
| --- | --- |
| `inventory_snapshot` | `schema_version: 2` 和 `inventory`：资产、coverage、待审队列、安装扫描耗时 |
| `asset_discovered` | `schema_version: 2` 和 `asset`：首次发现资产 |
| `asset_changed` | 版本、授权、证据、关联运行状态或采集可信状态发生变化 |
| `asset_removed` | 对应安装采集源成功扫描后不再发现该安装资产 |
| `runtime_observation_ended` | 仅运行观察的记录消失；不能据此推断卸载 |

后端可按 `event_type` 和 `schema_version` 分流。一次性扫描始终输出 `agents`，开启安装盘点后增加 `inventory`。开启网络观察后增加 `network`，并向已配置的后端发送 schema 2 的 `network_snapshot`。持续模式下网络证据通过独立的 `network_snapshot` 上报，资产事件反映安装、配置和进程关联的变化。终端默认显示中文事件摘要，`--format json` 每行输出一个 JSON 记录。

持续模式中安装扫描和 HTTP 投递分别在后台执行，不阻塞进程检测循环。HTTP 事件先追加到 `~/.shadow-agent-detector/events.jsonl`，投递成功后确认删除；失败保留供重试，每批首次失败即暂停，避免积压事件逐个超时。为至少一次投递，接收端应按 `event_id` 去重。

队列按单个检测器实例设计，同一状态目录不能由多个实例同时写入；可用 `SHADOW_AGENT_STATE_DIR` 为不同实例指定目录。后台线程异常会保留队列并输出错误类别。一次性模式保持同步上报行为。

本地联调接收器：`python -m shadow_agent_detector.demo_server`，浏览器打开 `http://127.0.0.1:8787`。该接收器仅用于调试。

## 覆盖情况与资源限制

每个采集源分别报告 `ok` 或 `partial`，以及不可读、损坏、截断或预算耗尽原因。源不完整时保留上一轮资产并标记 `stale`，不报告虚假卸载。启动时首次安装扫描完成前，覆盖状态为 `scan_pending`。

安装采集默认限制为 50,000 个目录条目、30 秒协作式时间预算；普通清单读取上限 1 MiB，dpkg 状态上限 16 MiB，系统查询超时 5 秒。慢速/失联文件系统的单次 OS 调用不能由该协作式预算强制取消，因此这不是硬实时保证。

`complete` 仅表示已配置采集源是否完整读取，不表示所有可能位置、未知 AI 产品或所有员工账户均已覆盖。

## Agent 配置与状态

```sh
uv run shadow-agent-detector --once --agent-config --details
uv run shadow-agent-detector --once --agent-config --json
```

`--agent-config` 同时开启安装盘点。它补充四类 Agent 的配置证据，原有指纹目录和其他采集入口继续可用。采集范围是当前用户或 `--home` 指定用户的固定路径。

- 检查已知状态目录，识别到唯一匹配资产时补充证据，孤立目录保留为待审。macOS 上可记录 Kiro Crew 的 `~/.kiro/crew`，仅检查目录存在。
- 读取 Codex、Claude Code、Claude Desktop、Cursor、Windsurf、OpenCode、Cline 和 VS Code 用户配置中的 MCP 声明。VS Code 的通用声明保留在宿主层待审。
- 读取 Codex 和 OpenCode 模型提供商的地址、Claude Code 用户设置中已知的基础地址变量，并报告允许名单内密钥变量的声明或引用。地址仅输出协议、主机、端口，密钥只输出变量名。固定入口和支持的字段见采集器。

配置声明与实际生效、连接、进程环境和授权是各自独立的证据。扫描不启动或连接 MCP 服务，不输出配置全文、命令参数、HTTP 请求头和密钥值。已下载模型盘点未包含在这项功能中。

## 网络观察

```sh
shadow-agent-detector --once --inventory --network
shadow-agent-detector --once --network --resolve-providers --json
shadow-agent-detector --inventory --network --network-interval 5 --stdout
```

`--network` 读取宿主机 TCP 快照，默认关闭。它记录常见模型监听端口（`1234`、`5000`、`7860`、`8000`、`8080`、`11434`），也记录已匹配 Ollama、LM Studio（macOS 应用包路径）或 llama.cpp 进程的监听。客户端连接到本机模型服务时，结果包含客户端和服务端 PID。常见端口上的未知服务、尚未识别的客户端会标为待审。已识别 Agent 的网络证据按 PID 关联，VS Code 共享扩展宿主的连接无法据此归给具体插件。

`--resolve-providers` 可单独使用，也可与 `--network` 一起使用。它通过系统 DNS 解析 Anthropic、OpenAI、Mistral AI、Groq、Together AI、xAI 和 OpenRouter 的指定 API 主机，并与已建立公网 HTTPS 连接的 IP 比对。代理、共享 IP 和扫描间隙会影响结果。默认不做主动 DNS 查询。IP 匹配是服务访问线索，无法证明发出了模型请求，也不会改变 Agent 身份或授权结果。

单次扫描的 JSON 输出在 `network` 中提供覆盖状态和观察列表。持续模式默认每 10 秒在后台采样，结果变化时生成 `network_snapshot` 事件，有配置 API 时随其他事件上报。网络观察只采集进程与 TCP 地址、端口等元数据。权限不足或无法取得连接 PID 时会标记覆盖不完整。当前采集范围为宿主机，短连接可能发生在两轮扫描之间。

## 当前边界

- 不含阻断、远程策略分发、防卸载、数字签名校验、账号身份识别或 AI 请求内容审计。
- 独立 MCP 服务、Skill 和本地模型运行时安装盘点尚未接入。已知 Agent 的 MCP 声明可通过 `--agent-config` 查看。
- 不采集聊天历史、Prompt、API Key 值或员工文件正文；读取的是上述安装元数据及进程身份路径。上报仍含本地路径、账户名等资产信息。
- 插件启用状态和真实 AI 调用需要后续独立证据；安装 metadata 不可替代签名验证。
- 无包记录、无可验证布局的裸 CLI 二进制可能只能进入待审队列；项目内任意 venv、未知自定义目录、便携客户端需配置目录或后续专用规则。
- linked 扩展/package 目录暂不跟随，coverage 明确标记；普通 CLI launcher 软链接会解析后验证包记录。
- 快照可能遗漏扫描间隙的短时进程；WSL 仅保留原有尽力运行采集，不包含 WSL 安装盘点。
- Windows/Linux 采集代码有 fixture 测试；发布前仍需三平台真实软件安装、版本、权限及性能矩阵验证。

## 开发验证

自动化测试覆盖产品标识、证据信息、平台限制、路径边界、浏览器 Profile 隔离、Windows 标识冲突和客户端内嵌 CLI。macOS 已做本机安装及运行扫描；Windows/Linux 原生环境的真实软件验证尚未完成。

```sh
python -m pip install -e . pytest ruff
python -m pytest -q
ruff check src tests tools --select E9,F
```

模块：`collectors/` 安装采集，`catalog.py` 指纹校验，`models.py` 资产结构，`inventory.py` 归并/运行关联/状态，`policy.py` 授权，`scanner.py` 进程识别，`main.py` 调度，`reporter.py` 队列与上报。

指纹维护以 `src/shadow_agent_detector/fingerprints.json` 为准。更新时核对产品身份、平台限制与安装渠道，检查重复或冲突标识，并重新验证受影响的采集及运行关联规则。
