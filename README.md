# AutoSudo - Windows 权限提升工具

一个类似 Linux `sudo` 的 Windows 权限提升工具，允许在用户会话中以不同权限级别运行应用程序。

此项目刚经过一次主要的技术架构更新，在确认稳定之前不会发布正式版本。你可以尝试使用测试版，它们不能跟稳定版本共存，也不与之前的配置文件兼容（但是保留的话不会发生冲突，因为使用不同的配置文件存储方式）。

## 功能特性

- 🚀 **多权限级别支持**：用户权限、管理员权限、SYSTEM 权限
- 🔐 **灵活的规则引擎**：支持路径、文件名、哈希、数字签名等多种规则模式
- 💬 **交互式确认**：可配置的情况下请求用户确认
- 🛡️ **会话隔离**：在用户桌面会话中正确显示 GUI 应用程序
- 📝 **完整日志**：详细的运行日志和审计跟踪
- 🎨 **GUI 管理界面**：通过 [AutoSudoGUI](https://github.com/Tianming-Wu/AutoSudoGUI) 项目管理规则

## 权限级别

| 级别 | 描述 | 使用示例 |
|------|------|----------|
| `--user` | 当前用户权限 | `autosudo --user notepad` |
| `--admin` | 管理员权限（默认） | `autosudo --admin cmd` |
| `--system` | SYSTEM 权限 | `autosudo --system powershell` |

## 规则引擎

AutoSudo 2.0 (Gen 4) 使用强大的规则引擎替代了旧的允许列表机制。规则引擎支持多种匹配条件：

### 支持的规则类型

- **路径匹配**：目录、完整路径、文件名、启动目录
- **文件验证**：SHA256 哈希、数字签名、文件修改时间
- **用户验证**：会话 ID、用户 SID
- **时间控制**：按日期、时间、日期时间限制
- **请求上下文**：调用程序路径及发布者、请求权限、参数内容与数量
- **组合条件**：父子条件同时成立，兄弟条件任选其一，可单独对节点取反

### 评估类型

每个规则可配置以下评估方式：

- **字符串**：等于、包含、以…开始/结尾、正则表达式
- **数值**：大于、小于、等于等比较
- **多项匹配**：全部匹配、任意匹配、无匹配

### 规则操作

- **Approve**：直接批准请求
- **Deny**：拒绝请求
- **RequestConfirmation**：请求用户确认

### GUI 管理工具

使用 [AutoSudoGUI](https://github.com/Tianming-Wu/AutoSudoGUI) 项目提供的图形界面轻松管理和编辑规则：

```
https://github.com/Tianming-Wu/AutoSudoGUI
```

## 安装和使用

### 安装服务
先阅读[构建、签名与升级指南](BUILD.md)。正式版固定安装在 Windows 的 Program Files 下。升级旧版前请用旧版 GUI 导出规则。个人构建需要设置发布者公钥摘要或明确关闭组件验签。

### 执行命令
```bash
# 默认管理员权限
AutoSudo notepad.exe
AutoSudo "C:\Program Files\MyApp\app.exe"

# 指定权限级别
AutoSudo --user notepad.exe
AutoSudo --admin cmd.exe
AutoSudo --system powershell.exe
```

也支持在非命令行环境启用，使用 AutoSudoW:
```bash
AutoSudoW --system notepad.exe
```

### 规则管理

通过 SDK 或 GUI 工具（[AutoSudoGUI](https://github.com/Tianming-Wu/AutoSudoGUI)）管理规则：

```bash
# 通过 GUI 管理界面
AutoSudoGUI.exe
```

### 服务管理
注：这些功能需要管理员权限执行
```bash
AutoSudo --start      # 启动服务
AutoSudo --stop       # 停止服务  
AutoSudo --status     # 检查状态（暂未支持）
AutoSudo --install    # 只在受保护的正式安装目录注册服务
AutoSudo --uninstall  # 卸载服务
```

## 工作原理

### 核心流程

1. **客户端**解析命令行参数并构建进程上下文
2. 通过**命名管道**将请求发送到服务端
3. **服务端**使用规则引擎评估请求
4. 根据规则结果：
   - 自动批准：直接创建进程
   - 自动拒绝：返回错误
   - 请求确认：显示**用户确认对话框**
5. 使用相应权限令牌**创建目标进程**

### 规则评估流程

服务按顺序检查顶层规则，第一条匹配的规则决定结果。只有顶层条目的操作和权限上限生效。批准规则的权限上限不足时转为手动确认，不再尝试后续规则。空规则集或无匹配时也要手动确认。

例如，仅允许指定路径的程序在签名可信且不带参数时自动获得管理员权限，可以建立以下规则树。

~~~
完整路径等于 C:\Program Files\Example\Tool.exe  → 批准，最高管理员
└─ 目标发布者公钥等于指定的 SPKI SHA-256
   └─ 参数数量等于 0
~~~

若允许两把签名公钥，可把参数数量放在路径下，再将两个发布者条件并列放在参数数量下。同一个父节点下的条件只需满足一支。取反只作用于当前节点的判断。停用节点会跳过整个分支，子节点全部停用时父节点不匹配。删除最后一个子条件会解除这层限制。链深最多 32 层。

无法读取文件、无法确认签名可信等求值错误会终止判断并拒绝请求。取反不会把错误变为通过。参数匹配逐项进行，不能限定参数的位置。全部匹配要求至少有一个参数。

管理员可以用 `AutoSudoRuleCli --eval --admin "C:\Program Files\Example\Tool.exe"` 预览判断过程。`--eval` 必须放在首位。请指定可执行文件路径。正式版 RuleCli 仅提供预览，JSON 编辑命令只在 Debug 构建中连接调试服务。预览使用实际连接的调用者身份，不启动程序，也不模拟其他用户。

规则库异常时，服务优先读取加密恢复副本。恢复模式下所有请求均需手动确认。管理员可在 GUI 中查看、导出和恢复规则。详见[恢复说明](BUILD.md#规则库恢复)。

### 校验关联文件

在 GUI 中选择“文件哈希”或“关联文件 SHA-256”，点击“打开…”即可从文件计算摘要。选择关联文件时还会填入完整路径，保存前请先核实文件来源。计算新值不会自动修改已保存的规则。

关联文件条件必须位于未取反的完整路径等值条件下。若目标程序和两个关联文件都要校验，按以下方式逐层添加。

~~~
目标完整路径等于 C:\Program Files\Example\Tool.exe
└─ 目标程序 SHA-256
   └─ 关联文件 SHA-256（配置文件）
      └─ 关联文件 SHA-256（脚本）
~~~

同级条件表示任选其一。关联文件使用固定的本地绝对路径，不展开环境变量、PowerShell 变量或命令行参数。文件缺失、读取失败或检测到重解析点时拒绝此次请求。已匹配路径或文件名的批准分支遇到摘要不一致时，若最终需要人工确认，AuthUI 会显示警告并默认选择“否”。此提示不会修改规则或强制覆盖其他规则的决定。

校验仅反映读取时的文件内容。程序启动后仍可能读取其他配置、模块或脚本，用户可写文件也可能在校验后被替换。PowerShell 的 `$PROFILE` 仅代表当前用户和当前宿主的配置文件。即使该文件符合预期，也不应自动批准可执行任意命令的解释器。参阅 [PowerShell 配置文件](https://learn.microsoft.com/zh-cn/powershell/module/microsoft.powershell.core/about/about_profiles)。

### 通信方式

通过命名管道实现本地进程通信：

- 执行请求使用 `\\.\pipe\AutoSudoPipe`，规则管理使用 `\\.\pipe\AutoSudoPipeCtl`。正式版仅允许管理员和 SYSTEM 管理规则。
- **协议**：二进制 bytearray 格式（支持规则管理、进程执行等）
- **ConPTY 支持**：通过 Broker 进程转发标准输入/输出

### Broker 进程（ConPTY 支持）

命令行模式下，AutoSudo 使用 Broker 进程（AutoSudoBroker.exe）来处理 Windows 伪控制台 (ConPTY) 的转发：

1. 服务端启动 Broker，服务端分配一个唯一的管道名称
2. 客户端连接到该管道，进行双向通信
3. 进程输出通过该管道传回客户端

## 构建要求

- CMake 3.10+ （推荐 3.18+）
- C++23 兼容编译器（推荐使用 MSVC 2022 版本，因为这个项目是在这个版本上开发的）
- Windows SDK （10.0.19041.0 或更高版本）
- [SharedCppLib2 库](https://github.com/Tianming-Wu/SharedCppLib2) （需包含 windigisign 和 XKeyDB）
- SCF（含 Windows 通知支持）
- Micula（授权窗口，支持 OnRenderFailure，默认使用同级 micula 源码目录）

## 项目结构

### 核心组件

- **AutoSudoSvc**：Windows 服务程序，运行规则引擎和进程管理
- **AutoSudo**：命令行客户端工具
- **AutoSudoW**：GUI 客户端（隐藏控制台窗口）
- **AutoSudoBroker**：ConPTY 管道转发进程
- **AutoSudoSdk**：库文件，供第三方（如 GUI 管理工具）使用
- **AuthUI**：用户确认对话框程序

### 关键模块

| 模块 | 位置 | 说明 |
|------|------|------|
| 协议定义 | `src/protocol.hpp/cpp` | 请求/响应序列化（二进制格式） |
| 规则引擎 | `src/approval.hpp/cpp` | 核心规则评估和管理逻辑 |
| SDK | `src/sdk.hpp/cpp` | 供 GUI 和第三方使用的接口 |
| 规则客户端 | `src/rule_client.hpp/cpp` | 规则 CRUD 操作的客户端 |
| Token 管理 | `src/wintoken.hpp/cpp` | Windows 令牌获取和管理 |
| 身份验证库 | `src/authlib.hpp/cpp` | 数字签名验证等 |

```bash
mkdir build && cd build
cmake ..
cmake --build . --config Release
```

## 安全机制

- SHA256 文件完整性验证
- 正式规则库使用 AES-256-CBC 和 HMAC-SHA256，密钥由 LocalSystem 的 DPAPI 保护。
- 数字签名规则匹配可信签名者的 SPKI SHA-256。此规则对同一密钥签署的多个程序生效。
- 基于令牌的权限控制
- 用户交互确认

> [!WARNING]
> **安全警告**
> 
> 此项目的安全措施目前还不完备，**仅作为实验和教育用途**，不应在生产环境中使用。
> 
> **已知安全问题**：
> - 管道通信缺乏加密
> - 导出的 .asrules 文件未加密，旧版规则库和备份也可能含明文路径。
> - 没有防止重放攻击的机制
> - 仅匹配路径或哈希时，命令行参数不受限制。
> - 用户确认对话框可能被钓鱼利用
> 
> **安全最佳实践**：
> - 仅在受信任的机器上使用
> - 定期审计规则配置
> - 限制规则管理权限
> - 监控 rules.db 文件的变化
>
> 使用前请评估安全风险，并自行承担遭受攻击的风险。

## 已知问题

- 规则引擎中的正则表达式规则虽然强大，但是不恰当的正则表达式可能导致性能问题（都知道Cloudflare的那次事故罢）。
- AutoSudoGUI 还在开发中，目前仅有基础功能，并未支持所有特性。
- 路径匹配规则目前只能大小写敏感。目前的引擎架构并不支持额外添加大小写不敏感的选项，建议养成使用保持一致大小写的好习惯。如果目前急需，可以考虑使用更简单的匹配规则，或者使用正则表达式临时替代。

## 开发状态

🚧 **规则引擎实现阶段** - 核心规则引擎完成，正在完善 GUI 管理工具和高级特性。

目前，AutoSudo 已经可以用于日常使用场景。

## 开发计划

### 已完成

- [x] 基本功能实现
- [x] 多权限级别支持
- [x] **规则引擎系统** - 替代旧的允许列表
- [x] 用户交互确认
- [x] **AutoSudoSdk 库** - 供外部 API 级别调用
- [x] 规则 CRUD 操作
- [x] 规则排序和管理
- [x] 多种规则类型（路径、哈希、签名等）
- [x] 自动审计规则
- [x] 支持对信任的数字签名可执行文件自动审计

### 进行中

- [ ] GUI 管理工具（[AutoSudoGUI](https://github.com/Tianming-Wu/AutoSudoGUI) 项目）
- [x] 条件树与规则预览

### 计划中

- [ ] 加密管道通信（等待上游 SharedCppLib2 完成加密接口）
- [x] 参数内容和数量匹配
- [x] 加密规则库并校验完整性
- [ ] 加密凭据使用系统密钥存储（注：最严重的后果只是丢失允许列表）
- [ ] 完善日志和审计功能（这估计永远不可能完全做完，总是有新东西要改）
- [ ] 允许自定义 session ID（支持在其他激活用户会话中运行）
- [ ] 防止重放攻击
- [ ] Lua 脚本规则（暂时无法引入 lua 引擎，可能作为一个插件加载）
- [ ] REST API 接口

## 相关项目

- **[AutoSudoGUI](https://github.com/Tianming-Wu/AutoSudoGUI)** - AutoSudo 的 GUI 管理工具，用于创建和编辑规则
- **[SharedCppLib2](https://github.com/Tianming-Wu/SharedCppLib2)** - 项目依赖的 C++ 跨平台工具库，包含各种强大的实用功能，是个人开发投入精力最多的主力库。

## 发行标识

官方项目地址为 [Tianming-Wu/AutoSudo](https://github.com/Tianming-Wu/AutoSudo)。请从独立可信渠道核对发布者公钥。自签名仅能标识对应密钥的持有人。

第三方分发修改版、自行编译或重新签名的版本时，须在下载页和软件说明中显著标注“非官方版本”、实际发布者和原项目链接。修改版须使用可区分的名称或版本标识。不得通过网站、图标、名称、证书显示名或搜索结果描述冒充原作者或暗示官方认可。仅供个人使用且未分发的构建无需更名。原许可证中的署名、源码和分发要求仍然适用。

Third-party distributors of modified, independently built or re-signed releases must clearly identify them as unofficial, name the distributor and link to the original project on the download page and in the documentation. Modified releases must use a distinct name or version identifier. Do not impersonate the project or imply official endorsement through websites, icons, names, certificate labels or search listings. Private builds that are never distributed need no rebranding. The attribution, source and distribution requirements below continue to apply.

## 许可证

```
Tianming Wu <https://github.com/Tianming-Wu> 2023-2026

此软件是自由软件，但作者没有义务保证其适用性或安全性。
你可以自由地修改，复制，分发此软件的源代码或二进制文件，但必须随附作者信息和项目源地址。
你可以将此软件或修改后的此软件用于商业用途，无需授权。
你可以附加自己的作者信息，但不得删除原有的作者信息。
你可以在自己的项目中参考此软件的部分源代码，此种情况下不需要附带作者信息和项目源地址，但不得声称此部分代码是你原创的。
你不可以将此软件用于恶意用途，包括但不限于攻击他人计算机系统，散布恶意软件等。
你不可以发布修改后的此软件作为闭源软件。
你可以自行附加条款，但是不得与上述条款冲突。

This is free software, but the author has no obligation to guarantee its suitability or security.
You are free to modify, copy, and distribute the source code or binary files of this software, but you must include the author's information and the project source address.
You can use this software or modified versions of it for commercial purposes without authorization.
You can add your own author information, but you must not remove the original author's information.
You can reference parts of the source code of this software in your own projects, in which case you do not need to include the author's information and project source address, but you must not claim that this part of the code is your original work.
You may not use this software for malicious purposes, including but not limited to attacking other computer systems, spreading malware, etc.
You may not release modified versions of this software as closed source software.
You can add your own terms, but they must not conflict with the above terms.

```

## 贡献

欢迎提交 Issue 和 Pull Request 来帮助改进这个项目。但进行较大范围改动或主要功能开发前务必通知原作者，以免与现有的未完成开发路径冲突导致无法合并。