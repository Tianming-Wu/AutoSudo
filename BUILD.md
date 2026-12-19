# Windows 构建与部署

以下命令在 AutoSudo 源码目录执行，使用 x64 PowerShell 7.4 或更高版本、VS 2022 Build Tools（C++ 桌面开发）、Windows SDK 和 CMake。先将包含 windigisign 的 SharedCppLib2 和包含 scf_toast.hpp 的 SCF 安装至 CMake 可搜索的前缀。若分开安装，用分号分隔 CMAKE_PREFIX_PATH 中的路径。不要把私钥、PFX 或密码放入源码、构建目录或版本库。

## 先选一种构建方式

组件验签默认开启。配置时必须提供公钥摘要，或者明确关闭。此选项只影响安装和服务启动时的组件检查。规则的发布者校验、正式版目录权限、密钥保护和管理员检查始终有效。

### 个人无签名构建

~~~powershell
cmake -S . -B build/local -G "Visual Studio 17 2022" -A x64 -DAUTOSUDO_VERIFY_COMPONENT_SIGNATURES=OFF -DAUTOSUDO_BUILD_TESTS=ON
cmake --build build/local --config Release
ctest --test-dir build/local -C Release --output-on-failure
~~~

开发时可在同一构建目录编译 Debug 并运行 AutoSudoSvc.exe --debug。该模式使用独立管道、程序旁的 debug-data 目录和当前用户的 DPAPI。仅在隔离开发环境使用。Debug 不允许注册服务，正式版不允许以 --debug 运行。

### 使用专用代码签名证书

请为 AutoSudo 使用独立密钥。证书需有 Code Signing 用途。可使用个人证书，也可在自己的开发机上生成自签名证书。以下示例在用户证书库生成密钥，将文件导出到事先创建且只有本人可访问的目录。导出后用户证书库仍保留私钥，请按需使用受保护的签名环境。

~~~powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=My AutoSudo Local Build' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy Exportable -CertStoreLocation Cert:\CurrentUser\My
Export-Certificate -Cert $cert -FilePath "$HOME\Private\AutoSudo.cer"
Export-PfxCertificate -Cert $cert -FilePath "$HOME\Private\AutoSudo.pfx" -Password (Read-Host 'PFX password' -AsSecureString)
~~~

自签名证书需要管理员在目标计算机建立信任。仅在独立核验来源和指纹后，将自己控制的代码签名公钥证书加入本地计算机受信任根。该操作会改变整台机器的信任策略。不要直接信任下载包附带的证书。安装脚本不会导入证书。签名机也需要能验证证书链。

~~~powershell
$pin = ./tools/Publisher.ps1 -Certificate "$HOME\Private\AutoSudo.cer"
cmake -S . -B build/signed -G "Visual Studio 17 2022" -A x64 -DAUTOSUDO_VERIFY_COMPONENT_SIGNATURES=ON "-DAUTOSUDO_PUBLISHER_SPKI_SHA256=$pin"
cmake --build build/signed --config Release
./tools/Publisher.ps1 -Build build/signed -Pfx "$HOME\Private\AutoSudo.pfx"
~~~

脚本交互读取一次密码并签署六个 Release 文件。可用 -TimestampServer 指定签名时间戳服务。重新链接后须重新签名。其他配置如 MinSizeRel 也受正式策略约束，需另行签名。服务只接受 Windows 信任且主签名者公钥与配置相符的组件。当前未额外强制联网吊销检查。代码签名不证明源码和二进制之间的对应关系，也不防止整套回退至相同密钥签署的旧版本。

## 授权窗口与预览

AuthUI 使用 Micula 绘制确认窗口，SCF 负责系统通知。默认使用同级目录 ../micula，也可通过 -DMICULA_SOURCE_DIR 指向本地源码或使用已安装的 micula CMake 包。需要支持 Window::SetCaptionButtons 和 Window::OnRenderFailure 的版本。

以下命令只打开 Debug 的模拟窗口，使用固定样例，不连接服务。即使选择允许，预览进程也返回拒绝码 1。Release 不包含模拟入口。

~~~powershell
./build/local/Debug/AuthUI.exe --preview normal
./build/local/Debug/AuthUI.exe --preview hash-mismatch
./build/local/Debug/AuthUI.exe --preview system
./build/local/Debug/AuthUI.exe --preview insufficient-level
./build/local/Debug/AuthUI.exe --preview hash-mismatch --dark
~~~

预览默认跟随系统主题。追加 `--dark` 或 `--light` 可单独指定预览窗口的主题，不改变 Windows 设置。

在交互桌面构建两个配置后，可以通过 Windows PowerShell 运行 `powershell.exe -NoProfile -File tests/auth_preview.ps1 -BuildDirectory build/local` 检查预览、默认焦点、详情展开和退出结果。测试期间请勿切换焦点。

审批必须由服务在目标会话中启动，AuthUI 会验证管理员令牌。服务从发起审批时开始计时，10 秒内未收到明确批准即拒绝。窗口按同一截止时间显示剩余秒数，启动耗时计入期限。关闭、取消、超时、渲染失败和普通的零退出码都不会授权。更新时须同时替换 AutoSudoSvc.exe 和 AuthUI.exe，不要混用不同版本。为展示启动详情，工作目录和参数会传给 AuthUI。不要把密码或令牌放在命令行中。

## 管理员安装

请先检查构建产物和安装脚本的来源。使用提升权限的 x64 PowerShell，在以下两条中选择与构建方式相符的一条。签名安装的 $pin 要从独立可信来源确认。

~~~powershell
./tools/Install.ps1 -Source build/signed/Release -Publisher $pin
# 或者，仅用于本人从可信源码构建的无签名版本
./tools/Install.ps1 -Source build/local/Release -UnsignedLocalBuild
~~~

脚本在 Program Files 下新建受保护的 AutoSudo 目录并注册服务，不覆盖已有目录，不修改 PATH。六个组件为 AutoSudo、AutoSudoW、AutoSudoSvc、AutoSudoBroker、AuthUI、AutoSudoRuleCli。安装后执行以下命令。

~~~powershell
Start-Service AutoSudoService
Get-Service AutoSudoService
~~~

GUI 单独发布。构建 GUI 需要 Qt 6 和 SDK 3.x。用 cmake --install build/local --config Release --prefix D:/AutoSudoStage 将 SDK 放入独立前缀，签名构建则将 build/local 换成 build/signed。将这个前缀加入 GUI 的 CMAKE_PREFIX_PATH。如需暂存运行文件，单独在同一安装命令中加 --component Runtime，文件将位于 bin 子目录。不要直接把整个 SDK 前缀部署到 Program Files 的服务目录。

## 首次迁移和后续升级

1. 仍在使用旧版时，用旧版 GUI 导出规则到受保护的位置，保留旧服务目录中的 rules.db 和 rules.key 作为恢复副本。旧版库、备份及 .asrules 导出可能泄露路径和授权条件。Base64 不提供保密性。
2. 停止旧服务，用旧版客户端执行 --uninstall。关闭相关程序，将旧安装目录另行保管。按上面的步骤安装新版本。新服务不会自动信任旧安装目录中的数据库或密钥。
3. 用 SDK 3 的 GUI 导入原来的 .asrules 文件。导入会替换整个规则集，版本 1 中旧的数字签名规则（类型 18）会丢弃。旧格式 1 和 2 中可识别的规则导入为顶层条目。旧版反向比较转换为节点取反，Bypass 转为停用。投票、脚本和无法解析的条件需要先在旧版中移除或重建。检查路径规则、拒绝规则和顺序，必要时重新创建发布者规则。没有有效规则时需要交互确认。确认新版本正常后再处理旧副本。
4. 在新版之间升级时保留 ProgramData 下的 AutoSudo 目录和 64 位 HKLM\SOFTWARE\AutoSudo 项，按上述停服、注销和重新安装步骤替换程序即可。升级不需要旧 EXE 或重新加密。卸载也保留这些数据。

活动库使用 XKeyDB 的 AES-256-CBC 和 HMAC-SHA256，随机密钥由 LocalSystem 用户范围的 DPAPI 保护，存为 DatabaseKey 二进制值。服务只接受能解密并通过完整性校验的规则数据。请保留原文件并检查受保护目录中的 autosudo_service.log。跨机器迁移使用受保护的规则导出，单独复制注册表值无法迁移 DPAPI 身份。

## 规则库恢复

服务把规则集序列化到 rules.db 的 engine 键中。XKeyDB 校验整个文件，损坏后无法独立验证单个键。服务在正常加载和保存后尝试更新同一受保护目录中的 rules.recovery.db。更新时先复制到临时文件，重新验证内容后再替换。副本写入失败会记录日志，副本可能落后于主库。

1. 主库丢失或加载失败时，服务优先使用能通过完整校验的副本进入只读恢复模式。AuthUI 在此次启动时尝试通知一次。所有请求均需手动确认。
2. 没有可用副本时，只有主库通过完整性校验、版本及记录边界可识别、节点归属可判定，才能尝试按顶层规则恢复。任一条件无效会排除整棵树。孤立节点不提升为顶层规则。所有保留的自动批准规则均停用，避免遗漏拒绝条件后扩大权限。
3. 管理员在 GUI 中检查规则、顺序及权限上限，必要时先导出。确认“恢复此副本”后规则立即生效。服务会在覆盖前将已有主库另存为 rules.damaged-时间戳.db。部分恢复后应先补全拒绝规则，再逐条启用需要的批准规则。
4. 无法验证任何可用数据时，服务保留原文件并停止启动。请保留目录和密钥，检查服务日志。两个数据库都不存在时按首次安装初始化空规则集。

同目录副本与主库共用密钥，不能应对磁盘损坏、整个目录丢失或密钥丢失。另行保管受保护的 .asrules 导出用于跨机迁移和灾难恢复。拒绝无效的编辑或导入不会更改活动规则，也不会触发启动恢复流程。

## 发布者规则

SDK 3.0 配合协议 6，活动库格式 4，导出格式 3。类型 19 仅接受 Equal 和 32 字节的 SPKI SHA-256。GUI 和 SDK 专用接口接受 64 个十六进制字符。用以下命令读取受信任的内嵌签名。

~~~powershell
./tools/Publisher.ps1 -Certificate 'C:\Path\To\SignedProgram.exe'
~~~

该规则覆盖同一密钥签署的所有匹配程序。需要同时匹配路径与发布者时，把发布者条件放在路径规则下。两个相邻的顶层规则会分别决策。不要将通用解释器、允许任意命令的工具或普通用户可修改的安装路径设为自动批准。签名校验与启动不是原子操作。
