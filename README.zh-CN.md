# 网络代理 (Network Proxy)

Cindy 的网络代理管理插件，支持 **Windows / macOS / Linux**。免 TUN（不使用虚拟网卡），通过用户环境变量与启动参数让 Cindy 和终端走 HTTP / HTTPS / SOCKS 代理。

## 功能特性

- **自动检测代理**：扫描系统代理、环境变量与本地常见代理端口，一键填入
- **多协议支持**：`http`、`https`、`socks`、`socks4a`、`socks5`、`socks5h`
- **端口可达性检查**：应用前先探测代理端口，不可达时提醒，可再次点击强制应用
- **连通性测试**：TCP 握手 + HTTP CONNECT / SOCKS5 隧道 + TLS 探测，显示延迟与 HTTP 状态码
- **代理绕过规则（NO_PROXY）**：支持逗号、分号或换行分隔，自动规范化，并始终保留 `localhost`、`127.0.0.1`、`::1`
- **自动开启**：打开开关后每次启动 Cindy 自动应用代理，并弹出应用内通知；插件被拉起时还会核对环境变量，被意外清除会自动补上
- **强制 HTTP/1.1**：生成 `--disable-http2` 启动参数，缓解部分代理网关下停顿后的断连
- **启动参数与快捷方式**：实时生成 `--proxy-server` / `--proxy-bypass-list` 参数，可创建或删除带代理参数启动 Cindy 的桌面快捷方式
- **代理认证**：用户名与密码分开填写，密码存进系统安全存储，只绑定到保存时选定的协议、主机和端口；HTTP/SOCKS 的明文认证在发送前会先显示代理地址和风险，由你单独确认；认证信息不会写进环境变量、环境文件或启动器
- **双入口界面**：插件设置面板与侧栏页面，支持中文 / English

## 面向 Agent 的工具

`get_proxy_status` · `save_proxy_config` · `apply_proxy_env` · `test_proxy_connection` · `create_proxy_shortcut` · `set_proxy_auto_enable`

## 各平台生效方式

| 平台 | 环境变量写入位置 | 补充机制 |
|---|---|---|
| Windows | `HKCU\Environment` 注册表 | 广播 `WM_SETTINGCHANGE`，新终端即刻继承 |
| macOS | `~/.config/cindy/network-proxy.env` + shell rc 引用行 | `launchctl setenv` 让新启动的 GUI 应用读到 |
| Linux | 同上 + `~/.config/environment.d/90-cindy-network-proxy.conf` | environment.d 由 systemd 用户会话在下次登录时加载 |

- **新打开的终端、脚本、CLI 工具**立即继承；**Cindy 主程序需重启**后重新读取
- Electron / Chromium 网络层不读取环境变量；如需 Cindy 窗口本体走代理，请使用带 `--proxy-server` 参数的快捷方式启动 Cindy
- 系统代理检测：Windows 读注册表，macOS 用 `scutil --proxy`，Linux 用 `gsettings`（GNOME）
- 桌面快捷方式：Windows 为 `.lnk`，macOS 为 `.command`（`open -a Cindy --args …`），Linux 为 `.desktop`

## 环境要求

- Cindy ≥ 0.1.166
- Windows 10 / 11、macOS 或 Linux

## 安装

在 Cindy 插件市场安装，或通过 Forge 安装本地开发版本。

## 变更记录

- **2.0.6**：按复核意见补齐：`save_proxy_config` 返回值与广播改为字段白名单（不再回传完整配置、原始镜像或目标 URL）；引入 pending 授权，密码写入并提交后才生效，未提交的绑定不可取密；清除密码改为先失效授权再删密码；镜像确认框按实际生效来源显示（清空即回退官方源）；侧栏标题去掉“仅 Windows”
- **2.0.5**：把密码与授权端点作为同一版本提交（先登记版本与端点，再交密码，任一步失败都撤回并删除密码）；测试取密前核对版本，测试结果并回最新配置；保存配置、应用环境变量、清除密码等改动端点的入口都会使旧授权失效；Agent 的状态、应用与测试结果改用字段白名单（镜像只给主机，不回完整配置、原始 URL 或生成脚本，无法解析的代理值不回显）；修改镜像前在确认框显示实际生效的下载源，且镜像只接受 HTTPS、不含凭据与查询参数
- **2.0.4**：继续按审核意见收紧：只有用户保存或重新授权密码时才建立绑定，改动代理的协议、主机或端口会直接作废旧密码（即使保留用户名）；状态里的镜像地址只回主机与是否配置，不再下发完整地址；代理错误只回解析后的状态码或固定文案，测试结果只保存这些字段，不保存原始响应；生成的启动脚本与快捷方式只接受代理的协议、主机和端口，启动参数按 PowerShell 与 bash 各自规则加引号
- **2.0.3**：按持续审核意见继续加固：代理密码只绑定到保存时选定的协议、主机和端口，切换目标后不会用于临时指定的代理；HTTP/SOCKS 明文认证默认不发送密码，开启后每次发送前都先显示代理地址与风险并由用户单独确认；密码和用户名不再写入用户环境变量、环境文件或启动器，清除密码时同时移除旧用户名与绑定；镜像地址和测试目标拒绝内嵌凭据，工具结果与生成脚本中的 URL 统一脱敏；Windows 快捷方式只接受合法代理主机与端口，启动参数按 Windows 规则逐个序列化
- **2.0.2**：按市场审核要求加固：代理认证密码存入系统安全存储，工具结果与生成脚本不出现凭据；带认证的应用需用户明确允许；Agent 发起的代理/快捷方式变更需用户确认；快捷方式只覆盖或删除本插件创建的；macOS 启动器与 Linux 环境文件安全转义，移除 CMD 脚本；列表名称去掉保留前缀
- **2.0.1**：修复 Linux `.desktop` 启动项 Exec 参数的保留字符（`;` 等）未按 Desktop Entry 规范加引号的问题；端口检查成功时也返回提示文本
- **2.0.0**：界面重做（对齐设置列表式交互）；新增代理自动检测、端口可达性检查、Cindy 启动参数与桌面快捷方式管理；支持 macOS / Linux
- **1.1.x**：新增「每次启动自动开启」开关与应用内通知；修复写入 Windows 环境变量超时的问题
- **1.0.0**：首个版本

## 目录结构

```
ghost.json          插件清单（工具、能力、UI 资源）
main.js             逻辑层：工具调用处理、面板 RPC、策略
node/worker.cjs     Node 工作进程：环境变量、端口/代理探测、快捷方式
panel.html/js/css   插件设置面板
ui/sidebar.html     侧栏 MCP App 页面
locales/            插件元数据的中英文文案
```

## 致谢

- 设计与功能思路参考了 [agy-powertools](https://github.com/WhiteBr1ck/agy-powertools)（作者 WhiteBr1ck 及贡献者），该项目遵循 MIT 许可证。

## 许可证

MIT License，见 [LICENSE](LICENSE)。
