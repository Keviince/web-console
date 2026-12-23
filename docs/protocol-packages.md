# 第二版 Lua 设备插件

## 如何改一个现有型号

1. 登录工作台，打开「设备插件」，找到 TP-Link 并点击「导出」。留下原文件作为备份。
2. 打开导出的 `tplink.lua`，将 `id` 改为 `custom-ac`，`label` 改为新型号。用测试账号验证前，先核对 `protocol.routes` 中的路径以及脚本发送的字段。
3. 上传这个文件，核对预览和源码并确认安装。在「添加设备」中选择新类型。可以独立停用或卸载原有的 TP-Link 包。
4. 若只是修改原设备的脚本，保留 ID、`protocol` 和固定账号，更新版本号后上传。已关联设备会断开旧会话，下次登录使用新代码。请勿在插件文件里填写地址、密钥、密码或真实令牌。

首次启动或从旧版升级时，程序在 SQLite 事务中为每个默认 ID 写入一次安装记录。日常使用只读取已安装的副本。后续重启和升级保留用户改动、停用状态及卸载决定。工作台「恢复默认插件」可以查看当前程序附带的版本，逐个恢复。升级前备份数据目录并保留加密密钥，降级到 v0.1.7 需要同时恢复旧数据库。

## 已提供的设备包

| 文件 | `protocol.bridge` | 主要流程 |
| --- | --- | --- |
| [PiKVM](../internal/app/devices/pikvm.lua) | `cookies` | 表单、认证 Cookie、显式注销 |
| [NanoKVM](../internal/app/devices/nanokvm.lua) | `jwt-cookie` | 二次验证预检、登录限流、兼容旧令牌 |
| [BliKVM](../internal/app/devices/blikvm.lua) | `private-cookie` | 认证开关、账号核对、私有会话 |
| [GL.iNet KVM](../internal/app/devices/glinet.lua) | `kvmd` | 初始化状态、双因素认证检查、令牌 |
| [OpenWrt](../internal/app/devices/openwrt.lua) | `cookies` | LuCI 表单识别、保留隐藏字段、交互验证 |
| [PVE](../internal/app/devices/pve.lua) | `pve-ticket` | 账号域、票据和 CSRF |
| [ESXi](../internal/app/devices/esxi.lua) | `vim-soap` | 版本协商、服务发现、SOAP 登录和注销 |
| [TP-Link](../internal/app/devices/tplink.lua) | `slp` | SLP 检测、编码、令牌路径、页面标记 |
| [小米路由器](../internal/app/devices/xiaomi.lua) | `luci-stok` | 读取挑战、动态口令、会话检查 |
| [CLIProxyAPI](../internal/app/devices/cpa.lua) | `management` | 管理密钥及配置接口检查 |

HTTP Basic Auth、手动登录代理和普通链接保留为内置类型，不能被上传文件替换。自定义包也可选择 `bearer`，由宿主在会话检查和代理时添加 Bearer 请求头。

## 文件和调用约定

单个 `.lua` 文件以 `--[[` 和 `]]` 包围的 JSON 开头，其后返回一个 Lua 函数表。第二版使用 `schemaVersion: 2` 和 `auth.type: "lua"`。`protocol` 中的 `routes` 声明本设备内的绝对路径，`bridge` 选择宿主提供的协议能力，`hooks` 列出可选钩子，`order` 决定类型顺序。`userPlaceholder`、`secretLabel` 及 `options` 控制表单。新插件使用 `custom-` 前缀，默认 ID 只能使用原来的桥接类型。

脚本返回动作表。宿主执行请求后用同名函数继续下一步，每一步都是独立的 Lua 环境。首次调用 `last` 为 `""`，`r` 为 `nil`。后续 `last` 为上次执行的路由或步骤名，`r` 中的 `status` 是 HTTP 状态，`json` 是可用的 JSON 对象，专用动作只传递对应的结果。选项表 `options` 包含本设备保存的非敏感配置。

| 必需函数 | 约定 |
| --- | --- |
| `login(last, r, user, password, options)` | 返回 `{op="get", route="mode"}` 读取声明的路径，或使用 `form`、`json` 和 `fields` 提交到 `routes.login`。表单只接受字符串值，JSON 支持嵌套对象。 |
| `check(last, r, _, _, options)` | 使用 `{op="get"}` 访问 `routes.check`，或使用桥接提供的检查动作。返回 `{op="expired"}` 才触发登录。 |
| `expired(response)` | 返回布尔值。宿主只在错误响应、登录提示或已知的协议响应上调用。可读取 `status`、脱敏的 `path` 及特定协议的错误码。重试仍须满足宿主的只读规则。 |
| `logout()` | `{op="ok"}` 只清理本地会话。`get` 和 `post` 访问已声明的 `routes.logout`。 |

`{op="ok"}` 表示成功，可按协议返回 `token`、`user`、`csrf` 或 `location`。`verify` 在保存后立即检查。`denied`、`interactive`、`limited`、`protocol` 分别表示登录被拒、需要人工验证、限流和协议不匹配。每轮最多八步，最多一次登录提交。主程序提供的专用动作如 `read-form`、`soap-discover` 和 `slp-parameters` 可参考上表中的真实文件。

## 可选钩子

在 `protocol.hooks` 中显式列出函数名。TP-Link 文件演示了全部四项。

- `detect()` 返回一次无凭据检测动作，如 `get` 或 `slp-page`。再次调用 `detect(r)` 需要返回 `ok` 才会运行登录脚本。
- `before_request(req)` 收到方法和脱敏路径。返回 `pass`、`block` 或 SLP 专用的 `stok`，由宿主决定是否代入会话令牌。
- `after_response(res)` 额外收到状态码，可返回 `pass` 或 `no-store`。此钩子不读取流式正文。
- `bootstrap()` 在 SLP 中返回 `{op="marker", key="token"}`，由宿主写入无凭据的浏览器标记。键名须符合字段名规则。

网络访问、同源约束、协议编解码、会话保管和页面桥接由 Go 宿主执行。新增底层协议能力需要扩展宿主。脚本不能直接提交任意 JavaScript、执行命令或读取文件。脚本运行于进程内，可以读取设备凭据，只安装经审核的代码。沿用[解释器资源限制](runtime-plugins.md#执行边界)，第二版另提供 `starts`、`ends` 和 `contains` 三个字符串判断函数。
