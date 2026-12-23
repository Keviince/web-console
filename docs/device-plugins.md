# 开发内置 Go 设备插件

适配 HTTP 登录协议时，可以先尝试[上传 JSON 或 Lua 插件](runtime-plugins.md)。需要改写代理请求、处理二进制数据或定制浏览器交互时，可以编写随 Go 程序编译的内置插件。

登录后的工作台从 `GET /api/device-plugins` 读取插件目录，用于类型筛选、卡片、凭据表单和入口默认值。安装新版程序时一并更新 `web/dist`。已有设备沿用原来的 `type`、SQLite 配置和加密密钥，无需手动迁移。

内置插件拥有后端进程的权限，只编译经过审核的源码。上传接口不接受外部二进制。请为运行时插件保留 `custom-` 前缀。

## 添加一个类型

下面的例子给已有的 HTTP Basic 认证增加一个预设。它适用于管理页面使用标准 Basic 认证的设备。把代码保存为 `internal/app/example_panel.go`，重新编译并启动后端，刷新已登录的工作台即可看到新类型。

```go
package app

func init() {
    auth := headerAdapter{}
    hooks := webProxyHooks()
    hooks.Apply = auth.apply
    registerPlugin(devicePlugin{
        Info: pluginInfo{
            ID: "example-panel", Label: "Example Panel", Icon: "server",
            Mode: modeAuto, Entry: "/admin/", NoUserColon: true,
            Description: "设备管理面板",
            Hint: "请使用 HTTPS，确认 /admin/ 需要身份验证。",
        },
        Order: 115,
        Adapter: auth,
        Proxy: hooks,
    })
}
```

从仓库根目录运行以下命令。首次构建还需按 [README](../README.md) 安装前端依赖，构建前端并准备启动配置。

```sh
gofmt -w internal/app/example_panel.go
go test ./... -count=1
go build -o web-console ./cmd/web-console
```

相同协议可复用适配器。新协议可参考 [PiKVM](../internal/app/devices/pikvm.lua) 的登录流程、[GL.iNet](../internal/app/glinet.go) 的会话恢复规则和 [ESXi](../internal/app/esxi.go) 的 SOAP 处理。完整的测试插件在 [plugins_test.go](../internal/app/plugins_test.go) 中，仅测试二进制包含它。

## 注册与配置

[plugins.go](../internal/app/plugins.go) 定义了插件及代理钩子。内置类型在 `init()` 调用 `registerPlugin`。厂商设备通过[第二版 Lua 插件](protocol-packages.md)安装，已有设备 ID 和 `custom-` 命名空间由运行时保留。注册时会检查 ID、模式、入口、选项及适配器，重复或非法注册会让程序在启动时明确报错。多个设备并发使用同一个插件实例，用户状态应保存在各自的网关会话中。

| 字段 | 用法 |
| --- | --- |
| `Info.ID` | 稳定的设备类型，首字符为小写字母，其余可使用小写字母、数字、短横线和下划线，最多 64 个字符。保留 `all`。不要把旧 ID 分配给其他协议。 |
| `Info.Mode` | `modeAuto` 需要适配器并支持加密存储凭据。手动代理使用 `modeManual`，直达链接使用 `modeLink`，这两类不保存凭据。 |
| `Info.Entry` | 以单个斜线开头的设备内路径。保留 `/__webconsole/`。仅在设备未填写入口时使用默认值。 |
| `Info.Label`、`Icon`、`Description`、`Hint` | 名称、图标、卡片说明和表单提示。图标支持 `monitor`、`server`、`network`、`lock`、`link`。 |
| `Info.FixedUser`、`UserPlaceholder`、`SecretLabel` | 固定账号、账号提示、单密钥输入框的标签。单密钥模式也要设置固定账号。协议限制还须在服务端检查。 |
| `Order` | 按数值升序排列，同序按 ID 排列。工作台默认选中第一个类型。 |
| `Normalize` | 保存前规范化设备配置，例如将 TP-Link 登录页地址转为设备根地址。 |
| `Preflight` | 仅在测试连接时执行，先于读取凭据。 |

插件可以在 `Info` 中声明一个或多个非敏感的下拉选项。以下代码演示一个可选的固件版本字段。

```go
Options: []pluginOption{{
    Key: "firmware", Label: "固件版本",
    Choices: []pluginChoice{
        {Value: "v1", Label: "1.x"},
        {Value: "v2", Label: "2.x"},
    },
}},
```

前端自动生成表单。保存时后端拒绝未声明的键和值，缺省取第一项。通过 `s.Options["firmware"]` 读取。为已有类型新增选项时，适配器还应处理旧记录缺少该键的情况。配置使用 JSON 存储，列表接口会返回这些值，禁止写入密钥、口令或令牌。保留 `tplink-protocol` 用于兼容旧字段 `tplinkProtocol`。

## 新认证协议的生命周期

1. 实现 [deviceAdapter](../internal/app/adapters.go) 的 `Check`、`Login`、`Expired`、`Logout`。启动访问时先检查会话，只有 `errNeedsLogin` 才触发读取凭据和登录。登录成功后再次验证。测试连接使用独立会话。
2. 复用传入的 HTTP 客户端、上下文和 Cookie 存储。验证码或 MFA 返回 `errNativeInteractive`，协议不兼容返回 `errNativeProtocol`，限流返回 `errNativeRateLimit`。可用 `adapterError` 保留设备专属提示。限流默认暂停五分钟，设备可用 `RetryDelay() time.Duration` 指示等待时间。避免在日志、浏览器脚本和错误文本中携带凭据。
3. 需要代理扩展时按下表选择钩子。原生票据类设备可复用 [nativeProfile](../internal/app/native_proxy.go) 和 [页面桥接](../internal/app/native_bridge.go)。注入的脚本只应处理无权限的会话标记。
4. 支持手动回退与退出。设备的注销接口若会影响其他用户，只清理当前代理会话。配置或凭据更新时网关会撤销旧连接。更换已保存凭据的自动登录设备的类型、地址或证书信任配置时，需重新输入凭据。

| 执行阶段 | 可选钩子 |
| --- | --- |
| 手动登录与内部路径 | `ManualEntry`、`Clear`、`Internal`。内部处理器自行校验方法、来源及 CSRF。 |
| 浏览器请求通过来源检查后 | `Prepare` 可识别读写操作、准备页面或完成重定向。返回空请求表示已写入响应。 |
| 代理重写与退出识别 | `Rewrite`、`IsLogout`。默认移除浏览器的 Authorization，仅在协议需要时启用 `ForwardAuthorization`。 |
| 每次上游请求 | `Apply` 设置会话，`Capture` 读取并处理上游响应。仅对目标设备发送凭据。 |
| 会话过期 | 默认不重试。仅为确定可安全重复的读取操作设置 `CanRetry`，有请求体时还需提供 `GetBody`。部分固件的 GET 会执行重启或电源操作。 |
| 最终响应与 Cookie | `Modify` 改写响应，`BrowserCookie` 过滤或替换 Cookie，`PrivateCookie` 隔离服务端 Cookie，`Publish` 用于启动和恢复时发布必要标记。 |

## 验证

```sh
go vet ./...
go test ./... -count=1
cd web
npm ci
npm run build
npx playwright install chromium
npm test
```

浏览器测试会读取 Go 测试导出的插件目录。CI 还会导出各协议的模拟页面。新协议建议覆盖错误密码、MFA、并发过期、写请求不重放、会话隔离和注销。提交前记录实测型号、固件与控制台功能，区分模拟测试和真机结果。

如果某个版本未包含旧插件，原记录仍可列出和删除，工作台会禁用打开和测试。恢复相同 ID 和协议的插件即可重新使用原记录。
