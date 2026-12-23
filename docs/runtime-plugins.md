# 运行时设备插件

升级到包含此功能的后端和工作台后，可以在浏览器里安装、更新和停用设备插件。插件和启停状态保存在当前实例的 SQLite 数据库里，重启后仍可使用。HTTP Basic Auth、手动登录代理和普通链接始终内置。其余 10 个类型采用[第二版 Lua 协议包](protocol-packages.md)，首次启动自动安装，与手动上传的插件共享同一列表。已有设备和第一版插件无需手动迁移。

**升级前请备份数据目录并保管好原加密密钥。** 旧版程序无法读取第二版插件记录。如需降级到 v0.1.7，请同时还原升级前的数据库。

## 从现有设备开始

在「设备插件」搜索设备名称，点击「导出」保存单个 `.lua` 文件。保留 ID 可以更新原插件，改为 `custom-` 前缀的新 ID 可以并排安装。使用「恢复默认插件」可单独找回已卸载的包，或覆盖修改过的版本。恢复和手动安装都需要核对代码及确认信任。

## 从第一版模板开始

1. 登录工作台，打开右上角的「设备插件」。下载 [JSON 模板](../web/src/plugin-example.json) 或 [Lua 模板](../web/src/plugin-example.lua)。模板只演示模拟设备的协议。
2. 按设备接口文档修改插件 ID、名称、入口和认证配置。设备地址、密码和令牌都不要写入文件。插件源码和配置按明文保存，可从工作台导出。
3. 点击「选择文件」，核对请求路径和认证方式。预览只检查配置。安装 Lua 插件前，先阅读源码并勾选信任。确认安装时后端会在无设备数据的环境中加载脚本，检查返回的函数表。
4. 打开「添加设备」，选择新类型。填写设备内网地址和凭据，优先使用已验证证书的 HTTPS。先用测试账号执行「测试连接」，再从工作台打开设备。测试连接会实际请求设备，可能占用设备的登录会话。

## 第一版认证方式

一个文件定义一种设备类型。必填字段为 `schemaVersion`（数字 1）、`id`（以 `custom-` 开头，最长 64 字符，仅小写字母、数字、下划线和短横线）、`version`（如 `"1.0.0"`）、`label`、`icon`、`entry` 和 `auth`。图标可选 `monitor`、`network`、`server`、`lock`、`link`。可选字段 `description` 和 `hint` 用于展示说明，`fixedUser` 指定自动登录表单的固定账号。

| `auth.type` | 适用协议 | 其余认证字段 |
| --- | --- | --- |
| `manual` | 在设备原页面登录 | 无，不保存凭据 |
| `basic` | HTTP Basic | 无，使用设备入口验证 |
| `form` | POST 表单 | `loginPath`、`checkPath`、`usernameField`、`passwordField` 和会话来源 |
| `json` | POST JSON | 与表单相同 |
| `lua` | 可执行的自定义登录逻辑 | `encoding`（`json` 或 `form`）、`loginPath`、`checkPath`、脚本，可选 `challengePath` 和 `sessionCookie` |

路径相对于每台设备保存的地址，以单个 `/` 开头。登录、挑战和检查路径只接受字母、数字、`/._~-`，不能有查询参数、目录跳转或保留的 `/__webconsole` 前缀。`entry` 还可以包含哈希路由，如 `/#/admin`。

表单和 JSON 插件从登录响应中读取一种会话凭据。填写 `sessionCookie` 可以指定 Cookie 名，如 `sid`。填写 `tokenField` 可以提取 JSON 中的字符串，如 `session.access`，由后端加上 `Bearer ` 前缀。字段名以字母或下划线开头，最多 64 个字符，可含数字和短横线。检查接口应在登录成功时返回 2xx，未登录时返回 401 或 403。始终返回 200 且在响应体中标记登录状态的设备应使用 Lua。

## 第一版 Lua 函数约定

`.lua` 文件从 `--[[` 到第一个 `]]` 之间是 JSON 配置，后面是 Lua 源码。工作台会把源码放入 `auth.script` 后提交。也可以上传带该字段的 JSON。下面是使用 Cookie 的最小示例。

```lua
--[[
{
  "schemaVersion": 1,
  "id": "custom-panel-cookie",
  "version": "1.0.0",
  "label": "Panel",
  "icon": "server",
  "entry": "/",
  "auth": {
    "type": "lua",
    "encoding": "json",
    "loginPath": "/api/login",
    "sessionCookie": "sid",
    "checkPath": "/api/me"
  }
}
]]
return {
  login = function(user, password, challenge)
    return { account = user, password = password, client = "web" }
  end,
  check = function(response)
    return response.authenticated == true
  end
}
```

1. 配置了 `challengePath` 时，后端先 GET 该路径，将 JSON 响应传给 `login`，预登录 Cookie 仅在本次登录请求中沿用。省略时 `challenge` 为 `nil`。
2. `login(user, password, challenge)` 返回扁平字符串字段表，最多 24 个字段，值合计最多 16 KiB。后端按 `encoding` 序列化并 POST 到 `loginPath`。
3. 配置了 `sessionCookie` 时，后端只保留指定的登录 Cookie。否则必须提供 `token(response)`，从登录 JSON 中返回不带前缀的 Bearer 令牌，最长 2048 字节。可参考[带挑战和令牌提取的模板](../web/src/plugin-example.lua)。
4. 后端携带会话 GET `checkPath`。`check(response)` 接收 2xx 响应的 JSON，必须返回布尔值。JSON 对象和数组映射到 Lua 表，数组从 1 开始，`null` 映射为 `nil`。单次 JSON 响应最多 128 KiB，传入 Lua 的数据深度最多 12 层。

上述请求不跟随重定向。使用 Cookie 时也接受携带指定 Cookie 的 302 或 303 登录响应。代理请求收到 401 后不会自动重放，需重新从工作台打开设备。需要自定义代理改写、其他网络协议或设备端注销请求时，参见[内置 Go 插件](device-plugins.md)。

### 执行边界

脚本运行在应用进程内的 [GoLua](https://github.com/arnodel/golua) 解释器中。每次调用都重新加载脚本，不能跨步骤保存全局状态。未加载 Lua 标准库，不提供文件、网络、命令执行、模块加载或 Go 对象访问接口。只额外提供 `sha256(text)`（小写十六进制）和 `base64(text)`（标准 Base64），输入各限 8192 字节。

源码最多 16 KiB。每次调用设置 250000 个解释器 CPU 计量单位、2 MiB 解释器内存和 100 毫秒时间配额，最多同时执行 4 次。配额由解释器计量，无法提供操作系统级隔离。**脚本能读取关联设备的账号和密码，并决定提交给设备的字段。只安装自己审核过的代码。** 运行错误不会回传 Lua 堆栈或脚本产生的错误文本。

## 更新、恢复与卸载

- 最多安装 64 个 `custom-` 插件，默认设备包不占用此额度。文件和提交的 JSON 请求体均限制为 128 KiB。内置类型不能被覆盖。
- 更新前先导出旧版。上传相同 ID 后确认更新，原启停状态和已有设备入口保持不变。需要回退时重新上传备份。校验失败或其他窗口已更改插件时，本次更新不会覆盖现有版本。
- 有设备关联时，修改 Lua 代码需要重新确认信任。新代码会在下次登录时收到已存凭据。若要变更登录路径、编码、会话来源、固定账号或第二版 `protocol` 声明，使用新 ID 安装，再编辑设备切换类型并重新输入凭据。
- 更新和停用会撤销关联设备在工作台中的会话和未兑换票据。停用保留设备记录与凭据，重新启用后可再次访问。卸载前先在启用状态下将关联设备切换到其他类型，或删除不再需要的设备。
- 管理接口在 `/api/runtime-plugins` 下，沿用工作台身份验证和写请求的来源、CSRF 校验。`GET` 列出已安装的完整配置，`GET /defaults` 返回可恢复的默认版本，`POST /preview` 预览，`POST` 安装。对 `/{id}?revision=当前修订值` 使用 `PUT` 更新、`PATCH` 设置 `{"enabled":false}` 或 `DELETE` 卸载。更新已绑定的脚本代码还需要 `confirmScript=true`。`GET /api/device-plugins` 只返回可用类型的展示信息。
