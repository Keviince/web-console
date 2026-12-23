--[[
{
  "schemaVersion": 2,
  "id": "tplink",
  "version": "1.0.0",
  "label": "TP-Link",
  "icon": "network",
  "entry": "/",
  "description": "网络与路由配置管理",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "slp",
    "order": 80,
    "routes": {
      "page": "/login.htm",
      "parameters": "/web-static/js/su/su.js",
      "login": "/",
      "check": "/ds"
    },
    "hooks": ["detect", "before_request", "after_response", "bootstrap"],
    "options": [
      {
        "key": "tplink-protocol",
        "label": "TP-Link 快速登录协议",
        "hint": "支持 TL-R479G+、TL-ER3229G、TL-AC200；相同协议共用适配。",
        "choices": [
          {
            "value": "slp",
            "label": "国内商用 SLP（路由器 / AC）"
          }
        ]
      }
    ]
  }
}
]]
-- The host reads the SLP parameters without executing device JavaScript.
local function limited(code)
  return code == -40404 or code == -40406 or code == -40407 or code == -40408
end

return {
  detect = function(r)
    if not r then return {op="slp-page", route="page"} end
    if not r.supported then return {op="protocol"} end
    return {op="ok"}
  end,
  before_request = function(req)
    if starts(req.path, "/stok=") then return {op="stok"} end
    return {op="pass"}
  end,
  after_response = function(res)
    if ends(res.path, "/ds") then return {op="no-store"} end
    return {op="pass"}
  end,
  bootstrap = function() return {op="marker", key="token"} end,

  login = function(last, r)
    if last == "" then return {op="slp-parameters", route="parameters"} end
    if last == "parameters" then
      return {op="json", fields={method="do", login={username=r.username, password=r.password}}}
    end
    if r.status == 429 then return {op="limited"} end
    local data = r.json
    if not data or not data.error_code then return {op="protocol"} end
    if data.error_code == -40402 then return {op="interactive"} end
    if limited(data.error_code) then return {op="limited"} end
    if r.status ~= 200 or data.error_code ~= 0 then return {op="denied"} end
    return {op="ok", token=data.stok}
  end,

  check = function(last, r)
    if last == "" then return {op="json", fields={method="get", firmware={name="config"}}} end
    local code = r.json and r.json.error_code
    if r.status == 401 or code == -40401 or code == -40403 then return {op="expired"} end
    if limited(code) or r.status == 429 then return {op="limited"} end
    if r.status ~= 200 or code ~= 0 then return {op="protocol"} end
    return {op="ok"}
  end,

  expired = function(r)
    return r.status == 401 or r.code == "-40401" or r.code == "-40403"
  end,
  logout = function() return {op="ok"} end
}
