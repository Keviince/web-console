--[[
{
  "schemaVersion": 2,
  "id": "cpa",
  "version": "1.0.0",
  "label": "CLIProxyAPI",
  "icon": "server",
  "entry": "/management.html",
  "fixedUser": "management",
  "hint": "填写服务根地址，默认打开 /management.html。管理密钥仅由服务器发送给管理接口。",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "management",
    "order": 100,
    "routes": {
      "check": "/v8/management/config"
    },
    "secretLabel": "管理密钥"
  }
}
]]
return {
  login = function(last, r, user, password)
    if password == "" then return {op="denied"} end
    return {op="ok",token=password}
  end,
  check = function(last, r)
    if last == "" then return {op="management-check"} end
    if r.status == 401 or r.status == 403 then return {op="denied"} end
    if not r.valid then return {op="protocol"} end
    return {op="ok"}
  end,
  expired = function() return false end,
  logout = function() return {op="ok"} end
}
