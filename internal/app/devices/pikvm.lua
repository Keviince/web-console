--[[
{
  "schemaVersion": 2,
  "id": "pikvm",
  "version": "1.0.0",
  "label": "PiKVM",
  "icon": "monitor",
  "entry": "/kvm/",
  "description": "远程画面与键鼠控制",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "cookies",
    "order": 10,
    "routes": {
      "preflight": "/api/auth/check",
      "login": "/api/auth/login",
      "check": "/api/auth/check",
      "logout": "/api/auth/logout"
    }
  }
}
]]
return {
  login = function(last, r, user, password)
    if last == "" then return {op="form", fields={user=user, passwd=password}} end
    if r.status ~= 200 then return {op="denied"} end
    if not r.cookies.auth_token then return {op="protocol"} end
    return {op="ok"}
  end,
  check = function(last, r)
    if last == "" then return {op="get"} end
    if r.status == 401 or r.status == 403 then return {op="expired"} end
    if r.status ~= 200 then return {op="protocol"} end
    return {op="ok"}
  end,
  expired = function(r) return r.status == 401 or (r.status == 403 and starts(r.path, "/api/")) end,
  logout = function() return {op="post"} end
}
