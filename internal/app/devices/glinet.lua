--[[
{
  "schemaVersion": 2,
  "id": "glinet",
  "version": "1.0.0",
  "label": "GL.iNet KVM",
  "icon": "monitor",
  "entry": "/#/",
  "description": "远程画面与键鼠控制",
  "fixedUser": "admin",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "kvmd",
    "order": 40,
    "routes": {
      "init": "/api/init/is_inited",
      "mfa": "/api/2fa/is_enabled",
      "login": "/api/auth/login",
      "check": "/api/auth/check"
    }
  }
}
]]
return {
  login = function(last, r, user, password)
    if last == "" then return {op="get", route="init"} end
    if r.status == 429 then return {op="limited"} end
    if last == "login" and (r.status == 401 or r.status == 403) then return {op="denied"} end
    local j = r.json
    if r.status ~= 200 or not j or j.ok == nil then return {op="protocol"} end
    if last == "login" and j.ok == false then return {op="denied"} end
    if j.ok ~= true or not j.result then return {op="protocol"} end
    if last == "init" then
      if j.result.is_inited == false then return {op="uninitialized"} end
      if j.result.is_inited ~= true then return {op="protocol"} end
      return {op="get", route="mfa"}
    end
    if last == "mfa" then
      if j.result.enabled == true then return {op="interactive"} end
      if j.result.enabled ~= false then return {op="protocol"} end
      if user ~= "admin" then return {op="account"} end
      return {op="form", fields={user=user, passwd=password}}
    end
    return {op="ok",token=j.result.token}
  end,
  check = function(last, r)
    if last == "" then return {op="get"} end
    if r.status == 401 or r.status == 403 then return {op="expired"} end
    if r.status == 429 then return {op="limited"} end
    if r.status ~= 200 or not r.json or r.json.ok == nil then return {op="protocol"} end
    if r.json.ok ~= true then return {op="expired"} end
    return {op="ok"}
  end,
  expired = function(r) return r.status == 401 or (r.status == 403 and r.path == "/api/auth/check") end,
  logout = function() return {op="ok"} end
}
