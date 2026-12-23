--[[
{
  "schemaVersion": 2,
  "id": "blikvm",
  "version": "1.0.0",
  "label": "BliKVM",
  "icon": "monitor",
  "entry": "/",
  "description": "远程画面与键鼠控制",
  "auth": {
    "type": "lua"
  },
  "protocol": {
    "bridge": "private-cookie",
    "order": 30,
    "routes": {
      "state": "/api/v1/auth/state",
      "login": "/api/v1/auth/login",
      "check": "/api/v1/auth/me"
    }
  }
}
]]
return {
  login = function(last, r, user, password)
    if last == "" then return {op="get", route="state"} end
    if r.status == 429 then return {op="limited"} end
    local j = r.json
    if not j or j.ok == nil then return {op="protocol"} end
    if last == "state" then
      if r.status ~= 200 or j.ok ~= true or not j.data then return {op="protocol"} end
      if j.data.enabled == false then return {op="ok"} end
      if j.data.enabled ~= true then return {op="protocol"} end
      return {op="json", fields={username=user, password=password, rememberDevice=false}}
    end
    if r.status ~= 200 or j.ok ~= true then
      if r.error and contains(r.error, "2fa") then return {op="interactive"} end
      return {op="denied"}
    end
    if not r.issued or not j.data or not j.data.user or j.data.user.username ~= user then return {op="protocol"} end
    return {op="ok"}
  end,
  check = function(last, r)
    if last == "" then return {op="get"} end
    if r.status == 401 then return {op="expired"} end
    if r.status == 429 then return {op="limited"} end
    if r.status ~= 200 or not r.json or r.json.ok ~= true then return {op="protocol"} end
    local d = r.json.data or {}
    if (not d.username or d.username == "") and d.authEnabled ~= false then return {op="protocol"} end
    return {op="ok"}
  end,
  expired = function(r)
    return r.status == 401 and r.path ~= "/api/v1/auth/login" and r.path ~= "/api/v1/auth/logout"
  end,
  logout = function() return {op="ok"} end
}
